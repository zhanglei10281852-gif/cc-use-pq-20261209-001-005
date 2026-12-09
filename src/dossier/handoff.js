import { randomUUID, createHash } from 'node:crypto';
import {
  mkdir, open, rename, unlink,
} from 'node:fs/promises';
import { join, resolve } from 'node:path';
import {
  canonical, canonicalHash, check, digest, fields, identifier, parseJson, readBounded,
} from '../contracts.js';
import { TraceScanner } from '../capture/stream.js';
import {
  emptyEngine, finalizeReport, loadCase, restoreEngine, runEngine, snapshotEngine,
} from './engine.js';
import { saveReport } from './archive.js';

const HANDOFF_KIND = 'cipher-route-handoff';
const HANDOFF_LIMIT = 256 * 1024 * 1024;

function handoffPath(root, run) {
  return join(resolve(root), identifier(run, '演练编号') + '.handoff.json');
}

/** 交班快照只描述已确认的完整记录；封存状态、来源绑定与引擎状态全部入信封。 */
export function sealHandoff(payload) {
  return {
    kind: HANDOFF_KIND,
    schema: 1,
    digest: canonicalHash(payload, createHash('sha256')).digest('hex'),
    handoff: payload,
  };
}

export async function readHandoff(root, run) {
  const raw = await readBounded(handoffPath(root, run), HANDOFF_LIMIT);
  const envelope = parseJson(raw.toString('utf8'), '交班快照');
  fields(envelope, ['kind', 'schema', 'digest', 'handoff']);
  check(envelope.kind === HANDOFF_KIND && envelope.schema === 1, '交班快照版本无效');
  digest(envelope.digest);
  const payload = envelope.handoff;
  check(sealHandoff(payload).digest === envelope.digest, '交班快照摘要不符');
  return envelope;
}

async function writeHandoff(root, run, payload) {
  const destination = handoffPath(root, run);
  const bytes = Buffer.from(JSON.stringify(sealHandoff(payload)) + '\n');
  check(bytes.length <= HANDOFF_LIMIT, '交班快照超过文件限制');
  await mkdir(root, { recursive: true });
  const temporary = join(root, '.pending-' + randomUUID());
  const file = await open(temporary, 'wx', 0o600);
  try {
    await file.writeFile(bytes);
    await file.sync();
  } finally {
    await file.close();
  }
  await rename(temporary, destination);
  return destination;
}

function binding(testCase, tracePath) {
  return {
    trace: testCase.manifest.trace,
    tracePath,
    policy: testCase.policy.identity(),
    images: testCase.images.identities(),
  };
}

function checkBinding(saved, current) {
  check(saved.trace === current.manifest.trace, '交班快照属于另一份采集材料');
  check(saved.tracePath === current.tracePath, '交班快照的采集路径与当前材料不一致');
  check(canonical(saved.policy) === canonical(current.policy.identity()), '交班快照的规则与当前材料不一致');
  check(canonical(saved.images) === canonical(current.images.identities()), '交班快照的执行件与当前材料不一致');
}

/**
 * 本地交班：允许采集仍在写入（未封存）。只在完整记录边界落盘，
 * 末尾半条记录不进入状态、不进入前缀摘要。
 */
export async function handoff(manifestPath, handoffRoot, runId) {
  const testCase = await loadCase(manifestPath);
  const run = runId ?? testCase.manifest.run ?? testCase.policy.identity().id;
  identifier(run, '演练编号');
  const engine = emptyEngine(testCase.policy);
  const { scanner } = await runEngine({
    tracePath: testCase.tracePath,
    policy: testCase.policy,
    images: testCase.images,
    engine,
    allowUnsealed: true,
  });
  try {
    const prefix = {
      run: scanner.header.run,
      events: scanner.events,
      bytes: scanner.verifiedBytes(),
      prefixSha256: scanner.prefixDigest(),
    };
    check(prefix.run === run, '交班演练编号与采集编号不一致');
    const payload = {
      kind: HANDOFF_KIND,
      run,
      createdAt: new Date().toISOString(),
      sealed: scanner.sealed,
      source: binding(testCase, testCase.tracePath),
      prefix,
      state: snapshotEngine(engine),
      provisional: describeProgress(engine, scanner),
    };
    const destination = await writeHandoff(handoffRoot, run, payload);
    return {
      run,
      handoff: destination,
      sealed: scanner.sealed,
      events: prefix.events,
      verifiedBytes: prefix.bytes,
      provisional: payload.provisional,
      replaced: false,
    };
  } finally {
    await scanner.close();
  }
}

function describeProgress(engine, scanner) {
  const openPhases = [];
  for (const instance of engine.processes.openInstances()) {
    for (const [tid, current] of engine.coverage.openThreads(instance.key)) {
      openPhases.push({
        instance: instance.key,
        process: instance.role,
        tid,
        episode: current.episode,
      });
    }
  }
  return {
    events: scanner.events,
    openProcesses: engine.processes.openInstances().map(instance => ({
      instance: instance.key, role: instance.role,
    })),
    openPhases,
    stageProgress: engine.coverage.progress(),
    unscopedProbes: engine.coverage.unscopedCount(),
    lostRecords: engine.coverage.lossCount(),
  };
}

/**
 * 恢复：重扫前缀并与交班快照逐项核验。前缀事件数、字节边界、摘要、编号任一不符
 * （包括同名替换、被截断的封存文件）都拒绝继承，必须重新全量分析。
 */
export async function resume(manifestPath, handoffRoot, archiveRoot, runId) {
  const testCase = await loadCase(manifestPath);
  const run = runId ?? testCase.manifest.run ?? testCase.policy.identity().id;
  identifier(run, '演练编号');
  const envelope = await readHandoff(handoffRoot, run);
  const saved = envelope.handoff;
  check(saved.run === run, '交班演练编号与请求不符');
  checkBinding(saved.source, testCase);

  // 重扫至交班快照的完整前缀：事件数、前缀摘要、演练编号逐项核验。
  // 摘要覆盖且仅覆盖已确认完整记录，因此能识别同名替换与被截断的封存文件；
  // 字节边界只要求快照不超过当前文件（补全后末尾半行会变成完整行）。
  const verifyScanner = await TraceScanner.open(testCase.tracePath, { allowUnsealed: true });
  try {
    const iterator = verifyScanner.iterator();
    while (verifyScanner.events < saved.prefix.events) {
      const step = await iterator.next();
      check(!step.done, '采集短于交班快照，无法恢复');
    }
    check(verifyScanner.events === saved.prefix.events, '采集前缀事件数与交班快照不一致');
    check((await verifyScanner.fileSize()) >= saved.prefix.bytes, '采集短于交班快照的字节边界');
    check(verifyScanner.prefixDigest() === saved.prefix.prefixSha256, '采集前缀摘要与交班快照不一致');
    check(verifyScanner.header.run === saved.prefix.run, '采集演练编号与交班快照不一致');
  } finally {
    await verifyScanner.close();
  }

  const engine = restoreEngine(saved.state, testCase.policy);
  // 从交班快照之后的下一个序号开始应用。交班时停在半条记录上，那半行补全后
  // 序号恰为 prefix.events+1，属于交班时已打开的阶段，会被正常计入且不重复。
  const { scanner } = await runEngine({
    tracePath: testCase.tracePath,
    policy: testCase.policy,
    images: testCase.images,
    engine,
    allowUnsealed: true,
    fromSeq: saved.prefix.events + 1,
  });
  try {
    const result = {
      run,
      inheritedEvents: saved.prefix.events,
      appliedEvents: scanner.events - saved.prefix.events,
      sealed: scanner.sealed,
      events: scanner.events,
    };
    if (!scanner.sealed) {
      const payload = {
        kind: HANDOFF_KIND,
        run,
        createdAt: new Date().toISOString(),
        sealed: false,
        source: binding(testCase, testCase.tracePath),
        prefix: {
          run: scanner.header.run,
          events: scanner.events,
          bytes: scanner.verifiedBytes(),
          prefixSha256: scanner.prefixDigest(),
        },
        state: snapshotEngine(engine),
        provisional: describeProgress(engine, scanner),
      };
      const destination = await writeHandoff(handoffRoot, run, payload);
      return { ...result, handoff: destination, provisional: payload.provisional, archived: false };
    }
    const { report } = finalizeReport({
      scanner, images: testCase.images, policy: testCase.policy, engine, closeOpen: false,
    });
    const savedReport = await saveReport(archiveRoot, report);
    await unlink(handoffPath(handoffRoot, run)).catch(error => {
      if (error.code !== 'ENOENT') {
        throw error;
      }
    });
    return { ...result, archived: true, ...savedReport, verdict: report.verdict };
  } finally {
    await scanner.close();
  }
}

export async function showHandoff(handoffRoot, run) {
  const envelope = await readHandoff(handoffRoot, run);
  const { handoff } = envelope;
  return {
    kind: 'provisional-handoff',
    run: handoff.run,
    createdAt: handoff.createdAt,
    sealed: handoff.sealed,
    prefix: handoff.prefix,
    source: { trace: handoff.source.trace, policy: handoff.source.policy },
    provisional: handoff.provisional,
    digest: envelope.digest,
  };
}

export { handoffPath, HANDOFF_KIND };
