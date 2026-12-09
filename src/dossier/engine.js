import { resolve, dirname } from 'node:path';
import { check, enclosedFile, fields, parseJson, readBounded } from '../contracts.js';
import { TraceScanner } from '../capture/stream.js';
import { ProcessEpisodes } from '../runtime/address-space.js';
import { ArtifactCatalog } from '../runtime/catalog.js';
import { AuditPolicy } from '../audit/policy.js';
import { Coverage } from '../audit/coverage.js';

/**
 * 流式分析引擎：采集逐行扫描，内存只保留活跃进程/映射、阶段计数和每类至多 20 条证据，
 * 不保留全部事件。allowUnsealed 用于本地交班：仍在写入的采集可在完整记录边界暂停。
 */
export async function loadCase(manifestPath) {
  const path = resolve(manifestPath);
  const raw = await readBounded(path, 512 * 1024);
  const manifest = parseJson(raw.toString('utf8'), '演练清单');
  fields(manifest, ['schema', 'trace', 'artifacts', 'policy']);
  check(manifest.schema === 1, '不支持的演练清单版本');
  const root = dirname(path);
  const policy = new AuditPolicy(manifest.policy);
  const tracePath = await enclosedFile(root, manifest.trace);
  const images = await ArtifactCatalog.from(manifest.artifacts, root);
  return { manifest, root, tracePath, policy, images };
}

export function emptyEngine(policy) {
  return {
    processes: new ProcessEpisodes(),
    coverage: new Coverage(policy),
  };
}

export function snapshotEngine(engine) {
  return {
    processes: engine.processes.snapshot(),
    coverage: engine.coverage.snapshot(),
  };
}

export function restoreEngine(state, policy) {
  return {
    processes: ProcessEpisodes.restore(state.processes),
    coverage: Coverage.restore(state.coverage, policy),
  };
}

/**
 * 运行扫描。observe 回调与旧 analyze 一致；fromSeq 之前的事件只用于前缀核验，
 * 不再次喂给引擎（引擎状态来自交班快照）。扫描器由调用方关闭，以便读取封存状态和摘要。
 */
export async function runEngine({
  tracePath, policy, images, engine, allowUnsealed = false, fromSeq = 1, observe,
}) {
  const scanner = await TraceScanner.open(tracePath, { allowUnsealed });
  const iterator = scanner.iterator();
  let applied = 0;
  try {
    while (true) {
      const step = await iterator.next();
      if (step.done) {
        break;
      }
      const event = step.value;
      if (event.seq >= fromSeq) {
        const { instance, attribution } = engine.processes.observe(event);
        const resolved = attribution ? images.observe(attribution) : undefined;
        const detail = engine.coverage.observe(event, instance, resolved);
        observe?.(event, instance, resolved, detail);
        applied += 1;
      }
    }
  } catch (error) {
    await scanner.close();
    throw error;
  }
  return { scanner, applied };
}

export function finalizeReport({ scanner, images, policy, engine, closeOpen = true }) {
  const report = {
    schema: 1,
    run: scanner.header.run,
    capture: {
      machine: scanner.header.machine,
      clock: scanner.header.clock,
      events: scanner.events,
      sha256: scanner.traceDigest(),
    },
    images: images.identities(),
    policy: policy.identity(),
    ...engine.coverage.report(engine.processes.openInstances(), { closeOpen }),
  };
  return { report, sealed: scanner.sealed };
}
