import assert from 'node:assert/strict';
import { test } from 'node:test';
import { createHash } from 'node:crypto';
import { mkdir, readFile, rm, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { handoff, resume, showHandoff, readHandoff } from '../src/dossier/handoff.js';
import { analyze } from '../src/dossier/analyze.js';
import { TraceScanner } from '../src/capture/stream.js';
import { ProcessEpisodes } from '../src/runtime/address-space.js';
import { Coverage } from '../src/audit/coverage.js';
import { AuditPolicy } from '../src/audit/policy.js';

const identity = '1234567890abcdef';
const head = { kind: 'header', version: 1, run: 'shift-case', machine: 'x86_64', clock: 'monotonic-ns', pageSize: 4096 };

function policy() {
  return {
    id: 'shift-rules',
    stages: [{
      process: 'worker', phase: 'seal', episodes: 1, minimum: 1,
      required: [{ role: 'candidate', symbol: 'provider_digest' }],
      forbidden: [{ role: 'legacy', symbol: 'provider_digest' }],
      context: [],
    }],
  };
}

function mapEvent(seq, image = identity) {
  return {
    kind: 'map', seq, ns: seq.toString(16), pid: 4,
    map: { id: 'code', start: '7f0000001000', end: '7f0000002000', offset: '3000', image },
  };
}

function probe(seq) {
  return { kind: 'probe', seq, ns: seq.toString(16), pid: 4, tid: 7, pc: '7f0000001040' };
}

function sealedTrace(events) {
  const rows = [head, ...events];
  const body = Buffer.from(rows.map(item => JSON.stringify(item) + '\n').join(''));
  const seal = JSON.stringify({
    kind: 'seal', events: events.length, sha256: createHash('sha256').update(body).digest('hex'),
  });
  return Buffer.concat([body, Buffer.from(seal + '\n')]);
}

// 完整时间线：open, map, enter, 三个探针, leave, close
function fullEvents() {
  return [
    { kind: 'process-open', seq: 1, ns: '1', pid: 4, process: 'worker' },
    mapEvent(2),
    { kind: 'phase-enter', seq: 3, ns: '3', pid: 4, tid: 7, phase: 'seal', episode: 'req-1' },
    probe(4), probe(5), probe(6),
    { kind: 'phase-leave', seq: 7, ns: '7', pid: 4, tid: 7, episode: 'req-1' },
    { kind: 'process-close', seq: 8, ns: '8', pid: 4 },
  ];
}

async function writeCase(root, traceBytes, extraPolicy = policy()) {
  const dir = join(root, 'case');
  await mkdir(dir, { recursive: true });
  // 占位执行件由 analyze 之外的路径不需要：handoff/resume 走 ArtifactCatalog，
  // 这里直接给空 artifacts，探针因 image-unavailable 仍可验证计数与状态机。
  await writeFile(join(dir, 'capture.ndjson'), traceBytes);
  const manifest = { schema: 1, trace: 'capture.ndjson', artifacts: [], policy: extraPolicy };
  await writeFile(join(dir, 'manifest.json'), JSON.stringify(manifest));
  return join(dir, 'manifest.json');
}

test('engine snapshot and restore keeps mapping, phase and counts without replaying', () => {
  const events = fullEvents();
  const rules = new AuditPolicy(policy());
  const processes = new ProcessEpisodes();
  const coverage = new Coverage(rules);
  // 只回放前 5 条（open、map、enter、两条探针），阶段保持打开
  for (const event of events.slice(0, 5)) {
    const { instance, attribution } = processes.observe(event);
    coverage.observe(event, instance, attribution);
  }
  const restoredProcesses = ProcessEpisodes.restore(processes.snapshot());
  const restoredCoverage = Coverage.restore(coverage.snapshot(), new AuditPolicy(policy()));
  // 打开的阶段仍在，且已纳入两条探针
  const open = restoredCoverage.openThreads('4.1');
  assert.equal(open.length, 1);
  const progress = restoredCoverage.progress()[0];
  assert.equal(progress.stage, 'worker/seal');
  assert.equal(progress.episodes[0].counts['mapped'], 2);
  assert.equal(restoredProcesses.openInstances()[0].key, '4.1');
});

test('handoff stops at the last complete record and excludes a trailing half line', async () => {
  const root = join('/tmp', 'cr-handoff-' + process.pid);
  await rm(root, { recursive: true, force: true });
  try {
    const full = sealedTrace(fullEvents());
    // 在第 6 条事件（第三个探针）行的中间截断，制造无换行的半条记录；阶段仍打开
    const probeLine = Buffer.from('{"kind":"probe","seq":6');
    const cutStart = full.indexOf(probeLine);
    const partial = full.subarray(0, cutStart + 15);
    const manifest = await writeCase(root, partial);
    const handoffDir = join(root, 'handoffs');
    const saved = await handoff(manifest, handoffDir, 'shift-case');
    assert.equal(saved.sealed, false);
    assert.equal(saved.events, 5); // 前 5 条完整，第 6 条探针被切半
    const view = await showHandoff(handoffDir, 'shift-case');
    assert.equal(view.kind, 'provisional-handoff');
    assert.equal(view.sealed, false);
    assert.equal(view.prefix.events, 5);
    // 临时进度可读到仍打开的阶段，且已纳入前两条探针
    assert.equal(view.provisional.openPhases[0].episode, 'req-1');
    const stage = view.provisional.stageProgress[0];
    assert.equal(stage.episodes[0].counts['image-unavailable'], 2);
  } finally {
    await rm(root, { recursive: true, force: true });
  }
});

test('resume completes a half-record case and matches an uninterrupted analysis', async () => {
  const root = join('/tmp', 'cr-resume-' + process.pid);
  await rm(root, { recursive: true, force: true });
  try {
    const full = sealedTrace(fullEvents());
    const probeLine = Buffer.from('{"kind":"probe","seq":6');
    const cutStart = full.indexOf(probeLine);
    const growDir = join(root, 'case');
    await mkdir(growDir, { recursive: true });
    const tracePath = join(growDir, 'capture.ndjson');
    await writeFile(tracePath, full.subarray(0, cutStart + 15));
    const manifestPath = join(growDir, 'manifest.json');
    await writeFile(manifestPath, JSON.stringify({
      schema: 1, trace: 'capture.ndjson', artifacts: [], policy: policy(),
    }));
    const handoffDir = join(root, 'handoffs');
    const archiveDir = join(root, 'archive');
    const refDir = join(root, 'ref');
    await handoff(manifestPath, handoffDir, 'shift-case');
    // 无中断基准：写一份完整采集到独立目录
    const refCase = join(root, 'refcase');
    await mkdir(refCase, { recursive: true });
    await writeFile(join(refCase, 'capture.ndjson'), full);
    await writeFile(join(refCase, 'manifest.json'), JSON.stringify({
      schema: 1, trace: 'capture.ndjson', artifacts: [], policy: policy(),
    }));
    const reference = await analyze(join(refCase, 'manifest.json'));
    // 补全采集（后续记录与结束记录到达）
    await writeFile(tracePath, full);
    const resumed = await resume(manifestPath, handoffDir, archiveDir, 'shift-case');
    assert.equal(resumed.archived, true);
    assert.equal(resumed.inheritedEvents, 5);
    assert.equal(resumed.appliedEvents, 3); // 补全的探针、LEAVE、CLOSE
    const archived = JSON.parse(await readFile(join(archiveDir, 'shift-case.json'), 'utf8')).report;
    assert.equal(JSON.stringify(archived), JSON.stringify(reference));
    // 交班文件已清理
    await assert.rejects(readHandoff(handoffDir, 'shift-case'), /ENOENT|找不到/);
  } finally {
    await rm(root, { recursive: true, force: true });
  }
});

test('a same-named replacement that alters prefix bytes cannot inherit progress', async () => {
  const root = join('/tmp', 'cr-tamper-' + process.pid);
  await rm(root, { recursive: true, force: true });
  try {
    const full = sealedTrace(fullEvents());
    const probeLine = Buffer.from('{"kind":"probe","seq":6');
    const cutStart = full.indexOf(probeLine);
    const dir = join(root, 'case');
    await mkdir(dir, { recursive: true });
    const tracePath = join(dir, 'capture.ndjson');
    const manifestPath = join(dir, 'manifest.json');
    await writeFile(tracePath, full.subarray(0, cutStart + 15));
    await writeFile(manifestPath, JSON.stringify({
      schema: 1, trace: 'capture.ndjson', artifacts: [], policy: policy(),
    }));
    const handoffDir = join(root, 'handoffs');
    await handoff(manifestPath, handoffDir, 'shift-case');
    // 同名替换：在前缀区某条记录的 ns 十六进制值内改写一个字符，保持 JSON 仍合法
    const tampered = Buffer.from(full);
    const nsField = Buffer.from('"ns":"4"');
    const at = tampered.indexOf(nsField) + nsField.length - 2; // 指向十六进制数字 4
    tampered[at] = Buffer.from('5')[0];
    await writeFile(tracePath, tampered);
    await assert.rejects(
      resume(manifestPath, handoffDir, join(root, 'archive'), 'shift-case'),
      /前缀摘要/,
    );
  } finally {
    await rm(root, { recursive: true, force: true });
  }
});

test('a shorter gap file cannot inherit the original progress', async () => {
  const root = join('/tmp', 'cr-gap-' + process.pid);
  await rm(root, { recursive: true, force: true });
  try {
    const full = sealedTrace(fullEvents());
    const dir = join(root, 'case');
    await mkdir(dir, { recursive: true });
    const tracePath = join(dir, 'capture.ndjson');
    const manifestPath = join(dir, 'manifest.json');
    await writeFile(tracePath, full.subarray(0, full.length - 60));
    await writeFile(manifestPath, JSON.stringify({
      schema: 1, trace: 'capture.ndjson', artifacts: [], policy: policy(),
    }));
    const handoffDir = join(root, 'handoffs');
    await handoff(manifestPath, handoffDir, 'shift-case');
    // 进一步缩短文件
    await writeFile(tracePath, full.subarray(0, 120));
    await assert.rejects(
      resume(manifestPath, handoffDir, join(root, 'archive'), 'shift-case'),
      /短于交班快照/,
    );
  } finally {
    await rm(root, { recursive: true, force: true });
  }
});

test('interleaved records from two process instances stay attributed separately', async () => {
  const root = join('/tmp', 'cr-interleave-' + process.pid);
  await rm(root, { recursive: true, force: true });
  try {
    // 两个进程复用同一 pid 编号但不同生命周期，记录交错
    const events = [
      { kind: 'process-open', seq: 1, ns: '1', pid: 9, process: 'worker' },
      { kind: 'process-open', seq: 2, ns: '2', pid: 10, process: 'worker' },
      { ...mapEvent(3), pid: 9 },
      {
        kind: 'map', seq: 4, ns: '4', pid: 10,
        map: { id: 'code-b', start: '7f0000011000', end: '7f0000012000', offset: '3000', image: identity },
      },
      { kind: 'phase-enter', seq: 5, ns: '5', pid: 9, tid: 9, phase: 'seal', episode: 'a1' },
      { kind: 'phase-enter', seq: 6, ns: '6', pid: 10, tid: 10, phase: 'seal', episode: 'b1' },
      { ...probe(7), pid: 9, tid: 9 },
      { ...probe(8), pid: 10, tid: 10, pc: '7f0000011040' },
      { ...probe(9), pid: 9, tid: 9 },
      { kind: 'phase-leave', seq: 10, ns: 'a', pid: 9, tid: 9, episode: 'a1' },
      { kind: 'phase-leave', seq: 11, ns: 'b', pid: 10, tid: 10, episode: 'b1' },
      { kind: 'process-close', seq: 12, ns: 'c', pid: 9 },
      { kind: 'process-close', seq: 13, ns: 'd', pid: 10 },
    ];
    const dir = join(root, 'case');
    await mkdir(dir, { recursive: true });
    await writeFile(join(dir, 'capture.ndjson'), sealedTrace(events));
    await writeFile(join(dir, 'manifest.json'), JSON.stringify({
      schema: 1, trace: 'capture.ndjson', artifacts: [], policy: policy(),
    }));
    const report = await analyze(join(dir, 'manifest.json'));
    const stage = report.stages.find(item => item.phase === 'seal');
    const instances = new Set(stage.episodes.map(item => item.instance));
    assert.deepEqual([...instances].sort(), ['10.1', '9.1']);
    const a = stage.episodes.find(item => item.instance === '9.1');
    const b = stage.episodes.find(item => item.instance === '10.1');
    assert.equal(a.tid, 9);
    assert.equal(b.tid, 10);
    assert.equal(a.counts['image-unavailable'], 2);
    assert.equal(b.counts['image-unavailable'], 1);
  } finally {
    await rm(root, { recursive: true, force: true });
  }
});

test('scanner streams a sealed trace with bounded buffers and exposes prefix digest', async () => {
  const full = sealedTrace(fullEvents());
  const path = join('/tmp', 'cr-scanner-' + process.pid + '.ndjson');
  await writeFile(path, full);
  try {
    const scanner = await TraceScanner.open(path);
    let count = 0;
    for await (const event of scanner.iterator()) {
      assert.equal(event.seq, count + 1);
      count += 1;
    }
    assert.equal(count, 8);
    assert.equal(scanner.sealed, true);
    assert.equal(scanner.events, 8);
    assert.match(scanner.prefixDigest(), /^[a-f0-9]{64}$/);
    await scanner.close();
  } finally {
    await rm(path, { force: true });
  }
});
