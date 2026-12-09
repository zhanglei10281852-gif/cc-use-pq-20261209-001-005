import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import {
  cpSync, mkdirSync, readFileSync, rmSync, statSync, writeFileSync,
} from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { cli, compile, temporary } from './rehearsal.js';
import { readReport } from '../src/dossier/archive.js';
import { readHandoff } from '../src/dossier/handoff.js';

const ROOT = fileURLToPath(new URL('..', import.meta.url));
const LONG_ROUNDS = 2000;
const LONG_PROBES = 300;
const RSS_LIMIT_KB = 192 * 1024;
const TARGET_BYTES = 24 * 1024 * 1024;

function runNative(bin, args, cwd) {
  return new Promise((resolve, reject) => {
    const child = spawn(bin, args, { cwd });
    let out = Buffer.alloc(0);
    let err = '';
    child.stdout.on('data', chunk => { out = Buffer.concat([out, chunk]); });
    child.stderr.on('data', chunk => { err += chunk; });
    child.on('error', reject);
    child.on('close', code => (code === 0 ? resolve(out) : reject(new Error(err || 'exit ' + code))));
  });
}

/** 轮询 /proc/<pid>/status 的 VmHWM，返回子进程存活期间的峰值 RSS（KiB）。 */
function peakRss(pid, onExit) {
  return new Promise(resolve => {
    let peak = 0;
    const timer = setInterval(() => {
      try {
        const status = readFileSync(`/proc/${pid}/status`, 'utf8');
        const match = status.match(/VmHWM:\s+(\d+)\s+kB/);
        if (match) {
          peak = Math.max(peak, Number(match[1]));
        }
      } catch {
        // 进程结束后 status 消失
      }
    }, 20);
    onExit.then(() => {
      clearInterval(timer);
      resolve(peak);
    });
  });
}

function spawnCli(args) {
  return spawn(process.execPath, [join(ROOT, 'src/cli.js'), ...args], { cwd: ROOT });
}

async function runCliWithRss(args) {
  const child = spawnCli(args);
  let stdout = '';
  let stderr = '';
  child.stdout.on('data', chunk => { stdout += chunk; });
  child.stderr.on('data', chunk => { stderr += chunk; });
  const exited = new Promise(resolve => child.on('close', code => resolve(code)));
  const peakKb = await peakRss(child.pid, exited);
  const code = await exited;
  if (code !== 0) {
    throw new Error('cli failed: ' + stderr);
  }
  return { result: JSON.parse(stdout), peakKb };
}

function longSession(runId, policy) {
  return {
    schema: 1,
    run: runId,
    markers: 'markers.tsv',
    images: [
      { alias: 'legacy', role: 'legacy', path: 'legacy.so' },
      { alias: 'candidate', role: 'candidate', path: 'candidate.so' },
    ],
    policy,
  };
}

async function makeLongCase(root, runId) {
  const source = join(root, runId + '-markers');
  mkdirSync(source, { recursive: true });
  cpSync(join(root, 'legacy.so'), join(source, 'legacy.so'));
  cpSync(join(root, 'candidate.so'), join(source, 'candidate.so'));
  const markers = await runNative(
    join(root, 'rehearsal'), ['long', String(LONG_ROUNDS), String(LONG_PROBES)], root,
  );
  writeFileSync(join(source, 'markers.tsv'), markers);
  const policy = JSON.parse(readFileSync(join(ROOT, 'fixtures/native/policy.json'), 'utf8'));
  writeFileSync(join(source, 'session.json'), JSON.stringify(longSession(runId, policy)));
  return { source, markersBytes: markers.length };
}

/** 在某条事件行的中间截断，制造无换行的半条记录。锚点为该序号记录的唯一子串。 */
function cutInsideEventLine(fullPath, targetPath, seq) {
  const bytes = readFileSync(fullPath);
  const needle = Buffer.from('"seq":' + seq + ',');
  const fieldAt = bytes.indexOf(needle);
  assert.ok(fieldAt > 0, '找不到截断锚点 seq=' + seq);
  const lineStart = bytes.lastIndexOf(Buffer.from('{'), fieldAt);
  assert.ok(lineStart > 0, '找不到记录起点');
  writeFileSync(targetPath, bytes.subarray(0, lineStart + 20));
}

await temporary(async root => {
  compile(root);
  const measurements = {};

  // 1. 真实 ELF 探针长录制：展开后的原始标记与规范化采集都要超过 24 MiB
  const longCase = await makeLongCase(root, 'long-run');
  assert.ok(longCase.markersBytes >= TARGET_BYTES, `标记仅 ${longCase.markersBytes} 字节，未达 24 MiB`);
  measurements.markerBytes = longCase.markersBytes;

  const bundle = join(root, 'long-bundle');
  cli('assemble', longCase.source + '/session.json', bundle);
  const traceBytes = statSync(join(bundle, 'capture.ndjson')).size;
  assert.ok(traceBytes >= TARGET_BYTES, `采集仅 ${traceBytes} 字节，未达 24 MiB`);
  measurements.traceBytes = traceBytes;

  // 2. 无中断分析 + 归档，实测峰值 RSS 必须在固定预算内
  const referenceArchive = join(root, 'reference-archive');
  const analyzed = await runCliWithRss(['analyze', join(bundle, 'manifest.json'), referenceArchive]);
  measurements.analyzePeakKb = analyzed.peakKb;
  assert.ok(analyzed.peakKb <= RSS_LIMIT_KB,
    `分析峰值 ${analyzed.peakKb} KiB 超过 ${RSS_LIMIT_KB} KiB 预算`);
  assert.equal(analyzed.result.verdict, 'pass');

  const reference = JSON.parse(readFileSync(join(referenceArchive, 'long-run.json'), 'utf8')).report;

  // 3. 半条记录交班：截断后只确认完整记录，临时进度与归档可见性不同
  const grow = join(root, 'grow');
  mkdirSync(grow, { recursive: true });
  cpSync(bundle, grow, { recursive: true });
  const growingTrace = join(grow, 'capture.ndjson');
  cutInsideEventLine(join(bundle, 'capture.ndjson'), growingTrace, 600000);
  const handoffDir = join(root, 'handoffs');
  const handoffResult = cli('handoff', join(grow, 'manifest.json'), handoffDir, 'long-run');
  assert.equal(handoffResult.sealed, false);
  assert.ok(handoffResult.events < reference.capture.events);
  const view = cli('handoff-show', handoffDir, 'long-run');
  assert.equal(view.kind, 'provisional-handoff');
  assert.equal(view.sealed, false);
  // 交班目录不能被归档读取接口接受（可见性隔离）
  await assert.rejects(readReport(handoffDir, 'long-run'));

  // 4. 恢复：补全后续探针与结束记录，结果与无中断基准逐字段一致
  cpSync(join(bundle, 'capture.ndjson'), growingTrace);
  const resumeArchive = join(root, 'resume-archive');
  const resumed = await runCliWithRss([
    'resume', join(grow, 'manifest.json'), handoffDir, resumeArchive, 'long-run',
  ]);
  measurements.resumePeakKb = resumed.peakKb;
  assert.ok(resumed.peakKb <= RSS_LIMIT_KB,
    `恢复峰值 ${resumed.peakKb} KiB 超过 ${RSS_LIMIT_KB} KiB 预算`);
  assert.equal(resumed.result.archived, true);
  const recovered = JSON.parse(readFileSync(join(resumeArchive, 'long-run.json'), 'utf8')).report;
  assert.equal(JSON.stringify(recovered), JSON.stringify(reference));
  await assert.rejects(readHandoff(handoffDir, 'long-run'));

  // 5. 交错录制：两个执行实例的记录归并后，证据各自归属且不串
  const interleaveMarkers = await runNative(join(root, 'rehearsal'), ['interleave', '60'], root);
  const ilSource = join(root, 'il-markers');
  mkdirSync(ilSource, { recursive: true });
  cpSync(join(root, 'legacy.so'), join(ilSource, 'legacy.so'));
  cpSync(join(root, 'candidate.so'), join(ilSource, 'candidate.so'));
  writeFileSync(join(ilSource, 'markers.tsv'), interleaveMarkers);
  const interleavePolicy = {
    id: 'interleave-2026',
    stages: [
      { process: 'worker-0', phase: 'seal', episodes: 1, minimum: 1,
        required: [{ role: 'legacy', symbol: 'provider_digest' }], forbidden: [], context: [] },
      { process: 'worker-1', phase: 'seal', episodes: 1, minimum: 1,
        required: [{ role: 'candidate', symbol: 'provider_digest' }], forbidden: [], context: [] },
    ],
  };
  writeFileSync(join(ilSource, 'session.json'), JSON.stringify({
    schema: 1, run: 'interleave-run', markers: 'markers.tsv',
    images: [
      { alias: 'legacy', role: 'legacy', path: 'legacy.so' },
      { alias: 'candidate', role: 'candidate', path: 'candidate.so' },
    ],
    policy: interleavePolicy,
  }));
  const ilBundle = join(root, 'il-bundle');
  cli('assemble', join(ilSource, 'session.json'), ilBundle);
  const ilArchive = join(root, 'il-archive');
  cli('analyze', join(ilBundle, 'manifest.json'), ilArchive);
  const ilReport = JSON.parse(readFileSync(join(ilArchive, 'interleave-run.json'), 'utf8')).report;
  for (const [processName, role] of [['worker-0', 'legacy'], ['worker-1', 'candidate']]) {
    const stage = ilReport.stages.find(item => item.process === processName);
    const roles = new Set(stage.episodes.flatMap(ep =>
      Object.values(ep.evidence).flat()).map(item => item.role));
    assert.deepEqual([...roles], [role]);
    assert.ok(stage.episodes.length === 60);
  }
  assert.equal(ilReport.outsidePolicyProbes, 0);

  console.log(JSON.stringify({
    markerMiB: +(measurements.markerBytes / 1048576).toFixed(2),
    traceMiB: +(measurements.traceBytes / 1048576).toFixed(2),
    analyzePeakMiB: +(measurements.analyzePeakKb / 1024).toFixed(1),
    resumePeakMiB: +(measurements.resumePeakKb / 1024).toFixed(1),
    rssBudgetMiB: 192,
    uninterruptedMatchesResume: true,
    interleavedInstances: ['worker-0/legacy', 'worker-1/candidate'],
  }, null, 2));

  rmSync(root, { recursive: true, force: true });
});
