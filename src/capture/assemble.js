import { createHash } from 'node:crypto';
import {
  mkdir, open, realpath, rmdir, unlink, writeFile,
} from 'node:fs/promises';
import { dirname, join, resolve } from 'node:path';
import { AuditPolicy } from '../audit/policy.js';
import {
  check, enclosedFile, fields, identifier, list, parseJson, readBounded, sha256, unique,
} from '../contracts.js';
import { loadElf } from '../runtime/elf-image.js';
import { streamMarkers } from './markers.js';
import { TraceScanner, TRACE_LIMIT } from './stream.js';

const MAX_IMAGE = 32 * 1024 * 1024;
const MAX_TOTAL_IMAGES = 96 * 1024 * 1024;

function imageSpec(row) {
  fields(row, ['alias', 'role', 'path']);
  identifier(row.alias, '执行件别名');
  identifier(row.role, '执行件角色');
  return row;
}

async function inspectImages(root, specs) {
  unique(specs, item => item.alias, '执行件别名');
  const images = [];
  let total = 0;
  for (const spec of specs) {
    const source = await enclosedFile(root, spec.path);
    const bytes = await readBounded(source, Math.min(MAX_IMAGE, MAX_TOTAL_IMAGES - total));
    total += bytes.length;
    const { identity } = loadElf(bytes);
    const record = {
      identity,
      role: spec.role,
      path: identity + '.elf',
      sha256: sha256(bytes),
    };
    images.push({ alias: spec.alias, record, bytes });
  }
  unique(images, item => item.record.identity, 'build ID');
  return images;
}

async function streamTrace(run, markerPath, aliases, destination) {
  const header = Buffer.from(JSON.stringify({
    kind: 'header', version: 1, run, machine: 'x86_64', clock: 'monotonic-ns', pageSize: 4096,
  }) + '\n');
  const file = await open(destination, 'wx', 0o600);
  const hasher = createHash('sha256');
  const FLUSH = 256 * 1024;
  let pending = Buffer.alloc(0);
  let events = 0;
  let size = 0;
  try {
    async function write(line) {
      size += line.length;
      check(size <= TRACE_LIMIT, '规范化采集超限');
      hasher.update(line);
      pending = pending.length === 0 ? line : Buffer.concat([pending, line]);
      if (pending.length >= FLUSH) {
        await file.write(pending);
        pending = Buffer.alloc(0);
      }
    }
    await write(header);
    for await (const event of streamMarkers(markerPath, aliases)) {
      events += 1;
      await write(Buffer.from(JSON.stringify(event) + '\n'));
    }
    const sealDigest = hasher.digest('hex');
    const sealLine = Buffer.from(JSON.stringify({
      kind: 'seal', events, sha256: sealDigest,
    }) + '\n');
    size += sealLine.length;
    check(size <= TRACE_LIMIT, '规范化采集超限');
    pending = Buffer.concat([pending, sealLine]);
    await file.write(pending);
    await file.sync();
  } finally {
    await file.close();
  }
  const scanner = await TraceScanner.open(destination);
  try {
    for await (const event of scanner.iterator()) {
      check(event.seq <= events, '规范化采集事件越界');
    }
    check(scanner.sealed && scanner.events === events, '规范化采集封存失败');
  } finally {
    await scanner.close();
  }
  return events;
}

export async function assemble(sessionPath, output) {
  const request = resolve(sessionPath);
  const destination = resolve(output);
  const source = dirname(request);
  const raw = await readBounded(request, 512 * 1024);
  const session = parseJson(raw.toString('utf8'), '执行标记清单');
  fields(session, ['schema', 'run', 'markers', 'images', 'policy']);
  check(session.schema === 1, '执行标记清单版本无效');
  identifier(session.run, '演练编号');
  new AuditPolicy(session.policy);
  const images = await inspectImages(source, list(session.images, '执行件清单', imageSpec, 64));
  const aliases = new Map(images.map(({ alias, record }) => [alias, record.identity]));
  const markerPath = await enclosedFile(source, session.markers);

  const parent = await realpath(dirname(destination));
  check(parent === dirname(destination), '材料输出的父路径指向链接');
  await mkdir(destination);
  const staged = [];
  async function write(name, bytes) {
    const path = join(destination, name);
    staged.push(path);
    await writeFile(path, bytes, { flag: 'wx', mode: 0o600 });
  }
  let tracePath;
  try {
    for (const { record, bytes } of images) {
      await write(record.path, bytes);
    }
    tracePath = join(destination, 'capture.ndjson');
    staged.push(tracePath);
    const events = await streamTrace(session.run, markerPath, aliases, tracePath);
    const manifest = {
      schema: 1,
      trace: 'capture.ndjson',
      artifacts: images.map(({ record }) => record),
      policy: session.policy,
    };
    await write('manifest.json', Buffer.from(JSON.stringify(manifest, null, 2) + '\n'));
    return { run: session.run, manifest: join(destination, 'manifest.json'), events };
  } catch (error) {
    await Promise.all(staged.map(path => unlink(path).catch(cleanup => {
      if (cleanup.code !== 'ENOENT') {
        throw cleanup;
      }
    })));
    await rmdir(destination);
    throw error;
  }
}
