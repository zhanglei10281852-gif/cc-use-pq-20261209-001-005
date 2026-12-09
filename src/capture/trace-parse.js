import { TextDecoder } from 'node:util';
import {
  address, buildId, check, digest, fields, identifier, integer, list, parseJson, InputError,
} from '../contracts.js';

export const TRACE_LIMIT = 512 * 1024 * 1024;
export const EVENT_LIMIT = 5_000_000;
export const LINE_LIMIT = 64 * 1024;
const decoder = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });

export function decodeLine(bytes, number) {
  check(bytes.length > 0 && bytes.length <= LINE_LIMIT, '采集第 ' + number + ' 行长度无效');
  try {
    return parseJson(decoder.decode(bytes), '采集第 ' + number + ' 行');
  } catch (cause) {
    throw new InputError('采集第 ' + number + ' 行编码或记录无效', { cause });
  }
}

export function headerRow(row) {
  fields(row, ['kind', 'version', 'run', 'machine', 'clock', 'pageSize']);
  check(row.kind === 'header' && row.version === 1, '不支持的采集格式');
  check(row.machine === 'x86_64' && row.clock === 'monotonic-ns', '不支持的采集架构或时钟');
  check(row.pageSize === 4096, '不支持的采集页大小');
  identifier(row.run, '演练编号');
  return row;
}

function processId(value) {
  return integer(value, '进程号', 1, 0x7fffffff);
}

function threadId(value) {
  return integer(value, '线程号', 1, 0x7fffffff);
}

function mapping(row) {
  fields(row, ['id', 'start', 'end', 'offset', 'image']);
  identifier(row.id, '映射编号');
  const start = address(row.start);
  const end = address(row.end);
  const offset = address(row.offset, '文件偏移');
  check(start < end && [start, end, offset].every(value => value % 4096n === 0n), '映射范围需要按页对齐');
  check(offset + end - start <= (1n << 64n), '映射文件范围溢出');
  if (row.image !== null) {
    buildId(row.image);
  }
  return { id: row.id, start, end, offset, image: row.image };
}

const COMMON = ['kind', 'seq', 'ns', 'pid'];

export function eventRow(row, expectedSeq, previousNs) {
  const seq = integer(row.seq, '事件序号', 1, EVENT_LIMIT);
  check(seq === expectedSeq, '采集序号不连续：' + expectedSeq);
  const ns = address(row.ns, '单调时钟');
  check(ns >= previousNs, '采集时钟回退：' + seq);
  const pid = processId(row.pid);
  const common = { seq, ns, pid, kind: row.kind };
  switch (row.kind) {
    case 'process-open':
      fields(row, [...COMMON, 'process']);
      return { ...common, process: identifier(row.process, '进程角色') };
    case 'process-close':
      fields(row, COMMON);
      return common;
    case 'map':
      fields(row, [...COMMON, 'map']);
      return { ...common, map: mapping(row.map) };
    case 'unmap':
      fields(row, [...COMMON, 'id']);
      return { ...common, id: identifier(row.id, '映射编号') };
    case 'map-reset':
      fields(row, [...COMMON, 'maps']);
      return { ...common, maps: list(row.maps, '映射快照', mapping, 1024) };
    case 'phase-enter':
      fields(row, [...COMMON, 'tid', 'phase', 'episode']);
      return {
        ...common, tid: threadId(row.tid),
        phase: identifier(row.phase, '业务阶段'), episode: identifier(row.episode, '阶段实例'),
      };
    case 'phase-leave':
      fields(row, [...COMMON, 'tid', 'episode']);
      return { ...common, tid: threadId(row.tid), episode: identifier(row.episode, '阶段实例') };
    case 'probe':
      fields(row, [...COMMON, 'tid', 'pc']);
      return { ...common, tid: threadId(row.tid), pc: address(row.pc, '探针地址') };
    case 'loss':
      fields(row, [...COMMON, 'lost', 'scope']);
      check(row.scope === 'maps' || row.scope === 'probes' || row.scope === 'both', '丢失范围无效');
      return { ...common, scope: row.scope, lost: integer(row.lost, '丢失记录数', 1, 0x7fffffff) };
    default:
      throw new InputError('未知采集事件 ' + row.kind);
  }
}

export function sealRow(row, eventCount, bodyDigest) {
  fields(row, ['kind', 'events', 'sha256']);
  check(row.events === eventCount && digest(row.sha256) === bodyDigest, '采集封存校验失败');
}
