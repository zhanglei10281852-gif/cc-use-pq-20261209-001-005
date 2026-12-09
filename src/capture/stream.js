import { createHash } from 'node:crypto';
import { open } from 'node:fs/promises';
import { check, sha256 } from '../contracts.js';
import {
  decodeLine, EVENT_LIMIT, eventRow, headerRow, sealRow, TRACE_LIMIT,
} from './trace-parse.js';

export { TRACE_LIMIT, EVENT_LIMIT };

const CHUNK_SIZE = 1024 * 1024;
const MAX_LINE = 64 * 1024;

export function readTrace(bytes) {
  check(Buffer.isBuffer(bytes) && bytes.length <= TRACE_LIMIT && bytes.at(-1) === 10, '采集超限或末行不完整');
  const body = createHash('sha256');
  const events = [];
  let offset = 0;
  let first;
  let sealed = false;
  let number = 0;
  let previousNs = 0n;
  while (offset < bytes.length) {
    number += 1;
    const end = bytes.indexOf(10, offset);
    const row = decodeLine(bytes.subarray(offset, end), number);
    check(row && typeof row === 'object' && !Array.isArray(row), '采集记录需要对象');
    if (number === 1) {
      first = headerRow(row);
    } else if (row.kind === 'seal') {
      sealRow(row, events.length, body.digest('hex'));
      check(end === bytes.length - 1, '封存记录后还有数据');
      sealed = true;
      break;
    } else {
      const next = eventRow(row, events.length + 1, previousNs);
      events.push(next);
      previousNs = next.ns;
    }
    body.update(bytes.subarray(offset, end + 1));
    offset = end + 1;
  }
  check(sealed, '采集缺少封存记录');
  return { header: first, events, traceDigest: sha256(bytes) };
}

/**
 * 定长内存扫描器：每次至多保留一个 1 MiB 分块和一条行缓冲，不保存全部事件。
 * allowUnsealed 允许采集仍在增长时交班：末尾没有换行的半条记录留在行缓冲，
 * 不计入事件、不进入前缀摘要；下次重扫时重新解析补全后的整行。
 */
export class TraceScanner {
  #file;
  #path;
  #allowUnsealed;
  #chunk = Buffer.allocUnsafe(CHUNK_SIZE);
  #have = 0;
  #cursor = 0;
  #carry = Buffer.alloc(0);
  #body = createHash('sha256');
  #whole = createHash('sha256');
  #header;
  #events = 0;
  #fileBytes = 0;
  #previousNs = 0n;
  #lineNumber = 0;
  #sealed = false;
  #closed = false;
  #finished = false;

  constructor(file, path, allowUnsealed) {
    this.#file = file;
    this.#path = path;
    this.#allowUnsealed = allowUnsealed;
  }

  static async open(path, { allowUnsealed = false } = {}) {
    const file = await open(path, 'r');
    try {
      const stat = await file.stat();
      check(stat.isFile() && stat.size > 0 && stat.size <= TRACE_LIMIT, '采集超限或不是普通文件');
    } catch (error) {
      await file.close();
      throw error;
    }
    return new TraceScanner(file, path, allowUnsealed);
  }

  get header() {
    return this.#header;
  }

  get events() {
    return this.#events;
  }

  get sealed() {
    return this.#sealed;
  }

  get path() {
    return this.#path;
  }

  async fileSize() {
    return (await this.#file.stat()).size;
  }

  /** 已确认完整记录覆盖的字节数（不含分块中未消费部分与末尾半行）。 */
  verifiedBytes() {
    return this.#fileBytes - (this.#have - this.#cursor) - this.#carry.length;
  }

  prefixDigest() {
    return this.#body.copy().digest('hex');
  }

  traceDigest() {
    return this.#whole.copy().digest('hex');
  }

  checkpointPrefix() {
    return {
      run: this.#header.run,
      events: this.#events,
      bytes: this.verifiedBytes(),
      prefixSha256: this.prefixDigest(),
    };
  }

  iterator() {
    const self = this;
    return {
      next: () => self.#next(),
      return: async () => {
        await self.close();
        return { value: undefined, done: true };
      },
      [Symbol.asyncIterator]() {
        return this;
      },
    };
  }

  /** 取下一条事件记录；表头与封存行在内部消化，返回 null 表示本拍没有事件。 */
  async #next() {
    while (!this.#finished) {
      const newline = this.#chunk.indexOf(10, this.#cursor);
      if (newline === -1 || newline >= this.#have) {
        if (!await this.#reload()) {
          if (this.#sealed) {
            this.#finished = true;
            return { value: undefined, done: true };
          }
          check(this.#allowUnsealed, '采集缺少封存记录');
          check(this.#header !== undefined, '采集缺少表头记录');
          // 未封存交班：末尾没有换行的半条记录留在行缓冲，不计入事件与前缀摘要。
          this.#finished = true;
          return { value: undefined, done: true };
        }
        continue;
      }
      const lineBytes = this.#carry.length === 0
        ? this.#chunk.subarray(this.#cursor, newline)
        : Buffer.concat([this.#carry, this.#chunk.subarray(this.#cursor, newline)]);
      check(lineBytes.length < MAX_LINE, '采集行长度无效');
      this.#carry = Buffer.alloc(0);
      this.#cursor = newline + 1;
      this.#lineNumber += 1;
      const row = decodeLine(lineBytes, this.#lineNumber);
      check(row && typeof row === 'object' && !Array.isArray(row), '采集记录需要对象');
      const line = Buffer.concat([lineBytes, Buffer.from('\n')]);
      if (this.#lineNumber === 1) {
        this.#header = headerRow(row);
        this.#body.update(line);
        continue;
      }
      if (row.kind === 'seal') {
        sealRow(row, this.#events, this.#body.copy().digest('hex'));
        this.#sealed = true;
        check(this.#cursor === this.#have, '封存记录后还有数据');
        check(this.verifiedBytes() === (await this.#file.stat()).size, '封存记录后还有数据');
        this.#finished = true;
        return { value: undefined, done: true };
      }
      const event = eventRow(row, this.#events + 1, this.#previousNs);
      this.#body.update(line);
      this.#events += 1;
      check(this.#events <= EVENT_LIMIT, '采集事件数量超限');
      this.#previousNs = event.ns;
      return { value: event, done: false };
    }
    return { value: undefined, done: true };
  }

  /** 把分块剩余字节并入行缓冲并读取下一块；文件结束返回 false。 */
  async #reload() {
    if (this.#cursor < this.#have) {
      this.#carry = Buffer.concat([this.#carry, this.#chunk.subarray(this.#cursor, this.#have)]);
      check(this.#carry.length < MAX_LINE, '采集行长度无效');
    }
    const read = await this.#file.read(this.#chunk, 0, this.#chunk.length, this.#fileBytes);
    if (read.bytesRead === 0) {
      return false;
    }
    this.#fileBytes += read.bytesRead;
    check(this.#fileBytes <= TRACE_LIMIT, '采集超限或末行不完整');
    this.#whole.update(this.#chunk.subarray(0, read.bytesRead));
    this.#have = read.bytesRead;
    this.#cursor = 0;
    return true;
  }

  async close() {
    if (!this.#closed) {
      this.#closed = true;
      await this.#file.close();
    }
  }
}
