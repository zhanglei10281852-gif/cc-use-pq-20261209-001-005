import { check, InputError } from '../contracts.js';
import { mergeVerdicts } from './policy.js';

const EVENTS_PER_EPISODE = 20;
const KNOWN = new Set(['forbidden', 'required', 'context']);

class PhaseEvidence {
  constructor(contract, instance, event) {
    this.contract = contract;
    this.identity = {
      process: instance.role,
      instance: instance.key,
      tid: event.tid,
      phase: event.phase,
      episode: event.episode,
    };
    this.firstSeq = event.seq;
    this.finalSeq = null;
    this.gaps = new Set();
    this.counts = new Map();
    this.support = new Map();
  }

  mark(event, attribution, finding) {
    this.counts.set(finding, (this.counts.get(finding) ?? 0) + 1);
    if (!KNOWN.has(finding)) {
      this.gaps.add(finding);
    }
    if (!this.support.has(finding)) {
      this.support.set(finding, []);
    }
    const records = this.support.get(finding);
    if (records.length < EVENTS_PER_EPISODE) {
      records.push({
        seq: event.seq,
        pc: event.pc.toString(16),
        ...attribution,
      });
    }
  }

  close(reason, seq) {
    this.finalSeq = seq;
    if (reason) {
      this.gaps.add(reason);
    }
  }

  finish() {
    const required = this.counts.get('required') ?? 0;
    const forbidden = this.counts.get('forbidden') ?? 0;
    let verdict = 'pass';
    const reasons = [...this.gaps];
    if (forbidden > 0) {
      verdict = 'violation';
      reasons.push('forbidden-path-observed');
    } else if (this.gaps.size > 0) {
      verdict = 'incomplete';
    } else if (required < this.contract.minimum) {
      verdict = 'violation';
      reasons.push('required-path-shortfall');
    }
    return {
      ...this.identity,
      firstSeq: this.firstSeq,
      finalSeq: this.finalSeq,
      verdict,
      reasons: reasons.sort(),
      counts: Object.fromEntries(this.counts),
      evidence: Object.fromEntries(this.support),
    };
  }

  snapshot() {
    return {
      identity: this.identity,
      contractKey: this.contract.process + '/' + this.contract.phase,
      firstSeq: this.firstSeq,
      finalSeq: this.finalSeq,
      gaps: [...this.gaps],
      counts: [...this.counts],
      support: [...this.support],
    };
  }

  static restore(data, contract) {
    const item = new PhaseEvidence(contract, { key: data.identity.instance, role: data.identity.process }, {
      seq: data.firstSeq, tid: data.identity.tid, phase: data.identity.phase, episode: data.identity.episode,
    });
    item.finalSeq = data.finalSeq;
    item.gaps = new Set(data.gaps);
    item.counts = new Map(data.counts);
    item.support = new Map(data.support);
    return item;
  }
}

export class Coverage {
  #policy;
  #stages = new Map();
  #open = new Map();
  #witnesses = new Map();
  #used = new Map();
  #unscoped = 0;
  #loss = 0;

  constructor(policy) {
    this.#policy = policy;
    for (const stage of policy.stages()) {
      this.#stages.set(stage, []);
      this.#witnesses.set(stage, new Map());
    }
  }

  observe(event, instance, attribution) {
    try {
      return this.transition(event, instance, attribution);
    } catch (cause) {
      if (!(cause instanceof InputError)) {
        throw cause;
      }
      throw new InputError('阶段记录序号 ' + event.seq + '：' + cause.message, { cause });
    }
  }

  transition(event, instance, attribution) {
    switch (event.kind) {
      case 'process-open':
        this.#open.set(instance.key, new Map());
        this.#used.set(instance.key, new Set());
        break;
      case 'phase-enter':
        this.enter(event, instance);
        break;
      case 'phase-leave':
        this.leave(event, instance);
        break;
      case 'probe':
        return this.record(event, instance, attribution);
      case 'loss':
        this.#loss += event.lost;
        for (const current of this.#open.get(instance.key).values()) {
          current.evidence?.gaps.add('loss-' + event.scope);
        }
        break;
      case 'process-close':
        this.closeInstance(instance, 'process-ended-with-open-phase', event.seq);
        break;
    }
  }

  enter(event, instance) {
    const open = this.#open.get(instance.key);
    const used = this.#used.get(instance.key);
    check(!open.has(event.tid), '同一线程已有进行中的阶段');
    check(!used.has(event.episode), '同一进程实例中阶段编号重复');
    used.add(event.episode);
    const rule = this.#policy.match(instance.role, event.phase);
    const evidence = rule ? new PhaseEvidence(rule, instance, event) : null;
    open.set(event.tid, { episode: event.episode, evidence });
    if (evidence) {
      this.#stages.get(rule).push(evidence);
    }
  }

  leave(event, instance) {
    const open = this.#open.get(instance.key);
    const current = open.get(event.tid);
    check(current?.episode === event.episode, '找不到正在结束的阶段');
    current.evidence?.close(null, event.seq);
    open.delete(event.tid);
  }

  record(event, instance, attribution) {
    const evidence = this.#open.get(instance.key).get(event.tid)?.evidence;
    if (!evidence) {
      this.#unscoped += 1;
      return null;
    }
    const category = this.#policy.classify(evidence.contract, attribution);
    evidence.mark(event, attribution, category);
    const witnesses = this.#witnesses.get(evidence.contract);
    for (const symbol of attribution.symbols ?? []) {
      const { role } = attribution;
      const key = JSON.stringify([role, symbol, category]);
      if (!witnesses.has(key)) {
        witnesses.set(key, { role, symbol, category });
      }
    }
    return { ...evidence.identity, category };
  }

  closeInstance(instance, reason, seq) {
    const open = this.#open.get(instance.key);
    for (const current of open.values()) {
      current.evidence?.close(reason, seq);
    }
    this.#open.delete(instance.key);
    this.#used.delete(instance.key);
  }

  openThreads(key) {
    return this.#open.get(key) ? Array.from(this.#open.get(key).entries()) : [];
  }

  /** 交班可见的阶段进度：逐阶段汇总已纳入计数，不含最终判定。 */
  progress() {
    return [...this.#stages].map(([contract, episodes]) => ({
      stage: contract.process + '/' + contract.phase,
      episodes: episodes.map(item => ({
        ...item.identity,
        firstSeq: item.firstSeq,
        finalSeq: item.finalSeq,
        counts: Object.fromEntries(item.counts),
        gaps: [...item.gaps].sort(),
      })),
    }));
  }

  unscopedCount() {
    return this.#unscoped;
  }

  lossCount() {
    return this.#loss;
  }

  snapshot() {
    return {
      stages: [...this.#stages].map(([contract, list]) => [
        contract.process + '/' + contract.phase,
        list.map(item => item.snapshot()),
      ]),
      open: [...this.#open].map(([key, threads]) => [key, [...threads].map(([tid, current]) => [
        tid, { episode: current.episode, evidence: current.evidence?.snapshot() ?? null },
      ])]),
      witnesses: [...this.#witnesses].map(([contract, seen]) => [
        contract.process + '/' + contract.phase,
        [...seen.values()],
      ]),
      used: [...this.#used].map(([key, episodes]) => [key, [...episodes]]),
      unscoped: this.#unscoped,
      loss: this.#loss,
    };
  }

  static restore(data, policy) {
    const coverage = new Coverage(policy);
    const contracts = new Map(policy.stages().map(contract => [contract.process + '/' + contract.phase, contract]));
    // 阶段证据对象在 #stages 与 #open 之间必须共享同一实例，
    // 否则恢复后写入打开阶段的探针不会反映到最终阶段汇总。
    const evidenceByIdentity = new Map();
    function sharedEvidence(row) {
      if (!row) {
        return null;
      }
      const id = JSON.stringify(row.identity);
      if (!evidenceByIdentity.has(id)) {
        evidenceByIdentity.set(id, PhaseEvidence.restore(row, contracts.get(row.contractKey)));
      }
      return evidenceByIdentity.get(id);
    }
    coverage.#stages = new Map(data.stages.map(([key, rows]) => [
      contracts.get(key),
      rows.map(row => sharedEvidence(row)),
    ]));
    coverage.#open = new Map(data.open.map(([key, threads]) => [key, new Map(threads.map(([tid, current]) => [
      Number(tid),
      { episode: current.episode, evidence: sharedEvidence(current.evidence) },
    ]))]));
    coverage.#witnesses = new Map(data.witnesses.map(([key, rows]) => {
      const contract = contracts.get(key);
      const seen = new Map();
      for (const row of rows) {
        seen.set(JSON.stringify([row.role, row.symbol, row.category]), row);
      }
      return [contract, seen];
    }));
    coverage.#used = new Map(data.used.map(([key, episodes]) => [key, new Set(episodes)]));
    coverage.#unscoped = data.unscoped;
    coverage.#loss = data.loss;
    return coverage;
  }

  report(openInstances, { closeOpen = true } = {}) {
    if (closeOpen) {
      for (const instance of openInstances) {
        this.closeInstance(instance, 'capture-ended-with-open-phase', null);
      }
    }
    const stages = [];
    for (const [contract, evidence] of this.#stages) {
      const episodes = evidence.map(item => item.finish());
      const observed = episodes.filter(item => item.finalSeq !== null && !item.reasons.includes('process-ended-with-open-phase')).length;
      const minimum = observed >= contract.episodes ? 'pass' : 'incomplete';
      stages.push({
        process: contract.process,
        phase: contract.phase,
        minimumEpisodes: contract.episodes,
        observedEpisodes: observed,
        verdict: mergeVerdicts([minimum, ...episodes.map(item => item.verdict)]),
        episodes,
        witnesses: Array.from(this.#witnesses.get(contract).values()),
      });
    }
    return {
      verdict: mergeVerdicts(stages.map(stage => stage.verdict)),
      outsidePolicyProbes: this.#unscoped,
      lostRecords: this.#loss,
      stages,
    };
  }
}
