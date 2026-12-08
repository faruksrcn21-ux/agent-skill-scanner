// Runs parsers in a worker_thread with heap, stack and time limits (T-A5, T-B6).
// One worker is reused for many tasks, one task at a time. A timeout or crash terminates it; the next
// task starts a fresh one. Every failure becomes a failed outcome, never a throw.
import { Worker } from 'node:worker_threads';
import type { Deadline, Limits } from '../limits/index.ts';
import type { WorkerReply, WorkerTask } from './protocol.ts';
import { type ParseFailure, type ParseOutcome, outcomeOf, toSafeData } from './safe-data.ts';

// Sources run as .ts (tests, Node type stripping); the build runs as .js.
export const PARSER_WORKER_URL = new URL(import.meta.url.endsWith('.ts') ? './worker.ts' : './worker.js', import.meta.url);

const FAILURES: ReadonlySet<unknown> = new Set<ParseFailure>([
  'syntax', 'forbidden-key', 'duplicate-key', 'unsupported-key', 'unsupported-tag',
  'too-deep', 'too-many-nodes', 'too-large', 'timeout', 'budget-exhausted', 'crash', 'integrity',
]);

const fail = (reason: ParseFailure): ParseOutcome => Object.freeze({ ok: false as const, reason });

export class IsolatedParser {
  private readonly limits: Limits;
  private readonly deadline: Deadline | undefined;
  private readonly workerUrl: URL;
  private worker: Worker | null = null;
  private queue: Promise<unknown> = Promise.resolve();

  /** `workerUrl` must be one of our own worker files (a file: URL), never a data: URL or code. */
  constructor(limits: Limits, deadline?: Deadline, workerUrl: URL = PARSER_WORKER_URL) {
    if (workerUrl.protocol !== 'file:') throw new TypeError('worker must be a local file (T-A3)');
    this.limits = limits;
    this.deadline = deadline;
    this.workerUrl = workerUrl;
  }

  /** Runs one task after the previous ones; never rejects. */
  run(task: WorkerTask): Promise<ParseOutcome> {
    const result = this.queue.then(
      () => this.runNow(task),
      () => this.runNow(task),
    );
    this.queue = result;
    return result.catch(() => fail('crash'));
  }

  async close(): Promise<void> {
    const worker = this.worker;
    this.worker = null;
    if (worker !== null) await worker.terminate();
  }

  private spawn(): Worker {
    const { workerHeapMb, workerStackMb } = this.limits;
    const worker = new Worker(this.workerUrl, {
      env: {}, // V2: secrets in environment variables stay out of reach
      execArgv: [], // no inherited loaders or flags
      stdout: true, // captured and discarded: nothing a parser prints reaches the terminal (T-G2)
      stderr: true,
      resourceLimits: {
        maxOldGenerationSizeMb: workerHeapMb,
        maxYoungGenerationSizeMb: Math.max(2, Math.floor(workerHeapMb / 4)),
        stackSizeMb: workerStackMb,
      },
    });
    worker.stdout.resume();
    worker.stderr.resume();
    // A permanent listener: an 'error' event with no listener would crash the scanner itself.
    worker.on('error', () => {
      if (this.worker === worker) this.worker = null;
    });
    worker.on('exit', () => {
      if (this.worker === worker) this.worker = null;
    });
    worker.unref();
    return worker;
  }

  private runNow(task: WorkerTask): Promise<ParseOutcome> {
    if (task.kind !== 'probe-env' && task.text.length > this.limits.maxFileBytes) return Promise.resolve(fail('too-large'));
    const remaining = this.deadline?.remainingMs() ?? Number.POSITIVE_INFINITY;
    const timeoutMs = Math.min(this.limits.parseTimeoutMs, remaining);
    if (timeoutMs <= 0) return Promise.resolve(fail('budget-exhausted'));

    const worker = this.worker ?? this.spawn();
    this.worker = worker;
    return new Promise<ParseOutcome>((resolve) => {
      let settled = false;
      const finish = (outcome: ParseOutcome, kill: boolean): void => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        worker.off('message', onMessage);
        worker.off('messageerror', onBroken);
        worker.off('error', onBroken);
        worker.off('exit', onBroken);
        if (kill) {
          if (this.worker === worker) this.worker = null;
          void worker.terminate();
        }
        resolve(outcome);
      };
      const onMessage = (reply: unknown): void => finish(this.accept(reply), false);
      const onBroken = (): void => finish(fail('crash'), true);
      const timer = setTimeout(() => finish(fail('timeout'), true), timeoutMs);
      worker.on('message', onMessage);
      worker.on('messageerror', onBroken);
      worker.on('error', onBroken);
      worker.on('exit', onBroken);
      worker.postMessage(task);
    });
  }

  /** Checks a worker reply and rebuilds its data on this side (null prototypes, limits again). */
  private accept(reply: unknown): WorkerReply {
    if (typeof reply !== 'object' || reply === null) return fail('crash');
    const r = reply as { ok?: unknown; value?: unknown; reason?: unknown };
    if (r.ok === true) return outcomeOf(() => toSafeData(r.value, this.limits));
    if (r.ok === false && FAILURES.has(r.reason)) return fail(r.reason as ParseFailure);
    return fail('crash');
  }
}
