// JS analysis worker (T-A5). Started by JsAnalyzer through IsolatedParser: empty environment, heap,
// stack and time limits. Runs only our own analysis code on the text it receives; every task gets a reply.
import { parentPort } from 'node:worker_threads';
import type { WorkerReply, WorkerTask } from '../../core/parse/index.ts';
import { analyzeJs } from './analyze.ts';

function handle(task: WorkerTask): WorkerReply {
  if (task.kind === 'probe-env') return { ok: true, value: Object.keys(process.env).length };
  if (task.kind !== 'js') return { ok: false, reason: 'crash' };
  const hits = analyzeJs(task.text, task.flavor, task.maxAstDepth);
  return { ok: true, value: { hits: hits.map((h) => [h.issue, h.line ?? 0, h.excerpt ?? '']) } };
}

parentPort?.on('message', (task: WorkerTask) => {
  let reply: WorkerReply;
  try {
    reply = handle(task);
  } catch (e) {
    // A stack overflow inside the parser or the analysis is a depth problem (T-B4), not a crash.
    reply = { ok: false, reason: e instanceof RangeError ? 'too-deep' : 'crash' };
  }
  parentPort?.postMessage(reply);
});
