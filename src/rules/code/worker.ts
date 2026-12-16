// Code analysis worker (T-A5). Started by CodeAnalyzer through IsolatedParser: empty environment, heap,
// stack and time limits. Runs only our own analysis code on the text it receives; every task gets a reply.
import { parentPort } from 'node:worker_threads';
import type { WorkerReply, WorkerTask } from '../../core/parse/index.ts';
import type { CodeFacts } from './payload.ts';
import { analyzeJsFacts } from '../js/analyze.ts';
import { analyzePythonFacts } from '../python/analyze.ts';
import { GrammarIntegrityError, pythonParser } from '../python/grammar.ts';

const reply = ({ hits, caps }: CodeFacts): WorkerReply => ({
  ok: true,
  value: {
    hits: hits.map((h) => [h.issue, h.line ?? 0, h.excerpt ?? '']),
    caps: caps.map((c) => (c.mention === true ? [c.cap, c.line ?? 0, c.excerpt ?? '', true] : [c.cap, c.line ?? 0, c.excerpt ?? ''])),
  },
});

async function handle(task: WorkerTask): Promise<WorkerReply> {
  switch (task.kind) {
    case 'probe-env':
      return { ok: true, value: Object.keys(process.env).length };
    case 'js':
      return reply(analyzeJsFacts(task.text, task.flavor, task.maxAstDepth));
    case 'python': {
      let parser;
      try {
        parser = await pythonParser();
      } catch (e) {
        return { ok: false, reason: e instanceof GrammarIntegrityError ? 'integrity' : 'crash' };
      }
      return reply(analyzePythonFacts(parser, task.text, task.maxAstDepth));
    }
    default:
      return { ok: false, reason: 'crash' };
  }
}

parentPort?.on('message', (task: WorkerTask) => {
  handle(task)
    // A stack overflow inside a parser or the analysis is a depth problem (T-B4), not a crash.
    .catch((e: unknown): WorkerReply => ({ ok: false, reason: e instanceof RangeError ? 'too-deep' : 'crash' }))
    .then((r) => parentPort?.postMessage(r));
});
