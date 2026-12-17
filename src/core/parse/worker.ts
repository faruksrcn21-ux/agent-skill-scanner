// Parser worker (T-A5). Runs only our own parsing code on text it receives, with the heap and stack
// limits set by the main thread, and an empty environment. It never throws back: every task gets a reply.
import { parentPort } from 'node:worker_threads';
import { parseJsonText } from './json.ts';
import type { WorkerReply, WorkerTask } from './protocol.ts';
import { parseYamlStreamText, parseYamlText } from './yaml.ts';

function handle(task: WorkerTask): WorkerReply {
  switch (task.kind) {
    case 'json':
      return parseJsonText(task.text, task.limits);
    case 'yaml':
      return parseYamlText(task.text, task.limits);
    case 'yaml-stream':
      return parseYamlStreamText(task.text, task.limits);
    case 'probe-env':
      return { ok: true, value: Object.keys(process.env).length };
    default:
      return { ok: false, reason: 'crash' };
  }
}

parentPort?.on('message', (task: WorkerTask) => {
  let reply: WorkerReply;
  try {
    reply = handle(task);
  } catch {
    reply = { ok: false, reason: 'crash' };
  }
  parentPort?.postMessage(reply);
});
