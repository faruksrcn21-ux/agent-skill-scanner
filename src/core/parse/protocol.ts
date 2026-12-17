// Messages between the main thread and an isolated worker.
import type { DataLimits, ParseOutcome } from './safe-data.ts';

/** Syntax flavor of a JavaScript-family file, chosen from its extension; `dts` is a TypeScript declaration file. */
export type JsFlavor = 'js' | 'ts' | 'tsx' | 'dts';

export type WorkerTask =
  | { readonly kind: 'json' | 'yaml' | 'yaml-stream'; readonly text: string; readonly limits: DataLimits }
  /** Static analysis of code; handled by the code worker (src/rules/code). */
  | { readonly kind: 'js'; readonly text: string; readonly flavor: JsFlavor; readonly maxAstDepth: number }
  | { readonly kind: 'python'; readonly text: string; readonly maxAstDepth: number }
  /** Self-check: how many environment variables the worker can see (expected: 0). */
  | { readonly kind: 'probe-env' };

export type WorkerReply = ParseOutcome;
