// Messages between the main thread and a parser worker.
import type { DataLimits, ParseOutcome } from './safe-data.ts';

export type WorkerTask =
  | { readonly kind: 'json' | 'yaml'; readonly text: string; readonly limits: DataLimits }
  /** Self-check: how many environment variables the worker can see (expected: 0). */
  | { readonly kind: 'probe-env' };

export type WorkerReply = ParseOutcome;
