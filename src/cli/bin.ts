#!/usr/bin/env node
// Process wrapper around main(): wires standard streams and makes every unexpected failure exit 3 (T-G6).
import { INTERNAL_ERROR, main } from './main.ts';

const fail = (): never => {
  try {
    process.stderr.write(INTERNAL_ERROR);
  } finally {
    process.exit(3);
  }
};
process.on('uncaughtException', fail);
process.on('unhandledRejection', fail);

// https://no-color.org: any non-empty NO_COLOR turns colors off.
const color = process.stdout.isTTY === true && !process.env['NO_COLOR'];
process.exitCode = await main(process.argv.slice(2), {
  out: (text) => process.stdout.write(text),
  err: (text) => process.stderr.write(text),
  color,
});
