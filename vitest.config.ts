import { defineConfig } from 'vitest/config';

// T-B5: these files check that hostile input is analyzed within a time budget. With every other file running at
// the same time a processor core does the same work at half the speed, and they failed without a real slowdown.
// They run after the others, two at a time; the budgets themselves stay as they are.
const TIMED = ['test/rules/{js-bombs,python-bombs,redos,redos-code}.test.ts'];

export default defineConfig({
  test: {
    environment: 'node',
    projects: [
      { extends: true, test: { name: 'main', include: ['test/**/*.test.ts'], exclude: TIMED, sequence: { groupOrder: 0 } } },
      { extends: true, test: { name: 'timed', include: TIMED, maxWorkers: 2, sequence: { groupOrder: 1 } } },
    ],
  },
});
