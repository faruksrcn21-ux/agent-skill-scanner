import js from '@eslint/js';
import { defineConfig } from 'eslint/config';
import tseslint from 'typescript-eslint';

// T-A3: no part of the scanner (core, rules, report, CLI) may be able to execute scanned content.
const T_A3 = 'Forbidden in src/ (T-A3): scanned content must never be executed.';

const forbiddenModules = [
  'child_process',
  'node:child_process',
  'vm',
  'node:vm',
  'module',
  'node:module',
].map((name) => ({ name, message: T_A3 }));

// T-D4, T-J1: the scanner makes no network request and sends no telemetry. The one exception is src/fetch/,
// the registry download behind --online (T-D1–D3): it may use HTTPS, DNS and net (for its address checks) only.
const T_D4 = 'Forbidden in src/ (T-D4, T-J1): the scanner makes no network requests.';
const T_D4_FETCH = 'Forbidden in src/fetch/ (T-D1–D4): registry downloads use node:https with the guarded lookup only.';
const NETWORK = ['http', 'https', 'http2', 'net', 'tls', 'dgram', 'dns', 'dns/promises', 'undici', 'inspector'];
const FETCH_ALLOWED = new Set(['https', 'dns', 'net']);
const networkModules = NETWORK.flatMap((name) => [name, `node:${name}`]).map((name) => ({ name, message: T_D4 }));
const fetchForbiddenNetwork = NETWORK.filter((name) => !FETCH_ALLOWED.has(name))
  .flatMap((name) => [name, `node:${name}`])
  .map((name) => ({ name, message: T_D4_FETCH }));
const networkGlobals = ['fetch', 'XMLHttpRequest', 'WebSocket', 'EventSource', 'navigator'].map((name) => ({ name, message: T_D4 }));

// T-A3 syntax that could run code from a string or load code at run time.
const noExecSyntax = [
  { selector: 'ImportExpression', message: T_A3 },
  { selector: "CallExpression[callee.name='require']", message: T_A3 },
  { selector: 'TSExternalModuleReference', message: T_A3 },
  { selector: "CallExpression[callee.name='Function']", message: T_A3 },
  // A worker must load one of our own files, never code from a string.
  { selector: "NewExpression[callee.name='Worker'] Property[key.name='eval']", message: T_A3 },
  { selector: 'Literal[value=/^\\s*data:/i]', message: T_A3 },
  {
    selector: "MemberExpression[object.name='process'][property.name=/^(binding|_linkedBinding|dlopen)$/]",
    message: T_A3,
  },
];

export default defineConfig(
  { ignores: ['dist/', 'node_modules/', 'coverage/'] },
  js.configs.recommended,
  tseslint.configs.strict,
  {
    rules: {
      'no-eval': 'error',
      'no-implied-eval': 'error',
      'no-new-func': 'error',
    },
  },
  {
    // Development scripts run on Node; they import process and friends explicitly.
    files: ['scripts/**/*.mjs'],
    languageOptions: { globals: { URL: 'readonly' } },
  },
  {
    files: ['src/core/**/*.ts', 'src/rules/**/*.ts', 'src/report/**/*.ts', 'src/lock/**/*.ts', 'src/cli/**/*.ts', 'action/run.ts'],
    rules: {
      'no-restricted-imports': ['error', { paths: [...forbiddenModules, ...networkModules] }],
      'no-restricted-globals': ['error', ...networkGlobals],
      'no-restricted-syntax': ['error', ...noExecSyntax],
    },
  },
  {
    files: ['src/fetch/**/*.ts'],
    rules: {
      'no-restricted-imports': ['error', { paths: [...forbiddenModules, ...fetchForbiddenNetwork] }],
      'no-restricted-globals': ['error', ...networkGlobals],
      'no-restricted-syntax': ['error', ...noExecSyntax],
    },
  },
);
