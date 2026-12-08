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
    files: ['src/core/**/*.ts', 'src/rules/**/*.ts', 'src/report/**/*.ts', 'src/cli/**/*.ts'],
    rules: {
      'no-restricted-imports': ['error', { paths: forbiddenModules }],
      'no-restricted-syntax': [
        'error',
        { selector: 'ImportExpression', message: T_A3 },
        { selector: "CallExpression[callee.name='require']", message: T_A3 },
        { selector: 'TSExternalModuleReference', message: T_A3 },
        { selector: "CallExpression[callee.name='Function']", message: T_A3 },
        // A worker must load one of our own files, never code from a string.
        { selector: "NewExpression[callee.name='Worker'] Property[key.name='eval']", message: T_A3 },
        { selector: 'Literal[value=/^\\s*data:/i]', message: T_A3 },
        {
          selector:
            "MemberExpression[object.name='process'][property.name=/^(binding|_linkedBinding|dlopen)$/]",
          message: T_A3,
        },
      ],
    },
  },
);
