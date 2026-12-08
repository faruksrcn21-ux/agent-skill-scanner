import type { ExtractResult } from '../../../src/core/extract/index.ts';

export const codes = (r: ExtractResult): string[] => r.findings.map((f) => f.code);

export const paths = (r: ExtractResult): string[] => r.files.map((f) => f.path);

export const text = (r: ExtractResult, path: string): string | undefined => {
  const file = r.files.find((f) => f.path === path);
  return file === undefined ? undefined : new TextDecoder().decode(file.data);
};

export function findingFor(r: ExtractResult, code: string) {
  return r.findings.find((f) => f.code === code);
}
