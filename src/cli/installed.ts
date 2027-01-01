// --installed: scans every skill, plugin and MCP server of the agents and editors on this computer. Packages are
// downloaded only with --online (T-D4); without it they are INCOMPLETE, never NO FINDINGS (T-G6). The overall
// verdict is decided over the layers of all items together, so it is never lower than any of them (rule 4).
import { decide, type LayerResult } from '../core/verdict/index.ts';
import type { Transport } from '../fetch/http.ts';
import { parseSpec } from '../fetch/spec.ts';
import { findInstalled, type Places } from '../installed/discover.ts';
import { installedFinding } from '../installed/findings.ts';
import { buildReport } from '../report/index.ts';
import { buildInstalledReport, type InstalledReport, shownName } from '../report/installed.ts';
import { scan, type Scanned } from './scan.ts';

interface Options extends Places {
  /** Only what has this name; null is returned when nothing has it. */
  readonly name?: string;
  readonly online: boolean;
  readonly osv: boolean;
  readonly transport?: Transport;
}

export async function scanInstalled(options: Options): Promise<InstalledReport | null> {
  const { items: found, findings } = await findInstalled(options);
  const items = options.name === undefined ? found : found.filter((i) => i.untrustedName === options.name || shownName(i.untrustedName) === options.name);
  if (options.name !== undefined && items.length === 0) return null;
  const search: LayerResult = { layer: 'installed', findings, complete: findings.length === 0 };
  const all: LayerResult[] = items.length === 0 && findings.length === 0 ? [] : [search];
  const scanned = new Map<string, Promise<Pick<Scanned, 'layers' | 'shown'>>>(); // a package used twice is scanned once
  const scanTarget = async (target: string): Promise<Pick<Scanned, 'layers' | 'shown'>> => {
    const spec = parseSpec(target);
    if (spec === null || options.online) return scan(target, spec, options.osv, undefined, options.limits, options);
    return { layers: [{ layer: 'installed', findings: [installedFinding('not-downloaded')], complete: false }], shown: { path: target, kind: spec.registry } };
  };
  const reports = [];
  for (const item of items) {
    const layers: LayerResult[] = item.findings.length === 0 ? [] : [{ layer: 'installed', findings: item.findings, complete: false }];
    const shown: Scanned['shown'][] = [];
    for (const target of item.targets) {
      const result = scanned.get(target) ?? scanTarget(target);
      scanned.set(target, result);
      const done = await result;
      layers.push(...done.layers);
      shown.push(done.shown);
    }
    all.push(...layers);
    const target = { path: shown.map((s) => s.path).join(', ') || (item.source ?? ''), kind: shown.length === 1 ? (shown[0]?.kind ?? null) : null };
    reports.push({ kind: item.kind, untrustedName: item.untrustedName, programs: item.programs, report: buildReport(decide(layers), target) });
  }
  return buildInstalledReport(decide(all), reports, findings);
}
