// Conditions that decide where dangerous code runs (T-E10, T-E11). The JS and Python analyzers find the
// branches whose test compares the current time with a fixed date (a time bomb) or looks at the
// environment (CI variables, container / virtual machine / analysis-tool artifacts), and report dangerous
// behavior inside those branches. Shared here: the word lists, the date ranges and the branch store.
// T-B5: one bounded regex of fixed alternatives.

export type GateKind = 'time' | 'environment';

/** Environment variables set by CI services: code that checks them can behave differently under review. */
export const CI_ENV_VARS: ReadonlySet<string> = new Set([
  'CI', 'CONTINUOUS_INTEGRATION', 'BUILD_NUMBER', 'BUILD_ID', 'RUN_ID', 'GITHUB_ACTIONS', 'GITHUB_RUN_ID', 'GITLAB_CI',
  'TRAVIS', 'CIRCLECI', 'JENKINS_URL', 'JENKINS_HOME', 'BUILDKITE', 'DRONE', 'TF_BUILD', 'TEAMCITY_VERSION',
  'CODEBUILD_BUILD_ID', 'BITBUCKET_BUILD_NUMBER', 'APPVEYOR', 'SEMAPHORE', 'NETLIFY', 'VERCEL', 'HEROKU_TEST_RUN_ID',
]);

/**
 * Container, virtual machine, sandbox and analysis-tool artifacts (T-E10): files, DMI fields, guest tools,
 * debugger and monitor process names (as .exe: the bare tool names are common in documentation), the MAC
 * prefixes of virtual network cards. Names, not prose: "Docker", "VirtualBox" or "Wireshark" alone are not artifacts.
 */
const SANDBOX_ARTIFACT =
  /(?:^|[\\/])\.dockerenv\b|\/run\/\.containerenv\b|\/proc\/(?:1|self)\/(?:cgroup|mountinfo|sched)\b|\/sys\/class\/dmi\/id\/(?:product_name|sys_vendor|bios_vendor|board_vendor|product_version)\b|\/sys\/hypervisor\b|\bsystemd-detect-virt\b|\bVBox(?:Service|Tray|Guest|Mouse|Control|Sf|Video)\b|\bvbox(?:guest|sf|video|mouse)\b|\bvmtoolsd\b|\bvmware(?:service|tray|user|-toolbox|-checkvm)\b|\bvmci\b|\bvmhgfs\b|\bqemu-ga\b|\bxenservice\b|\bprl_(?:cc|tools)\b|\bSbieDll\b|\bsandboxie\b|\bcuckoomon\b|\b(?:wireshark|procmon(?:64)?|procexp(?:64)?|x64dbg|x32dbg|ollydbg|windbg|idaq(?:64)?|fiddler|tcpview|processhacker|httpdebugger)\.exe\b|\b(?:08[:-]00[:-]27|00[:-]0c[:-]29|00[:-]50[:-]56|00[:-]05[:-]69|00[:-]1c[:-]14|00[:-]16[:-]3e)\b/i;

/** Linear in the length of the text (fixed alternatives, no nested repetition), so padding cannot hide one. */
export function isSandboxArtifact(s: string): boolean {
  return SANDBOX_ARTIFACT.test(s);
}

// 2000-01-01 and 2100-01-01 as Unix time.
const EPOCH_2000 = 946_684_800;
const EPOCH_2100 = 4_102_444_800;

/** A fixed point in time as Unix seconds or milliseconds (2000 to 2100); small numbers are durations. */
export function isAbsoluteTime(n: number): boolean {
  return (n >= EPOCH_2000 && n < EPOCH_2100) || (n >= EPOCH_2000 * 1000 && n < EPOCH_2100 * 1000);
}

/** A calendar year, as compared with the year of the current date. */
export function isYear(n: number): boolean {
  return Number.isInteger(n) && n >= 2000 && n <= 2200;
}

/** No file needs more; past this a branch is not recorded (only lowers recall, never hides an existing finding). */
const MAX_GATES = 1000;

/** Source ranges [start, end) of branches whose running depends on a time or environment test. */
export class Gates {
  private readonly ranges: { start: number; end: number; kind: GateKind }[] = [];

  add(start: number | undefined, end: number | undefined, kind: GateKind): void {
    if (start === undefined || end === undefined || end <= start || this.ranges.length >= MAX_GATES) return;
    this.ranges.push({ start, end, kind });
  }

  /** The kinds of gate around a source offset. */
  at(offset: number | undefined): Set<GateKind> {
    const kinds = new Set<GateKind>();
    if (offset === undefined) return kinds;
    for (const r of this.ranges) if (offset >= r.start && offset < r.end) kinds.add(r.kind);
    return kinds;
  }

  get empty(): boolean {
    return this.ranges.length === 0;
  }
}
