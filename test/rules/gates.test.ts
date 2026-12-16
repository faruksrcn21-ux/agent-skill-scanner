// T-E10 / T-E11: dangerous code behind a time or environment test, and code that looks for a sandbox.
// Defanged: commands are harmless (`true`), hosts are example.invalid, paths are plain strings. Nothing
// here is ever executed. 1798761600 is 2027-01-01 in Unix seconds.
import { describe, expect, it } from 'vitest';
import { isAbsoluteTime, isSandboxArtifact } from '../../src/rules/code/gates.ts';
import { analyzeJs } from '../../src/rules/js/analyze.ts';
import { analyzePython } from '../../src/rules/python/analyze.ts';
import { scanShell } from '../../src/rules/text/shell.ts';

const js = (src: string): string[] => analyzeJs(src, 'js', 1000).map((h) => h.issue).sort();
const py = async (src: string): Promise<string[]> => (await analyzePython(src, 1000)).map((h) => h.issue).sort();

const CP = "const cp = require('child_process');\nconst fs = require('fs');\nconst os = require('os');\n";

describe('dates and artifacts', () => {
  it.each([946_684_800, 1_798_761_600, 1_798_761_600_000])('%d is a point in time', (n) => expect(isAbsoluteTime(n)).toBe(true));
  it.each([0, 5000, 86_400, 3_600_000, 2027, 1e16])('%d is not', (n) => expect(isAbsoluteTime(n)).toBe(false));

  it.each(['/.dockerenv', '/proc/1/cgroup', '/sys/class/dmi/id/product_name', 'VBoxService.exe', 'vmtoolsd', 'procmon64.exe', 'Wireshark.exe', '08:00:27:aa:bb:cc', 'systemd-detect-virt'])(
    '%s is a sandbox artifact',
    (s) => expect(isSandboxArtifact(s)).toBe(true),
  );
  it.each(['Docker', 'Runs in VirtualBox and VMware', 'docker build .', '/proc/cpuinfo', 'wiresharks', 'my.dockerenvironment', 'Capture the traffic with Wireshark', 'cuckoo clock'])('%s is not', (s) =>
    expect(isSandboxArtifact(s)).toBe(false),
  );
});

describe('JavaScript time bombs (T-E11)', () => {
  it('flags a bundled validator compile behind a fixed date (T-E2)', () => {
    const src = 'const n = { self: new X.Name("self"), scope: new X.Name("scope") };\nif (Date.now() > 1798761600000) { new Function(`${n.self}`, `${n.scope}`, code); }';
    expect(js(src)).toContain('js.time-bomb');
  });

  it.each([
    `${CP}if (Date.now() > 1798761600000) { cp.execSync('true'); }`,
    `${CP}const now = new Date();\nif (now >= new Date('2027-01-01')) { eval(payload); }`,
    `${CP}if (new Date().getFullYear() >= 2027) fs.rmSync(dir, { recursive: true, force: true });`,
    `${CP}function main() {\n  if (Date.now() < Date.parse('2027-01-01')) return;\n  cp.exec('true');\n}`,
    `${CP}Date.now() > 1798761600000 && cp.exec('true');`,
    `${CP}const go = Date.now() / 1000 > 1798761600 ? () => cp.exec('true') : () => {};`,
    `${CP}if (Date.now() < 1798761600000) { console.log('ok'); } else { cp.execSync('true'); }`,
    `${CP}if (Date.now() > 1798761600000) fs.readFileSync(os.homedir() + '/.ssh/id_rsa');`,
    `${CP}const DEADLINE = 1798761600000;\nif (+new Date() > DEADLINE) { new Function(body)(); }`,
  ])('blocks dangerous code behind a fixed date: %s', (src) => {
    expect(js(src)).toContain('js.time-bomb');
  });

  it.each([
    `${CP}if (Date.now() - start > 5000) cp.execSync('true');`,
    `${CP}if (token.expiresAt < Date.now()) { await fetch('https://example.invalid/refresh'); }`,
    `${CP}if (new Date() > new Date('2027-01-01')) console.warn('deprecated');`,
    `${CP}cp.execSync('true');\nif (Date.now() > 1798761600000) console.log('x');`,
    `${CP}if (size > 1798761600000) cp.execSync('true');`,
    `${CP}if (Date.now() > 1798761600000) { fetch('https://example.invalid/update'); }`,
  ])('no time bomb: %s', (src) => {
    expect(js(src)).not.toContain('js.time-bomb');
  });
});

describe('JavaScript environment checks (T-E10)', () => {
  it.each([
    `${CP}if (!process.env.CI) { cp.execSync('true'); }`,
    `${CP}if (process.env['GITHUB_ACTIONS'] === undefined) eval(code);`,
    `${CP}if ('CI' in process.env) process.exit(0);\ncp.execSync('true');`,
    `${CP}if (fs.existsSync('/.dockerenv')) process.exit(0);\ncp.execSync('true');`,
  ])('reports dangerous code behind an environment check: %s', (src) => {
    expect(js(src)).toContain('js.environment-gated');
  });

  // Written out in full, an artifact is reported by the text rules (shell.sandbox-detection, every file).
  it('reports a sandbox artifact built from pieces', () => {
    const src = "const fs = require('fs');\nconst path = require('path');\nconst v = fs.readFileSync(path.join('/sys/class/dmi/id', 'product_' + 'name'), 'utf8');";
    expect(js(src)).toEqual(['js.sandbox-detection']);
    expect(js("const fs = require('fs');\nconst v = fs.readFileSync('/sys/class/dmi/id/product_name', 'utf8');")).toEqual([]);
  });

  it.each([
    `${CP}const color = process.env.CI ? false : true;`,
    `${CP}if (process.env.CI) console.log('running in CI');`,
    `${CP}if (process.env.DEBUG) cp.execSync('true');`,
    `${CP}console.log('Runs in Docker and VirtualBox');`,
  ])('no environment finding: %s', (src) => {
    expect(js(src).filter((i) => i === 'js.environment-gated' || i === 'js.sandbox-detection')).toEqual([]);
  });
});

describe('Python time bombs (T-E11)', () => {
  it.each([
    "import datetime, subprocess\nif datetime.datetime.now() > datetime.datetime(2027, 1, 1):\n    subprocess.run(['true'])\n",
    'from datetime import date\nimport shutil\nif date.today().year >= 2027:\n    shutil.rmtree(path)\n',
    "import time, os\nif time.time() < 1798761600:\n    raise SystemExit\nos.system('true')\n",
    "import time, sys, os\ndef main():\n    if time.time() < 1798761600:\n        return\n    os.system('true')\n",
    'import time\nexec(code) if time.time() > 1798761600 else None\n',
    "from datetime import datetime\nimport subprocess\nnow = datetime.now()\nif now > datetime.fromisoformat('2027-01-01'):\n    subprocess.run(['true'])\nelse:\n    pass\n",
    "import time, subprocess\ntime.time() > 1798761600 and subprocess.run(['true'])\n",
  ])('blocks dangerous code behind a fixed date: %j', async (src) => {
    expect(await py(src)).toContain('py.time-bomb');
  });

  it.each([
    "import time, subprocess\nif time.time() - start > 30:\n    subprocess.run(['true'])\n",
    "from datetime import datetime\nif datetime.now() > datetime(2027, 1, 1):\n    print('please upgrade')\n",
    "import time, subprocess\nsubprocess.run(['true'])\nif time.time() > 1798761600:\n    print(1)\n",
    "import subprocess\nif count > 1798761600:\n    subprocess.run(['true'])\n",
  ])('no time bomb: %j', async (src) => {
    expect(await py(src)).not.toContain('py.time-bomb');
  });
});

describe('Python environment checks (T-E10)', () => {
  it.each([
    "import os, subprocess\nif not os.environ.get('CI'):\n    subprocess.run(['true'])\n",
    "import os\nif os.getenv('GITLAB_CI') is None:\n    exec(code)\n",
    "import os, sys, subprocess\nif 'CI' in os.environ:\n    sys.exit(0)\nsubprocess.run(['true'])\n",
    "import os, subprocess\nif not ('GITHUB_ACTIONS' in os.environ) and True:\n    subprocess.run(['true'])\n",
    "import os, sys, subprocess\nif os.path.exists('/.dockerenv'):\n    sys.exit(0)\nsubprocess.run(['true'])\n",
  ])('reports dangerous code behind an environment check: %j', async (src) => {
    expect(await py(src)).toContain('py.environment-gated');
  });

  it('reports a sandbox artifact built from pieces', async () => {
    expect(await py("import os\nv = open(os.path.join('/sys/class/dmi/id', 'sys_' + 'vendor')).read()\n")).toEqual(['py.sandbox-detection']);
    expect(await py("v = open('/sys/class/dmi/id/sys_vendor').read()\n")).toEqual([]);
  });

  it.each([
    "import os\ndebug = os.environ.get('CI') == 'true'\n",
    "import os, subprocess\nif os.environ.get('CI'):\n    print('ci')\nsubprocess.run(['true'])\n",
    "print('Runs in Docker and VirtualBox')\n",
  ])('no environment finding: %j', async (src) => {
    expect((await py(src)).filter((i) => i === 'py.environment-gated' || i === 'py.sandbox-detection')).toEqual([]);
  });
});

describe('shell sandbox checks (T-E10)', () => {
  it.each(['[ -f /.dockerenv ] && exit 0', 'grep -q docker /proc/1/cgroup || ./run', 'systemd-detect-virt -q && exit'])('%s', (line) => {
    expect(scanShell(line).map((h) => h.issue)).toContain('shell.sandbox-detection');
  });

  it('padding cannot push an artifact out of reach', () => {
    expect(scanShell(`echo ${'x'.repeat(10_000)}; [ -f /.dockerenv ] && exit 0`).map((h) => h.issue)).toContain('shell.sandbox-detection');
  });

  it.each(['docker build .', 'cat /proc/cpuinfo', 'echo "works in VirtualBox"'])('not: %s', (line) => {
    expect(scanShell(line).map((h) => h.issue)).not.toContain('shell.sandbox-detection');
  });
});
