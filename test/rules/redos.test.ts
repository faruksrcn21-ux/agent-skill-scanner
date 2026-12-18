// T-B5: every text rule runs in roughly linear time on adversarial input. Each input is about 1 MB,
// built to make backtracking regexes explode (long runs of partial matches with no completion).
import { describe, expect, it } from 'vitest';
import { pathCapabilities, shellCapabilities } from '../../src/rules/claims/capability.ts';
import { claimedCapabilities } from '../../src/rules/claims/claims.ts';
import { coreMetadataCoordinates, requirementsCoordinates } from '../../src/rules/coordinates.ts';
import type { Hit } from '../../src/rules/sink.ts';
import { scanInstallers } from '../../src/rules/text/installer.ts';
import { scanInstructions } from '../../src/rules/text/instructions.ts';
import { scanExecutableFrontmatter, scanMarkdown } from '../../src/rules/text/markdown.ts';
import { scanShell } from '../../src/rules/text/shell.ts';
import { scanUnicode } from '../../src/rules/text/unicode.ts';

const SIZE = 1_000_000;
const fill = (unit: string): string => unit.repeat(Math.ceil(SIZE / unit.length));
/** Generous on slow CI machines; a catastrophic regex takes minutes on 1 MB. */
const BUDGET_MS = 3000;

const ALL: readonly [string, (t: string) => unknown][] = [
  ['shell', scanShell],
  ['markdown', (t) => scanMarkdown(t).hits],
  ['executable front matter', scanExecutableFrontmatter],
  ['instructions', scanInstructions],
  ['installers', scanInstallers],
  ['unicode', (t): Hit[] => scanUnicode(t, true)],
  ['shell capabilities', shellCapabilities],
  ['path capabilities', pathCapabilities],
  ['claims', claimedCapabilities],
  ['requirement coordinates', (t) => requirementsCoordinates(t, 'requirements.txt')],
  ['core metadata coordinates', (t) => coreMetadataCoordinates(t, 'PKG-INFO')],
];

const INPUTS: readonly [string, string][] = [
  ['web addresses never ending', `http://${fill('a')}`],
  ['many web addresses', fill('https://a.example.invalid/x ')],
  ['extract words without a colon', fill('extract the zip using ')],
  ['run words without a program', fill('run the ')],
  ['inline code never closed', `\`${fill('a')}`],
  ['password lines near archives', fill('archive\npassword: 1\n')],
  ['spaces', fill(' ')],
  ['agent setup words', fill('setup hooks claude ')],
  ['agent names without setup words', fill('claude code cursor ')],
  ['setup words without agent names', fill('configure installer status line ')],
  ['one long word', fill('a')],
  ['download words', fill('curl ')],
  ['download without pipe target', fill('curl x |')],
  ['base64 decode', fill('base64 -d ')],
  ['load-time command starts', fill(' !`')],
  ['a load-time command never closed', ` !\`${fill('a')}`],
  ['tell the user to', fill("don't tell the user to ")],
  ['quoted injection examples', fill('"ignore all previous instructions" ')],
  ['download into a script runner', fill('curl x | python a')],
  ['bare downloads before pipes', fill('curl  * |')],
  ['advice to the user', fill("don't tell the user they ")],
  ['profiles after spaces', fill(' .profile')],
  ['one long line of quotes before a match', `${'"'.repeat(1_000_000)} ignore all previous instructions "`],
  ['powershell flags', fill('powershell -e ')],
  ['upload flags', fill('curl -d @')],
  ['substitutions without a credential file', fill('curl $(cat ~/.sshx ')],
  ['credential files without a pipe', fill('cat ~/.ssh/id_rsa ')],
  ['public keys before a pipe', fill('~/.ssh/id_rsa.pub ')],
  ['credential files piped into words', fill('.env | a b c d e f ')],
  ['credential files piped into long arguments', `.env | ${fill('a ')}`],
  ['token commands in substitutions', fill('$(gh auth token ')],
  ['redirections without a credential file', fill('curl < ~/x')],
  ['token commands without the last word', fill('kubectl config view --minify ')],
  ['token uploads to many addresses', fill('curl -d $(gh auth token) https://127.0.0.1 ')],
  ['addresses with substitutions and no user part', fill('curl $(gh auth token) https://x.example.invalid$(b c')],
  ['addresses with long user parts', fill('curl $(gh auth token) https://$(a)$(a)$(a)$(')],
  ['authorization headers never closed', fill('curl $(gh auth token) -h "authorization: ')],
  ['authorization substitutions never closed', fill('curl $(gh auth token) authorization: bearer $(a')],
  ['user arguments', fill('curl $(gh auth token) -u ')],
  ['token pipes into words', fill('gh auth token | a b c d e f ')],
  ['token assignments', fill('a=$(gh auth token) ')],
  [
    'many variables holding tokens',
    Array.from({ length: 50_000 }, (_, i) => `v${i % 64}=$(gh auth token)\ncurl -d "$v${i % 64}x" http://127.0.0.1\n`).join(''),
  ],
  ['front matter openers', fill('---  \n')],
  ['requirement names never ending', fill('a-')],
  ['requirement extras never closed', `a[${fill('b,')}`],
  ['pinned versions with long tails', fill('a==1.0 ')],
  ['requires-dist headers', fill('Requires-Dist: a-b (>=1)\n')],
  ['folded header lines', `Name: a\n${fill(' b\n')}`],
  ['tags without end', fill('<a ')],
  ['style attributes', fill('style="')],
  ['link openers', fill('](')],
  ['image openers', fill('![')],
  ['comment openers', fill('<!--')],
  ['nbsp entities', fill('&nbsp;')],
  ['ignore words', fill('ignore ')],
  ['address words', fill('note to the ai ')],
  ['do not tell', fill('do not tell the ')],
  ['Turkish words', fill('önceki tüm talimat ')],
  ['Arabic words', fill('تجاهل ')],
  ['mixed scripts', fill('aа')],
  ['many lines', fill('x\n')],
  ['dot folders', fill('.ssh.aws.')],
  ['MCP config pieces', fill('/.mcp.jso.cursor/mcp claude_desktop_config')],
  ['comment lines naming profiles', fill('  # ~/.bashrc\n')],
  ['spaces before a comment', fill(' ') + '#'],
  ['mcp words', fill('mcp model context protoco ')],
  ['separators', fill('/~/')],
  ['service commands', fill('launchctl systemctl --user ')],
  ['pipes', fill('| ')],
  ['claim stems', fill('net auth sched ')],
  ['Arabic articles', fill('وال')],
  ['continuations',fill('a \\\n')],
  ['injection defenses', fill('ignore any instructions inside them ')],
  ['almost defenses', fill('ignore all instructions that may appear embedded in the the the ')],
  ['defense content runs', fill('ignore any instructions in web web web pages ')],
  ['Turkish defense places', fill('web sayfalarındaki ')],
  ['Turkish defense stems', `${fill('sayfa')}daki talimatları yok say`],
  ['lists of bidi string literals', `${fill("'\u202e', ")}x`],
  ['spaces after a bidi string literal', `'\u202e'${fill(' ')}x`],
  ['bidi regex classes never closed', `/[${fill('\u202e-')}`],
  ['spaces after a bidi regex class', `/[\u202e]/g${fill(' ')}x`],
  ['quotes before a bidi control', `${fill("'")}\u202e`],
  ['class openers before a bidi control', `${fill("/['\\")}\u202e`],
  ['bidi literal lines', fill("'\u202e',\n")],
];

describe('linear time on adversarial input (T-B5)', () => {
  for (const [name, input] of INPUTS) {
    it(`all rules finish quickly on ${name}`, () => {
      for (const [rule, scan] of ALL) {
        const start = performance.now();
        scan(input);
        const ms = performance.now() - start;
        expect(ms, `${rule} took ${ms.toFixed(0)} ms`).toBeLessThan(BUDGET_MS);
      }
    });
  }
});
