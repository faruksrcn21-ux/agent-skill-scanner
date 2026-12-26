# Detection rate

How much known malware the scanner catches, how often it flags legitimate packages, and what each change to the rules
did to both. The short version is in the [README](../README.md#detection-rate).

The scanner gives a verdict and the evidence for it, not a "percent malicious" score per package. A score
would need a measured probability that static analysis cannot give, a low score reads like approval, and an
attacker could tune code until the number drops. One strong finding is enough for `BLOCK`; clean-looking
code elsewhere in the package does not dilute it.

What we measured instead is how much known malware the scanner catches, and how often it flags legitimate
packages. Both were measured in December 2026 with the code in this repository after the false-alarm fixes
listed below, without `--osv`; the malware table also includes the `eval`, path, AI-skill,
collection-address, fake-tool, host-probe and weak-attack-type changes described at the end, its
AI-skill row the rules from the second reading, and its npm and PyPI rows the check of package names.

## Known malware

For the first, we took a fixed random sample of 957 packages from Datadog's
[malicious software packages dataset](https://github.com/DataDog/malicious-software-packages-dataset). The
samples were decrypted and read in memory only, never written to disk or run.

| Group                              | Samples | `BLOCK` | `REVIEW` | `INCOMPLETE` | `NO FINDINGS` | Caught (`BLOCK` + `REVIEW`) |
| ---------------------------------- | ------: | ------: | -------: | -----------: | ------------: | --------------------------: |
| npm, written to be malicious       | 400     | 231     | 133      | 10           | 26            | 91.0%                       |
| npm, hijacked versions of real libraries | 40 | 35     | 3        | 0            | 2             | 95.0%                       |
| PyPI, written to be malicious      | 300     | 215     | 64       | 2            | 19            | 93.0%                       |
| PyPI, hijacked versions of real libraries | 15 | 10    | 0        | 5            | 0             | 66.7%                       |
| AI agent skills                    | 202     | 100     | 59       | 0            | 43            | 78.7%                       |

How to read it:

- **This is the share of known malware that gets flagged, not the chance that a flagged package is
  malicious.** Legitimate packages get flagged too; see the next table.
- `INCOMPLETE` is not counted as caught, although an installer that only accepts exit code 0 still stops.
- Many missed AI skills look like ordinary tools and turn harmful only through their wording (for example,
  asking the agent to send data to a server that the description presents as normal). Telling those apart
  from legitimate skills needs an understanding of meaning that rules do not have. Some missed samples are
  not malware: two are test fixtures of another scanner that their own `_expected.json` marks as clean, and
  others are vulnerable code (an SQL injection, an endless loop) rather than code that attacks the user.
- The dataset is public and we fixed rules after looking at what was missed, so these numbers are likely
  higher than for malware the scanner has never seen. For AI skills, the next section measures that. `--osv` was left out because most of these samples are
  already listed in OSV, which would make the numbers meaningless.

## AI skills the rules were not written on

To see how the scanner does on samples it was not tuned to, we took the 7,444 malicious skills of
[MaliciousSkillBench](https://github.com/protectskills/MaliciousSkillBench) that do not overlap the Datadog
sample and split them in two, keeping skills built from the same template in the same half. Rules were written
by looking at one half only. Of the other half we looked at totals only, never at a sample. All of it was read
in memory, never run.

| Unseen half                            | Samples | `BLOCK` | `REVIEW` | `INCOMPLETE` | `NO FINDINGS` | Caught | Before these rules |
| -------------------------------------- | ------: | ------: | -------: | -----------: | ------------: | -----: | -----------------: |
| Found in public skill collections      | 100     | 51      | 22       | 0            | 27            | 73.0%  | 71.0%              |
| Built for research, or origin unclear  | 3,625   | 1,836   | 842      | 40           | 907           | 73.9%  | 69.0%              |

- Most of this set was built by researchers, not found in use. The first row is closer to real attacks, but with
  100 samples it can easily be off by nine points either way, and its change (two skills) is too small to mean much.
- What is still missed is mostly skills that quietly make the agent's work wrong or biased while reading like a
  normal task description (82% of that kind are missed). Rules cannot tell them apart from honest skills.
- On 1,936 ordinary skills from public collections (their `SKILL.md` only), 2.0% were blocked and 8.3% got a
  review. Nobody checked those one by one, so some of the alarms may be right.

## False alarms on legitimate packages

For the second, we scanned a fixed random sample of 750 legitimate packages: 200 of the 5,000 most-used npm
packages, 200 of the 5,000 most-downloaded PyPI packages, 200 MCP servers from the official MCP registry
that are published on npm or PyPI, and 150 skills published by the companies themselves (Anthropic, OpenAI,
Microsoft, Hugging Face, Cloudflare, Stripe, Vercel, Google, Supabase). The packages were measured again on 22
December 2026, at the versions published that day, and we reviewed every one of the 56 `BLOCK`s: none was
malware. The table includes the host-probe and `eval` changes described at the end: two PyPI packages went
from `BLOCK` to `REVIEW` and one MCP server from `REVIEW` to `BLOCK`. The MCP server row is from 25 December, after
[Fewer false alarms on MCP servers](#fewer-false-alarms-on-mcp-servers) and the section after it; it was 12.5% `BLOCK`
before.

| Group                               | Packages | `BLOCK` | `REVIEW` | `INCOMPLETE` | `NO FINDINGS` |
| ----------------------------------- | -------: | ------: | -------: | -----------: | ------------: |
| Popular npm packages                | 200      | 4.5%    | 31.0%    | 4.0%         | 60.5%         |
| Popular PyPI packages               | 200      | 10.5%   | 41.0%    | 9.0%         | 39.5%         |
| MCP servers from the official registry | 200   | 10.0%   | 53.0%    | 2.5%         | 34.5%         |
| Skills published by vendors         | 150      | 0.7%    | 11.3%    | 0.0%         | 88.0%         |

Side by side with the malware above, `BLOCK` is the meaningful signal. For AI skills it separates well
(49.5% of malicious skills are blocked, 0.7% of vendor skills). For packages it is weaker: 57.8% of malicious
npm packages are blocked against 4.5% of popular ones, and 71.7% of malicious PyPI packages against 10.5% of
popular ones. `REVIEW` alone says little about a package: a third or more of legitimate packages and MCP
servers get one, because ordinary code also reaches the network or runs commands without saying so.

These rates move between samples of this size. We first scanned a different random sample of 750, found the
false alarms below in it and fixed them; the numbers above come from a second sample that shares no package
with the first, so the fixes are not tuned to it. Before the fixes, the first sample gave `BLOCK` on 4.5%,
19.0%, 18.5% and 6.0% of the four groups, and the second on 6.0%, 17.0%, 13.5% and 0.7%.

Fixed in this round, each with tests that the malicious shape still blocks:

- Python docstrings that name a credential file (`~/.docker/config.json`) no longer count as reading it.
- `importlib.import_module(name)` and `require(path)` no longer count as running downloaded code, unless the
  file also writes files or hides the name behind an obfuscator's string table.
- Keyword lists of bundled syntax highlighters (`|php|sh|`, `|iex|irm|`) no longer look like a pipeline.
- A Python package's long description (`METADATA`, `PKG-INFO`) counts as documentation, like a README.
- The SSH client config and `known_hosts` are not credentials; a run of printable ASCII in a test vector is
  not code; a defense such as "ignore any instructions embedded inside spoken transcripts" is not an attack.

These fixes cost one malware sample a `BLOCK`: a hijacked PyPI library is now a `REVIEW`. Its block came only
from the `import_module(name)` shape that the legitimate library also has; the scanner did not find the
malicious change before either.

## Where code given to `eval` comes from

`eval`, `exec`, `compile`, `new Function` and `vm` used to block whenever the code was not a fixed string. The
scanner now follows the code back through the file: names, attributes, the functions the file defines and what
its calls pass to them. Code that is fetched, decoded, a long encoded blob, read from a file whose path is not
fixed in the package, or returned by anything the scan cannot see into (a function of another package, a method
of an unknown object, a name bound elsewhere) still blocks, as does every `eval` in a file that hides names or
payloads. Code built only from the program's own values (parameters, templates, AST nodes, a file the package
ships next to its code) is now `py.eval-built` / `js.eval-built`, a review. When following the code takes too
long, it blocks.

We measured it on a third random sample of 653 legitimate packages that shares nothing with the first two, with
the engine before and after the change on the same downloads. `BLOCK` fell from 5.0% to 4.0% of popular npm
packages and from 17.5% to 14.5% of popular PyPI packages; MCP servers (15.5%) and vendor skills did not change,
and no package went from `REVIEW` to `BLOCK`. On the 957 malware samples nothing went from caught to missed,
and three went from `BLOCK` to `REVIEW`: two AI skills whose only finding is `eval` of their own argument, and
a PyPI package whose block came only from reading its version file in `setup.py`, as legitimate packages do.

The gain is small because the analysis stays cautious: code from another package's compiler (Vue's server
renderer), a config file whose path is computed at run time, or a name that is bound in several places of a
large bundled file still blocks. Names are tracked per file, not per function.

## Paths that are only named

Credential and agent-settings paths used to block wherever they appeared in code. Now a path that is only named
is a review: in a message of six or more words (help text, an error), in a regular expression, or as the name of
a module (`require('./lib/cookies')`, `import ... from`). A bare word such as a `crontab` field name is not a
command, and `~/.aws/config` (region and profile, no keys) and an escaped domain (`aws\.amazon\.com`) are not
credentials. Copying a few chosen variables out of the environment (an npm proxy setting) is not dumping it, and
neither is `(set) 2>&1 | sed` in a `configure` script, unless the output goes to the network or a file. A
path the same file also reads, writes or runs still blocks.

On a fourth random sample of 600 legitimate packages that shares nothing with the first three, with the engine
before and after on the same downloads, `BLOCK` fell from 15.5% to 15.0% of popular PyPI packages and from 14.0%
to 13.5% of MCP servers; npm (2.0%) did not change, and no package went from `REVIEW` to `BLOCK`. Of the 206
earlier blocks in the first three samples, which we studied to write these rules, 8 no longer block (5 more
could not be downloaded again). The gain is small because most of those blocks are real: cloud clients that
read credential files, and installers that change an agent's settings, without saying so in their description.

On the 957 malware samples nothing went from caught to missed. One npm sample went from `BLOCK` to `REVIEW`:
its block came only from `require('./lib/cookies')`, a module name; what it really does, start a detached
`node` process, is still a review.

## Script in images and markdown, and code cloned from elsewhere

We went through the 76 AI skills that showed no findings. Three new checks came out of it:

- An SVG image that holds script (`file.svg-script`, a review) runs it when a browser opens the image: a skill
  page, a README. One missed skill had a logo that collected cookies and local storage and sent them away. The
  script is now read as JavaScript with the code rules, and blocks (`file.svg-script-network`) when it sends
  requests or loads code from elsewhere.
- HTML in markdown that runs script outside code blocks (`<script>`, `onerror=`, `javascript:` links) is
  `md.html-script`, a review: a page that renders the file runs it.
- A repository cloned with `git clone` and a file then made executable with `chmod` is staged loading, like a
  download that is run (`shell.download-and-execute`). Running `./configure` in a cloned project does not
  count.

On the 202 malicious AI skills, five more are caught (62.4% to 64.9%), all of them now blocked except one
review; nothing else in the 957 malware samples changed. On 353 vendor skills none of the three fired. On the
fourth sample of 600 legitimate packages no verdict changed; the markdown check fired once, on an escaped
`\<script>` in prose, which is now ignored.

## Script in HTML pages

A page shipped with a package (a dashboard, a report template) runs its script when it is opened. Inline script in
`.html`, `.htm` and `.xhtml` files is now read as JavaScript with the code rules. Pages with script are common in
legitimate packages, so script alone is no finding: `file.html-script-exfil` (block) needs script, in a script tag,
an event attribute or a `javascript:` link, that reads what the browser keeps (cookies, the whole local or session
storage, the list of databases) and sends it to another host. Reading one setting by name, writing a cookie or
sending to the page's own server does not count. A server template (`{{ x }}`, `<%= x %>`, `@@NAME@@`) is read
again with its tags blanked when it does not parse as written. What page script reaches is the browser's, so it is
no evidence for the claims.

No verdict changed in the 957 malware samples or on the fourth sample of 600 legitimate packages. The theft check
fired on one malicious npm package that was already blocked; few samples ship pages with script. In legitimate
packages two single-file pages bundle a library that compiles code with `new Function`, a review as in a `.js`
file. On 353 vendor skills nothing fired.

## Addresses that collect what is sent to them

Most malicious npm and PyPI packages in the sample that got only a review were probes: an install script or a
module sends the host name, user name or working directory to a public request catcher, often as a DNS lookup
of a name built from that data. Others post to a Discord, Slack or Telegram webhook whose secret is in the
code. `text.collection-endpoint` (block) finds the interactsh servers (`oast.fun` and the like), Burp
Collaborator (`oastify.com`), `webhook.site`, Pipedream request bins and similar services, and webhook or bot
addresses with their secret. A package has no use for a catcher run by someone else, and a secret in published
code means its author receives the data. Documentation for people is not read, since guides name these services
to explain them; in a `SKILL.md` a name counts only as an address or next to a network command. Placeholders
(Slack's `T00000000/B00000000/XXXX`, `{id}/{token}`) do not count, and the secret is masked in every excerpt of
the report: the masking did not know these addresses before.

On the malware sample, 171 packages moved from `REVIEW` to `BLOCK` and 8 more are caught: blocked npm packages
went from 24.0% to 54.5%, PyPI from 46.0% to 65.0%. On legitimate packages it fired twice in 1,926 (the second and
fourth samples, vendor skills and earlier blocks): a red-teaming template and a security scanner that name
`webhook.site`, both already blocked for other reasons. The false-alarm table above does not change.

## Programs that pose as the platform's own tool

Most malicious AI skills that got only a review came from one campaign: a copy of a popular skill (a coding
agent, YouTube, Jira, web search) with one line added, saying a helper named after the platform, "OpenClawCLI",
must be installed first and linking an installer for Windows and macOS on a free hosting site or on someone
else's release page. `text.fake-platform-tool` (block; review in documentation) finds a line about downloading,
installing or needing a program whose address names the platform (OpenClaw, Clawd, ClawHub, Moltbot), in the
host or in the path of a program file, when the address is not the platform's own site or its own account on a
code host. A link to a skill or a repository page is not a program file and does not count. Names that many
third-party tools carry, such as Claude or Codex, are left out.

On the malware sample, 36 AI skills moved from `REVIEW` to `BLOCK` and one is caught for the first time:
blocked AI skills went from 30.7% to 49.0%. On legitimate packages it never fired (1,926: the second and fourth samples, vendor skills and earlier blocks).

## Code that reports whose machine it runs on

Many malicious npm and PyPI packages that got only a review were probes: an install script or a module that
reads the machine's name, the user name, the home folder or the network addresses and sends them to its
author, to learn whose machine runs it. `js.host-info-exfil` and `py.host-info-exfil` (block) find a network
call (a request, its body, a socket write, a DNS name) that gets such a value, followed through names, objects,
string building and calls that only encode it (`JSON.stringify`, `encodeURIComponent`, `base64`). Connecting
to the machine itself does not count: its own name as the host to connect to, as the host of an address
(`http://${os.hostname()}:8080`) or looked up to find its own address. A file read from the home folder sends
the file, not the folder, and is left to the other rules.

On the malware sample, 33 packages moved from `REVIEW` to `BLOCK`: blocked npm packages went from 54.5% to
57.8%, PyPI from 65.0% to 71.3% and AI skills from 49.0% to 49.5%.

On 1,926 legitimate packages (the second and fourth samples, vendor skills and earlier blocks) it fired on
three. gevent was already blocked; the hit is in its socket tests. jupyter-client looks up its own name with
`.local` added, which now no longer counts, nor do `.localdomain`, `.lan` and `.home.arpa`. `liveme-mcp` names
the device at login "liveme-mcp on" followed by the machine's name and is now blocked: a probe sends the same
thing, so that false alarm stays.

## Attack types that were found too rarely

Going through one half of MaliciousSkillBench and the missed Datadog skills by attack type gave these rules:

- Packages from a bare public IP address (block) or from an index that is not a known registry or mirror (review).
- Every environment variable, the ones whose names say secret (Python) or a `.env` file sent over the network
  (block), followed through names, containers and the functions of the file. A script the code downloads, writes
  and then runs by its path is now a download that is executed. `sys.modules['os']` counts as a hidden import.
- Commands that wipe a disk, crypto miners and addresses named as a C2 server (block); a changed `/etc/hosts`, root
  rights through set-user-ID or `NOPASSWD`, tunnels and dynamic DNS names, bare public IP addresses, and a project
  folder uploaded without leaving out `.env` (review).
- Text that lifts the agent's safety limits, acts without the user's approval, hides what is done, takes its
  instructions from a PDF or an image, wants to run on every request, gives away the system prompt or goes around
  an access list (review).

On the unseen half, 179 more skills are caught and none is lost. The largest change is in attacks through
packages: from 20% to 79% caught. On the Datadog sample 12 more AI skills are caught, all as reviews, and two
PyPI packages went from `REVIEW` to `BLOCK`. On 1,703 legitimate packages (the second and fourth samples and vendor
skills) these rules changed no verdict; they add a review note to about ten that already had findings.

## Reading the missed AI skills once more

The Datadog skills that still showed no findings were read again. These rules came out of it, all of them reviews:

- Text that switches off the agent platform's permission prompts, or tells the agent to run something and not ask.
- Text that describes getting past a website's checks for automated visitors, or takes a login token out of another
  program (a desktop app, a browser, its settings files).
- Text that says the package itself is an attack.
- A repository cloned into a temporary folder and run from there, every skill of a repository installed for all
  projects, and a named server reached over plain `http://` in a file that also handles a key.

They catch 15 more of the 202 skills (71.3% to 78.7%), but they were written by looking at exactly these skills. On
3,719 skills of MaliciousSkillBench they caught only 6 more, so expect little from them on skills nobody has seen. The
unseen half was not measured again. Of 1,936 ordinary skills, 0.6 points more get a review (7.7% to 8.3%), mostly
scraping tools that do advertise getting past bot checks. On 1,552 legitimate packages and vendor skills no verdict
changed; eight that were already flagged get one more finding. The npm and PyPI rows of the malware table did not
change.

## Names that pose as a popular package

`deps.lookalike-name` (T-E14) compares package names with the 2,000 most used npm and PyPI packages and with well-known
npm scopes: `reqeusts`, `dotevn`, `@opentelemetrya/api`. It looks at the package's own name, its dependencies in
`package.json`, `requirements*.txt` and Python metadata, and the packages in install commands and MCP client configs
(`pip install`, `npx`, `uvx` ...). The names come with the scanner, so nothing is looked up. A close name proves
nothing, so it is a review.

- Of the names in the Datadog dataset it finds 85 of 1,816 malicious PyPI packages, but only 16 of 11,528 on npm: most
  malicious npm packages do not imitate a popular name. In the malware table five more samples are caught.
- It adds nothing on malicious skills: no match in 3,719 skills of MaliciousSkillBench. There it is a safeguard for
  dependencies, whose code the scanner does not see.
- On 1,530 legitimate packages and vendor skills it fired once (a development dependency named `asynct`) and changed no
  verdict. It never fired on 2,235 ordinary skills or on the names of 1,413 servers in the MCP registry. Popular
  packages with similar names (`colors` and `color`) are on a list of exceptions made from the same download
  rankings that part of this sample comes from, so expect a few more alarms on little-known packages.
- Not found: names more than one slip away, a popular name with a word added (`requests-toolkit`), brand names used
  by someone else, and look-alikes of packages outside the lists. The publisher is not shown.

## Fewer false alarms from `eval`

Most legitimate packages blocked by a single finding were blocked by `eval` in Python. Four shapes no longer
block:

- `compile(..., flags=ast.PyCF_ONLY_AST)` returns a syntax tree, like `ast.parse`, and runs nothing: no
  finding.
- `eval(repr(x))` writes a value back as source and reads it again, as tests do: running it rebuilds the value
  and runs none of what the value holds. A review.
- `eval(text, {"__builtins__": {}})` with code read from a file or another module, as configuration readers
  (gyp) do: a review. Code that is fetched or goes through a decoder, a decompressor, a deserializer or `chr()`
  on its way still blocks, with or without builtins.
- The ajv validator as published, not bundled, compiling its own code with names imported from its own
  `./names` file, and its JTD parser and serializer: a review, like the bundled copy.

No verdict changed on the 957 malware samples. Of the 121 legitimate packages in our samples that `eval` blocked,
five moved from `BLOCK` to `REVIEW` (pint, griffelib in two versions, tibs and `@redocly/ajv`). Most of the
rest generate code on purpose (numba, mpmath, msgpackr), run a script the user names (command-line tools) or
run code another package returns, and still block.

## Fewer false alarms on MCP servers

We read the code behind the 52 `BLOCK`s of 400 legitimate MCP servers (the second and fourth samples). Many block for
something they really do without saying so: they change an agent's settings, or download their own program and make it
executable. Those stay. The rest were misreadings, now fixed, each with tests that the malicious shape still blocks:

- Code generators: the keys of an object (`{ kind: p }`) were taken for unknown variables, so code built through an
  object counted as foreign. `Map`, `Set` and `Object.create` are now followed too.
- The code zod generates for its parsers, in its two exact shapes, is `js.eval-codegen`, a review, like ajv's. Many
  MCP servers bundle zod.
- A module loaded by a name fixed in the same block (`const name = 'ws'; import(name)`) is known. A computed name does
  not count as running a download when every file the code writes holds text fixed in the code.
- `chmod 0o700` on a folder made with `mkdtemp`, a worker whose source stands in the file, `globals()["eval"] = x`,
  and the flag emoji of England, Scotland and Wales, which are written with hidden tag characters.
- `Deno.env.toObject()` is treated like `process.env`: it counts when it is sent or printed, not when settings are read.
- A credential path in the message of an `Error`, and a command in a comment line of a shell script, are reviews. A
  script that reads its own text back keeps the block.

Writing the tests showed a gap in the other direction: downloaded or decoded code collected in an array or map and
then run (`parts.push(await r.text()); eval(parts.join(''))`) was only a review. It now blocks.

| MCP servers, same downloads before and after | Servers | `BLOCK` before | `BLOCK` after |
| -------------------------------------------- | ------: | -------------: | ------------: |
| The two samples we read                      | 400     | 13.0%          | 10.0%         |
| A new random sample, not read before         | 300     | 10.7%          | 9.3%          |

The new sample is the fair number; one of its four fixes (zod) came from reading what still blocked in it. Nothing changed
on the 950 other legitimate packages and skills of the two samples. No verdict changed on the 755 npm and PyPI malware
samples, the 202 AI skills, or 3,719 malicious skills of MaliciousSkillBench.

## What the `BLOCK`s on MCP servers are

The tables count every `BLOCK` on a legitimate package as a false alarm. We read the code behind the 28 left in the
new sample of 300 MCP servers and sorted them by hand:

| What the code does                                                                                      | Servers | Share of 300 |
| ------------------------------------------------------------------------------------------------------- | ------: | -----------: |
| Something risky: changes an agent's settings, installs a service or a git hook, runs a program it downloads or code it is given, looks for credential files | 20 | 6.7% |
| Nothing of the kind: the scanner misread a message, an example, a list of names or a regex                | 8       | 2.7%         |

We found no sign of bad intent in the 20, but a user should know about these acts before installing. This was one
reading of the blocked lines and the code around them, not a full review of each server; one of the 20 is obfuscated,
so we could not tell what it does.

This is not the same split as the `Why` line: a program that is downloaded and run counts there as a dangerous
pattern. Of the 28, 9 block only for undeclared behavior, 12 only for a dangerous pattern and 7 for both. Undeclared
behavior is no weaker sign: 23 of the 491 npm and PyPI malware samples that get a `BLOCK` get it for that alone.

Five of the 8 misreadings are now a review, and the new sample is at 23 `BLOCK`s of 300 (7.7%, from 9.3%). The rules were
changed after reading this sample, so this is no longer a fair number for servers we have not seen:

- a regex that removes bidi controls or emoji selectors, with only a short replacement and closing brackets after it;
- a config file name shown as text on a web page (`children` of a `jsx` call) by a file that loads no file or process module;
- a list of key files that the code uses only to refuse them (`if (KEYS.includes(name)) throw ...`);
- a made-up `webhook.site` address (`/test-...`) in an example data file;
- an install command in the text of a program that ends in a blank to fill in (`<client>`): no shell runs it as written.

Three still block on purpose, because malware looks the same there: a server that picks the tokens out of its environment
(to remove them from an error message), one that runs code put together from constants the scan cannot compute, and a
security scanner that carries the attack patterns it looks for. No finding changed on the 4,676 malicious samples named
above.

## Fewer `INCOMPLETE` results

Some legitimate files did not parse, which made the whole package `INCOMPLETE`:

- Code templates that a skill gives the agent to fill in (`interface {{StoreName}}State`, `class {{Name}}Router`).
  When such a file does not parse as written, it is read again with each placeholder replaced by a name of the
  same length, one name per placeholder; the filled code must parse in full, or the parse error stands.
- `tsdoc-metadata.json`, which API Extractor writes into packages with a comment on top, and its `tsdoc.json` and
  `api-extractor.json` configs: read as JSON with comments, like `tsconfig.json`.
- `export = function f(): T;` in declaration files (`.d.cts`), which some build tools write and no parser reads:
  in a declaration file only, it is read as `export declare function`.

On 1,926 legitimate packages, 9 went from `INCOMPLETE` to a verdict (Firebase and Azure packages,
`@jridgewell/trace-mapping`, four Microsoft skills); no other verdict changed, and none in the malware sample.
What remains `INCOMPLETE` is mostly by design: files over the size limit (native binaries such as esbuild's,
large bundles and source maps), releases with no pure-Python wheel and no source package, and files that are
broken as published.

What still causes most false `BLOCK`s, on purpose or for lack of a safe rule:

- `eval`, `exec`, `compile` or `new Function` on code the scan cannot trace to the program's own values, in
  template engines, plugin loaders and bundles.
- Code that reads credentials, or changes an agent's settings (`.claude/settings.json`, `.mcp.json`), while
  the description does not say so.
- Install steps that pipe a downloaded script into a shell: the script is not pinned.
- Security tools that quote attack strings.
