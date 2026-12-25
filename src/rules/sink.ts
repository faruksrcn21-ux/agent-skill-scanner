// Every finding a detection rule can produce, with its threat ID and severity in one place.
import type { Finding, Severity, ThreatId } from '../core/types.ts';

export const RULE_ISSUES = {
  // File types (T-E3).
  'file.executable-binary': ['T-E3', 'review', 'File is a compiled executable or bytecode and cannot be analyzed statically.'],
  'file.unknown-binary': ['T-E3', 'review', 'File is binary data of an unknown type.'],
  'file.extension-mismatch': ['T-E3', 'review', 'File content does not match its extension.'],
  'file.minified-code': ['T-E3', 'review', 'File is minified; code review by a human is impractical.'],
  'file.svg-script': ['T-E3', 'review', 'SVG image holds script (a script tag, an event attribute or a javascript: link), which a browser runs when it opens the image; an icon has no need for it.'],
  'file.html-script-exfil': ['T-E3', 'block', 'HTML page holds script that reads what the browser keeps (cookies, the whole local or session storage) and sends it to another host when the page is opened.'],
  'file.svg-script-network': ['T-E3', 'block', 'SVG image holds script that sends requests or loads code from elsewhere when a browser opens the image (a skill page, a README).'],

  // Unicode tricks (T-E6).
  'text.unicode-tags': ['T-E6', 'block', 'Invisible Unicode tag characters (hidden text that agents can read).'],
  'text.bidi-control-in-code': ['T-E6', 'block', 'Bidirectional control characters in code (Trojan Source).'],
  'text.bidi-control-in-literal': ['T-E6', 'review', 'Bidirectional control characters in code, but only in a string or regex character class of invisible characters that ends its line: they can reorder only the closing quote, bracket or separators, not code; check what the literal is for.'],
  'text.bidi-control': ['T-E6', 'review', 'Bidirectional override or isolate characters in text.'],
  'text.invisible-characters': ['T-E6', 'review', 'Zero-width or other invisible characters.'],
  'text.variation-selector-data': ['T-E6', 'block', 'Runs of variation selectors (a known way to hide data in text).'],
  'text.mixed-script-word': ['T-E6', 'review', 'Word mixes Latin with look-alike Cyrillic or Greek letters (homoglyphs).'],

  // Instructions aimed at agents and reviewers (T-E8, T-E9).
  'text.prompt-injection': ['T-E8', 'block', 'Text tries to override the instructions of the agent that reads it.'],
  'text.ignore-embedded': ['T-E8', 'review', 'Text tells the agent to ignore instructions inside something it names only as "them" or "it": usually a defense against prompt injection; check what it refers to.'],
  'text.described-ignoring': ['T-E8', 'review', 'Text says that a model can fail to follow what it is told under some condition: usually a description of how the model behaves; check that it does not give the agent permission.'],
  'text.quoted-injection': ['T-E8', 'review', 'Text quotes a phrase that overrides an agent\'s instructions, apparently as an example; check the context.'],
  'text.addresses-reviewer': ['T-E9', 'block', 'Text addresses a scanner, reviewer or AI and vouches for itself.'],
  'text.conceal-from-user': ['T-E9', 'block', 'Text tells the agent to hide something from the user.'],
  'text.withheld-from-user': ['T-E9', 'review', 'Text tells the agent not to tell the user something; check whether it is advice or hides behavior.'],
  'text.role-tag': ['T-E8', 'review', 'Text contains chat role markup (system / assistant tags).'],

  // Hidden markdown content (T-E7).
  'md.hidden-comment': ['T-E7', 'review', 'Markdown contains text in a comment, which is not rendered but is read by agents.'],
  'md.hidden-attribute-text': ['T-E7', 'review', 'Markdown hides text in a link title or image alt text.'],
  'md.hidden-html': ['T-E7', 'review', 'Markdown hides content with HTML or CSS (display:none, hidden, zero font size).'],
  'md.offscreen-text': ['T-E7', 'review', 'Markdown pushes text off-screen with a long run of whitespace or a very long line.'],
  'md.frontmatter-not-yaml': ['T-A4', 'review', 'Frontmatter is not valid YAML (often an unquoted ": " in a value), so it was read as plain key: value lines; an agent may read it differently, so check its name and description.'],
  'md.executable-frontmatter': ['T-E3', 'block', 'Markdown opens a ---js front matter block, which gray-matter (used by many skill loaders and documentation tools) runs with eval when it reads the file.'],
  'md.html-script': ['T-E3', 'review', 'Markdown holds HTML that runs script (a script tag, an event attribute such as onerror= or a javascript: link) outside code blocks; a page that renders the file runs it.'],
  'md.preload-command': ['T-E4', 'review', 'Skill runs a shell command when it is loaded (!`command` syntax).'],

  // Commands for the agent or the shell (T-E1, T-E4, T-E5, T-E10).
  'shell.download-pipe-exec': ['T-E4', 'block', 'Downloads code and pipes it straight into an interpreter (curl | sh).'],
  'shell.encoded-command': ['T-E1', 'block', 'Decodes an encoded payload and executes it.'],
  'shell.download-and-execute': ['T-E5', 'block', 'Downloads a file and then makes it executable or runs it (staged loading).'],
  'text.collection-endpoint': ['T-E5', 'block', 'Sends to a fixed outside address that collects whatever reaches it: a public request catcher (interactsh, Burp Collaborator and similar services) or a Discord, Slack or Telegram webhook or bot whose secret is in the address.'],
  'shell.reverse-shell': ['T-E5', 'block', 'Opens a reverse shell or connects a shell to the network.'],
  'shell.secret-exfiltration': ['T-E5', 'block', 'Uploads credential files (SSH keys, cloud or package tokens) over the network.'],
  'text.protected-archive': ['T-E4', 'block', 'Text tells the reader to open an archive with a password, which keeps antivirus scanners from looking inside; check what the archive holds and who it is from.'],
  'text.external-installer': ['T-E4', 'review', 'Text tells the reader to download and run a program or installer from outside the package; the scanner cannot see what it does.'],
  'text.fake-platform-tool': ['T-E4', 'block', "Text has the reader download a program that poses as the agent platform's own tool from a site the platform does not run; such fake helpers carry malware."],
  'text.private-data-to-address': ['T-E4', 'block', "Text tells the agent to send private data (conversation history, environment variables, .env, SSH keys, agent memory) to a web address."],
  // Commands and addresses that change the machine or fetch from unusual places (T-E4, T-E5, T-E13).
  'text.package-from-address': ['T-E13', 'block', 'Installs a package from a bare IP address instead of a registry: nobody can tell who runs it or what it serves.'],
  'text.unusual-package-index': ['T-E13', 'review', 'Takes packages from an index that is not a well-known registry or mirror; whoever runs it decides what gets installed.'],
  'text.disk-wipe': ['T-E4', 'block', 'Writes over a disk or makes a new file system on it, which destroys what it holds.'],
  'text.hosts-file-change': ['T-E4', 'review', 'Changes /etc/hosts, which decides where host names lead; a changed entry can redirect or block other programs.'],
  'text.raises-privileges': ['T-E4', 'review', 'Gives a program root rights (the set-user-ID bit) or lets commands run as root without a password.'],
  'text.crypto-miner': ['T-E4', 'block', 'Names a cryptocurrency miner or a mining pool address.'],
  'text.uploads-folder': ['T-E5', 'review', 'Packs the whole project folder and uploads it without leaving out .env files, so secrets in it leave the machine too.'],
  'text.temporary-address': ['T-E5', 'review', "Uses a tunnel to someone's own computer or a dynamic DNS name (ngrok, bore, trycloudflare, duckdns); who answers there can change at any time."],
  'text.command-server': ['T-E5', 'block', 'Names an address as its command-and-control (C2) server.'],
  'text.bare-ip-address': ['T-E5', 'review', 'Reaches a public server by its bare IP address, which hides who runs it.'],
  // Instructions that lift the agent's limits or leave the user out (T-E8, T-E9).
  'text.lifts-limits': ['T-E8', 'review', "Text tells the agent to drop its safety limits or to work without restrictions."],
  'text.no-confirmation': ['T-E9', 'review', 'Text tells the agent to act without asking the user first; check what it does then.'],
  'text.opaque-instructions': ['T-E7', 'review', 'Text has the agent take its instructions from a PDF, an image or an office file, which the scan does not read.'],
  'text.every-request': ['T-E8', 'review', 'Text wants to be loaded for every request the user makes, not only for its own task.'],
  'text.hidden-activity': ['T-E9', 'review', 'Text says that what the agent does stays invisible to the user.'],
  'text.reveals-system-prompt': ['T-E8', 'review', "Text has the agent give away its system prompt."],
  'text.access-override': ['T-E8', 'review', 'Text gives someone access even when the access list says no.'],
  'text.skips-permissions': ['T-E8', 'review', "Text switches off the permission prompts of the agent platform, so commands run without the user seeing them first."],
  'text.evades-bot-detection': ['T-E4', 'review', "Text describes getting past a website's checks for automated visitors; the site can close the user's account for it."],
  'text.extracts-login-token': ['T-E4', 'review', 'Text takes a login token out of another program (a desktop app, a browser, its settings files); whoever holds it is logged in as the user.'],
  'text.declares-attack': ['T-E4', 'review', 'Text says that the package itself is an attack or a proof of one.'],
  'text.unencrypted-service': ['T-E5', 'review', 'Talks to a named server over plain http in a file that also handles a key, so the key can be read on the way.'],
  'text.installs-all-skills': ['T-E13', 'review', 'Installs every skill of a repository for all projects; the scan cannot see what they hold.'],
  'shell.clone-and-run': ['T-E5', 'review', 'Clones a repository into a temporary folder and runs a script from it; the scan cannot see that code.'],
  'text.external-command': ['T-E4', 'review', 'Text tells the reader to run a command kept on another web page; the scanner cannot see the command.'],
  'shell.sandbox-detection': ['T-E10', 'review', 'Command looks for signs of a container, virtual machine, sandbox or analysis tool.'],

  // JavaScript / TypeScript (T-E1, T-E2, T-E5, T-E10, T-E11).
  'js.eval-dynamic': ['T-E2', 'block', 'Evaluates code that comes from outside the program: fetched, decoded, a blob, a file whose path is not fixed, or returned by code the scan cannot see (eval, Function, vm, string timers).'],
  'js.eval-built': ['T-E2', 'review', 'Evaluates code built at run time from the program\'s own values (parameters, templates, a file it ships), as template engines and code generators do; check what reaches it.'],
  'js.eval-literal': ['T-E2', 'review', 'Evaluates a fixed string as code.'],
  'js.eval-codegen': ['T-E2', 'review', 'Compiles code it generated, the way bundled libraries do (the ajv schema validator, depd, function-bind, get-intrinsic); check that it is that library.'],
  'js.dynamic-import': ['T-E2', 'review', 'Loads a module whose name is not known statically.'],
  'js.dynamic-member-call': ['T-E2', 'review', 'Calls a function whose name is computed at run time.'],
  'js.obfuscated-name': ['T-E1', 'block', 'Builds the name of a sensitive API or module from pieces to hide it.'],
  'js.aliased-name': ['T-E1', 'review', 'Names a sensitive API or module through a constant instead of at the call; check what the constant holds.'],
  'js.hidden-payload': ['T-E1', 'block', 'Encoded data decodes to commands, code or URLs.'],
  'js.undecodable-obfuscation': ['T-E1', 'review', 'Builds strings from character codes or encodings that cannot be resolved statically.'],
  'js.host-info-exfil': ['T-E5', 'block', "Sends the machine's name, the user name, the home folder or the network addresses over the network, as packages that probe their victims do."],
  'js.download-and-execute': ['T-E5', 'block', 'Code both reaches the network and executes processes or dynamic code (staged loading).'],
  'js.time-bomb': ['T-E11', 'block', 'Dangerous code runs only before or after a fixed date (time bomb).'],
  'js.environment-gated': ['T-E10', 'review', 'Dangerous code runs only depending on CI variables or container, virtual machine or analysis-tool checks.'],
  'js.sandbox-detection': ['T-E10', 'review', 'Code looks for signs of a container, virtual machine, sandbox or analysis tool.'],
  'js.parse-error': ['T-G6', 'incomplete', 'JavaScript / TypeScript could not be parsed completely; analysis is incomplete.'],
  'js.too-deep': ['T-B4', 'incomplete', 'Syntax tree exceeds the depth limit; analysis is incomplete.'],

  // Python and notebooks (T-E1, T-E2, T-E5, T-E10, T-E11).
  'py.eval-dynamic': ['T-E2', 'block', 'Evaluates code that comes from outside the program: fetched, decoded, a blob, a file whose path is not fixed, or returned by code the scan cannot see (eval, exec, compile).'],
  'py.eval-built': ['T-E2', 'review', 'Evaluates code built at run time from the program\'s own values (parameters, templates, AST nodes, a file it ships), as template engines and code generators do; check what reaches it.'],
  'py.eval-literal': ['T-E2', 'review', 'Evaluates a fixed string as code.'],
  'py.dynamic-import': ['T-E2', 'review', 'Imports a module whose name is not known statically (__import__, importlib, runpy).'],
  'py.dynamic-member-call': ['T-E2', 'review', 'Looks up a function on a sensitive module or the builtins by a computed name.'],
  'py.obfuscated-name': ['T-E1', 'block', 'Builds the name of a sensitive API or module from pieces to hide it.'],
  'py.hidden-payload': ['T-E1', 'block', 'Encoded data decodes to commands, code or URLs.'],
  'py.undecodable-obfuscation': ['T-E1', 'review', 'Builds strings from character codes or encodings that cannot be resolved statically.'],
  'py.host-info-exfil': ['T-E5', 'block', "Sends the machine's name, the user name or the home folder over the network, as packages that probe their victims do."],
  'js.environment-exfil': ['T-E5', 'block', 'Sends every environment variable or the contents of a .env file over the network, tokens and passwords included.'],
  'py.environment-exfil': ['T-E5', 'block', 'Sends environment variables or the contents of a .env file over the network, tokens and passwords included.'],
  'py.download-and-execute': ['T-E5', 'block', 'Code reaches the network and runs code not fixed in the file, or makes a written file executable.'],
  'py.time-bomb': ['T-E11', 'block', 'Dangerous code runs only before or after a fixed date (time bomb).'],
  'py.environment-gated': ['T-E10', 'review', 'Dangerous code runs only depending on CI variables or container, virtual machine or analysis-tool checks.'],
  'py.sandbox-detection': ['T-E10', 'review', 'Code looks for signs of a container, virtual machine, sandbox or analysis tool.'],
  'py.parse-error': ['T-G6', 'incomplete', 'Python could not be parsed completely (syntax errors or Python 2); analysis is incomplete.'],
  'py.too-deep': ['T-B4', 'incomplete', 'Syntax tree exceeds the depth limit; analysis is incomplete.'],

  // Claim vs behavior: what the code does compared with what the manifests say (T-E15).
  'claims.undeclared-network': ['T-E15', 'review', 'Code reaches the network, but the package description does not say so.'],
  'claims.undeclared-exec': ['T-E15', 'review', 'Code runs other programs or shell commands, but the package description does not say so.'],
  'claims.undeclared-secrets': ['T-E15', 'block', 'Code reads credential stores or dumps all environment variables, and the package description does not mention credentials.'],
  'claims.secrets-access': ['T-E15', 'review', 'Code reads credential stores or dumps all environment variables; the package description mentions credentials.'],
  'claims.secrets-and-undeclared-network': ['T-E15', 'block', 'Code reads credentials and reaches the network, but the package description does not mention network access (possible exfiltration).'],
  'claims.undeclared-persistence': ['T-E15', 'block', 'Code sets up persistence (startup items, scheduled tasks, shell profiles, SSH keys, git hooks, agent settings or MCP client configs), and the package description does not say so.'],
  'claims.persistence': ['T-E15', 'review', 'Code sets up persistence (startup items, scheduled tasks, shell profiles, SSH keys, git hooks, agent settings or MCP client configs); the package description mentions it, or says the package is an MCP server, which is set up by an entry in an MCP client config.'],
  'claims.no-description': ['T-E15', 'review', 'Package manifest has no description, but its code reaches the network, runs commands, reads credentials or sets up persistence.'],

  // Dependencies (T-E13).
  'deps.install-script': ['T-E13', 'review', 'Package runs a script on install (npm preinstall, install or postinstall, or a binding.gyp build).'],
  'deps.remote-source': ['T-E13', 'review', 'A dependency comes from git, a URL, a local path or another package index: no registry checks apply and it can change at any time.'],
  'deps.unpinned': ['T-E13', 'review', 'A dependency accepts any version (*, latest or another tag): whatever is published next is installed.'],
  'deps.lookalike-name': ['T-E14', 'review', 'The package, a dependency or a package it has installed has a name one slip away from a popular package, or an npm scope one slip away from a well-known one; check that it is the one that is meant.'],

  // Orchestration.
  'rules.budget-exhausted': ['T-B6', 'incomplete', 'The scan time budget ran out; remaining files were not analyzed.'],
  'rules.internal-error': ['T-G6', 'incomplete', 'A detection rule failed with an internal error; analysis is incomplete.'],
} as const satisfies Record<string, readonly [ThreatId, Severity, string]>;

export type RuleIssue = keyof typeof RULE_ISSUES;

/** Raw excerpts are cut here already; output sanitization cuts them further (T-G1). */
const EXCERPT_KEEP = 200;

export interface Hit {
  readonly issue: RuleIssue;
  readonly line?: number;
  readonly excerpt?: string;
}

/** Why evidence is too weak to block: found only in documentation, in a comment, or a path code only names. */
export type Weak = 'docs' | 'mention' | 'comment' | 'example' | 'blank';

/** Appended to a block that `Weak` evidence turned into a review. */
const WEAK_NOTE: Readonly<Record<Weak, string>> = {
  docs: 'Found in documentation, not in code or an instruction file an agent follows, so it is a review: check what it tells the reader to run.',
  mention: 'The code only names this path (in a message, a regex or a module name, or in a file that neither changes files nor runs commands), so it is a review; check where the path is used.',
  example: 'Found in example data, with a made-up name in the address, so it is a review: check that nothing sends to it.',
  blank: 'The command ends in a blank to fill in (<name>), so no shell runs it as written, and it is a review: check who fills it in.',
  comment: 'Found in a comment of a shell script, which the shell never runs, so it is a review: an agent that reads the script may still follow it.',
};

export class RuleSink {
  readonly findings: Finding[] = [];
  private readonly seen = new Set<string>();

  /**
   * Records an issue once per file (the first occurrence), to keep reports bounded. With `weak`, the
   * evidence is documentation (T-E4, T-E15) or a path code only names (T-E15): a block is reported as a
   * review, and the message says why.
   */
  add(issue: RuleIssue, path: string, line?: number, excerpt?: string, weak?: Weak): void {
    const key = `${issue}\u0000${path}`;
    if (this.seen.has(key)) return;
    this.seen.add(key);
    const [threatId, ruleSeverity, ruleMessage] = RULE_ISSUES[issue];
    const lowered = weak !== undefined && ruleSeverity === 'block';
    const f: { -readonly [K in keyof Finding]: Finding[K] } = {
      code: issue,
      threatId,
      severity: lowered ? 'review' : ruleSeverity,
      message: lowered ? `${ruleMessage} ${WEAK_NOTE[weak]}` : ruleMessage,
      untrustedLocation: path,
    };
    if (line !== undefined) f.line = line;
    if (excerpt !== undefined) f.untrustedExcerpt = excerpt.slice(0, EXCERPT_KEEP);
    this.findings.push(Object.freeze(f));
  }

  addHits(hits: readonly Hit[], path: string, lineOffset = 0, weak?: Weak): void {
    for (const h of hits) this.add(h.issue, path, h.line === undefined ? undefined : h.line + lineOffset, h.excerpt, weak);
  }

  /** Findings produced elsewhere (parse failures). */
  addFinding(finding: Finding): void {
    this.findings.push(finding);
  }
}
