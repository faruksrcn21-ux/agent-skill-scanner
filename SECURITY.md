# Security policy

agent-skill-scanner checks agent skills and MCP servers before install. A flaw in the scanner itself can put
the people who rely on it at risk, so we treat reports about the scanner with priority (THREAT_MODEL.md, T-H5).

## Supported versions

Only the latest released version receives security fixes while the project is below 1.0.

## Reporting a vulnerability

Please report privately through GitHub:
<https://github.com/faruksrcn21-ux/agent-skill-scanner/security/advisories/new>
(the repository's **Security** tab, **Report a vulnerability**). Do not open a public issue for a vulnerability.

Include:

- the version (`agent-skill-scanner --version`) and your Node.js version and operating system;
- what happens and what you expected;
- a minimal, **defanged** reproduction: use `example.invalid` hosts and harmless commands (`true`, `echo`).
  Please do not send working malware, live payloads or real secrets.

We will acknowledge the report, keep you informed while we work on a fix, and credit you in the release notes
unless you prefer otherwise.

## What counts as a vulnerability

In scope, with examples:

- the scanner runs, imports or installs scanned content in any way (T-A1 to T-A3);
- scanned content crashes, hangs or exhausts memory of the scanner without an `INCOMPLETE` result (T-B);
- archive or directory reading touches files outside the scanned package (T-C);
- the scanner reports `NO FINDINGS` after an error, a timeout or a skipped file (T-G6);
- report output that lets scanned content inject terminal escape sequences, hide findings or leak secrets
  (T-G1, T-G2, T-G5);
- any network request or telemetry by default (T-D4, T-J1);
- tampering with our releases or dependencies (T-H).

Detection gaps, meaning a malicious package that gets `NO FINDINGS` or `REVIEW` instead of `BLOCK`, are welcome
as regular issues with a defanged sample, unless the bypass works against a whole class of rules: then please
report it privately as above. The limits we accept are listed in THREAT_MODEL.md, section 4.

## What the verdicts mean

The best verdict is `NO FINDINGS (at this analysis depth)`. It is not a guarantee: static analysis can miss
behavior. Please do not describe a package as approved by this tool.
