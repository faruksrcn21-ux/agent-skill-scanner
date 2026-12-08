## What and why

<!-- Threat IDs this change addresses (e.g. T-C1). -->

## Checklist

- [ ] New or changed rules have at least one positive and one negative test.
- [ ] `npm test`, `npm run lint` and `npm run self-scan` pass.
- [ ] No new dependency, or the reason for it is written here and was agreed first (T-H1).
- [ ] Test data is defanged: `example.invalid` hosts, harmless commands, no real secrets (T-J2).
- [ ] Nothing in `src/` can execute scanned content; no network access was added (T-A3, T-D4).
- [ ] Changes to `self-scan.baseline.json` have a reason for every entry.
