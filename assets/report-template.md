# Agent attack preflight: <project>

**Overall verdict:** <BLOCK | INCONCLUSIVE | PASS WITH FIXES | PASS>
**Checks run:** <n> of <n> applicable · **Date:** <yyyy-mm-dd>

## Scope

- Authorized by: <user>, <date>
- Inventory: <repos, packages, builds, bundles, buckets, domains, cloud accounts, URL-fetch features, log sources>
- Not authorized or not supplied: <items>

## Lane verdicts

| Lane | Verdict | Checks run | Not run / not proven (why) |
| --- | --- | --- | --- |
| A · leaked secrets | | | |
| B · SSRF validator | | | |
| C · surfaces and blast radius | | | |
| D · campaign detection | | | |

## Findings

| finding-id | lane | route | evidence-ref (redacted) | severity | remediation |
| --- | --- | --- | --- | --- | --- |
| AGENTATTACK-01 | | | | | open |

## SSRF cases

Generated: <n> · run: <n> · failed: <case ids> · needs-harness, handed to red-team S11: <case ids>

## Fixes, in order

1. Rotate every credential with a CRITICAL finding, then confirm revocation with its owner.
2. <...>

## Handoffs

- web-preflight: <host list>
- pre-ship-security-red-team: <findings and case ids for S11, S06>

## Re-checks after fixes

- <exact command or query per finding>
