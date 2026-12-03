# Agent Attack Preflight

An agent skill that audits your own code and public footprint for the gaps an autonomous AI attack agent looks for when it hunts cloud and model-API credentials. It is built from a documented two-week campaign in which one operator prompt ("get AWS keys or bearer tokens that can invoke frontier models on Amazon Bedrock") became hundreds of self-queued tasks: route sweeps, bucket hunts for `.env.production` and `.aws/credentials`, mining of git history, forks, npm and PyPI packages and mobile builds, SSRF with encoded IPs, redirects and DNS rebinding, and rotation through 40+ accounts and ~290 proxies. The campaign failed where outbound URLs were validated at connection time, and got footholds where a customer OAuth credential sat in deleted git history and a demo environment exposed a management API.

It is defensive. It reads code, configuration, published artifacts and logs you own. It never attacks anything, never uses a credential it finds, and never sends a request to a real internal address.

## What it checks

| Lane | Question |
| --- | --- |
| A · leaked secrets | Is a key anywhere in full git history (stashes, unreachable objects, PR refs), a published package as shipped, a mobile build, a frontend bundle, or an owned bucket? |
| B · SSRF validator | Does the URL fetcher pin the validated IP at connection time, re-check every redirect, use the same parser as the client, and block the full private and metadata range? |
| C · surfaces and blast radius | Which demo, staging and management hosts exist, and what could a stolen model or cloud key invoke, with what spend ceiling? |
| D · campaign detection | Are rate limits keyed only on the account, and can logs link throwaway accounts by IP, email domain and callback host? |

Each lane gets `PASS`, `PASS WITH FIXES`, `BLOCK` or `INCONCLUSIVE`, with an overall verdict by `BLOCK > INCONCLUSIVE > PASS WITH FIXES > PASS`. Findings use `AGENTATTACK-<nn>` ids with the same record fields as `PREFLIGHT-*` and `REDTEAM-*`. A check that did not run is never a pass.

## Install

```
npx skills add arm-pz/agent-attack-preflight --skill agent-attack-preflight
```

Or copy the folder into your agent's skills directory (`~/.claude/skills/`, `.agents/skills/`, `~/.qoder/skills/`, `.cursor/skills/`), or, for apps that take a zip upload, zip the `agent-attack-preflight/` folder so it is the archive's top-level entry and upload it in your skills settings. Then confirm `agent-attack-preflight` appears in the agent's skill list.

## Try it

- "Could an AI agent steal our AWS or Bedrock keys the way that Perplexity attacker tried?"
- "Check our link-preview fetcher for SSRF bypasses like decimal IPs and DNS rebinding."
- "Did we ever leak a key in git history or in our npm package?"
- "If someone kept making new accounts to dodge our rate limits, would we notice?"

## Boundaries

- Handles: an authorized audit of code, published artifacts, cloud configuration and logs you own.
- Does not handle: probing a live URL (hands the host list to [web-preflight](https://github.com/arm-pz/web-preflight)); executing SSRF or rate-limit attacks against a running app (hands Lane B findings and harness cases to [pre-ship-security-red-team](https://github.com/arm-pz/pre-ship-security-red-team), scenarios S11 and S06); anything you do not own.
- The `launch-safely` release gate ([release-gate-chair](https://github.com/arm-pz/release-gate-chair)) reads three lanes today and does not yet consume `AGENTATTACK-*` findings.

## Layout

- [`SKILL.md`](SKILL.md): procedure, hard rules, verdicts, finding record, handoffs.
- [`references/checks.md`](references/checks.md): commands and questions per lane, and severity definitions.
- [`scripts/ssrf_cases.py`](scripts/ssrf_cases.py): generates SSRF validator unit-test inputs with no network access. Default run: 77 cases, 73 fixed URLs (decimal, hex, octal, short-form, IPv4-mapped, NAT64, userinfo confusion, non-HTTP schemes) and 4 `needs-harness` cases for redirects, DNS rebinding and multi-record answers. `--target` and `--allowed-host` adjust it; `--format tsv` for a table.
- [`assets/report-template.md`](assets/report-template.md): report layout.
- [`tests.md`](tests.md), [`evals/evals.json`](evals/evals.json): trigger cases and boundary pairs.

## Test results

Version 0.1.0: 9 trigger cases and 4 boundary pairs, all reviewed-only (judged against the descriptions, not run in a live agent session); 0 fail. `ssrf_cases.py` was executed, and all 71 address encodings decoded with `socket.inet_aton` or `ipaddress` to their intended targets. `check_skill.py` from tune-skill: 0 fail.

## Version

See [CHANGELOG.md](CHANGELOG.md). MIT licensed.
