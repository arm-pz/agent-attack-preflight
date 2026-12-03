# agent-attack-preflight

A pre-launch security audit skill for coding agents (Claude Code, Codex, Cursor, or any agent that reads a SKILL.md). Before an autonomous AI attack agent goes looking, it checks code, packages, cloud config and logs you own for leaked AWS or Bedrock keys in git history and npm builds, SSRF validators that encoded IPs or DNS rebinding get past, exposed demo APIs, model keys with no scope or spend limit, and rate limits that rotating accounts defeat. It is audit only: it never attacks anything and never uses a key it finds.

```
npx skills add arm-pz/agent-attack-preflight --skill agent-attack-preflight
```

Ask it things like:

- "Could an AI agent steal our AWS or Bedrock keys the way that Perplexity attacker tried?"
- "Check our link-preview fetcher for SSRF bypasses like decimal IPs and DNS rebinding."
- "Did we ever leak a key in git history or in our npm package?"

Siblings in the [launch-safely workflow](https://skillsmith.tech/workflows): [web-preflight](https://github.com/arm-pz/web-preflight) probes a live URL for exposed files; [pre-ship-security-red-team](https://github.com/arm-pz/pre-ship-security-red-team) runs real attacks against a local copy of your app. This skill reads what you own and hands work to both.

## Where it comes from

In late October 2026 an attacker pointed an autonomous agent (the open-source Cairn harness) at Perplexity for two weeks. Its one operator goal was AWS keys or bearer tokens that could invoke frontier models on Amazon Bedrock. From that one goal the agent queued hundreds of its own tasks. It swept guessed routes, searched buckets for `.env.production` and `.aws/credentials`, and mined git history, forks, npm and PyPI packages and mobile builds. It tried SSRF with encoded IPs, redirects and DNS rebinding, and switched between 40+ accounts and ~290 proxies to get around rate limits. Perplexity validates outbound URLs at connection time, and the attack failed there. It got further at two other companies: one had a customer OAuth credential in deleted git history, and the other had a management API exposed on a demo environment. Each lane of this skill checks for one of those gaps.

Source: [Aravind Srinivas's thread on the attack](https://x.com/AravSrinivas/status/2128185898470908147), 2 December 2026. The numbers above are as reported there.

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
