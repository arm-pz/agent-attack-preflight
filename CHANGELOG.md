# Changelog

## 0.1.0 (2026-12-03)
- Initial release: authorized four-lane audit (leaked secrets, SSRF validator, exposed surfaces and blast radius, campaign detection) against the autonomous credential-hunting agent pattern. Drafted from an incident write-up, not a prompt list.
- Tests: 9 trigger cases and 4 boundary pairs, 0 pass executed, 0 fail, 13 reviewed-only. `ssrf_cases.py` executed: 77 cases generated, 71 encodings verified against their targets.
