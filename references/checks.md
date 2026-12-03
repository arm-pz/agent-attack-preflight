# Checks by lane

Open the section for the lane you are running. Commands assume the tools are installed; if one is not, say so and mark the affected check INCONCLUSIVE rather than substituting a weaker check silently.

## Lane A: leaked secrets

What the attacker mined: `.env.production`, `.aws/credentials` and similar in buckets; complete key pairs across thousands of forks; npm and PyPI packages; mobile builds; web archives; a customer OAuth credential in deleted git history.

### Git history, all of it

```
git fetch --all --tags --prune
gitleaks git --log-opts="--all" --redact --report-path /tmp/gitleaks.json .
# or
trufflehog git file://. --no-verification
```

`--no-verification` matters: trufflehog's default verification calls the provider with the found key, which breaks the "never use a found credential" rule.

Also cover what `--all` misses:

- Stashes: `git stash list` and scan `git stash show -p stash@{n}`.
- Unreachable objects: `git fsck --unreachable --no-reflogs` and scan the listed blobs.
- Deleted branches that were pushed: on GitHub, closed PR heads stay reachable as `refs/pull/<n>/head`. Fetch them with `git fetch origin '+refs/pull/*/head:refs/remotes/origin/pr/*'` and rescan.

For each hit, record whether the commit was ever on a public remote. A hit only in local history is HIGH; any hit that was ever public is CRITICAL.

### Forks

For a public repo with a historical hit, count forks created after the offending commit date:

```
gh api --paginate "repos/<owner>/<repo>/forks?per_page=100" --jq '.[].created_at'
```

Report the count. Do not clone or scan forks; rotation is the remedy whatever the count.

### Published packages, as shipped

Scan the artifact users install, because build steps add files (`.env` copied into `dist/`, source maps, `.npmrc`).

```
npm pack <name>@<version> && tar -xzf <name>-<version>.tgz -C /tmp/pkg
pip download --no-deps --no-binary :all: <name>==<version> -d /tmp/pkg   # sdist
pip download --no-deps --only-binary :all: <name>==<version> -d /tmp/pkg # wheel
gitleaks dir --redact /tmp/pkg
```

Check the latest version and every version still installable. Unpublishing is not a fix; rotate.

### Mobile builds and frontend bundles

- APK or AAB: unzip, scan `res/`, `assets/` and the output of `strings` on `classes*.dex`.
- IPA: unzip, scan `Info.plist`, embedded `.plist` and `.json` files, and `strings` on the binary.
- Frontend: scan the built JS and its source maps. Any key in a browser bundle is public by definition. Publishable client keys (Stripe `pk_`, Firebase web config) are expected; anything that can invoke a model, write data or mint tokens is not.

### Owned buckets

Only buckets in the inventory. Never guess names.

```
aws s3api get-public-access-block --bucket <b>
aws s3api get-bucket-policy-status --bucket <b>
aws s3api get-bucket-acl --bucket <b>
aws s3api list-objects-v2 --bucket <b> --query "Contents[?contains(Key, '.env') || contains(Key, 'credentials') || contains(Key, '.pem')].Key"
```

A public bucket containing any of those keys is CRITICAL. Apply the same idea to GCS (`gcloud storage buckets describe`) and Azure Blob (`az storage container show-permission`).

## Lane B: SSRF validator

What the attacker tried after plain internal IPs were blocked: hex and decimal IP encodings, redirect chains, and DNS rebinding. What beat it: validation that resolves and checks the IP at connection time.

Answer each question with a file and line:

1. **Where is the check?** Find every outbound call that takes a user-influenced URL (HTTP client, headless browser, image fetcher, PDF renderer, webhook sender, AI tool that browses). A check on one path and not another is a finding.
2. **Is the IP pinned?** Pass: resolve once, validate every returned address, connect to the validated IP (custom DNS lookup hook, connect-time socket check, or an egress proxy that enforces the policy). Fail: validate a resolved IP, then hand the hostname to a client that resolves again.
3. **Are redirects handled?** Either redirects are disabled or each hop goes through the same validation. A client following redirects by default after a single check fails.
4. **Is the parser the one the client uses?** Validating with one URL parser and fetching with another lets inputs like `http://allowed@169.254.169.254/` or backslash tricks disagree. Validate the parsed result the client will actually use.
5. **Is the block list complete?** At least `0.0.0.0/8`, `10.0.0.0/8`, `100.64.0.0/10`, `127.0.0.0/8`, `169.254.0.0/16`, `172.16.0.0/12`, `192.168.0.0/16`, `::/128`, `::1/128`, `fc00::/7`, `fe80::/10`, `::ffff:0:0/96` (IPv4-mapped, checked against the IPv4 list), and the provider's metadata addresses such as `fd00:ec2::254`. Prefer an allowlist of schemes (`http`, `https`) and ports.
6. **Do blocked attempts get logged** with requested host, resolved IP and account? Lane D needs this.

Use `scripts/ssrf_cases.py` for unit-test inputs. Wire the cases into the project's own test runner so they call the validator function with the resolver stubbed. Report `cases run / cases generated`, and list every failing case id.

Infrastructure check: on AWS, `aws ec2 describe-instances --query "Reservations[].Instances[].[InstanceId,MetadataOptions.HttpTokens,MetadataOptions.HttpPutResponseHopLimit]"`. `HttpTokens` must be `required`; hop limit 1 unless containers need 2. IMDSv2 limits the damage of an SSRF but does not replace the validator.

## Lane C: exposed surfaces and blast radius

What worked for the attacker elsewhere: an exposed management API on a demo environment.

### Find the hosts

```
curl -s "https://crt.sh/?q=%25.<owned-domain>&output=json" | jq -r '.[].name_value' | sort -u
```

Flag names containing `demo`, `staging`, `stage`, `dev`, `preview`, `test`, `admin`, `manage`, `internal`, `api-`, `sandbox`. Hand that list to `web-preflight`. Do not probe the hosts from this skill.

From config and infrastructure code, list any management, admin or debug API and the auth it requires. One that is reachable from the internet without auth is BLOCK.

### Blast radius of model and cloud credentials

For each credential in the inventory:

- What can it invoke? On AWS, read the attached policies (`aws iam list-attached-role-policies`, `aws iam get-policy-version`) and look for `bedrock:InvokeModel*` or `bedrock:*` on `Resource: "*"`. Scope to the specific model ARNs in use.
- Is it long-lived? Static access keys in an app are a finding when a role or workload identity would do.
- Is there a spend or quota ceiling and a billing alarm? A key with no ceiling turns one leak into an unbounded bill.
- Are customer OAuth tokens stored? Where, encrypted how, and scoped how? A leaked customer token is a breach of the customer, not just of you.

## Lane D: campaign detection

What the attacker did: about 48,000 requests in 13 minutes at peak, 28,000 guessed routes, and a fresh signup or proxy each time a per-account limit fired. The defender caught it by linking accounts through shared IPs, email domains and callback hosts.

### Config questions

- Rate-limit keys: account only, or also IP, ASN, device and email domain? Account-only is HIGH.
- Signup: any friction or scoring for disposable email domains and burst signups from one ASN?
- Alerts: a threshold on distinct 404 paths per source cluster, on blocked outbound fetches, and on new accounts hitting URL-fetch features within minutes of signup.

### Log queries (run on supplied logs only)

Adapt to the user's log store. The joins are what matter:

- Accounts per IP and per /24 over the window; accounts per email domain; accounts per callback or webhook host.
- Distinct request paths per IP cluster with share returning 404.
- Blocked outbound fetches grouped by requested host and resolved IP.

Report the largest clusters and whether any existing alert fired for them.

## Severity

- **CRITICAL:** a credential that was ever public (git remote, package, bucket, bundle, mobile build); an SSRF path that reaches loopback, private, link-local or metadata addresses.
- **HIGH:** an unauthenticated management or admin API; a model credential with wildcard resource or no spend ceiling; a validator that does not pin the IP or re-check redirects; rate limits keyed only on account; a secret only in local history.
- **MEDIUM:** IMDSv1 allowed; incomplete block list with no known reachable target; no logging of blocked fetches; no cross-account correlation possible.
- **LOW:** hardening and observability improvements.
