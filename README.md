# ⏰ Expiry Radar — find certificates and tokens in your repo that will expire

<p align="center"><img src="docs/icon.png" width="120" alt="Expiry Radar icon"></p>

[![Ask DeepWiki](https://deepwiki.com/badge.svg)](https://deepwiki.com/RakTikoo/expiry-radar)

[![Tests](https://github.com/RakTikoo/expiry-radar/actions/workflows/tests.yml/badge.svg)](https://github.com/RakTikoo/expiry-radar/actions/workflows/tests.yml)

**Expiry Radar finds everything in your repo that will break on a known future date — expiring X.509 certificates, committed JWTs past their `exp`, and hardcoded valid-until dates in test fixtures — before your CI finds out the hard way.**

![Expiry Radar terminal demo](expiry-radar.gif)

One job, done deterministically: walk the git-tracked files, parse the
dates that are already sitting there, and report days-to-expiry per item.
Python standard library only. No account, no token, no LLM, and no
network for the scan itself.
Scanned files are read as bytes and never executed. The single network
exception is the opt-in [`--live`](#live-mode-probe-a-deployed-certificate---live-opt-in)
probe: off by default, it connects only to hosts you name, only when
you ask.

**Install in one step:** `pip install expiry-radar`,
then run `expiry-radar /path/to/repo` — or just download the single
`expiry_radar.py` file and run it with Python 3.9+. Full options are
under [Install & run](#install--run).

**First contribution?** Start with a [good first issue](https://github.com/RakTikoo/expiry-radar/issues?q=is%3Aissue+is%3Aopen+label%3A%22good+first+issue%22).

## See it work

Real output (captured 2026-11-11, path abbreviated) — a scan of the
[expiry-radar-dogfood](https://github.com/RakTikoo/expiry-radar-dogfood)
demo repo, which plants an expired JWT and a certificate expiring
inside the 90-day window:

```console
$ python3 expiry_radar.py expiry-radar-dogfood
Expiry Radar 0.2.0 — expiry-radar-dogfood
as of 2026-11-11 UTC, warning window 90d, files scanned: 4 (source: walk)

[EXPIRED ] jwt          tests/auth_tokens.py:1  expires 2020-01-01T00:00:00Z (-2507d)  JWT exp claim  [eyJhbGci…]
[EXPIRING] certificate  certs/api.pem:1  expires 2026-12-11T03:22:19Z (+29d)  subject: CN=api.consumer-sim.test, O=Consumer Sim; issuer: CN=api.consumer-sim.test, O=Consumer Sim  [PEM certificate]

Summary: 1 expired, 1 expiring (<90d), 1 safe (counted, not listed unless --show-safe)
Exit code: 2 (0 clean, 1 expiring, 2 expired, 3 usage error)
```

With the weekly workflow (below), that same report becomes **one
living issue** in the repo. Watch the full lifecycle for real in
[expiry-radar-dogfood#1](https://github.com/RakTikoo/expiry-radar-dogfood/issues/1):
opened with these two findings, edited in place on the next run, and
closed with "✅ Expiry Radar is clean" once the artefacts were fixed.

## Why

Fixture certs, canned tokens and "valid until" dates are minted once and
never re-read. They fail silently later — a test suite that goes red on a
random Tuesday, a demo that dies mid-presentation. The expiry dates are
knowable *today*, from the repo alone. Expiry Radar is the calendar check
nobody runs.

**Web page:** https://raktikoo.github.io/tools/expiry-radar/

## Install & run

Expiry Radar is a single file, Python 3.9+, nothing to install.
Get the file (pinned to the v0.4.0 release):

```bash
curl -O https://raw.githubusercontent.com/RakTikoo/expiry-radar/v0.4.0/expiry_radar.py
python3 expiry_radar.py /path/to/repo
```

Or install it as a command with pip (still the same single file,
standard library only):

```bash
pip install expiry-radar
expiry-radar /path/to/repo
```

From source: `pip install git+https://github.com/RakTikoo/expiry-radar`

The same command via pipx or uv:

```bash
pipx install git+https://github.com/RakTikoo/expiry-radar
uv tool install git+https://github.com/RakTikoo/expiry-radar
```

Or with Nix (this repo is a flake):

```bash
nix run github:RakTikoo/expiry-radar
nix profile install github:RakTikoo/expiry-radar
```

```bash
python3 expiry_radar.py .                     # text report
python3 expiry_radar.py . --json              # JSON report
python3 expiry_radar.py . --sarif             # SARIF 2.1.0 (code scanning)
python3 expiry_radar.py . --days 30           # warn only within 30 days
python3 expiry_radar.py . --show-safe         # also list safe artefacts
python3 expiry_radar.py . --now 2027-01-01    # "what breaks by New Year?"
python3 expiry_radar.py --live example.com    # opt-in: probe a live endpoint
```

**For agent users:** this repository ships a `SKILL.md` for AI agents. Install it with `npx skills add RakTikoo/expiry-radar`.

### Exit codes

| Code | Meaning |
|------|---------|
| 0 | clean — nothing expired or expiring within the window |
| 1 | something expiring within `--days` (default 90) |
| 2 | something already expired |
| 3 | usage error — bad arguments, invalid `--now`, `--days` / `--max-file-size` < 0, or a non-directory path. Never a finding; CI should treat 3 as a broken invocation, not as expiry. |

### Live mode: probe a deployed certificate (`--live`, opt-in)

The repo scan above is fully offline and stays that way. If the
certificate you care about lives on a server rather than in a repo,
`--live` is the one explicit exception:

```bash
python3 expiry_radar.py --live example.com api.example.com:8443
python3 expiry_radar.py --live example.com --json      # same reports
python3 expiry_radar.py --live example.com --timeout 5 # per-host timeout (s)
```

For each named endpoint it opens a TLS connection (SNI is sent, so
multi-certificate servers present the right cert), reads the
certificate the server *presents*, and classifies its `notAfter` with
the same window, reports and exit codes as a certificate found in a
repo. Targets are `host` or `host:port` (default port 443; IPv6 in
brackets, `[2001:db8::1]:8443`).

Honest limits, stated plainly:

- **The chain is not verified.** An expired or self-signed certificate
  cannot complete a verified handshake — and those are exactly the
  certificates this mode exists to catch — so the probe reads the
  presented certificate without validating it, the same "dates only,
  no signature checks" stance as repo mode. The finding's evidence
  says so. A man-in-the-middle could present a different certificate;
  this answers "when does the cert on this endpoint expire", not "is
  this endpoint authentic".
- **A failed probe is never a silent pass.** DNS failures, refused
  connections, non-TLS endpoints, timeouts and unparseable
  certificates are listed as "Endpoints not probed" with the reason
  (and flip the SARIF invocation to `executionSuccessful: false`).
  They do not change the exit code — the exit code remains the
  findings verdict, exactly as unscanned files behave in repo mode —
  so read the report, not just the code.
- **Only the hosts you name are contacted**, once each, with a 10 s
  default timeout. Nothing is probed in a default scan, ever.

### What it finds

1. **X.509 certificates** — PEM blocks anywhere in a text file (including
   several certs chained in one file) and whole-file DER certs
   (`.der` / `.crt` / `.cer`). `notAfter` is parsed with a small
   stdlib-only ASN.1/DER parser written for this tool — the
   `cryptography` package is *not* required and not used. Subject and
   issuer are reported. Signatures are not checked (irrelevant to expiry).
2. **Committed JWTs** — JWT-shaped strings whose header decodes to JSON
   with an `alg` and whose payload carries an `exp` claim (the unsigned
   `alg=none` form `header.payload.` counts too). The token is
   **never printed in full**: evidence is the first 8 characters + `…`,
   and the `iss` / `sub` / `aud` claims are **never printed at all**.
   Signatures are not verified — this answers "when does it stop
   working", not "is it authentic".
3. **Hardcoded dates** — ISO `YYYY-MM-DD` dates that bound validity:
   a date that *is the value* of an expiry-semantic key anywhere
   (`valid_until = "…"`, `"expires": "…"`, `LICENSE_VALID_UNTIL = "…"`,
   `"exp": "…"` — other dates on the same line are not flagged), and a
   date on a line carrying a whole-word validity cue (valid / until /
   regenerate / renew / deadline / cutoff) that is the *only* date on
   its line, inside fixture-ish paths (`test/`, `fixtures/`, `testdata/`,
   `snapshots/`, `samples/`, test file names…). Generic scheduling keys
   (`due_date`, `end_date`) are **not** expiry keys and never flag.
   Changelog and documentation files are exempt for all three artefact
   kinds — a 2019 date (or an RFC example token) in a changelog is
   history, not a time-bomb — but suppressed findings are counted as
   `suppressed_in_docs` in the JSON report, never silently dropped.
   This conservatism is deliberate and measured in
   [ANALYSIS.md](ANALYSIS.md).
4. **Epoch expiry values** *(v0.2)* — numeric epoch-seconds that *are
   the value* of an expiry-semantic key (`exp`, `expires_at`,
   `*_EXPIRES_AT`, `valid_until`, `not_after`, `token_expiry`, …) in
   code, fixtures and `.env`-style files. Classification is by the
   exact instant (an epoch *is* an instant; the ISO-date rule above
   instead treats a bare date as valid through its day — a pinned,
   deliberate divergence). Attribution is the whole rule: durations
   (`ttl`, `expires_in`), millisecond epochs, and unrelated timestamps
   (`created_at`, `updated_at`, `iat`) never flag, and implausible
   values (before epoch 100 000 000 = 1973-03-03, after 2100) are
   ignored as not-epochs. The bare key `exp` is overloaded in the wild
   (experience points, "expected"), so it flags only with token
   context — a sibling `iat`/`sub`/`iss`/`aud` key in the same file;
   suffixed forms need no context.
5. **JWK / JWKS `exp`** *(v0.2)* — `exp` fields inside JWK/JWKS-shaped
   JSON (an object with `kty`, or a `keys` array of such objects),
   classified like JWT `exp`. The shape must validate first; key
   material (`n`, `e`, `x`, `y`, `kid`, …) is never printed.
6. **OpenSSL text output** *(v0.2)* — `notAfter=Dec 10 23:59:59 2027
   GMT` (`-dates` / `-enddate` form) and `Not After : …` (`-text` form)
   lines in committed text files, classified like certificate dates.
   `notBefore` is a start date and never flags.
7. **Certificate containers** — PKCS#12 files (`.p12` / `.pfx`, DER or
   PEM-armored) and PKCS#7 bundles (`.p7b` / `.p7c` / `.p7m` / `.p7s`,
   DER or PEM-armored). Every certificate a container carries is
   classified like a standalone cert. One honest limit: certificates a
   PKCS#12 container stores **password-encrypted** cannot be read
   without the password (the stdlib cannot decrypt them) — the scan
   reports the container with a warning ("no certificate could be read
   without a password; expiry not checked") instead of passing it
   silently, and says so again when only *some* parts were readable.
8. **Embedded certificates** — a certificate carried as a bare base64
   string (the shape JSON APIs and config files use) is found when the
   decoded bytes parse as one complete X.509 certificate; random
   base64 (keys, tokens, hashes) never parses, so it never flags. A
   PEM block carried as a JSON string literal (newlines escaped as
   `\n`) is read as a PEM block.
9. **Live certificates** *(v0.4, opt-in)* — with `--live HOST …`, the
   certificate a named TLS endpoint presents, classified exactly like
   a certificate found in the repo. Off by default; see
   [Live mode](#live-mode-probe-a-deployed-certificate---live-opt-in).

### SARIF output

`--sarif` emits SARIF 2.1.0 for GitHub code scanning
(`upload-sarif`). Results are exactly the findings the `--json` report
lists (plus safe artefacts with `--show-safe`), so the two machine
formats cross-check result-for-result. Unscanned files are surfaced as
tool-execution notifications and mark the invocation
`executionSuccessful: false` — a partial scan never presents as a
clean pass. Warnings are surfaced as notifications too, but do not
flip `executionSuccessful` (the scan completed; an artefact was
skipped with a warning, and the warning itself is the record).
`--json` and `--sarif` are mutually exclusive (exit 3).
Exit codes are unchanged in SARIF mode.

Safe artefacts (> window) are counted in the summary but not listed
unless `--show-safe` is passed. Files over 5 MiB, symlinks, non-regular
files (FIFOs, devices), submodule entries, and binary files that are
not whole-file DER certificates are listed as **unscanned** — never
silently passed. A binary file starting with the DER SEQUENCE byte
(`0x30`) is tried as a certificate whatever its extension. A file with
a certificate extension (`.der` / `.crt` / `.cer`) that fails to parse,
and any `BEGIN CERTIFICATE` block with a non-base64 body, legacy PEM
headers, or a missing `END` line, produces a **warning**.

### Blessing intentional fixtures: `expiry-radar.ignore`

Some expired artefacts are *supposed* to be expired: auth negative-test
fixtures, TLS expired-cert test data, VCR cassettes. Put an
`expiry-radar.ignore` file in the scan root — one glob or substring
pattern per line, `#` comments — and matching paths are listed as
unscanned instead of flagged:

```
# negative tests rely on an expired token
tests/fixtures/negative/
cassettes/
```

Paths containing `cassettes/` are deliberately **not** auto-suppressed:
a cassette directory can also hold a live token someone committed by
accident. The ignore file is the explicit, reviewable answer. This
repo ships one for its own test corpus.

## GitHub Action

```yaml
- uses: actions/checkout@v6
- uses: RakTikoo/expiry-radar@v0.4.0
```

Or copy [`examples/expiry-radar.yml`](examples/expiry-radar.yml) into
`.github/workflows/`: it runs weekly, and opens/updates **one** tracking
issue titled **⏰ Expiry Radar** with the current report (checking for the
existing issue first with `gh issue list`), closing it when the repo is
clean again.

**Proven live (2026-11-11):** this exact workflow runs in the
[expiry-radar-dogfood](https://github.com/RakTikoo/expiry-radar-dogfood)
repo against two planted artefacts (an expired JWT and a certificate
expiring within the window). Across three real GitHub Actions runs it
opened [one tracking issue](https://github.com/RakTikoo/expiry-radar-dogfood/issues/1),
edited that same issue in place on the second run, and — once the
artefacts were fixed — commented "✅ Expiry Radar is clean" and closed
it on the third. The `consumer-sim/` folder in this repo is the local
rehearsal of the same lifecycle.

## Use as a library

The scanner is one importable module — `import expiry_radar` works
wherever the file (or the pip install) is on your path. The public
surface is the same code the CLI runs: `parse_certificate_der` turns
DER bytes into a `CertInfo` (subject, issuer, validity window), and
`classify` applies the warning window:

```python
from datetime import datetime, timezone
import expiry_radar

der = open("cert.der", "rb").read()
info = expiry_radar.parse_certificate_der(der)
print(info.subject)     # CN=api.example.test
print(info.not_after)   # 2026-12-15 09:29:13+00:00

status, days_left = expiry_radar.classify(
    info.not_after, datetime.now(timezone.utc), 90)
print(status, days_left)  # expiring 29
```

For a whole-repo scan from Python, call
`expiry_radar.scan(root, now, days)` and render the result with
`render_text` / `to_json_dict`. The opt-in live probe is
`expiry_radar.probe_live(targets, now, days)` — it returns the same
`ScanResult` shape; `parse_live_target` validates one target string.

## Use with an AI agent

This repo ships a [SKILL.md](SKILL.md) written to the Agent Skills open
standard. If your coding agent supports skills, point it at this repo
and it can fetch Expiry Radar, scan your repo for expiring certificates
and tokens, and read the verdict for you. The skill works as promised
when the repo is cloned under its real name (`expiry-radar`) — the
standard ties the skill's name to its folder.

## MVP scope — what is NOT in v1

- **No live-endpoint probing by default.** The repo scan never
  connects to anything; only artefacts *in the repo* are read. The
  `--live` mode above is the single opt-in exception, and it contacts
  only the hosts named on the command line. There is no background
  monitoring, polling or daemon mode.
- **No renewal.** It never mints, rotates, or replaces certificates or
  tokens. It tells you the date; fixing it is your job.
- **No SaaS / hosted anything.** No accounts, no dashboards, no telemetry.
- **No general secret scanning.** A JWT is reported for its `exp`, not as
  a leaked secret; API keys, passwords, etc. are other tools' job
  (gitleaks, SkillScan, …).
- **No signature verification** of certs or JWTs, no chain building, no
  revocation checks.
- **Date formats:** ISO `YYYY-MM-DD`, plus (v0.2) epoch-seconds on
  expiry keys and openssl `notAfter` text. `MM/DD/YYYY` and
  natural-language dates remain out of scope.
- **DER** is recognised only as a whole file (any extension, if the
  file starts with the DER SEQUENCE byte `0x30`), not embedded in other
  binary blobs; binary files are otherwise not text-scanned and are
  listed as unscanned (measured reasoning in ANALYSIS.md).

## Tests & fixtures

```bash
python3 make_fixtures.py   # regenerate the fixture corpus (needs openssl CLI)
python3 run_tests.py       # 136 tests, stdlib unittest, zero dependencies
```

The corpus comes first in this project: 33 cases under
[`fixtures/`](fixtures/) — clean cases that must produce zero findings,
one planted fault per case, and edge cases (binary blobs, malformed
PEM/JWT, a 6 MiB file, unicode + spaces in filenames, chained PEMs).
Each case's `case.json` states its expected findings, safe count and exit
code. Measured precision/recall and a hand-labelled real-world run are in
[ANALYSIS.md](ANALYSIS.md).

A note on the expired-cert fixture: `openssl` cannot mint a certificate
with a past `notAfter`, so that case ships a 30-day cert and its
`case.json` sets `--now` 60 days after generation — expired by the
scanner's clock, which is what the test exercises. Genuinely past
artefacts need no simulation and are included for real (a JWT with
`exp` in 2020, literal past fixture dates).

## Security

Static analysis by default (the opt-in `--live` probe is the one
exception); see [SECURITY.md](SECURITY.md).

## License

MIT — see [LICENSE](LICENSE).


---

**More from this workshop:** [SkillScan](https://github.com/RakTikoo/skillscan) · [KiCad Preflight](https://github.com/RakTikoo/kicad-preflight) · [CI Command Truth](https://github.com/RakTikoo/ci-command-truth) · [PhantomDep PR Gate](https://github.com/RakTikoo/phantomdep-pr-gate) · [Stranger Suite](https://github.com/RakTikoo/stranger-suite) · [Living Contract Diff](https://github.com/RakTikoo/living-contract-diff) · [Handoff Reconciler](https://github.com/RakTikoo/handoff-reconciler)
