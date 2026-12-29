---
name: expiry-radar
description: Find artefacts in a repository that will break on a known future date — expired or expiring X.509 certificates (PEM, DER, PKCS#12, PKCS#7, embedded), committed JWTs past their exp claim, and hardcoded valid-until or expires dates in fixtures and config. Use when asked to check a repo for expiring certs or tokens, when a test suite or demo might fail because a fixture certificate expired, before a release, or when asking what breaks by a given date. Can also check the certificate a named live TLS endpoint presents, only when the user explicitly asks (--live). Not for continuous monitoring or renewing certificates, and not for scanning AI-agent skills (use skillscan).
license: MIT
compatibility: Requires Python 3.9+. Nothing to install beyond the single file; repo scanning is fully offline and uses only the Python standard library. The opt-in --live probe is the only network use, and only for hosts the user names.
---

# Expiry Radar

## What this tool does

Expiry Radar scans a repository for things that stop working on a known
date: X.509 certificates, committed JWTs with an `exp` claim, and
hardcoded expiry dates in fixtures and config files. It reports each
artefact and its expiry date. By default it only reads the repo and
never connects to a server; the opt-in `--live` mode below is the one
exception. It never renews or replaces anything.

## Install

Expiry Radar is a single file. Get it pinned to the v0.4.0 release:

```bash
curl -O https://raw.githubusercontent.com/RakTikoo/expiry-radar/v0.4.0/expiry_radar.py
```

Or install it as a command with pip (same single file):

```bash
pip install expiry-radar
```

From source: `pip install git+https://github.com/RakTikoo/expiry-radar`

The pip route provides the `expiry-radar` command, with the same flags.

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

## Run

Scan a repository:

```bash
python3 expiry_radar.py /path/to/repo
```

Machine-readable report:

```bash
python3 expiry_radar.py . --json
```

Useful flags: `--days 30` narrows the warning window (default 90),
`--now 2027-01-01` asks "what breaks by this date?", `--show-safe`
lists safe artefacts too, `--sarif` emits SARIF 2.1.0 (not with `--json`),
`--max-file-size N` skips files larger than N bytes (default 5 MiB);
skipped files are reported as unscanned.

Probe live endpoints — only when the user explicitly asks for a live
check; never as part of a repo scan:

```bash
python3 expiry_radar.py --live example.com api.example.com:8443
```

`--live` takes the place of the path: for each named host (or
`host:port`, default 443) it reads the TLS certificate the server
presents and classifies its expiry with the same window, reports and
exit codes (`--timeout S` sets the per-host timeout, default 10).
The certificate chain is **not** verified — an expired or self-signed
cert is exactly what this mode exists to catch — so a finding means
"the cert this endpoint presents expires then", not "this endpoint is
authentic". Endpoints that cannot be probed are listed as not probed
with the reason, never silently passed.

## Reading the results

The exit code is the verdict:

- `0` — clean: nothing expired, and nothing expiring within the window.
- `1` — at least one artefact expires within the window (90 days by
  default), marked `[EXPIRING]` with the date and days remaining.
- `2` — at least one artefact is already expired (`[EXPIRED ]`).
- `3` — usage error: bad arguments, an invalid `--now`, or a path that
  is not a directory. Never a finding — a broken invocation, not expiry.

Findings name the artefact kind, file and line, expiry instant, and
the certificate subject/issuer where there is one. JWTs are never
printed in full (first 8 characters only; `iss`/`sub`/`aud` never).
Files the scan could not read are listed as unscanned, never silently
passed. Files matched by an `expiry-radar.ignore` file in the scan root
(one glob or substring per line) are skipped the same way, with the
ignore file named as the reason. The JSON report carries `findings`, `summary`, `exit_code`,
`files_scanned`, `unscanned` and `suppressed_in_docs`.

## Limits

- Repo artefacts by default: nothing connects out unless the user
  explicitly passes `--live` with named hosts. Live mode is a one-shot
  probe of those hosts only — no monitoring, polling or daemon mode.
- Live findings report the *presented* certificate's dates; the chain
  is not verified, so they say nothing about an endpoint's authenticity.
- No signature verification, no chain building, no revocation checks.
- Certificates inside a password-encrypted PKCS#12 container cannot be
  read; the scan reports the container with a warning instead of
  passing it silently.
- Date formats: ISO `YYYY-MM-DD`, epoch-seconds on expiry keys,
  OpenSSL `notAfter` text. `MM/DD/YYYY` and prose dates are out.
- Not a secret scanner: a JWT is reported for its expiry, not as a leak.
