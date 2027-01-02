#!/usr/bin/env python3
"""Expiry Radar — find repo artefacts that break on a known future date.

Scans git-tracked files (fallback: a plain directory walk) for:
  1. X.509 certificates in PEM form (and whole-file DER) — parses ``notAfter``
     with a minimal stdlib-only ASN.1/DER parser.
  2. Committed JWTs — decodes the payload ``exp`` claim (no signature check).
     Tokens are NEVER printed in full; evidence is redacted to 8 characters,
     and the iss/sub/aud claims are never printed at all.
  3. Hardcoded ISO dates in test / fixture / snapshot / testdata paths, and
     dates sitting as the value of an expiry-like key anywhere — flagging
     dates that are past or within the warning window.
  4. (v0.2) Epoch-seconds values of expiry-semantic keys (`exp`,
     `expires_at`, `*_EXPIRES_AT`, `valid_until`, …) in code / fixtures /
     .env-style files — expiry-key attribution only, exactly like the ISO
     rule: durations (`ttl`, `expires_in`), millisecond epochs and
     unrelated timestamps (`created_at`, …) never flag.
  5. (v0.2) `exp` fields inside JWK / JWKS-shaped JSON (objects carrying
     `kty`, or a `keys` array of them) — classified like JWT `exp`, with
     no key material ever printed.
  6. (v0.2) `notAfter=` / `Not After:` lines in committed openssl text
     output — classified like certificate dates.
  7. PKCS#12 containers (.p12/.pfx, DER or PEM-armored): certificates in
     password-free bags are classified like any other certificate.
     Certificates the container encrypts cannot be read without the
     password (the stdlib cannot decrypt them) — those are reported as
     a warning, never silently passed and never guessed at.
  8. PKCS#7 containers (.p7b/.p7c/.p7m/.p7s, DER or PEM-armored):
     SignedData bundles are plain containers, so every certificate they
     carry is classified.
  9. Certificates embedded as bare base64 (the shape JSON APIs and
     config files use: a long base64 string that decodes to a DER
     certificate), and PEM blocks carried as JSON string literals
     (newlines escaped as \\n).
 10. (v0.4) Live TLS probing, strictly opt-in: `--live HOST …` connects
     to the named endpoints and classifies the certificate each server
     *presents*, with the same parser and the same "dates only" stance
     (the chain is not validated — an expired or self-signed cert is
     exactly what this mode exists to report, so verification must not
     block reading it). This is the ONLY mode that touches the network,
     and only for the hosts named on the command line; the default
     repo scan stays fully offline.

Reports: human text (default), `--json`, and `--sarif` (SARIF 2.1.0 for
GitHub code scanning; mutually exclusive with `--json`).

Static analysis only: scanned files are read as bytes and never executed,
imported, or evaluated. Python standard library only. No account, no
token, and no network except the opt-in `--live` probe above.

Exit codes: 0 = clean, 1 = something expiring within the window,
2 = something already expired, 3 = usage error (bad arguments, bad
--now, non-directory path — EX_USAGE-style, never a finding).
"""

from __future__ import annotations

import argparse
import base64
import bisect
import binascii
import fnmatch
import json
import os
import re
import socket
import ssl
import stat
import subprocess
import sys
import urllib.parse
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone

__version__ = "0.4.0"

MAX_FILE_SIZE = 5 * 1024 * 1024  # 5 MiB — larger files are listed as unscanned
DEFAULT_DAYS = 90
IGNORE_FILENAME = "expiry-radar.ignore"
MAX_JWT_DECODED_SEGMENT = 64 * 1024  # decoded JWT header/payload cap
MAX_JWT_JSON_DEPTH = 100  # deterministic nesting cap for JWT JSON segments:
# json.loads' RecursionError threshold varies by Python version (a depth
# that warns on 3.12 parses fine on newer interpreters), so depth is
# measured explicitly before parsing instead of relying on the parser.

SKIP_DIRS = {
    ".git", ".hg", ".svn", "__pycache__", "node_modules", ".venv", "venv",
    ".tox", ".mypy_cache", ".pytest_cache",
}
DER_EXTENSIONS = {".der", ".crt", ".cer"}
# Document / history files: their dates are historical by nature, not expiry
# fixtures. The exemption applies to certs and JWTs in them too (a cert or
# token quoted in documentation is documentation), but suppressed findings
# are *counted* (suppressed_in_docs in JSON) — never silently dropped.
# A file is a doc file when it has a documentation extension (.md/.rst/
# .adoc), or when it has NO extension (or a .txt extension) and a doc-like
# stem: an extensionless CHANGELOG/LICENSE/README is exempt, but
# src/readme.py is NOT — a code extension defeats the stem.
DOC_FILENAMES = {"changelog", "history", "news", "readme", "license",
                 "licence", "authors", "changes", "releasenotes",
                 "release_notes", "release-notes", "notes"}
DOC_EXTENSIONS_ANY_STEM = {".md", ".rst", ".adoc", ".log"}
# v0.2 (FP hunt): the exemption's stem list missed the containers
# historical expiry data actually lives in. A doc stem with a *data*
# extension (CHANGELOG.json, HISTORY.yaml) is still documentation —
# code extensions still defeat the stem (CHANGELOG.py scans). A file
# under a docs/ path part is documentation whatever its extension
# (docs/token_example.json is a guide sample). Template suffixes
# (.env.example, *.sample, *.template, *.dist) carry fake values by
# convention. All of these remain *counted* suppressions, never silent.
DOC_DATA_EXTENSIONS = {".json", ".yaml", ".yml", ".toml", ".xml"}
DOC_PATH_PARTS = {"docs", "doc", "documentation"}
TEMPLATE_SUFFIXES = (".example", ".sample", ".template", ".dist")

FIXTURE_PATH_PARTS = {
    "test", "tests", "testing", "fixture", "fixtures", "testdata",
    "snapshot", "snapshots", "__fixtures__", "__snapshots__", "sample",
    "samples", "mock", "mocks", "seed", "seeds", "golden", "goldens",
    "expected", "test_data", "test-data",
}
# A file is also fixture-ish if its *name* says so (e.g. tests live next to
# code as foo_test.go / test_foo.py / foo.spec.ts).
FIXTURE_NAME_RE = re.compile(
    r"(^test[_.-]|_test\.|\.test\.|\.spec\.|fixture|snapshot|testdata)",
    re.IGNORECASE,
)
# Expiry-like *keys* only, and only in key syntax — `expires:`,
# `valid_until =`, `"notAfter":` — never as a bare prose word. The key set
# is deliberately expiry-semantic only: generic scheduling keys such as
# `due_date` / `end_date` (invoices, events) were removed after the
# false-positive review — they are not expiry bounds. `ttl` is likewise
# excluded by decision: TTL values are overwhelmingly durations in
# seconds, not ISO dates (see ANALYSIS.md, adversarial review #14).
EXPIRY_KEY_RE = re.compile(
    r"(expir\w*|valid[_-]?(?:until|to|thru)|validuntil|not[_-]?after|"
    r"\bexp\b)"
    r"\s*[\"']?\s*[:=]",
    re.IGNORECASE,
)
# A key *occurrence* whose value position we can locate: after the match,
# the scanner is sitting exactly where the key's value starts, so a date
# is flagged only if it IS that key's value (per-key attribution).
KEY_VALUE_RE = re.compile(
    r"[A-Za-z0-9_\-]*?(?:expir\w+|valid[_-]?(?:until|to|thru)|validuntil|"
    r"not[_-]?after|exp)"
    r"\s*[\"']?\s*[:=]\s*[\"']?",
    re.IGNORECASE,
)
ISO_DATE_RE = re.compile(
    r"\b(\d{4})-(\d{2})-(\d{2})"
    r"(?:(T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-](?:[01]\d|2[0-3]):?[0-5]\d))"
    r"(?![\w:.+\-])|(?![Tt])\b)"
)
PEM_RE = re.compile(
    rb"-----BEGIN CERTIFICATE-----([A-Za-z0-9+/=\s]+?)-----END CERTIFICATE-----"
)
PEM_BEGIN = b"-----BEGIN CERTIFICATE-----"
PEM_END = b"-----END CERTIFICATE-----"
# Legacy constant, kept for API compatibility. The scanner no longer uses
# this regex: its nested quantifiers were super-quadratic on long dotless
# base64 runs (100 KB of 'A' took ~25 s). Scanning is now a linear pass
# over maximal token-character runs, validated in code (scan_jwts).
JWT_RE = re.compile(
    rb"[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{3,}"
)
# Maximal runs of JWT-alphabet characters (including the '.' separator).
# A single character class with one quantifier cannot backtrack
# quadratically; each run is then split and validated in code.
JWT_RUN_RE = re.compile(rb"[A-Za-z0-9_.\-]+")


# --------------------------------------------------------------------------
# Output sanitisation (text report injection defence)
# --------------------------------------------------------------------------

def _sanitize(text) -> str:
    """Replace C0 control characters (incl. \\n, \\r, ESC) and DEL with a
    space. Attacker-controlled strings (cert subjects, paths, evidence,
    warning text) must never inject lines or terminal escapes into the
    text report."""
    if text is None:
        return ""
    return "".join(
        ch if (ord(ch) >= 0x20 and ord(ch) != 0x7F) else " "
        for ch in str(text))


def _cap(text, limit: int = 120) -> str:
    """Sanitise, then cap at `limit` characters (with an ellipsis)."""
    text = _sanitize(text)
    return text if len(text) <= limit else text[:limit - 1] + "…"


# --------------------------------------------------------------------------
# Minimal ASN.1 / DER parsing (stdlib only)
# --------------------------------------------------------------------------

class DerError(ValueError):
    pass


def _read_tlv(data: bytes, offset: int):
    """Return (tag, value_bytes, next_offset) for one DER TLV at offset."""
    if offset + 2 > len(data):
        raise DerError("truncated TLV")
    tag = data[offset]
    offset += 1
    if tag & 0x1F == 0x1F:
        raise DerError("multi-byte tags not supported (not valid in X.509 core)")
    if offset >= len(data):
        raise DerError("missing length")
    first = data[offset]
    offset += 1
    if first & 0x80:
        n = first & 0x7F
        if n == 0 or n > 4 or offset + n > len(data):
            raise DerError("bad long-form length")
        length = int.from_bytes(data[offset:offset + n], "big")
        offset += n
    else:
        length = first
    if offset + length > len(data):
        raise DerError("value overruns buffer")
    return tag, data[offset:offset + length], offset + length


def _tlvs(value: bytes):
    """Split a constructed value into TLV children: [(tag, value, raw)]."""
    out = []
    offset = 0
    while offset < len(value):
        start = offset
        tag, val, offset = _read_tlv(value, offset)
        out.append((tag, val, value[start:offset]))
    return out


def _parse_oid(value: bytes) -> str:
    """Decode an OID. The first sub-identifier is a base-128 arc like any
    other (it packs arcs 0/1 as 40*a+b and may span several bytes —
    2.999.… needs two); decoding it byte-wise rendered 2.999.3 as
    2.56.55.3. Arcs are capped at 16 encoded bytes and the whole OID at
    64 bytes: an unbounded arc builds a quadratic-cost bigint."""
    if not value:
        raise DerError("empty OID")
    if len(value) > 64:
        raise DerError("OID too long (>64 bytes)")
    arcs = []
    i = 0
    while i < len(value):
        acc = 0
        count = 0
        while True:
            if i >= len(value):
                raise DerError("truncated OID arc")
            byte = value[i]
            i += 1
            count += 1
            if count > 16:
                raise DerError("OID arc too long (>16 bytes)")
            acc = (acc << 7) | (byte & 0x7F)
            if not byte & 0x80:
                break
        arcs.append(acc)
    first = arcs[0]
    if first < 40:
        parts = [0, first]
    elif first < 80:
        parts = [1, first - 40]
    else:
        parts = [2, first - 80]
    parts.extend(arcs[1:])
    return ".".join(str(p) for p in parts)


_STRING_TAGS = {
    0x0C: "utf-8",       # UTF8String
    0x13: "ascii",       # PrintableString
    0x16: "ascii",       # IA5String
    0x14: "latin-1",     # TeletexString (approximation; fine for names)
    0x19: "latin-1",     # VisibleString (approx)
    0x1A: "latin-1",
}


def _decode_dir_string(tag: int, value: bytes) -> str:
    if tag == 0x1E:  # BMPString
        try:
            return value.decode("utf-16-be")
        except UnicodeDecodeError:
            return ""
    enc = _STRING_TAGS.get(tag, "utf-8")
    return value.decode(enc, errors="replace")


_SHORT_NAMES = {"2.5.4.3": "CN", "2.5.4.10": "O", "2.5.4.11": "OU",
                "2.5.4.6": "C", "2.5.4.7": "L", "2.5.4.8": "ST"}


def _parse_name(name_value: bytes) -> str:
    """Render an X.501 Name (SEQUENCE OF SET OF SEQUENCE{OID, value})."""
    pieces = []
    for set_tag, set_value, _ in _tlvs(name_value):
        if set_tag != 0x31:
            continue
        for ava_tag, ava_value, _ in _tlvs(set_value):
            if ava_tag != 0x30:
                continue
            parts = _tlvs(ava_value)
            if len(parts) != 2:
                continue
            oid = _parse_oid(parts[0][1])
            text = _decode_dir_string(parts[1][0], parts[1][1])
            label = _SHORT_NAMES.get(oid, oid)
            if text:
                pieces.append(f"{label}={text}")
    return ", ".join(pieces) if pieces else "(no name)"


def _parse_time(tag: int, value: bytes) -> datetime:
    text = value.decode("ascii")
    if not text.endswith("Z"):
        # X.509 times in DER are UTC ('Z') or occasionally +hhmm offsets.
        # Handle a trailing offset crudely; anything else is rejected.
        m = re.match(r"^(.*)([+-]\d{4})$", text)
        if not m:
            raise DerError(f"unsupported time format: {text!r}")
        text, offset = m.group(1), m.group(2)
        base = _parse_time_body(tag, text)
        sign = 1 if offset[0] == "+" else -1
        delta = timedelta(hours=int(offset[1:3]), minutes=int(offset[3:5]))
        return base - sign * delta
    return _parse_time_body(tag, text)


def _parse_time_body(tag: int, text: str) -> datetime:
    text = text.rstrip("Z")
    if "." in text:  # fractional seconds (GeneralizedTime only)
        text = text.split(".", 1)[0]
    if tag == 0x17:  # UTCTime YYMMDDHHMMSS — RFC 5280 pivot: <50 → 20xx
        if len(text) != 12 or not text.isdigit():
            raise DerError(f"bad UTCTime: {text!r}")
        year = int(text[0:2])
        year += 2000 if year < 50 else 1900
        rest = text[2:]
    elif tag == 0x18:  # GeneralizedTime YYYYMMDDHHMMSS
        if len(text) != 14 or not text.isdigit():
            raise DerError(f"bad GeneralizedTime: {text!r}")
        year = int(text[0:4])
        rest = text[4:]
    else:
        raise DerError(f"unexpected time tag {tag:#x}")
    month, day, hour, minute, second = (
        int(rest[0:2]), int(rest[2:4]), int(rest[4:6]),
        int(rest[6:8]), int(rest[8:10]),
    )
    return datetime(year, month, day, hour, minute, second,
                    tzinfo=timezone.utc)


@dataclass
class CertInfo:
    subject: str
    issuer: str
    not_before: datetime
    not_after: datetime


def parse_certificate_der(der: bytes) -> CertInfo:
    """Parse one DER X.509 certificate. Raises DerError on any problem.

    Only the fields Expiry Radar needs are decoded: subject, issuer and the
    validity window. Signature is never checked (irrelevant to expiry and
    checking it would need trust roots we deliberately do not have).
    """
    tag, cert_value, end = _read_tlv(der, 0)
    if tag != 0x30:
        raise DerError("certificate is not a SEQUENCE")
    if end != len(der):
        raise DerError("trailing bytes after certificate")
    top = _tlvs(cert_value)
    if len(top) < 1 or top[0][0] != 0x30:
        raise DerError("missing tbsCertificate")
    tbs = _tlvs(top[0][1])
    idx = 0
    if idx < len(tbs) and tbs[idx][0] == 0xA0:  # [0] EXPLICIT version
        idx += 1
    # serialNumber, signature AlgorithmIdentifier
    idx += 2
    if idx + 2 >= len(tbs):
        raise DerError("tbsCertificate too short")
    issuer = _parse_name(tbs[idx][1]); idx += 1
    validity = _tlvs(tbs[idx][1]); idx += 1
    if len(validity) != 2:
        raise DerError("validity must hold notBefore and notAfter")
    not_before = _parse_time(validity[0][0], validity[0][1])
    not_after = _parse_time(validity[1][0], validity[1][1])
    subject = _parse_name(tbs[idx][1]); idx += 1
    return CertInfo(subject=subject, issuer=issuer,
                    not_before=not_before, not_after=not_after)


# --------------------------------------------------------------------------
# Findings & classification
# --------------------------------------------------------------------------

@dataclass
class Finding:
    kind: str            # certificate | jwt | fixture-date |
                         # epoch-expiry | jwk-expiry | openssl-expiry |
                         # live-certificate
    status: str          # expired | expiring | safe
    path: str            # repo-relative, forward slashes
    line: int            # 1-based; 1 for whole-file artefacts
    expires: str         # ISO-8601 UTC
    days_left: int
    detail: str          # human summary — never a full token
    evidence: str = ""   # redacted evidence, safe to print

    def to_dict(self):
        return {
            "kind": self.kind, "status": self.status, "path": self.path,
            "line": self.line, "expires": self.expires,
            "days_left": self.days_left, "detail": self.detail,
            "evidence": self.evidence,
        }


def classify(expiry: datetime, now: datetime, days: int):
    """Return (status, days_left)."""
    seconds = (expiry - now).total_seconds()
    days_left = int(seconds // 86400)  # floor: -1s already counts as -1d
    if seconds < 0:
        return "expired", days_left
    if seconds < days * 86400:
        return "expiring", days_left
    return "safe", days_left


def _newline_offsets(data: bytes):
    """Sorted offsets of every b'\\n' in data, computed once per file
    (C-speed finditer) so line lookups are a bisect, not a rescan —
    the old per-finding data.count() was O(file × findings)."""
    return [m.start() for m in re.finditer(b"\n", data)]


def _line_number(newline_offsets, offset: int) -> int:
    return bisect.bisect_left(newline_offsets, offset) + 1


def _line_of(data: bytes, offset: int) -> int:
    """Legacy single-lookup helper (O(n)); scanners use _line_number."""
    return data.count(b"\n", 0, offset) + 1


# --------------------------------------------------------------------------
# Scanners (one per artefact kind). Each returns findings; problems that
# are not findings go to the shared `warnings` list.
# --------------------------------------------------------------------------

def scan_certs_pem(data: bytes, rel: str, now, days, warnings,
                   newline_offsets=None):
    """PEM blocks, found *loosely*: every BEGIN CERTIFICATE marker is
    accounted for. A block with non-base64 body bytes, legacy PEM headers
    (Proc-Type: / DEK-Info: style lines), or no END marker produces a
    warning — never silence (the old strict regex simply did not match
    such blocks, so a broken committed cert looked like no cert)."""
    findings = []
    offsets = (newline_offsets if newline_offsets is not None
               else _newline_offsets(data))
    pos = 0
    while True:
        start = data.find(PEM_BEGIN, pos)
        if start == -1:
            break
        line = _line_number(offsets, start)
        end = data.find(PEM_END, start + len(PEM_BEGIN))
        if end == -1:
            warnings.append(f"{rel}: unterminated PEM certificate block "
                            f"(line {line}): missing END CERTIFICATE")
            break
        body = data[start + len(PEM_BEGIN):end]
        pos = end + len(PEM_END)
        if any(b":" in ln for ln in body.splitlines()):
            # Base64 never contains ':'; a colon means legacy PEM headers
            # (or prose). We do not strip headers and guess — warn.
            warnings.append(f"{rel}: PEM certificate block with legacy "
                            f"headers (line {line}) — not parsed")
            continue
        raw_b64 = re.sub(rb"\s+", b"", body)
        if (not raw_b64 or re.search(rb"[^A-Za-z0-9+/=]", raw_b64)) \
                and b"\\n" in body:
            # A PEM block carried as a JSON string literal keeps its
            # newlines as the two characters "\n" — unescape and retry
            # before calling the block unparseable.
            unescaped = (body.replace(b"\\r\\n", b"\n")
                             .replace(b"\\n", b"\n")
                             .replace(b"\\r", b"\n"))
            raw_b64 = re.sub(rb"\s+", b"", unescaped)
        if not raw_b64 or re.search(rb"[^A-Za-z0-9+/=]", raw_b64):
            warnings.append(f"{rel}: unparseable PEM certificate block "
                            f"(line {line}): non-base64 data in body")
            continue
        try:
            der = base64.b64decode(raw_b64, validate=True)
            info = parse_certificate_der(der)
        except (binascii.Error, DerError, ValueError,
                UnicodeDecodeError) as exc:
            warnings.append(f"{rel}: unparseable PEM certificate block "
                            f"(line {line}): {_cap(exc)}")
            continue
        status, days_left = classify(info.not_after, now, days)
        findings.append(Finding(
            kind="certificate", status=status, path=rel, line=line,
            expires=info.not_after.strftime("%Y-%m-%dT%H:%M:%SZ"),
            days_left=days_left,
            detail=f"subject: {_cap(info.subject)}; "
                   f"issuer: {_cap(info.issuer)}",
            evidence="PEM certificate",
        ))
    return findings


def scan_cert_der(data: bytes, rel: str, now, days, warnings,
                  warn_on_fail: bool = True):
    """Whole-file DER. A file carrying a certificate extension that fails
    to parse is a warning, not a silent pass (warn_on_fail); callers set
    warn_on_fail=False when the bytes are explained another way (e.g.
    the file is a PEM text file, already handled by scan_certs_pem)."""
    try:
        info = parse_certificate_der(data)
    except (DerError, ValueError, UnicodeDecodeError) as exc:
        if warn_on_fail and warnings is not None:
            warnings.append(f"{rel}: file with certificate extension "
                            f"failed DER parse: {_cap(exc)}")
        return []
    status, days_left = classify(info.not_after, now, days)
    return [Finding(
        kind="certificate", status=status, path=rel, line=1,
        expires=info.not_after.strftime("%Y-%m-%dT%H:%M:%SZ"),
        days_left=days_left,
        detail=f"subject: {_cap(info.subject)}; issuer: {_cap(info.issuer)}",
        evidence="DER certificate",
    )]


# --------------------------------------------------------------------------
# Containers & embedded certificates: PKCS#12, PKCS#7, bare base64.
# All three reuse parse_certificate_der; containers are walked with the
# same minimal DER reader. Password-encrypted content is never guessed
# at — it is counted and reported as not read.
# --------------------------------------------------------------------------

OID_DATA = "1.2.840.113549.1.7.1"
OID_SIGNED_DATA = "1.2.840.113549.1.7.2"
OID_ENCRYPTED_DATA = "1.2.840.113549.1.7.6"
OID_CERT_BAG = "1.2.840.113549.1.12.10.1.3"

PKCS12_EXTENSIONS = {".p12", ".pfx"}
PKCS7_EXTENSIONS = {".p7b", ".p7c", ".p7m", ".p7s"}
PKCS7_BEGIN = b"-----BEGIN PKCS7-----"
PKCS7_END = b"-----END PKCS7-----"
PKCS12_BEGIN = b"-----BEGIN PKCS12-----"
PKCS12_END = b"-----END PKCS12-----"


def _cert_finding(info, rel, line, now, days, evidence):
    status, days_left = classify(info.not_after, now, days)
    return Finding(
        kind="certificate", status=status, path=rel, line=line,
        expires=info.not_after.strftime("%Y-%m-%dT%H:%M:%SZ"),
        days_left=days_left,
        detail=f"subject: {_cap(info.subject)}; "
               f"issuer: {_cap(info.issuer)}",
        evidence=evidence)


def _content_info_parts(tlv):
    """(oid, content_tlv_or_None) for a ContentInfo (tag, value, raw)."""
    children = _tlvs(tlv[1])
    if not children or children[0][0] != 0x06:
        raise DerError("ContentInfo without a content-type OID")
    oid = _parse_oid(children[0][1])
    content = None
    if len(children) > 1 and children[1][0] == 0xA0:
        inner = _tlvs(children[1][1])
        if inner:
            content = inner[0]
    return oid, content


def _pkcs7_certs(data: bytes):
    """Certificates carried by a DER PKCS#7 SignedData. A PKCS#7 bundle
    is a plain container (no password), so its certificates are fully
    readable. Raises DerError when the bytes are not SignedData."""
    tag, value, end = _read_tlv(data, 0)
    if tag != 0x30 or end != len(data):
        raise DerError("not a PKCS#7 ContentInfo SEQUENCE")
    oid, content = _content_info_parts((tag, value, data))
    if oid != OID_SIGNED_DATA:
        raise DerError(f"PKCS#7 content type is {oid}, not signedData")
    if content is None or content[0] != 0x30:
        raise DerError("SignedData missing")
    certs = []
    for child in _tlvs(content[1]):
        if child[0] != 0xA0:
            continue
        for sub in _tlvs(child[1]):
            if sub[0] != 0x30:
                continue
            try:
                certs.append(parse_certificate_der(sub[2]))
            except (DerError, ValueError, UnicodeDecodeError):
                continue
    return certs


def _safe_bag_certs(bag):
    """Certificates in one SafeBag TLV; [] for non-certificate bags."""
    if bag[0] != 0x30:
        return []
    try:
        parts = _tlvs(bag[1])
        if len(parts) < 2 or parts[0][0] != 0x06:
            return []
        if _parse_oid(parts[0][1]) != OID_CERT_BAG or parts[1][0] != 0xA0:
            return []
        inner = _tlvs(parts[1][1])
        if not inner or inner[0][0] != 0x30:
            return []
        cert_bag = _tlvs(inner[0][1])
        if len(cert_bag) < 2 or cert_bag[1][0] != 0xA0:
            return []
        octets = _tlvs(cert_bag[1][1])
        if not octets or octets[0][0] != 0x04:
            return []
        return [parse_certificate_der(octets[0][1])]
    except (DerError, ValueError, UnicodeDecodeError):
        return []


def _pkcs12_certs(data: bytes):
    """(certs, encrypted_parts) for a DER PKCS#12 (PFX). Only
    certificates in password-free bags can be read — the stdlib cannot
    decrypt, and this tool never guesses: encrypted content infos are
    counted so the caller can report them as not read. Raises DerError
    when the bytes are not a PFX at all."""
    tag, value, end = _read_tlv(data, 0)
    if tag != 0x30 or end != len(data):
        raise DerError("not a PKCS#12 PFX SEQUENCE")
    top = _tlvs(value)
    if len(top) < 2 or top[0][0] != 0x02 or not top[0][1]:
        raise DerError("PFX without a version INTEGER")
    version = int.from_bytes(top[0][1], "big")
    if version != 3:
        raise DerError(f"PFX version is {version}, not 3")
    oid, content = _content_info_parts(top[1])
    if oid != OID_DATA or content is None or content[0] != 0x04:
        raise DerError("PFX authSafe is not a data ContentInfo")
    auth_tag, auth_value, auth_end = _read_tlv(content[1], 0)
    if auth_tag != 0x30 or auth_end != len(content[1]):
        raise DerError("AuthenticatedSafe is not a SEQUENCE")
    certs = []
    encrypted = 0
    for ci in _tlvs(auth_value):
        if ci[0] != 0x30:
            continue
        try:
            c_oid, c_content = _content_info_parts(ci)
        except DerError:
            continue
        if c_oid == OID_ENCRYPTED_DATA:
            encrypted += 1
            continue
        if c_oid != OID_DATA or c_content is None or c_content[0] != 0x04:
            continue
        try:
            sc_tag, sc_value, sc_end = _read_tlv(c_content[1], 0)
            if sc_tag != 0x30 or sc_end != len(c_content[1]):
                continue
            for bag in _tlvs(sc_value):
                certs.extend(_safe_bag_certs(bag))
        except DerError:
            continue
    return certs, encrypted


def scan_pkcs12(data, rel, now, days, warnings):
    """A .p12/.pfx container. Certificates in password-free bags are
    classified like any other certificate; a container whose
    certificates cannot be read without a password produces a warning —
    never silence, never a guess."""
    try:
        certs, encrypted = _pkcs12_certs(data)
    except (DerError, ValueError, UnicodeDecodeError) as exc:
        warnings.append(f"{rel}: file with PKCS#12 extension is not a "
                        f"readable PKCS#12 container: {_cap(exc)}")
        return []
    findings = [_cert_finding(info, rel, 1, now, days,
                              "PKCS#12 certificate") for info in certs]
    if not certs:
        warnings.append(f"{rel}: PKCS#12 container — no certificate "
                        "could be read without a password (contents "
                        "encrypted or not certificates); expiry not "
                        "checked")
    elif encrypted:
        warnings.append(f"{rel}: PKCS#12 container — {encrypted} "
                        "encrypted part(s) not read; only the "
                        "unencrypted certificates were checked")
    return findings


def scan_pkcs7_der(data, rel, now, days, warnings, warn_on_fail=True):
    """A whole-file DER PKCS#7 container (.p7b/.p7c/.p7m/.p7s)."""
    try:
        certs = _pkcs7_certs(data)
    except (DerError, ValueError, UnicodeDecodeError) as exc:
        if warn_on_fail:
            warnings.append(f"{rel}: file with PKCS#7 extension is not "
                            f"a readable PKCS#7 SignedData container: "
                            f"{_cap(exc)}")
        return []
    if not certs:
        warnings.append(f"{rel}: PKCS#7 SignedData container carries "
                        "no certificates; nothing to check")
        return []
    return [_cert_finding(info, rel, 1, now, days, "PKCS#7 certificate")
            for info in certs]


def _scan_armored_containers(data, rel, now, days, warnings, offsets,
                             begin, end_marker, label, extract, evidence):
    """PEM-armored containers (-----BEGIN PKCS7----- / PKCS12-----):
    same loose accounting as scan_certs_pem — every block is parsed or
    produces a warning."""
    findings = []
    pos = 0
    while True:
        start = data.find(begin, pos)
        if start == -1:
            break
        line = _line_number(offsets, start)
        end = data.find(end_marker, start + len(begin))
        if end == -1:
            warnings.append(f"{rel}: unterminated {label} block "
                            f"(line {line}): missing END marker")
            break
        body = data[start + len(begin):end]
        pos = end + len(end_marker)
        raw_b64 = re.sub(rb"\s+", b"", body)
        try:
            der = base64.b64decode(raw_b64, validate=True)
            certs = extract(der)
        except (binascii.Error, DerError, ValueError,
                UnicodeDecodeError) as exc:
            warnings.append(f"{rel}: unparseable {label} block "
                            f"(line {line}): {_cap(exc)}")
            continue
        if not certs:
            warnings.append(f"{rel}: {label} block (line {line}) "
                            "carries no readable certificates")
        for info in certs:
            findings.append(_cert_finding(info, rel, line, now, days,
                                          evidence))
    return findings


B64_RUN_RE = re.compile(rb"[A-Za-z0-9+/]{256,}={0,2}")
MAX_EMBEDDED_CERT = 64 * 1024


def _armored_spans(data):
    spans = []
    for begin, end_marker in ((PEM_BEGIN, PEM_END),
                              (PKCS7_BEGIN, PKCS7_END),
                              (PKCS12_BEGIN, PKCS12_END)):
        pos = 0
        while True:
            start = data.find(begin, pos)
            if start == -1:
                break
            end = data.find(end_marker, start + len(begin))
            if end == -1:
                spans.append((start, len(data)))
                break
            spans.append((start, end + len(end_marker)))
            pos = end + len(end_marker)
    return spans


def scan_embedded_certs(data, rel, now, days, warnings,
                        newline_offsets=None):
    """Certificates carried as bare base64 — the shape JSON APIs and
    config files use (a long base64 string value that decodes to a DER
    certificate). A run becomes a finding only when the decoded bytes
    parse as one complete X.509 certificate: random base64 (keys,
    tokens, hashes, JWT segments) never parses, so it never flags.
    Runs inside PEM / PKCS#7 / PKCS#12 armor belong to those scanners
    and are skipped here."""
    findings = []
    offsets = (newline_offsets if newline_offsets is not None
               else _newline_offsets(data))
    spans = _armored_spans(data)
    for m in B64_RUN_RE.finditer(data):
        if any(s <= m.start() < e for s, e in spans):
            continue
        raw = m.group(0)
        if len(raw) % 4:
            raw = raw[:len(raw) - (len(raw) % 4)]
        try:
            der = base64.b64decode(raw, validate=True)
        except (binascii.Error, ValueError):
            continue
        if len(der) > MAX_EMBEDDED_CERT or not der.startswith(b"\x30"):
            continue
        try:
            info = parse_certificate_der(der)
        except (DerError, ValueError, UnicodeDecodeError):
            continue
        findings.append(_cert_finding(
            info, rel, _line_number(offsets, m.start()), now, days,
            "embedded base64 certificate"))
    return findings


def _b64url_decode(segment: bytes) -> bytes:
    pad = b"=" * (-len(segment) % 4)
    return base64.urlsafe_b64decode(segment + pad)


_MISS = object()


def scan_jwts(data: bytes, rel: str, now, days, warnings,
              newline_offsets=None):
    """Committed JWTs, found linearly: iterate maximal runs of the JWT
    alphabet, split each run on '.', and validate the first three
    segments in code (length caps here, not in regex quantifiers, so
    there is nothing to backtrack). Decoded segments are capped at
    64 KB; a deeply nested payload raises RecursionError in json.loads,
    which is caught and turned into a warning — the scan continues.
    The empty-signature form `header.payload.` (alg=none) is accepted.
    Identical tokens are decoded once per file (cache), so a file with
    20k copies of one token costs one decode plus 20k bisects."""
    findings = []
    offsets = (newline_offsets if newline_offsets is not None
               else _newline_offsets(data))
    cache = {}
    for match in JWT_RUN_RE.finditer(data):
        run = match.group(0)
        if b"." not in run:
            continue
        start = match.start()
        stripped = run.lstrip(b".")
        start += len(run) - len(stripped)
        run = stripped
        if len(run) > 262144:
            continue  # implausible token blob; not worth splitting
        parts = run.split(b".")
        if len(parts) < 3:
            continue
        header_b, payload_b, sig_b = parts[0], parts[1], parts[2]
        if len(header_b) < 8 or len(payload_b) < 8:
            continue
        if 0 < len(sig_b) < 3:
            continue  # signature segment present but implausibly short
        # No silent length pre-filter: oversized segments go through
        # _decode_jwt_expiry, whose decoded-size cap produces a warning.
        # (The 256 KB run cap above bounds the decode cost, and the
        # per-file token cache bounds how often it is paid.)
        token = b".".join((header_b, payload_b, sig_b))
        expiry = cache.get(token, _MISS)
        if expiry is _MISS:
            expiry, warn = _decode_jwt_expiry(header_b, payload_b)
            cache[token] = expiry
            if warn:
                warnings.append(
                    f"{rel}: {warn} "
                    f"(line {_line_number(offsets, start)})")
        if expiry is None:
            continue
        status, days_left = classify(expiry, now, days)
        findings.append(Finding(
            kind="jwt", status=status, path=rel,
            line=_line_number(offsets, start),
            expires=expiry.strftime("%Y-%m-%dT%H:%M:%SZ"),
            days_left=days_left,
            # iss/sub/aud are deliberately NOT printed: they are claims
            # about a (possibly real) identity/audience and leaked in
            # full before the fix pass. The exp date is the finding.
            detail="JWT exp claim",
            evidence=token[:8].decode("ascii", errors="replace") + "…",
        ))
    return findings


def _json_exceeds_depth(raw: bytes, limit: int) -> bool:
    """True if JSON in `raw` nests [ ] / { } deeper than `limit`.

    Single pass, string- and escape-aware, early-exits past the limit —
    so the check itself is O(limit) on hostile input, not O(len(raw))."""
    depth = 0
    in_string = False
    escaped = False
    for byte in raw:
        if in_string:
            if escaped:
                escaped = False
            elif byte == 0x5C:  # backslash
                escaped = True
            elif byte == 0x22:  # double quote
                in_string = False
            continue
        if byte == 0x22:
            in_string = True
        elif byte in (0x5B, 0x7B):  # [ {
            depth += 1
            if depth > limit:
                return True
        elif byte in (0x5D, 0x7D):  # ] }
            depth -= 1
    return False


def _decode_jwt_expiry(header_b: bytes, payload_b: bytes):
    """Return (expiry_datetime_or_None, warning_or_None) for one token.
    (None, None) means 'not a JWT / no usable exp — stay silent';
    (None, msg) means 'looked like a JWT but is broken — warn once'."""
    try:
        header_raw = _b64url_decode(header_b)
        if len(header_raw) > MAX_JWT_DECODED_SEGMENT:
            return None, "JWT with oversized header segment — skipped"
        if _json_exceeds_depth(header_raw, MAX_JWT_JSON_DEPTH):
            return None, "JWT with deeply nested header JSON — skipped"
        header = json.loads(header_raw)
    except RecursionError:
        return None, "JWT with deeply nested header JSON — skipped"
    except (ValueError, binascii.Error, UnicodeDecodeError):
        return None, None  # JWT-shaped random string — not a token
    if not isinstance(header, dict) or "alg" not in header:
        return None, None
    try:
        payload_raw = _b64url_decode(payload_b)
        if len(payload_raw) > MAX_JWT_DECODED_SEGMENT:
            return None, "JWT with oversized payload segment — skipped"
        if _json_exceeds_depth(payload_raw, MAX_JWT_JSON_DEPTH):
            return None, "JWT with deeply nested payload JSON — skipped"
        payload = json.loads(payload_raw)
    except RecursionError:
        return None, "JWT with deeply nested payload JSON — skipped"
    except (ValueError, binascii.Error, UnicodeDecodeError):
        return None, None
    if not isinstance(payload, dict) or "exp" not in payload:
        return None, None
    exp = payload["exp"]
    if isinstance(exp, bool) or not isinstance(exp, (int, float)):
        return None, "JWT with non-numeric exp"
    try:
        return datetime.fromtimestamp(exp, tz=timezone.utc), None
    except (OverflowError, OSError, ValueError):
        return None, "JWT with out-of-range exp"


def _is_fixture_path(rel: str) -> bool:
    parts = [p.lower() for p in rel.split("/")]
    if any(p in FIXTURE_PATH_PARTS for p in parts[:-1]):
        return True
    return bool(FIXTURE_NAME_RE.search(parts[-1]))


def _is_doc_file(rel: str) -> bool:
    parts = [p.lower() for p in rel.split("/")]
    if any(p in DOC_PATH_PARTS for p in parts[:-1]):
        return True
    name = parts[-1]
    if name.endswith(TEMPLATE_SUFFIXES):
        return True
    stem, dot, ext = name.rpartition(".")
    if not dot:
        return name in DOC_FILENAMES
    if "." + ext in DOC_EXTENSIONS_ANY_STEM:
        return True
    if "." + ext == ".txt":
        return stem in DOC_FILENAMES
    if "." + ext in DOC_DATA_EXTENSIONS:
        return stem in DOC_FILENAMES
    return False


# In a fixture-ish path a bare date is still not enough: KiCad sample boards
# carry a title-block *drawing* date, JSON fixtures carry birthdays and
# snapshot stamps. The line itself must carry expiry context — a cue word
# saying this date bounds validity — before we call it a date-bomb.
# Cues are whole words (\b): "invalid", "validation" and "renewable" must
# NOT trip \bvalid / \brenew. Plain-English "before" is NOT a cue (it
# appears in every "best before / use before / created before" stamp).
# Note what else is NOT a cue: bare "expired" / "notAfter". Their field
# forms are caught by the key rule; as prose they only narrate.
FIXTURE_CUE_RE = re.compile(
    r"(\bvalid\b|\buntil\b|\bdeadline\b|\bcut[_-]?off\b|"
    r"\bregenerat\w*\b|\brenew(?:s|ed|al|ing)?\b|"
    r"\bexpir(?:e|es|ing|y|ation)\b)",
    re.IGNORECASE,
)

_JWT_MASK_RE = re.compile(
    r"[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]*")
_KV_MASK_RE = re.compile(
    r"([A-Za-z0-9_\-.\"']+\s*[=:]\s*[\"']?)([^\s\"',\}\]]{9,})")


_QUOTED_MASK_RE = re.compile(r"([\"'])(?:(?!\1).){13,}?\1")
_LONG_RUN_MASK_RE = re.compile(r"[A-Za-z0-9+/=_~\-]{24,}")


def _mask_evidence(line: str) -> str:
    """Fixture-date evidence is a raw source line and may carry secrets:
    mask JWT-shaped substrings and key=value / key: value values longer
    than 8 chars with ***, then sanitise and cap at 80 chars. Masking
    happens BEFORE truncation so a long secret is never half-printed.
    v0.2 hardening (code auditor): the *contents* of quoted strings
    longer than 12 chars are masked regardless of internal spaces (a
    space-separated secret in a quoted note leaked), and any remaining
    standalone run of 24+ token characters is masked (bare tokens).
    Only the first 2048 chars are masked over: evidence is capped at
    80 chars, and running the mask regexes over an unbounded line for
    every finding was quadratic (red team)."""
    masked = _JWT_MASK_RE.sub("***", line[:2048])
    masked = _QUOTED_MASK_RE.sub(lambda m: m.group(1) + "***" + m.group(1),
                                  masked)
    masked = _KV_MASK_RE.sub(lambda m: m.group(1) + "***", masked)
    masked = _LONG_RUN_MASK_RE.sub("***", masked)
    return _cap(masked, 80)


def scan_dates(text: str, rel: str, now, days, include_doc: bool = False):
    """ISO dates. Conservative by construction — a date is flagged only if

    * it IS the value of an expiry key on its line (per-key attribution:
      ``valid_until = "DATE"``, ``"expires": "DATE"`` — other dates on
      the same line, however many, are not flagged), or
    * its path is fixture-ish *and* its line carries an expiry cue word
      *and* it is the ONLY date on the line.

    Changelog/docs are exempt (unless include_doc, used by scan() to
    count suppressed findings). One finding per (line, date)."""
    findings = []
    if not include_doc and _is_doc_file(rel):
        return findings
    fixture = _is_fixture_path(rel)
    today = now.date()
    for lineno, line in enumerate(text.splitlines(), start=1):
        dates = list(ISO_DATE_RE.finditer(line))
        if not dates:
            continue
        flagged = set()
        for key_match in KEY_VALUE_RE.finditer(line):
            date_match = ISO_DATE_RE.match(line, key_match.end())
            if date_match:
                flagged.add(date_match.start())
        if (fixture and len(dates) == 1
                and FIXTURE_CUE_RE.search(line)):
            flagged.add(dates[0].start())
        if not flagged:
            continue
        evidence = _mask_evidence(line.strip())
        for match in dates:
            if match.start() not in flagged:
                continue
            year, month, day = (int(match.group(i)) for i in (1, 2, 3))
            if not (1900 <= year <= 2200 and 1 <= month <= 12
                    and 1 <= day <= 31):
                continue
            try:
                if match.group(4):
                    when = datetime.fromisoformat(
                        match.group(0).replace("Z", "+00:00")
                    ).astimezone(timezone.utc)
                else:
                    when = datetime(year, month, day, tzinfo=timezone.utc)
            except ValueError:
                continue  # Invalid date, clock time or UTC offset.
            if match.group(4):
                status, days_left = classify(when, now, days)
                expires = when.isoformat()
            else:
                # Bare dates remain valid through the whole calendar day.
                status, _ = classify(
                    when + timedelta(days=1) - timedelta(seconds=1), now, days)
                days_left = (when.date() - today).days
                expires = when.strftime("%Y-%m-%d")
            findings.append(Finding(
                kind="fixture-date", status=status, path=rel, line=lineno,
                expires=expires, days_left=days_left,
                detail=f"hardcoded date {match.group(0)} in fixture-like "
                       f"context",
                evidence=evidence,
            ))
    return findings


# --------------------------------------------------------------------------
# v0.2 scanners: epoch key values, JWK/JWKS exp, openssl text output
# --------------------------------------------------------------------------

# An assignment-shaped fragment: KEY (optionally quoted) : or = VALUE,
# where VALUE is an integer (optionally quoted, optionally a `.0` float
# spelling). The key and the value are validated separately, in code —
# the regex only locates candidates, mirroring the house rule that a
# pattern locates and code decides.
EPOCH_ASSIGN_RE = re.compile(
    r"""(?<![A-Za-z0-9_\-])[\"']?([A-Za-z][A-Za-z0-9_\-]{0,63})[\"']?"""
    r"""\s*[:=]\s*[\"']?(\d{1,19})(?:\.0+)?[\"']?(?![\w.])""")
# The left-boundary lookbehind + 64-char key cap are load-bearing: an
# unbounded greedy key class backtracks from every position inside a
# long unbroken alphanumeric token (hex blobs, data URIs) — quadratic
# (red team: 16 KB token ≈ 8 s). With both bounds the scan is linear.
# The terminator (?![\w.]) rejects trailing junk the first version let
# through: 1577836800abc, 1577836800seconds, 1577836800_000 and the
# exponent form 1577836800.0e3 (a millisecond-scale value misread as
# seconds — code auditor).
# Plausible epoch-seconds window. The lower bound (1973-03-03) rejects
# durations-in-disguise (ttl=3600, expires_in=7200, small counters); the
# upper bound (2100-01-01) rejects millisecond epochs (1.7e12) and
# nanosecond values outright — a 13-digit "epoch" is never seconds.
EPOCH_MIN = 100_000_000
EPOCH_MAX = 4_102_444_800


def _is_epoch_key(key: str) -> bool:
    """True iff `key` is expiry-semantic in the epoch sense: its FINAL
    underscore segments name an expiry bound (`exp`, `expires_at`,
    `*_EXPIRES_AT`, `valid_until`, `not_after`, `token_expiry`).
    Trailing segments disqualify (`expiry_check_interval`, `expires_in`
    — the latter is an OAuth duration), and non-expiry keys
    (`created_at`, `updated_at`, `ttl`, `iat`) never match."""
    segs = key.lower().replace("-", "_").split("_")
    if segs[-1] == "exp":
        return True
    if segs[-2:] in (["expires", "at"], ["expire", "at"],
                     ["valid", "until"], ["valid", "to"],
                     ["not", "after"]):
        return True
    return segs[-1] in ("expires", "expiry")


_CLAIM_CONTEXT_RE = re.compile(
    r"""[\"']?(?:iat|sub|iss|aud)[\"']?\s*[:=]""")


def scan_epochs(text: str, rel: str, now, days, claims=None):
    """Epoch-seconds expiry values, with per-key attribution exactly
    like the ISO-date rule: a number is flagged only if it IS the value
    of an expiry-semantic key on its line, and only inside the plausible
    epoch-seconds window (see EPOCH_MIN/EPOCH_MAX).

    Two precision guards from the v0.2 adversarial review:
    * the bare key `exp` is heavily overloaded in the wild (game
      experience points, "expected" in tests, experiment ids), so a
      bare `exp` flags only with token context — a sibling claim key
      (`iat`/`sub`/`iss`/`aud`) somewhere in the same file. Suffixed
      forms (`session_exp`, `expires_at`, …) are unambiguous and need
      no context.
    * `claims` is a Counter of (line, value) occurrences already
      reported by the JWK scanner; only those exact occurrences are
      skipped, so an unrelated epoch value on the same line (minified
      JSON) is still reported — whole-line exclusion silently dropped
      it (red team / code auditor)."""
    findings = []
    claims = claims if claims is not None else {}
    has_claim_context = bool(_CLAIM_CONTEXT_RE.search(text))
    for lineno, line in enumerate(text.splitlines(), start=1):
        evidence = None
        for match in EPOCH_ASSIGN_RE.finditer(line):
            key = match.group(1)
            if not _is_epoch_key(key):
                continue
            value = int(match.group(2))
            if not (EPOCH_MIN <= value <= EPOCH_MAX):
                continue
            claim_key = (lineno, value)
            if claims.get(claim_key):
                claims[claim_key] -= 1
                continue
            if key.lower() == "exp" and not has_claim_context:
                continue
            if evidence is None:
                evidence = _mask_evidence(line.strip())
            expiry = datetime.fromtimestamp(value, tz=timezone.utc)
            status, days_left = classify(expiry, now, days)
            findings.append(Finding(
                kind="epoch-expiry", status=status, path=rel, line=lineno,
                expires=expiry.strftime("%Y-%m-%dT%H:%M:%SZ"),
                days_left=days_left,
                detail=f"epoch expiry value of key '{_cap(key, 60)}'",
                evidence=evidence,
            ))
    return findings


_JWK_KTY_KNOWN = {"RSA", "EC", "oct", "OKP"}
_EXP_CANDIDATE_RE = re.compile(r'"exp"\s*:\s*"?(\d+)"?')


def scan_jwks(text: str, rel: str, now, days, warnings):
    """`exp` fields inside JWK/JWKS-shaped JSON: a top-level object with
    a `keys` array whose members carry `kty`, or a single object with
    `kty`. The shape must validate before anything is believed (the
    JWT rule's discipline). Key material (n/e/x/y/…) is never read into
    a finding — only `exp` and `kty` are used. Malformed candidates are
    silent unless the filename itself claims to be a JWKS file.

    Returns (findings, claims): claims is a list of (line, value)
    occurrences this scanner has reported, for the epoch scanner's
    occurrence-level dedupe.

    v0.2 fix pass: `exp` must sit in the same plausibility window as
    the epoch rule — a JWK `exp` of 65537 is the RSA public exponent in
    some export formats, and 0 / -1 are "no expiry" sentinels; the
    first version flagged all of them as 1970 expiries (FP hunt).
    Digit-string exps ("1577836800", a sloppy-exporter shape) are
    accepted as values. Unicode-escaped spellings (\\u0065xp) are
    found because the gates below admit any brace-led document that
    mentions the markers *or* contains escapes, and json.loads does
    the decoding (red team)."""
    findings = []
    claims = []
    stripped = text.lstrip("\ufeff \t\r\n")
    if not stripped.startswith("{"):
        return findings, claims
    if not ('"kty"' in text or '"keys"' in text or '"exp"' in text
            or "\\u" in text):
        return findings, claims
    raw = text.encode("utf-8", errors="replace")
    if _json_exceeds_depth(raw, MAX_JWT_JSON_DEPTH):
        warnings.append(f"{rel}: JWKS with deeply nested JSON — skipped")
        return findings, claims
    try:
        doc = json.loads(text)
    except (ValueError, RecursionError):
        name = rel.rsplit("/", 1)[-1].lower()
        if "jwks" in name:
            warnings.append(f"{rel}: file named as JWKS but its JSON "
                            f"does not parse — not scanned as JWKS")
        return findings, claims
    if not isinstance(doc, dict):
        return findings, claims
    keys = []
    if isinstance(doc.get("keys"), list):
        keys = [k for k in doc["keys"]
                if isinstance(k, dict) and "kty" in k]
    elif "kty" in doc:
        keys = [doc]
    if not keys:
        return findings, claims
    # Line attribution (code auditor / red team): one pass collects the
    # (line, value) candidates in document order; each key consumes the
    # first unconsumed candidate with its own value. The first version
    # substring-searched per key — duplicate values, longer values with
    # a shared prefix, and the value appearing in a `kid` all resolved
    # to the wrong line, which then also defeated the epoch dedupe.
    lines = text.splitlines()
    candidates = []
    for lineno, line in enumerate(lines, start=1):
        for cand in _EXP_CANDIDATE_RE.finditer(line):
            candidates.append([lineno, int(cand.group(1)), False])

    def _claim_line(value: int) -> int:
        for cand in candidates:
            if not cand[2] and cand[1] == value:
                cand[2] = True
                return cand[0]
        return 1  # e.g. unicode-escaped key spelling: value is real,
        # its line is not literally findable — finding stands, line is
        # the documented fallback.

    warned = set()
    for key in keys:
        if "exp" not in key:
            continue
        exp = key["exp"]
        if isinstance(exp, str) and exp.strip().lstrip("+").isdigit():
            exp = int(exp.strip())  # sloppy-exporter digit string
        bad = None
        if isinstance(exp, bool) or not isinstance(exp, (int, float)):
            bad = "non-numeric"
        elif isinstance(exp, float) and not exp.is_integer():
            bad = "non-integer"
        if bad:
            if bad not in warned:
                warnings.append(f"{rel}: JWK with {bad} exp — skipped")
                warned.add(bad)
            continue
        if not (EPOCH_MIN <= exp <= EPOCH_MAX):
            continue  # implausible as an expiry: RSA exponent (65537),
            # no-expiry sentinels (0, -1), ms-scale and absurd values
            # are silently not expiries — the epoch rule's discipline.
        line = _claim_line(int(exp))
        claims.append((line, int(exp)))
        expiry = datetime.fromtimestamp(exp, tz=timezone.utc)
        status, days_left = classify(expiry, now, days)
        kty = str(key.get("kty", ""))
        findings.append(Finding(
            kind="jwk-expiry", status=status, path=rel, line=line,
            expires=expiry.strftime("%Y-%m-%dT%H:%M:%SZ"),
            days_left=days_left,
            detail="JWK exp claim",
            evidence=f"JWK (kty={kty if kty in _JWK_KTY_KNOWN else 'unknown'})",
        ))
    return findings, claims


OPENSSL_MONTHS = {
    "jan": 1, "feb": 2, "mar": 3, "apr": 4, "may": 5, "jun": 6,
    "jul": 7, "aug": 8, "sep": 9, "oct": 10, "nov": 11, "dec": 12,
    "january": 1, "february": 2, "march": 3, "april": 4, "may": 5,
    "june": 6, "july": 7, "august": 8, "september": 9, "october": 10,
    "november": 11, "december": 12,
}
# Fixed UTC offsets (minutes) for the zone abbreviations committed
# openssl output carries in the wild, under their conventional
# North-American / European / Asia-Pacific meanings. A zone token that
# is neither in this table nor a numeric +-HHMM offset is not guessed
# at — the line simply does not match.
OPENSSL_ZONE_OFFSETS = {
    "gmt": 0, "utc": 0, "ut": 0,
    "est": -300, "edt": -240, "cst": -360, "cdt": -300,
    "mst": -420, "mdt": -360, "pst": -480, "pdt": -420,
    "akst": -540, "akdt": -480, "hst": -600,
    "cet": 60, "cest": 120, "eet": 120, "eest": 180, "bst": 60,
    "jst": 540, "kst": 540, "aest": 600, "aedt": 660,
    "nzst": 720, "nzdt": 780,
}
_NUMERIC_ZONE_RE = re.compile(r"([+-])(\d{2}):?(\d{2})")


def _openssl_zone_offset(token):
    """Minutes east of UTC for a zone token, or None when unknown."""
    m = _NUMERIC_ZONE_RE.fullmatch(token)
    if m:
        minutes = int(m.group(2)) * 60 + int(m.group(3))
        return minutes if m.group(1) == "+" else -minutes
    return OPENSSL_ZONE_OFFSETS.get(token.lower())


# The two canonical committed-output shapes: `openssl x509 -dates` /
# `-enddate` prints `notAfter=Dec 10 23:59:59 2027 GMT`; `-text` prints
# `Not After : Dec 10 …GMT`. `notBefore` / `Not Before` never match —
# a start date is not an expiry. The full timestamp + a recognised zone
# (GMT/UTC, a common abbreviation, or a numeric offset) is required,
# so prose mentions do not match. Month names may be abbreviated or
# full (`Jan` / `January`); other tools rendering the same openssl
# shapes also spell the month out and print local zone abbreviations.
OPENSSL_NOTAFTER_RE = re.compile(
    r"(?:notAfter\s*=|Not\s+After\s*:)\s*"
    r"([A-Za-z]+)\s+(\d{1,2})\s+(\d{2}):(\d{2}):(\d{2})\s+(\d{4})\s+"
    r"([A-Za-z]+|[+-]\d{2}:?\d{2})",
    re.IGNORECASE)


def scan_openssl_text(text: str, rel: str, now, days):
    """Certificate `notAfter` lines in committed openssl output."""
    findings = []
    for lineno, line in enumerate(text.splitlines(), start=1):
        evidence = None
        for match in OPENSSL_NOTAFTER_RE.finditer(line):
            month = OPENSSL_MONTHS.get(match.group(1).lower())
            if month is None:
                continue
            offset = _openssl_zone_offset(match.group(7))
            if offset is None:
                continue  # unrecognised zone — do not guess
            try:
                expiry = datetime(
                    int(match.group(6)), month, int(match.group(2)),
                    int(match.group(3)), int(match.group(4)),
                    int(match.group(5)), tzinfo=timezone.utc)
            except ValueError:
                continue  # e.g. Feb 30 — not a real date
            expiry -= timedelta(minutes=offset)
            if evidence is None:
                evidence = _mask_evidence(line.strip())
            status, days_left = classify(expiry, now, days)
            findings.append(Finding(
                kind="openssl-expiry", status=status, path=rel,
                line=lineno,
                expires=expiry.strftime("%Y-%m-%dT%H:%M:%SZ"),
                days_left=days_left,
                detail="certificate notAfter in committed openssl output",
                evidence=evidence,
            ))
    return findings


# --------------------------------------------------------------------------
# File collection & scanning
# --------------------------------------------------------------------------

@dataclass
class ScanResult:
    root: str
    now: datetime
    days: int
    findings: list = field(default_factory=list)
    unscanned: list = field(default_factory=list)
    warnings: list = field(default_factory=list)
    files_scanned: int = 0
    source: str = "walk"  # git | walk
    suppressed_in_docs: int = 0

    @property
    def expired(self):
        return [f for f in self.findings if f.status == "expired"]

    @property
    def expiring(self):
        return [f for f in self.findings if f.status == "expiring"]

    @property
    def safe(self):
        return [f for f in self.findings if f.status == "safe"]

    def exit_code(self) -> int:
        if self.expired:
            return 2
        if self.expiring:
            return 1
        return 0


def _git_tracked_files(root: str):
    """(regular_paths, gitlink_paths) via `git ls-files -s`, or None if
    git is unavailable / root is not a repo / the command failed.
    Gitlinks (mode 160000) are submodule entries, not files."""
    try:
        proc = subprocess.run(
            ["git", "-C", root, "ls-files", "-s", "-z"],
            capture_output=True, timeout=30,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if proc.returncode != 0:
        return None
    regular, gitlinks = [], []
    raw = proc.stdout.decode("utf-8", errors="surrogateescape")
    for record in raw.split("\0"):
        if not record:
            continue
        meta, _, path = record.partition("\t")
        if not path:
            continue
        mode = meta.split(" ", 1)[0]
        if mode == "160000":
            gitlinks.append(path)
        else:
            regular.append(path)
    return regular, gitlinks


def _walk_files(root: str):
    """Return (paths, unscanned, gitlinks). Directory read errors are
    reported through os.walk's onerror into `unscanned` instead of being
    swallowed (os.walk's default). Submodule roots (a directory holding
    a `.git` *file*) are not descended into."""
    paths, unscanned, gitlinks = [], [], []

    def _onerror(exc):
        bad = getattr(exc, "filename", None) or root
        rel = os.path.relpath(bad, root).replace(os.sep, "/")
        unscanned.append({"path": rel, "reason": f"unreadable: {exc}"})

    for dirpath, dirnames, filenames in os.walk(
            root, onerror=_onerror, followlinks=False):
        keep = []
        for name in sorted(dirnames):
            full_dir = os.path.join(dirpath, name)
            if name in SKIP_DIRS or os.path.islink(full_dir):
                continue
            if os.path.isfile(os.path.join(full_dir, ".git")):
                gitlinks.append(
                    os.path.relpath(full_dir, root).replace(os.sep, "/"))
                continue
            keep.append(name)
        dirnames[:] = keep
        for name in sorted(filenames):
            paths.append(os.path.relpath(os.path.join(dirpath, name), root))
    return paths, unscanned, gitlinks


def collect_files(root: str):
    """Return (paths, source, extra_unscanned, extra_warnings)."""
    tracked = _git_tracked_files(root)
    if tracked is not None:
        regular, gitlinks = tracked
        extra = [{"path": g.replace(os.sep, "/"),
                  "reason": "submodule (not scanned)"} for g in gitlinks]
        return regular, "git", extra, []
    paths, walk_unscanned, walk_gitlinks = _walk_files(root)
    extra = walk_unscanned + [
        {"path": g, "reason": "submodule (not scanned)"}
        for g in walk_gitlinks]
    warnings = []
    if os.path.exists(os.path.join(root, ".git")):
        # A .git entry exists but ls-files failed: the fallback changes
        # the scan's scope (untracked files are now in), so say so.
        warnings.append(
            "git ls-files failed — fell back to directory walk; "
            "scan scope changed (untracked files are now included)")
    return paths, "walk", extra, warnings


def _load_ignore_patterns(root: str):
    """Patterns from <root>/expiry-radar.ignore: one glob or substring
    per line, '#' comments. This is the supported way to bless
    intentional expired fixtures (auth negative tests, TLS
    expired-cert fixtures, VCR cassettes) — cassettes/ and friends are
    deliberately NOT auto-suppressed; see ANALYSIS.md #17."""
    path = os.path.join(root, IGNORE_FILENAME)
    patterns = []
    try:
        if not os.path.isfile(path):
            return patterns
        with open(path, encoding="utf-8", errors="replace") as fh:
            for line in fh:
                line = line.strip()
                if line and not line.startswith("#"):
                    patterns.append(line)
    except OSError:
        return patterns
    return patterns


def _is_ignored(rel: str, patterns) -> bool:
    for pattern in patterns:
        if pattern in rel or fnmatch.fnmatchcase(rel, pattern):
            return True
    return False


def _is_binary(data: bytes) -> bool:
    return b"\x00" in data[:8192]


def scan(root: str, now: datetime, days: int = DEFAULT_DAYS,
         max_file_size: int = MAX_FILE_SIZE) -> ScanResult:
    if max_file_size < 0:
        raise ValueError("max_file_size must be >= 0")
    root = os.path.abspath(root)
    result = ScanResult(root=root, now=now, days=days)
    rel_paths, source, extra_unscanned, extra_warnings = collect_files(root)
    result.source = source
    result.unscanned.extend(extra_unscanned)
    result.warnings.extend(extra_warnings)
    ignore_patterns = _load_ignore_patterns(root)
    for rel_os in sorted(rel_paths):
        rel = rel_os.replace(os.sep, "/")
        full = os.path.join(root, rel_os)
        if _is_ignored(rel, ignore_patterns):
            result.unscanned.append(
                {"path": rel, "reason": "ignored by expiry-radar.ignore"})
            continue
        if os.path.islink(full):
            result.unscanned.append(
                {"path": rel, "reason": "symlink not followed"})
            continue
        try:
            st = os.lstat(full)
        except OSError as exc:
            result.unscanned.append(
                {"path": rel, "reason": f"unreadable: {exc}"})
            continue
        if not stat.S_ISREG(st.st_mode):
            # FIFOs, devices, sockets, stray directories: never opened
            # (opening a FIFO blocks forever — that was the hang).
            result.unscanned.append(
                {"path": rel, "reason": "not a regular file (not scanned)"})
            continue
        if st.st_size > max_file_size:
            result.unscanned.append({
                "path": rel,
                "reason": f"too large ({st.st_size} bytes > {max_file_size})",
                "size": st.st_size,
            })
            continue
        try:
            with open(full, "rb") as fh:
                # Bounded read: even if the file grows after lstat, we
                # never read more than the cap + 1 byte.
                data = fh.read(max_file_size + 1)
        except OSError as exc:
            result.unscanned.append(
                {"path": rel, "reason": f"unreadable: {exc}"})
            continue
        if len(data) > max_file_size:
            result.unscanned.append({
                "path": rel,
                "reason": f"too large (> {max_file_size} bytes)",
                "size": st.st_size,
            })
            continue
        ext = os.path.splitext(rel)[1].lower()
        if _is_binary(data) and ext in PKCS12_EXTENSIONS:
            result.files_scanned += 1
            result.findings.extend(scan_pkcs12(
                data, rel, now, days, result.warnings))
            continue
        if _is_binary(data) and ext in PKCS7_EXTENSIONS:
            result.files_scanned += 1
            result.findings.extend(scan_pkcs7_der(
                data, rel, now, days, result.warnings))
            continue
        if _is_binary(data):
            # Binary: the only artefact we trust here is a whole-file
            # DER certificate — attempted for cert extensions, and for
            # ANY binary starting with 0x30 (DER SEQUENCE) whatever its
            # extension. Everything else binary is listed as unscanned
            # ("binary — not searched") and does NOT count as scanned:
            # embedded text patterns in binary blobs are too FP-prone.
            if ext in DER_EXTENSIONS or data[:1] == b"\x30":
                der_findings = scan_cert_der(
                    data, rel, now, days, result.warnings,
                    warn_on_fail=(ext in DER_EXTENSIONS))
                if der_findings:
                    result.files_scanned += 1
                    result.findings.extend(der_findings)
                    continue
                if ext in DER_EXTENSIONS:
                    result.files_scanned += 1  # attempted; warning stands
                    continue
            result.unscanned.append(
                {"path": rel, "reason": "binary — not searched"})
            continue
        result.files_scanned += 1
        offsets = _newline_offsets(data)
        file_findings = []
        file_findings.extend(scan_certs_pem(
            data, rel, now, days, result.warnings,
            newline_offsets=offsets))
        file_findings.extend(_scan_armored_containers(
            data, rel, now, days, result.warnings, offsets,
            PKCS7_BEGIN, PKCS7_END, "PKCS#7", _pkcs7_certs,
            "PKCS#7 certificate"))
        file_findings.extend(_scan_armored_containers(
            data, rel, now, days, result.warnings, offsets,
            PKCS12_BEGIN, PKCS12_END, "PKCS#12",
            lambda der: _pkcs12_certs(der)[0], "PKCS#12 certificate"))
        file_findings.extend(scan_embedded_certs(
            data, rel, now, days, result.warnings,
            newline_offsets=offsets))
        if ext in DER_EXTENSIONS and PEM_BEGIN not in data:
            file_findings.extend(scan_cert_der(
                data, rel, now, days, result.warnings, warn_on_fail=True))
        file_findings.extend(scan_jwts(
            data, rel, now, days, result.warnings,
            newline_offsets=offsets))
        text = data.decode("utf-8", errors="replace")
        file_findings.extend(scan_dates(text, rel, now, days,
                                        include_doc=True))
        jwk_findings, jwk_claims = scan_jwks(
            text, rel, now, days, result.warnings)
        file_findings.extend(jwk_findings)
        file_findings.extend(scan_epochs(
            text, rel, now, days,
            claims=Counter(jwk_claims)))
        file_findings.extend(scan_openssl_text(text, rel, now, days))
        if _is_doc_file(rel):
            # Doc exemption applies to certs/JWTs/dates alike — but the
            # suppression is counted, never silent.
            result.suppressed_in_docs += len(file_findings)
        else:
            result.findings.extend(file_findings)
    result.findings.sort(key=lambda f: (f.status != "expired",
                                        f.status != "expiring",
                                        f.days_left, f.path, f.line))
    return result


# --------------------------------------------------------------------------
# Live TLS probing (v0.4, opt-in --live only)
#
# The default scan above never touches the network — that is a stated
# promise of this tool, and it stands. This section is the single,
# explicitly requested exception: the operator names the hosts, and
# only those hosts are contacted. The certificate a server *presents*
# is parsed with the same DER parser and classified with the same
# window as a certificate found in a repo.
#
# The TLS chain is deliberately NOT validated (CERT_NONE): an expired
# or self-signed certificate cannot complete a verified handshake, and
# those are exactly the certificates this mode exists to report. The
# stance is the same one repo mode takes — dates only, no signature or
# chain checks — and the finding's evidence says so out loud. A failed
# probe (DNS, connect, TLS, timeout, no certificate, unparseable
# certificate) is reported as unscanned with the reason, never as a
# silent pass.
# --------------------------------------------------------------------------

LIVE_DEFAULT_PORT = 443
LIVE_TIMEOUT = 10.0  # seconds per host, overridable with --timeout

_HOST_LABEL_RE = re.compile(r"^[A-Za-z0-9_](?:[A-Za-z0-9_-]*[A-Za-z0-9_])?$")
_IPV6_RE = re.compile(r"^[0-9A-Fa-f:.]+$")


def parse_live_target(spec: str):
    """Parse one --live target into (host, port, display).

    Accepted shapes: `host`, `host:port`, `[ipv6]`, `[ipv6]:port`.
    The default port is 443. `display` is the canonical "host:port"
    form used as the finding's path. Raises ValueError on anything
    else — a malformed target is a usage error (exit 3), never a
    probe of a guessed address.
    """
    text = spec.strip()
    if not text:
        raise ValueError("empty --live target")
    port = LIVE_DEFAULT_PORT
    if text.startswith("["):
        end = text.find("]")
        if end < 0:
            raise ValueError(f"unterminated '[' in --live target {spec!r}")
        host, rest = text[1:end], text[end + 1:]
        if rest:
            if not rest.startswith(":"):
                raise ValueError(
                    f"unexpected text after ']' in --live target {spec!r}")
            port = _parse_live_port(rest[1:], spec)
        if not host or not _IPV6_RE.match(host) or ":" not in host:
            raise ValueError(f"invalid IPv6 address in --live target {spec!r}")
        return host, port, f"[{host}]:{port}"
    if text.count(":") > 1:
        raise ValueError(
            f"--live target {spec!r} looks like a bare IPv6 address; "
            f"wrap it in [ ] so the port is unambiguous")
    host = text
    if ":" in text:
        host, _, port_text = text.rpartition(":")
        port = _parse_live_port(port_text, spec)
    if not host:
        raise ValueError(f"missing host in --live target {spec!r}")
    for label in host.split("."):
        if not _HOST_LABEL_RE.match(label):
            raise ValueError(
                f"invalid host name in --live target {spec!r}: "
                f"labels are letters, digits, '-' and '_'")
    return host, port, f"{host}:{port}"


def _parse_live_port(port_text: str, spec: str) -> int:
    try:
        port = int(port_text)
    except ValueError:
        raise ValueError(
            f"invalid port in --live target {spec!r}") from None
    if not 1 <= port <= 65535:
        raise ValueError(
            f"port out of range in --live target {spec!r}")
    return port


def fetch_presented_cert_der(host: str, port: int,
                             timeout: float) -> bytes:
    """Connect to (host, port) over TLS and return the presented
    certificate in DER form. SNI is sent (multi-certificate servers
    present per-name certs); the chain is not validated, by design —
    see the section header. Raises OSError / ssl.SSLError on any
    connection or handshake failure, ValueError if the peer presented
    no certificate."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    with socket.create_connection((host, port), timeout=timeout) as sock:
        with context.wrap_socket(sock, server_hostname=host) as tls:
            der = tls.getpeercert(binary_form=True)
    if not der:
        raise ValueError("server presented no certificate")
    return der


def probe_live(target_specs, now: datetime, days: int = DEFAULT_DAYS,
               timeout: float = LIVE_TIMEOUT) -> ScanResult:
    """Probe each --live target and classify its presented certificate.

    Returns a ScanResult whose `source` is "live" and whose `root` is
    the target list. Successful probes count as files_scanned (the
    live analogue of a scanned file); failed probes land in
    `unscanned` with the failure as the reason.
    """
    targets = [parse_live_target(spec) for spec in target_specs]
    result = ScanResult(
        root="live probe: " + ", ".join(d for _, _, d in targets),
        now=now, days=days, source="live")
    seen = set()
    for host, port, display in targets:
        if display in seen:
            continue
        seen.add(display)
        try:
            der = fetch_presented_cert_der(host, port, timeout)
        except (OSError, ssl.SSLError, ValueError) as exc:
            result.unscanned.append({
                "path": display,
                "reason": f"live probe failed: {_cap(exc)}",
            })
            continue
        try:
            info = parse_certificate_der(der)
        except (DerError, ValueError, UnicodeDecodeError) as exc:
            result.warnings.append(
                f"{display}: presented certificate failed to parse: "
                f"{_cap(exc)}")
            result.unscanned.append({
                "path": display,
                "reason": "presented certificate could not be parsed — "
                          "expiry not checked",
            })
            continue
        result.files_scanned += 1
        status, days_left = classify(info.not_after, now, days)
        result.findings.append(Finding(
            kind="live-certificate",
            status=status,
            path=display, line=1,
            expires=info.not_after.strftime("%Y-%m-%dT%H:%M:%SZ"),
            days_left=days_left,
            detail=f"subject: {_cap(info.subject)}; "
                   f"issuer: {_cap(info.issuer)}",
            evidence="live TLS probe — presented certificate, "
                     "chain not verified"))
    result.findings.sort(key=lambda f: (f.status != "expired",
                                        f.status != "expiring",
                                        f.days_left, f.path, f.line))
    return result


# --------------------------------------------------------------------------
# Reporting
# --------------------------------------------------------------------------

def render_text(result: ScanResult, show_safe: bool = False) -> str:
    lines = []
    lines.append(f"Expiry Radar {__version__} — {_sanitize(result.root)}")
    scanned_noun = "endpoints probed" if result.source == "live" \
        else "files scanned"
    lines.append(f"as of {result.now.strftime('%Y-%m-%d')} UTC, "
                 f"warning window {result.days}d, "
                 f"{scanned_noun}: {result.files_scanned} "
                 f"(source: {result.source})")
    lines.append("")
    shown = result.expired + result.expiring + (result.safe if show_safe else [])
    if not shown:
        lines.append("No expired or expiring artefacts found.")
    for finding in shown:
        lines.append(
            f"[{finding.status.upper():8}] {finding.kind:12} "
            f"{_sanitize(finding.path)}:{finding.line}  "
            f"expires {_sanitize(finding.expires)} "
            f"({finding.days_left:+d}d)  {_cap(finding.detail)}"
            + (f"  [{_sanitize(finding.evidence)}]"
               if finding.evidence else "")
        )
    lines.append("")
    lines.append(
        f"Summary: {len(result.expired)} expired, "
        f"{len(result.expiring)} expiring (<{result.days}d), "
        f"{len(result.safe)} safe (counted, not listed unless --show-safe)"
    )
    if result.suppressed_in_docs:
        lines.append(
            f"Suppressed in documentation files: "
            f"{result.suppressed_in_docs} (counted as suppressed_in_docs "
            f"in JSON, not listed)")
    if result.unscanned:
        unscanned_noun = "Endpoints not probed" if result.source == "live" \
            else "Unscanned files"
        lines.append(f"{unscanned_noun} ({len(result.unscanned)}):")
        for item in result.unscanned:
            lines.append(f"  - {_sanitize(item['path'])}: "
                         f"{_sanitize(item['reason'])}")
    if result.warnings:
        lines.append(f"Warnings ({len(result.warnings)}):")
        for warning in result.warnings:
            lines.append(f"  - {_sanitize(warning)}")
    lines.append(f"Exit code: {result.exit_code()} "
                 f"(0 clean, 1 expiring, 2 expired, 3 usage error)")
    return "\n".join(lines) + "\n"


def to_json_dict(result: ScanResult, show_safe: bool = False) -> dict:
    return {
        "tool": "expiry-radar",
        "version": __version__,
        "root": result.root,
        "now": result.now.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "days": result.days,
        "file_source": result.source,
        "files_scanned": result.files_scanned,
        "suppressed_in_docs": result.suppressed_in_docs,
        "summary": {
            "expired": len(result.expired),
            "expiring": len(result.expiring),
            "safe": len(result.safe),
            "findings": len(result.expired) + len(result.expiring),
            "unscanned": len(result.unscanned),
            "warnings": len(result.warnings),
            "suppressed_in_docs": result.suppressed_in_docs,
        },
        "findings": [f.to_dict() for f in result.expired + result.expiring],
        "safe": [f.to_dict() for f in result.safe] if show_safe else [],
        "unscanned": result.unscanned,
        "warnings": result.warnings,
        "exit_code": result.exit_code(),
    }


SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
_SARIF_KIND_TEXT = {
    "certificate": "X.509 certificate in the repository expires or has "
                   "expired (notAfter)",
    "jwt": "committed JWT whose exp claim is past or within the "
           "warning window",
    "fixture-date": "hardcoded ISO expiry date in a fixture-like "
                    "context, past or within the warning window",
    "epoch-expiry": "epoch-seconds value of an expiry-semantic key, "
                    "past or within the warning window",
    "jwk-expiry": "JWK/JWKS exp field, past or within the warning "
                  "window",
    "openssl-expiry": "certificate notAfter recorded in committed "
                      "openssl output, past or within the warning window",
    "live-certificate": "TLS certificate presented by a live endpoint "
                        "(opt-in --live probe; chain not verified), past "
                        "or within the warning window",
}


def _sarif_uri(rel_path) -> str:
    # quote_from_bytes over the filesystem encoding: a legal but
    # non-UTF-8 filename must percent-encode, never crash the document.
    rel = str(rel_path).replace(os.sep, "/")
    return urllib.parse.quote_from_bytes(os.fsencode(rel), safe="/")


def render_sarif(result: ScanResult, show_safe: bool = False) -> dict:
    """SARIF 2.1.0 rendering of a scan. Results are exactly the findings
    the JSON report lists (plus safe ones with --show-safe), so the two
    machine formats can be cross-checked result-for-result. Unscanned
    files are surfaced as tool-execution notifications and flip the
    invocation's executionSuccessful to false — a partial scan never
    presents as a clean pass."""
    shown = result.expired + result.expiring + \
        (result.safe if show_safe else [])
    kinds = sorted(set(_SARIF_KIND_TEXT) | {f.kind for f in shown})
    rules = [{
        "id": kind,
        "name": kind,
        "shortDescription": {"text": _SARIF_KIND_TEXT.get(
            kind, f"expiry finding of kind {kind}")},
        "fullDescription": {"text": _SARIF_KIND_TEXT.get(
            kind, f"expiry finding of kind {kind}")},
        "properties": {"precision": "high"},
    } for kind in kinds]
    if result.unscanned:
        rules.append({
            "id": "unscanned-file",
            "name": "unscanned-file",
            "shortDescription": {
                "text": "file was not scanned (size, binary, symlink, "
                        "ignore rule, …) — the scan is incomplete"},
            "fullDescription": {
                "text": "file was not scanned (size, binary, symlink, "
                        "ignore rule, …) — the scan is incomplete"},
        })
    if result.warnings:
        rules.append({
            "id": "scan-warning",
            "name": "scan-warning",
            "shortDescription": {
                "text": "scanner warning: an artefact looked broken or "
                        "unparseable and was skipped with a warning"},
            "fullDescription": {
                "text": "scanner warning: an artefact looked broken or "
                        "unparseable and was skipped with a warning"},
        })
    level = {"expired": "error", "expiring": "warning", "safe": "note"}
    results = [{
        "ruleId": f.kind,
        "level": level[f.status],
        "message": {"text": _sanitize(
            f"{f.kind} {f.status}: expires {f.expires} "
            f"({f.days_left:+d}d) — {f.detail}")},
        "locations": [{
            "physicalLocation": {
                "artifactLocation": {"uri": _sarif_uri(f.path)},
                "region": {"startLine": max(1, int(f.line))},
            },
        }],
        "properties": {
            "kind": f.kind, "status": f.status, "expires": f.expires,
            "daysLeft": f.days_left, "evidence": _sanitize(f.evidence),
        },
    } for f in shown]
    notifications = [{
        "level": "error",
        "message": {"text": _sanitize(
            f"unscanned: {u['path']} — {u['reason']}")},
        "associatedRule": {"id": "unscanned-file"},
        "locations": [{
            "physicalLocation": {
                "artifactLocation": {"uri": _sarif_uri(u["path"])},
                "region": {"startLine": 1},
            },
        }],
        "properties": {"path": u["path"], "reason": u["reason"]},
    } for u in result.unscanned]
    notifications += [{
        "level": "warning",
        "message": {"text": _sanitize(w)},
        "associatedRule": {"id": "scan-warning"},
    } for w in result.warnings]
    run = {
        "tool": {"driver": {
            "name": "Expiry Radar",
            "version": __version__,
            "semanticVersion": __version__,
            "informationUri": "https://github.com/RakTikoo/expiry-radar",
            "rules": rules,
        }},
        "invocations": [{
            "executionSuccessful": not result.unscanned,
            "toolExecutionNotifications": notifications,
        }],
        "results": results,
        "properties": {
            "filesScanned": result.files_scanned,
            "fileSource": result.source,
            "suppressedInDocs": result.suppressed_in_docs,
            "unscannedCount": len(result.unscanned),
            "warningsCount": len(result.warnings),
            "warningWindowDays": result.days,
            "exitCode": result.exit_code(),
        },
    }
    return {"$schema": SARIF_SCHEMA, "version": "2.1.0", "runs": [run]}


# --------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------

class _ArgumentParser(argparse.ArgumentParser):
    """Usage errors exit 3, never 2: exit 2 means 'expired finding'
    for this tool, and CI must not confuse the two."""

    def error(self, message):
        self.print_usage(sys.stderr)
        self.exit(3, f"{self.prog}: error: {message}\n")


def _parse_now(value: str) -> datetime:
    try:
        parsed = datetime.strptime(value, "%Y-%m-%d")
    except ValueError:
        raise argparse.ArgumentTypeError(
            f"--now must be YYYY-MM-DD, got {value!r}")
    return parsed.replace(tzinfo=timezone.utc)


def main(argv=None) -> int:
    parser = _ArgumentParser(
        prog="expiry-radar",
        description="Find repo artefacts that break on a known future date: "
                    "expiring X.509 certs, committed JWTs past their exp, and "
                    "hardcoded valid-until dates in fixtures.")
    parser.add_argument("path", nargs="?", default=".",
                        help="repo / directory to scan (default: .)")
    parser.add_argument("--json", action="store_true",
                        help="emit a JSON report instead of text")
    parser.add_argument("--sarif", action="store_true",
                        help="emit a SARIF 2.1.0 report (for GitHub code "
                             "scanning) instead of text; mutually "
                             "exclusive with --json")
    parser.add_argument("--show-safe", action="store_true",
                        help="also list safe (>window) artefacts")
    parser.add_argument("--days", type=int, default=DEFAULT_DAYS,
                        help=f"warning window in days (default: {DEFAULT_DAYS})")
    parser.add_argument("--now", type=_parse_now, default=None,
                        help="override 'today' (YYYY-MM-DD, UTC) — for "
                             "deterministic tests and what-if runs")
    parser.add_argument("--max-file-size", type=int, default=MAX_FILE_SIZE,
                        help="skip files larger than this many bytes "
                             "(they are reported as unscanned)")
    parser.add_argument("--live", nargs="+", metavar="HOST", default=None,
                        help="OPT-IN live mode: probe the named TLS "
                             "endpoints (host or host:port, default port "
                             "443) and report the expiry of the "
                             "certificate each presents, instead of "
                             "scanning a path. This is the only mode "
                             "that uses the network, and only for the "
                             "hosts named here; the chain is not "
                             "verified (dates only, as in repo mode)")
    parser.add_argument("--timeout", type=float, default=None,
                        help="per-host timeout in seconds for --live "
                             f"probes (default: {LIVE_TIMEOUT:g}); "
                             "only applies with --live")
    args = parser.parse_args(argv)
    if args.json and args.sarif:
        parser.error("--json and --sarif are mutually exclusive "
                     "output modes")
    if args.days < 0:
        parser.error("--days must be >= 0")
    if args.max_file_size < 0:
        parser.error("--max-file-size must be >= 0")
    now = args.now or datetime.now(timezone.utc)
    if args.live:
        if args.path != ".":
            parser.error("--live probes hosts instead of scanning a "
                         "path; do not pass a path with --live")
        if args.timeout is not None and args.timeout <= 0:
            parser.error("--timeout must be > 0")
        try:
            for spec in args.live:
                parse_live_target(spec)
        except ValueError as exc:
            parser.error(str(exc))
        result = probe_live(args.live, now=now, days=args.days,
                            timeout=args.timeout or LIVE_TIMEOUT)
    else:
        if args.timeout is not None:
            parser.error("--timeout only applies with --live")
        if not os.path.isdir(args.path):
            print(f"expiry-radar: not a directory: {args.path}",
                  file=sys.stderr)
            return 3
        result = scan(args.path, now=now, days=args.days,
                      max_file_size=args.max_file_size)
    if args.sarif:
        print(json.dumps(render_sarif(result, show_safe=args.show_safe),
                         indent=2, ensure_ascii=False))
    elif args.json:
        print(json.dumps(to_json_dict(result, show_safe=args.show_safe),
                         indent=2, ensure_ascii=False))
    else:
        sys.stdout.write(render_text(result, show_safe=args.show_safe))
    return result.exit_code()


if __name__ == "__main__":
    raise SystemExit(main())
