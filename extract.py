#!/usr/bin/env python3
"""
extract.py - Pulls endpoints, secrets, and interesting parameters out of
downloaded JS files and a list of parameterized URLs.

Called by recon.sh, but works standalone too:
    python3 extract.py --js-manifest js_manifest.txt --param-urls param_urls.txt --outdir out/
"""

import argparse
import base64
import json
import math
import re
import os
import sys
from collections import defaultdict
from urllib.parse import urlparse, parse_qs

# --- Regex patterns ---------------------------------------------------

ENDPOINT_PATTERN = re.compile(r'''["']([/][a-zA-Z0-9_\-./]{2,}?)["']''')

# Every pattern below has exactly ONE capture group: the actual secret value.
# (Earlier version accidentally captured the variable name instead of the value.)
SECRET_PATTERNS = {
    "AWS Access Key": re.compile(r'\b(AKIA[0-9A-Z]{16})\b'),
    "AWS Secret Key (heuristic)": re.compile(
        r'''(?i)aws(?:.{0,20})?secret(?:.{0,20})?['"]?\s*[:=]\s*['"]([A-Za-z0-9/+=]{40})['"]'''),
    "Generic API Key": re.compile(
        r'''(?i)(?:api[_-]?key|apikey)['"]?\s*[:=]\s*['"]([A-Za-z0-9_\-]{16,45})['"]'''),
    "Generic Secret/Token": re.compile(
        r'''(?i)(?:secret|token)['"]?\s*[:=]\s*['"]([A-Za-z0-9_\-]{16,45})['"]'''),
    "Bearer Token": re.compile(r'''(?i)bearer\s+([A-Za-z0-9_\-\.=]{20,})'''),
    "JWT": re.compile(r'''(eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+)'''),
    "Google API Key": re.compile(r'\b(AIza[0-9A-Za-z_\-]{35})\b'),
    "Slack Token": re.compile(r'\b(xox[baprs]-[0-9A-Za-z-]{10,})\b'),
    "Private Key Header": re.compile(r'(-----BEGIN (?:RSA |EC |DSA )?PRIVATE KEY-----)'),
    "Firebase URL": re.compile(r'\b([a-z0-9-]+\.firebaseio\.com)\b'),
}

# Extensions/paths to ignore as noise (common static asset patterns, not real endpoints)
NOISE_SUFFIXES = ('.png', '.jpg', '.jpeg', '.gif', '.svg', '.woff', '.woff2', '.ttf', '.css', '.map')

# --- False-positive filtering for secrets --------------------------------

# Common placeholder / example / test values that regex will happily match
# but are never real secrets. Checked as substrings, case-insensitive.
PLACEHOLDER_MARKERS = (
    'xxxx', 'yyyy', 'example', 'sample',
    'placeholder', 'your_', 'your-', 'yourkey', 'changeme', 'change_me',
    'dummy', 'fake', 'test_key', 'testkey', 'notreal', 'not_real',
    'insert_', 'replace_', 'my_secret', 'mysecret', 'secretkey123',
    'undefined', 'null', 'none',
)
# NOTE: deliberately NOT matching generic digit runs like '1234'/'0000' as
# substrings - real API keys/AWS keys legitimately contain those digits.
# Repetitive/sequential *whole-value* junk is instead caught by the
# low-entropy and low-unique-character checks below.

# Patterns that are clearly template/build artifacts, not real values
TEMPLATE_VALUE = re.compile(r'^(\$\{.*\}|%[A-Z_]+%|\{\{.*\}\}|process\.env)')


def shannon_entropy(s: str) -> float:
    """Standard Shannon entropy in bits/char. Low entropy = repetitive/predictable
    (e.g. 'aaaaaaaaaaaaaaaa' or 'abcdefabcdefabcd'), which real secrets rarely have."""
    if not s:
        return 0.0
    freq = defaultdict(int)
    for ch in s:
        freq[ch] += 1
    length = len(s)
    return -sum((count / length) * math.log2(count / length) for count in freq.values())


def looks_like_placeholder(value: str) -> bool:
    lower = value.lower()
    if any(marker in lower for marker in PLACEHOLDER_MARKERS):
        return True
    if TEMPLATE_VALUE.match(value):
        return True
    # All-same-character or short alphabet strings (e.g. "0000000000000000")
    if len(set(value)) <= 3:
        return True
    return False


def validate_jwt(token: str) -> bool:
    """A regex match on eyJ...eyJ...X isn't enough - lots of minified JS/UUIDs/hashes
    can coincidentally start with 'eyJ'. Actually decode header+payload and confirm
    they're valid JSON with expected JWT fields before calling it a real JWT."""
    parts = token.split('.')
    if len(parts) != 3:
        return False
    try:
        for part in parts[:2]:
            padded = part + '=' * (-len(part) % 4)
            decoded = base64.urlsafe_b64decode(padded)
            obj = json.loads(decoded)
            if not isinstance(obj, dict):
                return False
        return True
    except Exception:
        return False


def is_valid_secret(label: str, value: str) -> bool:
    """Central false-positive gate. Returns False to drop a match."""
    if label == "JWT":
        return validate_jwt(value)

    if label == "Private Key Header":
        return True  # the literal header string itself is inherently meaningful

    if looks_like_placeholder(value):
        return False

    # For generic/heuristic key-value patterns, require decent entropy -
    # real secrets are close to random; filenames, sentences, and repeated
    # tokens are not.
    if label in ("Generic API Key", "Generic Secret/Token", "AWS Secret Key (heuristic)", "Bearer Token"):
        if shannon_entropy(value) < 3.0:
            return False

    return True


def extract_from_js(js_manifest_path, outdir):
    endpoints = set()
    secrets = defaultdict(set)

    if not os.path.exists(js_manifest_path):
        print(f"[!] JS manifest not found: {js_manifest_path}", file=sys.stderr)
        return endpoints, secrets

    with open(js_manifest_path, 'r', errors='ignore') as manifest:
        entries = [line.strip().split(' ', 1) for line in manifest if line.strip()]

    for entry in entries:
        if len(entry) != 2:
            continue
        source_url, filepath = entry
        if not os.path.exists(filepath):
            continue
        try:
            with open(filepath, 'r', errors='ignore') as f:
                content = f.read()
        except Exception:
            continue

        # Endpoints
        for match in ENDPOINT_PATTERN.findall(content):
            if match.endswith(NOISE_SUFFIXES):
                continue
            if len(match) > 150:
                continue
            endpoints.add(match)

        # Secrets - each pattern has exactly one capture group (the value itself)
        for label, pattern in SECRET_PATTERNS.items():
            for match in pattern.finditer(content):
                val = match.group(1).strip()
                if not val:
                    continue
                if not is_valid_secret(label, val):
                    continue
                secrets[label].add(f"{val}  (source: {source_url})")

    return endpoints, secrets


def extract_params(param_urls_path):
    param_groups = defaultdict(set)

    if not os.path.exists(param_urls_path):
        return param_groups

    with open(param_urls_path, 'r', errors='ignore') as f:
        for line in f:
            url = line.strip()
            if not url:
                continue
            try:
                parsed = urlparse(url)
                qs = parse_qs(parsed.query)
                for param_name in qs:
                    param_groups[param_name].add(url)
            except Exception:
                continue

    return param_groups


def write_report(path, header, lines):
    with open(path, 'w') as f:
        f.write(f"# {header}\n")
        f.write(f"# Total: {len(lines)}\n\n")
        for line in sorted(lines):
            f.write(line + "\n")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--js-manifest', required=True, help='file mapping JS url -> local path')
    ap.add_argument('--param-urls', required=True, help='file of URLs with query params')
    ap.add_argument('--outdir', required=True)
    args = ap.parse_args()

    os.makedirs(args.outdir, exist_ok=True)

    print("[*] Extracting endpoints and secrets from JS...")
    endpoints, secrets = extract_from_js(args.js_manifest, args.outdir)

    write_report(os.path.join(args.outdir, 'endpoints.txt'),
                 'Endpoints/paths found in JS files', endpoints)

    secret_lines = []
    for label, values in secrets.items():
        for v in values:
            secret_lines.append(f"[{label}] {v}")
    write_report(os.path.join(args.outdir, 'secrets.txt'),
                 'Possible leaked secrets/keys (VERIFY - may include false positives)', secret_lines)

    print(f"    -> {len(endpoints)} endpoints")
    print(f"    -> {len(secret_lines)} possible secrets")

    print("[*] Grouping parameterized URLs by parameter name...")
    param_groups = extract_params(args.param_urls)

    with open(os.path.join(args.outdir, 'params_report.txt'), 'w') as f:
        f.write(f"# Parameters found across URLs\n")
        f.write(f"# Total unique param names: {len(param_groups)}\n\n")
        for name, urls in sorted(param_groups.items(), key=lambda x: -len(x[1])):
            f.write(f"\n== {name} ({len(urls)} urls) ==\n")
            for u in sorted(urls)[:10]:  # cap sample per param to keep file readable
                f.write(f"  {u}\n")
            if len(urls) > 10:
                f.write(f"  ... and {len(urls) - 10} more\n")

    print(f"    -> {len(param_groups)} unique parameter names")
    print("[*] Extraction complete.")


if __name__ == '__main__':
    main()
