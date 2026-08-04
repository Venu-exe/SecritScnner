#!/bin/bash
#
# recon.sh - Wayback URL harvester + JS endpoint/secret scanner
#
# Usage: ./recon.sh <domain> [output_dir]
#
# Pipeline:
#   1. Pull historical URLs for the domain from the Wayback Machine (CDX API)
#   2. Split them into JS files vs parameterized URLs vs everything else
#   3. Download the JS files
#   4. Hand everything to extract.py to pull out:
#        - endpoints/paths hidden in JS
#        - likely secrets/API keys
#        - URLs with query parameters (good injection candidates)
#
# Requires: curl, python3 (no jq/gau/waybackurls dependency - CDX parsing done in python)

set -uo pipefail

DOMAIN="${1:-}"
OUTDIR="${2:-./recon-output/$DOMAIN}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

if [[ -z "$DOMAIN" ]]; then
    echo "Usage: $0 <domain> [output_dir]"
    echo "Example: $0 example.com"
    exit 1
fi

mkdir -p "$OUTDIR/js"
echo "[*] Target: $DOMAIN"
echo "[*] Output: $OUTDIR"

# --- Step 1: Pull URLs from Wayback CDX API -----------------------------
echo "[*] Fetching historical URLs from Wayback Machine..."
CDX_URL="http://web.archive.org/cdx/search/cdx?url=*.${DOMAIN}/*&output=text&fl=original&collapse=urlkey&limit=200000"
curl -s "$CDX_URL" -o "$OUTDIR/raw_urls.txt"

if [[ ! -s "$OUTDIR/raw_urls.txt" ]]; then
    echo "[!] No URLs returned. The domain may have no wayback history, or the request was rate-limited/blocked."
    exit 1
fi

TOTAL=$(wc -l < "$OUTDIR/raw_urls.txt")
echo "[*] Retrieved $TOTAL raw URLs"

# Dedupe
sort -u "$OUTDIR/raw_urls.txt" -o "$OUTDIR/all_urls.txt"

# --- Step 2: Split into categories ---------------------------------------
echo "[*] Filtering JS files and parameterized URLs..."
grep -Ei '\.js(\?|$)' "$OUTDIR/all_urls.txt" | sort -u > "$OUTDIR/js_urls.txt" || true
grep -E '\?.+=' "$OUTDIR/all_urls.txt" | sort -u > "$OUTDIR/param_urls.txt" || true

JS_COUNT=$(wc -l < "$OUTDIR/js_urls.txt" 2>/dev/null || echo 0)
PARAM_COUNT=$(wc -l < "$OUTDIR/param_urls.txt" 2>/dev/null || echo 0)
echo "[*] Found $JS_COUNT JS URLs, $PARAM_COUNT parameterized URLs"

# --- Step 3: Download JS files (deduped by content, capped) -------------
MAX_JS=100
echo "[*] Downloading up to $MAX_JS JS files..."
i=0
> "$OUTDIR/js_manifest.txt"
while IFS= read -r url; do
    [[ $i -ge $MAX_JS ]] && break
    fname="$OUTDIR/js/$(echo "$url" | md5sum | cut -d' ' -f1).js"
    if curl -s -m 10 -A "Mozilla/5.0 (compatible; recon-tool)" "$url" -o "$fname" 2>/dev/null; then
        if [[ -s "$fname" ]]; then
            echo "$url $fname" >> "$OUTDIR/js_manifest.txt"
            i=$((i+1))
        fi
    fi
done < "$OUTDIR/js_urls.txt"
echo "[*] Downloaded $i JS files"

# --- Step 4: Run python extraction ---------------------------------------
echo "[*] Running extraction (endpoints, secrets, params)..."
python3 "$SCRIPT_DIR/extract.py" \
    --js-manifest "$OUTDIR/js_manifest.txt" \
    --param-urls "$OUTDIR/param_urls.txt" \
    --outdir "$OUTDIR"

echo "[*] Done. Results in: $OUTDIR"
echo "    - endpoints.txt   : paths/endpoints found in JS"
echo "    - secrets.txt     : possible leaked keys/tokens"
echo "    - params_report.txt : parameterized URLs grouped by param name"
