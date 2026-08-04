# Wayback Recon — JS Endpoint & Secret Scanner

By **Venu-exe**

A lightweight recon tool that mines the Wayback Machine's historical archive
of a target domain to surface hidden API endpoints, leaked secrets, and
interesting parameterized URLs — the kind of low-hanging, high-impact
findings that plain subdomain enumeration misses.

No `jq`, `gau`, or `waybackurls` dependency required — just `curl`, `bash`,
and `python3`.

## What it does

1. **`recon.sh`** (Bash driver)
   - Pulls every historical URL for `*.<domain>/*` from the Wayback Machine
     CDX API
   - Splits results into JS files vs. parameterized URLs
   - Downloads up to 100 JS files
   - Hands everything off to `extract.py`

2. **`extract.py`** (Python logic)
   - **Endpoints** — pulls hidden paths (`/api/v1/...`, `/internal/admin/...`)
     out of JS source
   - **Secrets** — flags AWS keys, Google API keys, Slack tokens, JWTs,
     bearer tokens, generic API keys/secrets, and private key headers
   - **Parameters** — groups every `?param=value` URL by parameter name, so
     you can spot IDOR candidates (`id`, `user_id`), SSRF candidates (`url`,
     `redirect`), or XSS candidates (`q`, `search`) at a glance

## False-positive filtering

Secret detection isn't just regex matching — every candidate match is run
through a validation gate before being reported:

- **Placeholder/example values** (`your_api_key_here`, `test_key_...`,
  `changeme`, template syntax like `${...}`) are dropped
- **Low-entropy or repetitive strings** (`0000000000`, `abcabcabc...`) are
  dropped via Shannon entropy scoring and unique-character checks
- **JWTs are structurally validated** — the header and payload are actually
  base64-decoded and parsed as JSON, not just pattern-matched on the `eyJ`
  prefix, which kills a large class of coincidental lookalikes

This cuts noise significantly, but it's still a **heuristic filter, not a
guarantee** — treat everything in `secrets.txt` as "worth manually
verifying," not "confirmed leaked."

## Usage

```bash
chmod +x recon.sh
./recon.sh example.com
```

Optional custom output directory:

```bash
./recon.sh example.com ./my-results
```

## Output

Results land in `<output_dir>/`:

| File | Contents |
|---|---|
| `all_urls.txt` | All deduped URLs pulled from Wayback |
| `js_urls.txt` | URLs pointing to `.js` files |
| `param_urls.txt` | URLs containing query parameters |
| `js/` | Downloaded JS source files |
| `endpoints.txt` | Extracted paths/endpoints found in JS |
| `secrets.txt` | Possible leaked secrets/keys (verify before reporting) |
| `params_report.txt` | Parameter names grouped with sample URLs |

## Requirements

- `bash`
- `curl`
- `python3` (standard library only — no pip installs needed)

## Disclaimer

This tool is intended for authorized security testing and bug bounty
programs only. Only run it against targets you have explicit permission to
test. The author is not responsible for misuse.

## License

MIT — see [LICENSE](LICENSE).
