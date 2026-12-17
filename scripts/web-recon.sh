#!/usr/bin/env bash
# web-recon.sh — first-pass HTTP recon, fingerprinting, and directory discovery for AUTHORIZED targets.
#
# Usage:
#   ./web-recon.sh https://lab.example.test
#   ./web-recon.sh -o out/lab -w /usr/share/seclists/Discovery/Web-Content/common.txt https://lab.example.test
#   ./web-recon.sh --passive --yes https://lab.example.test
#   ./web-recon.sh -H "Authorization: Bearer $TOKEN" -H "Cookie: session=$SESSION" https://lab.example.test
#
# What it does (non-destructive, read-mostly):
#   1. Baseline HTTP fetch (headers, body, redirect chain, timing)
#   2. Well-known files (robots.txt, sitemap.xml, security.txt)
#   3. Allowed methods (OPTIONS) and TLS certificate summary (for https)
#   4. Technology fingerprinting (whatweb if installed + response header hints)
#   5. JavaScript URL extraction from the baseline body
#   6. Optional content discovery with ffuf (or gobuster fallback), rate-limited
#   7. Writes a summary markdown file pointing at all raw artifacts
#
# What it deliberately does NOT do:
#   - no subdomain brute force, no port scan, no exploitation, no payload fuzzing
#   - no recursive/aggressive crawling; use Burp/katana manually if scope allows
#
# Requirements: bash, curl. Optional: python3, jq, whatweb, openssl, ffuf, gobuster.

set -uo pipefail

OUTDIR=""
WORDLIST=""
RATE=40
THREADS=10
TIMEOUT=10
PASSIVE_ONLY=0
ASSUME_YES=0
UA="web-vuln-skills-recon/1.0 (authorized lab/bounty recon; contact: researcher)"
TARGET=""
CUSTOM_HEADERS=()

usage() {
  cat <<'EOF'
web-recon.sh — first-pass HTTP recon for authorized targets

Usage:
  web-recon.sh [options] <https://target>

Options:
  -o DIR            Output directory (default: recon-<host>-<UTC timestamp>)
  -w FILE           Wordlist for directory discovery (default: common seclists/dirb wordlist if found)
  -r RATE           Max requests/second for ffuf (default: 40)
  -t THREADS        Worker threads for ffuf/gobuster (default: 10)
  -T SECONDS        curl timeout per request in seconds (default: 10)
  -H 'Header: val'  Extra request header (repeatable; e.g., Authorization, Cookie, X-Scope-Token)
  --passive         Skip active content discovery (ffuf/gobuster)
  --yes             Do not prompt for authorization confirmation (for non-interactive use)
  -h, --help        Show this help

Examples:
  web-recon.sh https://lab.example.test
  web-recon.sh -o out/app -H "Cookie: session=abc" https://app.example.test
  web-recon.sh --passive --yes https://app.example.test

Only test systems you own or are explicitly authorized to test. Respect rate limits and scope.
EOF
}

log()  { printf '\n[+] %s\n' "$*"; }
info() { printf '    %s\n' "$*"; }
warn() { printf '[!] %s\n' "$*" >&2; }

die() { warn "$*"; exit 1; }

while [[ "$#" -gt 0 ]]; do
  case "$1" in
    -o) [[ "$#" -ge 2 ]] || die "-o requires a directory"; OUTDIR="$2"; shift 2 ;;
    -w) [[ "$#" -ge 2 ]] || die "-w requires a file"; WORDLIST="$2"; shift 2 ;;
    -r) [[ "$#" -ge 2 ]] || die "-r requires a number"; RATE="$2"; shift 2 ;;
    -t) [[ "$#" -ge 2 ]] || die "-t requires a number"; THREADS="$2"; shift 2 ;;
    -T) [[ "$#" -ge 2 ]] || die "-T requires a number"; TIMEOUT="$2"; shift 2 ;;
    -H) [[ "$#" -ge 2 ]] || die "-H requires a header"; CUSTOM_HEADERS+=("$2"); shift 2 ;;
    --passive) PASSIVE_ONLY=1; shift ;;
    --yes|-y) ASSUME_YES=1; shift ;;
    -h|--help) usage; exit 0 ;;
    --) shift; break ;;
    -*) die "Unknown option: $1 (try --help)" ;;
    *) [[ -z "$TARGET" ]] || die "Only one target URL is supported"; TARGET="$1"; shift ;;
  esac
done
if [[ "$#" -gt 0 ]]; then
  [[ -z "$TARGET" ]] || die "Only one target URL is supported"
  TARGET="$1"
fi

[[ -n "$TARGET" ]] || { usage; exit 1; }

# Basic URL validation: scheme http/https, no whitespace/control characters.
if [[ ! "$TARGET" =~ ^https?://[^[:space:]]+$ ]]; then
  die "Target must start with http:// or https:// and contain no whitespace. Got: $TARGET"
fi
TARGET="${TARGET%/}"

for n in "$RATE" "$THREADS" "$TIMEOUT"; do
  [[ "$n" =~ ^[0-9]+$ && "$n" -gt 0 ]] || die "Numeric option must be a positive integer: $n"
done

have() { command -v "$1" >/dev/null 2>&1; }

# Extract host/port safely (no eval).
read -r SCHEME HOST PORT PATH_PREFIX < <(python3 - "$TARGET" <<'PY' 2>/dev/null || true
import sys, urllib.parse
u = urllib.parse.urlsplit(sys.argv[1])
scheme = u.scheme or "https"
host = u.hostname or ""
port = str(u.port or (443 if scheme == "https" else 80))
path = u.path or "/"
print(scheme, host, port, path)
PY
)
if [[ -z "${HOST:-}" ]]; then
  # Fallback without python3
  REST="${TARGET#*://}"
  HOST="${REST%%/*}"
  HOST="${HOST%%:*}"
  PORT=80
  [[ "$TARGET" == https://* ]] && PORT=443
  SCHEME="${TARGET%%://*}"
  PATH_PREFIX="/"
fi
[[ -n "$HOST" ]] || die "Could not parse host from target"
case "$HOST" in
  *[!A-Za-z0-9._:-]*) die "Host contains unexpected characters: $HOST" ;;
esac

SAFE_HOST="${HOST//[^A-Za-z0-9._-]/_}"
TS="$(date -u +%Y%m%dT%H%M%SZ)"
[[ -n "$OUTDIR" ]] || OUTDIR="recon-${SAFE_HOST}-${TS}"
mkdir -p "$OUTDIR" || die "Cannot create output directory: $OUTDIR"

# ---------------------------------------------------------------------------
# Authorization gate
# ---------------------------------------------------------------------------
cat >&2 <<EOF
[!] Authorized-target check
    Target : $TARGET
    Output : $OUTDIR
    Active : $( [[ "$PASSIVE_ONLY" -eq 1 ]] && echo "passive only (no content discovery)" || echo "content discovery with ffuf/gobuster, rate=$RATE/s threads=$THREADS" )
    Scope  : only run against assets you own or are explicitly permitted to test.
EOF

if [[ "$ASSUME_YES" -ne 1 ]]; then
  if [[ ! -t 0 ]]; then
    die "Non-interactive shell detected. Re-run with --yes after confirming authorization."
  fi
  read -r -p "Type YES to confirm you are authorized to test $TARGET: " CONFIRM
  [[ "$CONFIRM" == "YES" ]] || die "Aborted."
fi

# Common curl options array
CURL_ARGS=(-sS -L --max-time "$TIMEOUT" --connect-timeout "$TIMEOUT" -A "$UA")
for h in "${CUSTOM_HEADERS[@]}"; do
  CURL_ARGS+=(-H "$h")
done

recon_log="$OUTDIR/recon.log"
: > "$recon_log"
{
  echo "web-recon.sh run"
  echo "UTC: $(date -u +%FT%TZ)"
  echo "Target: $TARGET"
  echo "Host: $HOST Port: $PORT Scheme: $SCHEME"
  echo "Passive only: $PASSIVE_ONLY"
  echo "Rate: $RATE Threads: $THREADS Timeout: $TIMEOUT"
  echo "Custom headers provided: ${#CUSTOM_HEADERS[@]}"
} | tee -a "$recon_log" >/dev/null

# ---------------------------------------------------------------------------
# 1. Baseline request
# ---------------------------------------------------------------------------
log "1/7 Baseline HTTP request"
BASE_STATUS="$(curl "${CURL_ARGS[@]}" -D "$OUTDIR/baseline.headers" -o "$OUTDIR/baseline.body" \
  -w '%{http_code} %{url_effective} %{content_type} %{size_download} %{time_total}' \
  "$TARGET/" 2> "$OUTDIR/baseline.err" || true)"
printf '%s\n' "$BASE_STATUS" > "$OUTDIR/baseline.meta"
info "status/effective-url/type/bytes/time: ${BASE_STATUS:-request failed}"
if [[ -s "$OUTDIR/baseline.err" ]]; then
  info "curl stderr: $(tr '\n' ' ' < "$OUTDIR/baseline.err")"
fi

# Save redirect chain summary when present (from headers: last status + Location lines)
grep -iE '^(HTTP/|location:)' "$OUTDIR/baseline.headers" > "$OUTDIR/redirect-chain.txt" 2>/dev/null || true

# ---------------------------------------------------------------------------
# 2. Well-known files
# ---------------------------------------------------------------------------
log "2/7 Well-known files"
for item in "robots.txt:robots.txt" "sitemap.xml:sitemap.xml" ".well-known/security.txt:security.txt" ".well-known/change-password:change-password"; do
  path="${item%%:*}"
  name="${item##*:}"
  code="$(curl "${CURL_ARGS[@]}" -o "$OUTDIR/$name.body" -w '%{http_code}' "$TARGET/$path" 2>/dev/null || echo "000")"
  printf '%s %s/%s\n' "$code" "$TARGET" "$path" >> "$OUTDIR/wellknown.txt"
  info "$code  /$path"
done
for f in robots.txt security.txt; do
  if [[ -s "$OUTDIR/$f.body" ]]; then
    head -n 80 "$OUTDIR/$f.body" > "$OUTDIR/$f.preview" 2>/dev/null || true
  fi
done

# ---------------------------------------------------------------------------
# 3. OPTIONS + TLS summary
# ---------------------------------------------------------------------------
log "3/7 OPTIONS + TLS summary"
OPT_OUT="$(curl "${CURL_ARGS[@]}" -X OPTIONS -D - -o /dev/null "$TARGET/" 2>/dev/null | tr -d '\r' || true)"
printf '%s\n' "$OPT_OUT" > "$OUTDIR/options.headers"
OPT_ALLOW="$(printf '%s\n' "$OPT_OUT" | grep -i '^allow:' | head -n 1 || true)"
info "OPTIONS ${OPT_ALLOW:-$([ -n "$OPT_OUT" ] && echo 'no Allow header' || echo 'request failed')}"

if [[ "$SCHEME" == "https" ]] && have openssl && have timeout; then
  timeout 12 openssl s_client -connect "${HOST}:${PORT}" -servername "$HOST" </dev/null 2>/dev/null \
    | openssl x509 -noout -subject -issuer -dates -fingerprint -sha256 > "$OUTDIR/tls.txt" 2>/dev/null || true
  if [[ -s "$OUTDIR/tls.txt" ]]; then
    info "TLS certificate details saved to tls.txt"
  else
    info "TLS certificate summary unavailable (handshake failed or tool missing)"
  fi
else
  info "TLS summary skipped (non-https or openssl/timeout missing)"
fi

# ---------------------------------------------------------------------------
# 4. Technology fingerprinting
# ---------------------------------------------------------------------------
log "4/7 Fingerprinting"
if have whatweb; then
  whatweb --no-errors --color=never --max-threads 1 "$TARGET/" > "$OUTDIR/whatweb.txt" 2> "$OUTDIR/whatweb.err" || true
  if [[ -s "$OUTDIR/whatweb.txt" ]]; then
    info "whatweb: $(head -c 400 "$OUTDIR/whatweb.txt" | tr '\n' ' ')"
  fi
else
  info "whatweb not installed; using header/title hints only"
fi

# Header hints (redact cookie values if any)
python3 - "$OUTDIR/baseline.headers" "$OUTDIR/tech-hints.txt" <<'PY' 2>/dev/null || true
import sys, re
try:
    raw = open(sys.argv[1], "r", encoding="utf-8", errors="replace").read()
except OSError:
    sys.exit(0)
keys = ("server", "x-powered-by", "via", "x-cache", "cf-cache-status", "x-served-by",
        "x-aspnet-version", "x-generator", "x-drupal-cache", "x-varnish", "x-amz-cf-id",
        "x-vercel-id", "x-nextjs-cache", "x-frame-options", "content-security-policy",
        "strict-transport-security", "x-content-type-options", "referrer-policy",
        "permissions-policy", "access-control-allow-origin", "set-cookie")
lines = []
for line in raw.splitlines():
    if ":" in line:
        k = line.split(":", 1)[0].strip().lower()
        if k in keys:
            v = line.split(":", 1)[1].strip()
            if k == "set-cookie":
                v = v.split("=", 1)[0] + "=<redacted>; " + "; ".join(v.split(";")[1:]).strip()
            lines.append(f"{k}: {v}")
open(sys.argv[2], "w", encoding="utf-8").write("\n".join(lines) + ("\n" if lines else ""))
PY
[[ -s "$OUTDIR/tech-hints.txt" ]] && info "Saved headers/security hints to tech-hints.txt"

# Title extraction (best-effort; strip tags)
python3 - "$OUTDIR/baseline.body" "$OUTDIR/title.txt" <<'PY' 2>/dev/null || true
import sys, re
try:
    b = open(sys.argv[1], "rb").read(200000).decode("utf-8", errors="replace")
    m = re.search(r"<title[^>]*>(.*?)</title>", b, re.I | re.S)
    title = re.sub(r"\s+", " ", m.group(1)).strip() if m else ""
    open(sys.argv[2], "w", encoding="utf-8").write((title[:300] + "\n") if title else "")
except OSError:
    pass
PY
[[ -s "$OUTDIR/title.txt" ]] && info "Title: $(cat "$OUTDIR/title.txt")"

# ---------------------------------------------------------------------------
# 5. JavaScript URLs & endpoint-like strings from baseline HTML
# ---------------------------------------------------------------------------
log "5/7 Extracting JavaScript references"
python3 - "$OUTDIR/baseline.body" "$OUTDIR/js-urls.txt" <<'PY' 2>/dev/null || true
import sys, re
try:
    html = open(sys.argv[1], "rb").read(2_000_000).decode("utf-8", errors="replace")
except OSError:
    sys.exit(0)
urls = set()
for m in re.finditer(r'''<script[^>]+src\s*=\s*["']([^"']+)["']''', html, re.I):
    urls.add(m.group(1))
for m in re.finditer(r'''<link[^>]+href\s*=\s*["']([^"']+\.(?:js|mjs))(?:\?[^"']*)?["']''', html, re.I):
    urls.add(m.group(1))
for u in sorted(urls):
    print(u)
PY
JS_COUNT="$(wc -l < "$OUTDIR/js-urls.txt" 2>/dev/null | tr -d ' ' || echo 0)"
info "Saved $JS_COUNT JavaScript URL(s) to js-urls.txt"
if [[ "$JS_COUNT" -gt 0 ]]; then
  head -n 20 "$OUTDIR/js-urls.txt" | sed 's/^/      /'
fi

# ---------------------------------------------------------------------------
# 6. Content discovery (optional active)
# ---------------------------------------------------------------------------
log "6/7 Content discovery"
if [[ "$PASSIVE_ONLY" -eq 1 ]]; then
  info "Skipped (--passive)"
  echo "Skipped (--passive)" > "$OUTDIR/discovery.status"
else
  if [[ -z "$WORDLIST" ]]; then
    for candidate in \
      /usr/share/seclists/Discovery/Web-Content/common.txt \
      /usr/share/seclists/Discovery/Web-Content/raft-small-words.txt \
      /usr/share/wordlists/dirb/common.txt \
      /usr/share/wordlists/dirbuster/directory-list-2.3-small.txt; do
      if [[ -r "$candidate" ]]; then
        WORDLIST="$candidate"
        break
      fi
    done
  fi

  if [[ -z "$WORDLIST" || ! -r "$WORDLIST" ]]; then
    warn "No readable wordlist found. Install seclists/wordlists or pass -w FILE."
    echo "Skipped (no wordlist)" > "$OUTDIR/discovery.status"
  elif have ffuf; then
    info "ffuf wordlist: $WORDLIST (rate=$RATE/s, threads=$THREADS)"
    FFUF_ARGS=(
      -u "$TARGET/FUZZ"
      -w "$WORDLIST"
      -rate "$RATE"
      -t "$THREADS"
      -timeout "$TIMEOUT"
      -mc 200,204,301,302,307,308,401,403,405
      -ac
      -of json
      -o "$OUTDIR/ffuf.json"
      -H "User-Agent: $UA"
    )
    for h in "${CUSTOM_HEADERS[@]}"; do
      FFUF_ARGS+=(-H "$h")
    done
    if ffuf "${FFUF_ARGS[@]}" > "$OUTDIR/ffuf.stdout.txt" 2> "$OUTDIR/ffuf.stderr.txt"; then
      echo "ffuf completed" > "$OUTDIR/discovery.status"
    else
      echo "ffuf exited with errors (see ffuf.stderr.txt)" > "$OUTDIR/discovery.status"
      warn "ffuf returned non-zero; inspect $OUTDIR/ffuf.stderr.txt"
    fi

    if [[ -s "$OUTDIR/ffuf.json" ]]; then
      python3 - "$OUTDIR/ffuf.json" "$OUTDIR/ffuf-results.tsv" <<'PY' 2>/dev/null || true
import json, sys
try:
    data = json.load(open(sys.argv[1], "r", encoding="utf-8", errors="replace"))
except Exception:
    sys.exit(0)
rows = []
for r in data.get("results", []):
    rows.append((str(r.get("status", "")), str(r.get("length", "")), str(r.get("words", "")),
                 str(r.get("duration", "")), str(r.get("url", ""))))
with open(sys.argv[2], "w", encoding="utf-8") as f:
    for row in rows:
        f.write("\t".join(row) + "\n")
PY
      if [[ -s "$OUTDIR/ffuf-results.tsv" ]]; then
        info "Discovered $(wc -l < "$OUTDIR/ffuf-results.tsv" | tr -d ' ') result(s):"
        head -n 25 "$OUTDIR/ffuf-results.tsv" | sed 's/^/      /'
      fi
    fi
  elif have gobuster; then
    DELAY_MS=$(( 1000 / RATE ))
    [[ "$DELAY_MS" -lt 1 ]] && DELAY_MS=1
    info "ffuf not installed; using gobuster (wordlist=$WORDLIST, threads=$THREADS, delay=${DELAY_MS}ms)"
    GB_ARGS=(
      dir -u "$TARGET/" -w "$WORDLIST" -t "$THREADS" --delay "${DELAY_MS}ms"
      -q -o "$OUTDIR/gobuster.txt" --timeout "${TIMEOUT}s"
      -a "$UA"
    )
    for h in "${CUSTOM_HEADERS[@]}"; do
      GB_ARGS+=(-H "$h")
    done
    if gobuster "${GB_ARGS[@]}" > "$OUTDIR/gobuster.stdout.txt" 2> "$OUTDIR/gobuster.stderr.txt"; then
      echo "gobuster completed" > "$OUTDIR/discovery.status"
      head -n 30 "$OUTDIR/gobuster.txt" 2>/dev/null | sed 's/^/      /' || true
    else
      echo "gobuster exited with errors (see gobuster.stderr.txt)" > "$OUTDIR/discovery.status"
      warn "gobuster returned non-zero; inspect $OUTDIR/gobuster.stderr.txt"
    fi
  else
    warn "Neither ffuf nor gobuster installed; skipping content discovery."
    echo "Skipped (no ffuf/gobuster)" > "$OUTDIR/discovery.status"
  fi
fi

# ---------------------------------------------------------------------------
# 7. Summary markdown
# ---------------------------------------------------------------------------
log "7/7 Writing summary"
SUMMARY="$OUTDIR/summary.md"
{
  echo "# Recon summary — $TARGET"
  echo
  echo "- **UTC:** $(date -u +%FT%TZ)"
  echo "- **Output directory:** \`$OUTDIR\`"
  echo "- **Authorization:** confirmed by operator (this script verifies nothing itself)"
  echo "- **Mode:** $( [[ "$PASSIVE_ONLY" -eq 1 ]] && echo 'passive only' || echo "content discovery (rate=$RATE/s, threads=$THREADS)" )"
  echo "- **Custom headers:** ${#CUSTOM_HEADERS[@]} supplied (values not written to this summary)"
  echo
  echo "## Baseline"
  echo
  echo '```text'
  echo "${BASE_STATUS:-request failed}"
  echo '```'
  echo
  if [[ -s "$OUTDIR/title.txt" ]]; then echo "- **Title:** $(cat "$OUTDIR/title.txt")"; fi
  if [[ -s "$OUTDIR/redirect-chain.txt" ]]; then
    echo
    echo "### Redirect chain / response status lines"
    echo '```http'
    sed 's/^/  /' "$OUTDIR/redirect-chain.txt" | head -n 40
    echo '```'
  fi
  echo
  echo "## Well-known endpoints"
  echo
  echo '```text'
  cat "$OUTDIR/wellknown.txt" 2>/dev/null || true
  echo '```'
  echo
  echo "## OPTIONS"
  echo
  echo '```http'
  echo "${OPT_ALLOW:-No Allow header captured}"
  echo '```'
  echo
  if [[ -s "$OUTDIR/tls.txt" ]]; then
    echo "## TLS certificate"
    echo
    echo '```text'
    cat "$OUTDIR/tls.txt"
    echo '```'
    echo
  fi
  echo "## Technology hints"
  echo
  echo '```text'
  if [[ -s "$OUTDIR/whatweb.txt" ]]; then cat "$OUTDIR/whatweb.txt"; fi
  if [[ -s "$OUTDIR/tech-hints.txt" ]]; then cat "$OUTDIR/tech-hints.txt"; fi
  echo '```'
  echo
  echo "## JavaScript URLs"
  echo
  echo '```text'
  cat "$OUTDIR/js-urls.txt" 2>/dev/null || true
  echo '```'
  echo
  echo "## Content discovery"
  echo
  echo "- **Status:** $(cat "$OUTDIR/discovery.status" 2>/dev/null || echo 'unknown')"
  echo "- **Wordlist:** \`${WORDLIST:-n/a}\`"
  if [[ -s "$OUTDIR/ffuf-results.tsv" ]]; then
    echo
    echo "| Status | Length | Words | Duration | URL |"
    echo "|---|---|---|---|---|"
    head -n 100 "$OUTDIR/ffuf-results.tsv" | awk -F '\t' '{printf "| %s | %s | %s | %s | %s |\n", $1,$2,$3,$4,$5}'
  elif [[ -s "$OUTDIR/gobuster.txt" ]]; then
    echo
    echo '```text'
    head -n 100 "$OUTDIR/gobuster.txt"
    echo '```'
  fi
  echo
  echo "## Artifacts"
  echo
  echo "- \`baseline.headers\`, \`baseline.body\`, \`baseline.meta\`, \`redirect-chain.txt\`"
  echo "- \`wellknown.txt\`, \`robots.txt.preview\`, \`security.txt.preview\`"
  echo "- \`options.headers\`, \`tls.txt\`, \`whatweb.txt\`, \`tech-hints.txt\`, \`title.txt\`"
  echo "- \`js-urls.txt\`"
  echo "- \`ffuf.json\` / \`ffuf-results.tsv\` / \`ffuf.stderr.txt\` (or gobuster equivalents)"
  echo "- \`recon.log\`"
  echo
  echo "## Next steps (manual)"
  echo
  echo "1. Review \`baseline.headers\` + \`tech-hints.txt\` for framework/version and missing security headers."
  echo "2. Open the site in Burp + browser; map authenticated routes and API calls."
  echo "3. Review discovered paths manually; avoid fuzzing sensitive/destructive endpoints."
  echo "4. Download JS bundles (in scope) and mine endpoints, API bases, source maps, secrets."
  echo "5. Fill [templates/research-notes.md](../../templates/research-notes.md) and pick classes from [SKILL.md](../../SKILL.md)."
  echo "6. Delete or encrypt this output directory before sharing; it may contain sensitive responses."
} > "$SUMMARY"

info "Summary written to $SUMMARY"
info "Raw artifacts in $OUTDIR"
printf '\n[+] Done. Review results manually; this script is a starting point, not a verdict.\n'
