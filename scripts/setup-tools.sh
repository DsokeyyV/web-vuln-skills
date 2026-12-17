#!/usr/bin/env bash
# setup-tools.sh — idempotent web-security toolkit bootstrap for Kali/Parrot/Debian-based labs.
#
# Usage:
#   ./setup-tools.sh                 # install apt packages, pipx tools, Go tools, and optional git repos
#   ./setup-tools.sh --apt-only      # apt packages only
#   ./setup-tools.sh --no-clones     # skip ~/tools git clones
#   ./setup-tools.sh --dry-run       # print planned actions without installing
#   ./setup-tools.sh --help
#
# Safety:
#   - Intended for YOUR lab VM (Kali/Parrot). Review the script before running.
#   - Requires sudo for apt; does not modify browser settings or system security controls.
#   - Re-running is safe: missing tools are installed, existing ones are left in place.
#   - A few tools (e.g., Burp extensions, GUI apps) must be installed manually; see references.md.

set -Eeuo pipefail

DRY_RUN=0
APT_ONLY=0
NO_CLONES=0
APT_UPDATED=0
FAILURES=()

usage() {
  cat <<'EOF'
setup-tools.sh — idempotent web toolkit bootstrap for Debian/Kali/Parrot lab VMs

Options:
  --apt-only     Install/verify apt packages only
  --no-clones    Skip cloning optional tool repositories into ~/tools
  --dry-run      Show commands that would run; make no changes
  -h, --help     Show this help

Environment:
  TOOLS_DIR      Target directory for git clones (default: "$HOME/tools")
  SKIP_GO=1      Skip Go-based tools (subfinder, httpx, nuclei, katana)
  SKIP_PIPX=1    Skip pipx tools (e.g., jwt_tool)
EOF
}

log()  { printf '\n[+] %s\n' "$*"; }
info() { printf '    %s\n' "$*"; }
warn() { printf '[!] %s\n' "$*" >&2; }

run() {
  if [[ "$DRY_RUN" -eq 1 ]]; then
    printf '[dry-run] %s\n' "$*"
  else
    "$@"
  fi
}

have() { command -v "$1" >/dev/null 2>&1; }

record_failure() {
  FAILURES+=("$1")
  warn "Failed: $1"
}

for arg in "$@"; do
  case "$arg" in
    --apt-only) APT_ONLY=1 ;;
    --no-clones) NO_CLONES=1 ;;
    --dry-run) DRY_RUN=1 ;;
    -h|--help) usage; exit 0 ;;
    *) warn "Unknown option: $arg"; usage; exit 2 ;;
  esac
done

TOOLS_DIR="${TOOLS_DIR:-$HOME/tools}"

# ---------------------------------------------------------------------------
# 0. Platform checks
# ---------------------------------------------------------------------------
log "Checking platform"
if [[ "$(uname -s)" != "Linux" ]]; then
  warn "This script targets Linux lab VMs (Kali/Parrot/Debian). Continuing is not recommended."
fi

if ! have apt-get; then
  warn "apt-get not found. This script supports Debian-based distributions only."
  exit 1
fi

if [[ "$(id -u)" -ne 0 ]] && ! have sudo; then
  warn "Need root or sudo to install apt packages."
  exit 1
fi

SUDO=""
if [[ "$(id -u)" -ne 0 ]]; then
  SUDO="sudo"
fi

apt_install() {
  local pkgs=("$@") missing=()
  local p
  for p in "${pkgs[@]}"; do
    if ! dpkg -s "$p" >/dev/null 2>&1; then
      missing+=("$p")
    fi
  done
  if [[ "${#missing[@]}" -eq 0 ]]; then
    info "apt: all requested packages already present (${pkgs[*]})"
    return 0
  fi
  if [[ "$APT_UPDATED" -eq 0 && "$DRY_RUN" -eq 0 ]]; then
    info "apt-get update"
    $SUDO apt-get update -qq || warn "apt-get update reported errors; trying install anyway"
    APT_UPDATED=1
  fi
  info "Installing: ${missing[*]}"
  if [[ "$DRY_RUN" -eq 1 ]]; then
    printf '[dry-run] %s apt-get install -y %s\n' "$SUDO" "${missing[*]}"
    return 0
  fi
  # Don't let one unavailable package abort the whole run; retry per package if batch fails.
  if ! $SUDO DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends "${missing[@]}"; then
    for p in "${missing[@]}"; do
      $SUDO DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends "$p" || record_failure "apt package: $p"
    done
  fi
}

# ---------------------------------------------------------------------------
# 1. Core apt packages (names exist on Kali/Parrot; missing ones are skipped with a warning)
# ---------------------------------------------------------------------------
log "Installing core web toolkit via apt"
apt_install \
  curl wget git jq ripgrep fd-find fzf tree unzip zip tar \
  python3 python3-pip python3-venv pipx \
  build-essential pkg-config libxml2-utils libssl-dev libffi-dev \
  default-jre-headless \
  nmap whatweb nikto dirb gobuster feroxbuster ffuf \
  sqlmap commix \
  wordlists seclists \
  openssl ca-certificates dnsutils whois netcat-openbsd

if [[ "$APT_ONLY" -eq 1 ]]; then
  log "apt-only mode: done"
  if [[ "${#FAILURES[@]}" -gt 0 ]]; then
    printf 'Warnings:\n'; printf '  - %s\n' "${FAILURES[@]}"; exit 1
  fi
  exit 0
fi

# ---------------------------------------------------------------------------
# 2. pipx tools
# ---------------------------------------------------------------------------
if [[ "${SKIP_PIPX:-0}" != "1" ]]; then
  log "Installing Python CLI tools with pipx"
  if have pipx; then
    run pipx ensurepath || record_failure "pipx ensurepath"

    if ! have jwt_tool && [[ ! -d "$HOME/.local/share/pipx/venvs/jwt-tool" ]]; then
      # jwt_tool is normally run from its repo; a pipx-installed package name varies.
      # We install from git to keep the well-known CLI entry point.
      if [[ "$DRY_RUN" -eq 1 ]]; then
        printf '[dry-run] pipx install git+https://github.com/ticarpi/jwt_tool.git\n'
      else
        pipx install "git+https://github.com/ticarpi/jwt_tool.git" || record_failure "pipx jwt_tool"
      fi
    else
      info "jwt_tool already installed (or pipx venv present)"
    fi

    # Optional helper for JWT key conversion / crypto experiments.
    if ! have jwt-cracker 2>/dev/null && [[ ! -d "$HOME/.local/share/pipx/venvs/jwt-cracker" ]]; then
      info "Optional: jwt-cracker not installed by default; use hashcat -m 16500 or jwt_tool -C"
    fi
  else
    warn "pipx not available; skipping pipx tools"
    record_failure "pipx unavailable"
  fi
else
  info "SKIP_PIPX=1: skipping pipx tools"
fi

# ---------------------------------------------------------------------------
# 3. Go tools (ProjectDiscovery + ffuf/feroxbuster if apt versions are missing)
# ---------------------------------------------------------------------------
if [[ "${SKIP_GO:-0}" != "1" ]]; then
  log "Installing Go-based tools (if missing)"
  if ! have go; then
    apt_install golang-go
  fi

  if have go; then
    export GO111MODULE=on
    export GOBIN="${GOBIN:-$HOME/go/bin}"
    mkdir -p "$GOBIN"
    case ":$PATH:" in
      *":$GOBIN:"*) ;;
      *) info "Add to PATH: export PATH=\"$GOBIN:\$PATH\"" ;;
    esac

    go_install() {
      local bin="$1" pkg="$2"
      if have "$bin"; then
        info "go: $bin already installed"
        return 0
      fi
      if [[ "$DRY_RUN" -eq 1 ]]; then
        printf '[dry-run] GOBIN=%s go install %s\n' "$GOBIN" "$pkg"
        return 0
      fi
      info "go install $pkg"
      if ! GOBIN="$GOBIN" go install "$pkg"; then
        record_failure "go install $pkg"
      fi
    }

    # Pin via @latest for a lab VM; review releases if you need reproducibility.
    go_install subfinder  github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest
    go_install httpx      github.com/projectdiscovery/httpx/cmd/httpx@latest
    go_install nuclei     github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest
    go_install katana     github.com/projectdiscovery/katana/cmd/katana@latest
    go_install naabu      github.com/projectdiscovery/naabu/v2/cmd/naabu@latest
    go_install ffuf       github.com/ffuf/ffuf/v2@latest
    go_install dalfox     github.com/hahwul/dalfox/v2@latest
  else
    warn "Go not available; skipping Go tools"
    record_failure "Go toolchain unavailable"
  fi
else
  info "SKIP_GO=1: skipping Go tools"
fi

# ---------------------------------------------------------------------------
# 4. Optional git repositories (deserialization, filter chains, etc.)
# ---------------------------------------------------------------------------
if [[ "$NO_CLONES" -eq 0 && "$DRY_RUN" -eq 0 ]]; then
  log "Cloning optional tool repositories into $TOOLS_DIR"
  mkdir -p "$TOOLS_DIR"

  clone_or_update() {
    local name="$1" url="$2" dest="$TOOLS_DIR/$name"
    if [[ -d "$dest/.git" ]]; then
      info "$name already cloned — leaving as-is"
      return 0
    fi
    if [[ -d "$dest" && -n "$(ls -A "$dest" 2>/dev/null || true)" ]]; then
      warn "$dest exists and is not a git repo; skipping"
      return 0
    fi
    info "git clone $url"
    git clone --depth 1 "$url" "$dest" || record_failure "git clone $name"
  }

  clone_or_update payloads-all-the-things https://github.com/swisskyrepo/PayloadsAllTheThings.git
  clone_or_update ysoserial              https://github.com/frohoff/ysoserial.git
  clone_or_update marshalsec             https://github.com/mbechler/marshalsec.git
  clone_or_update phpggc                 https://github.com/ambionics/phpggc.git
  clone_or_update ysoserial-net          https://github.com/pwntester/ysoserial.net.git
  clone_or_update php-filter-chain-gen   https://github.com/synacktiv/php_filter_chain_generator.git
  clone_or_update gadgetprobe            https://github.com/BishopFox/GadgetProbe.git
  clone_or_update interActsh             https://github.com/projectdiscovery/interactsh.git
else
  if [[ "$NO_CLONES" -eq 1 ]]; then
    info "--no-clones: skipping git repositories"
  fi
fi

# ---------------------------------------------------------------------------
# 5. Manual / GUI tools reminder
# ---------------------------------------------------------------------------
log "Manual installs (not automated here)"
cat <<'EOF'
    - Burp Suite Community/Pro: https://portswigger.net/burp/communitydownload
    - Burp extensions (BApp Store): Param Miner, HTTP Request Smuggler, Turbo Intruder,
      JWT Editor, SAML Raider, Autorize, InQL, DOM Invader (built-in), Java Deserialization Scanner
    - OWASP ZAP (optional, apt package zaproxy may be available): https://www.zaproxy.org/
    - Caido (optional): https://caido.io/
    - Docker + Docker Compose for local vulnerable apps (Juice Shop, DVWA, Vulhub)
    - Browser: Firefox/Chromium with a separate testing profile
    - Wordlists: /usr/share/seclists and /usr/share/wordlists (installed via apt when available)
EOF

# ---------------------------------------------------------------------------
# 6. Summary
# ---------------------------------------------------------------------------
log "Verification summary"
for t in curl jq rg ffuf gobuster feroxbuster whatweb nikto nmap sqlmap commix subfinder httpx nuclei katana python3 go pipx; do
  if have "$t"; then
    printf '    [ok]      %s\n' "$t"
  else
    printf '    [missing] %s\n' "$t"
  fi
done

if [[ "${#FAILURES[@]}" -gt 0 ]]; then
  warn "Completed with ${#FAILURES[@]} warning(s):"
  printf '  - %s\n' "${FAILURES[@]}"
  exit 1
fi

log "Done. Open a new shell (or source your shell rc) if PATH changed."
