#!/usr/bin/env bash
# JIHĀZ v2 installer.
#
# What it does:
#   * copies the jihaz package to ~/.local/share/jihaz (and only replaces
#     ~/.local/share/jihaz/jihaz there),
#   * installs the `osint` and `jihaz` launchers to ~/.local/bin,
#   * installs the Python dependencies rich + phonenumbers with pip --user.
#
# What it does NOT do:
#   * install external OSINT engines (maigret, holehe, bbot, exiftool,
#     IG-detective, SpiderFoot, proxychains4) — they are optional and detected
#     at runtime,
#   * download any AI model (no `ollama pull` by default) — AI briefs are
#     opt-in and models are pulled by the operator,
#   * edit ~/.bashrc or any file outside ~/.local/bin and ~/.local/share/jihaz.
set -euo pipefail

REPO_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" >/dev/null 2>&1 && pwd -P)"
INSTALL_DIR="${HOME}/.local/share/jihaz"
BIN_DIR="${HOME}/.local/bin"
DEFAULT_MODEL="huihui_ai/qwen2.5-abliterate:0.5b"
LEGACY_MODEL="jihaz-1b"

say() { printf '%s\n' "$*"; }
warn() { printf '[!] %s\n' "$*" >&2; }

if [ -z "${HOME:-}" ]; then
    warn "HOME is not set; refusing to guess install paths."
    exit 1
fi
if ! command -v python3 >/dev/null 2>&1; then
    warn "python3 is required (Python 3.11+). Aborting."
    exit 1
fi
if ! python3 -c 'import sys; raise SystemExit(0 if sys.version_info >= (3, 11) else 1)'; then
    warn "Python 3.11+ is required; found $(python3 --version 2>&1)."
    exit 1
fi
if [ ! -f "${REPO_DIR}/jihaz/__init__.py" ]; then
    warn "${REPO_DIR}/jihaz/__init__.py not found — run install.sh from the repository root."
    exit 1
fi

# Safety: only ever delete/copy under ~/.local/share/jihaz and ~/.local/bin.
case "$INSTALL_DIR" in
    "${HOME}/.local/share/jihaz") ;;
    *) warn "refusing unexpected install path: $INSTALL_DIR"; exit 1 ;;
esac
case "$BIN_DIR" in
    "${HOME}/.local/bin") ;;
    *) warn "refusing unexpected bin path: $BIN_DIR"; exit 1 ;;
esac

say "[*] Installing JIHĀZ Python dependencies (rich, phonenumbers) for the current user..."
if ! python3 -m pip install --user --upgrade "rich>=13.9.4,<14" phonenumbers; then
    if python3 -c 'import rich, phonenumbers' >/dev/null 2>&1; then
        warn "pip install failed, but rich and phonenumbers are already importable; continuing."
    else
        warn "pip install failed and rich/phonenumbers are missing. Install them manually:"
        warn "    python3 -m pip install --user rich phonenumbers"
    fi
fi

say "[*] Copying the package to ${INSTALL_DIR} ..."
mkdir -p -- "${INSTALL_DIR}"
REPO_REAL="$(cd -- "$REPO_DIR" >/dev/null 2>&1 && pwd -P)"
INSTALL_REAL="$(cd -- "$INSTALL_DIR" >/dev/null 2>&1 && pwd -P)"
if [ "$REPO_REAL" != "$INSTALL_REAL" ]; then
    rm -rf -- "${INSTALL_DIR}/jihaz"
    cp -R -- "${REPO_REAL}/jihaz" "${INSTALL_DIR}/jihaz"
    find "${INSTALL_DIR}/jihaz" -type d -name '__pycache__' -prune -exec rm -rf -- {} + 2>/dev/null || true
fi
cp -- "${REPO_REAL}/osint" "${INSTALL_DIR}/osint"
chmod 755 -- "${INSTALL_DIR}/osint"

say "[*] Installing launchers to ${BIN_DIR} ..."
mkdir -p -- "${BIN_DIR}"
install -m 755 -- "${REPO_REAL}/osint" "${BIN_DIR}/osint"
install -m 755 -- "${REPO_REAL}/osint" "${BIN_DIR}/jihaz"

case ":${PATH:-}:" in
    *":${BIN_DIR}:"*) ;;
    *)
        say "[*] Note: ${BIN_DIR} is not on PATH. Add it yourself, e.g.:"
        say "    export PATH=\"\$HOME/.local/bin:\$PATH\""
        ;;
esac
say "[*] This installer does not edit shell rc files."

say ""
say "[*] Optional external engines (detected, never installed by this script):"
for tool in maigret holehe bbot exiftool proxychains4 subfinder assetfinder amass sherlock theHarvester; do
    if command -v "$tool" >/dev/null 2>&1; then
        say "    [ok] ${tool}"
    else
        say "    [--] ${tool} (optional; install it yourself to enable that capability)"
    fi
done
say "    [i]  IG-detective and SpiderFoot (~/.local/share/spiderfoot) are optional; see 'osint tools'."

say ""
say "[*] Optional local AI (Ollama):"
if command -v ollama >/dev/null 2>&1; then
    models="$(ollama list 2>/dev/null || true)"
    if printf '%s\n' "$models" | grep -qF -- "$DEFAULT_MODEL"; then
        say "    [ok] preferred default model present: ${DEFAULT_MODEL}"
    else
        say "    [--] preferred default model not found: ${DEFAULT_MODEL} (optional)"
        say "         Pull it yourself if you want AI briefs: ollama pull ${DEFAULT_MODEL}"
    fi
    if printf '%s\n' "$models" | grep -qF -- "$LEGACY_MODEL"; then
        say "    [ok] legacy model present: ${LEGACY_MODEL}"
    else
        say "    [--] legacy model ${LEGACY_MODEL} not found (optional)"
    fi
    say "    AI briefs run automatically on module runs (--no-ai disables; [Z] re-runs in TUI); no model was downloaded."
else
    say "    [--] ollama not found — AI briefs stay disabled. Optional: install Ollama, then run"
    say "         'ollama pull ${DEFAULT_MODEL}' (preferred) or the legacy 'ollama pull hf.co/crazyizzy/jihaz-1b'."
    say "    No AI model was downloaded; the CLI and TUI work without AI."
fi

say ""
say "[✓] Installed JIHĀZ to ${INSTALL_DIR}"
say "    TUI:    ${BIN_DIR}/osint"
say "    CLI:    ${BIN_DIR}/osint --help   (or 'osint --help' when ${BIN_DIR} is on PATH)"
say "    Nothing outside ${INSTALL_DIR} and ${BIN_DIR} was modified by this script."
