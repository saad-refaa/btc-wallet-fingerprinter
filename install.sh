#!/usr/bin/env bash
# =============================================================================
#  BTC-Forensics-Engine :: install.sh
#  Installs the Python dependencies + Kali-class Bitcoin forensics tooling,
#  then launches the engine (CLI or GUI).
#
#  Usage:
#     bash install.sh                 # full install, then auto-run
#     bash install.sh --gui           # install, then launch the GUI
#     bash install.sh --cli           # install, then run the CLI toolchain probe
#     bash install.sh --no-kali       # skip the Kali/Debian forensics packages
#     bash install.sh --web           # also install FastAPI/uvicorn web API deps
#     bash install.sh --build-tools   # git-clone + build GitHub-only key tools
#     bash install.sh --no-run        # install only, do not start anything
#     bash install.sh -y              # non-interactive (assume yes)
#
#  Supported: Kali Linux, Debian, Ubuntu and derivatives (apt).
#             Arch/Fedora are detected; Python part still works.
# =============================================================================

set -uo pipefail

# ---------------------------------------------------------------------------
# pretty output
# ---------------------------------------------------------------------------
if [ -t 1 ] && command -v tput >/dev/null 2>&1 && [ "$(tput colors 2>/dev/null || echo 0)" -ge 8 ]; then
    C_RED="$(tput setaf 1)"; C_GRN="$(tput setaf 2)"; C_YEL="$(tput setaf 3)"
    C_CYN="$(tput setaf 6)"; C_DIM="$(tput dim)";    C_RST="$(tput sgr0)"
else
    C_RED=""; C_GRN=""; C_YEL=""; C_CYN=""; C_DIM=""; C_RST=""
fi
info()  { printf '%s[*]%s %s\n' "$C_CYN" "$C_RST" "$*"; }
ok()    { printf '%s[+]%s %s\n' "$C_GRN" "$C_RST" "$*"; }
warn()  { printf '%s[!]%s %s\n' "$C_YEL" "$C_RST" "$*"; }
err()   { printf '%s[x]%s %s\n' "$C_RED" "$C_RST" "$*" >&2; }
die()   { err "$*"; exit 1; }

# ---------------------------------------------------------------------------
# paths / defaults
# ---------------------------------------------------------------------------
SCRIPT_DIR="$(cd "$(dirname "$(readlink -f "$0" 2>/dev/null || echo "$0")")" && pwd)"
cd "$SCRIPT_DIR" || die "cannot cd into $SCRIPT_DIR"

VENV_DIR="$SCRIPT_DIR/.venv"
REQ_FILE="$SCRIPT_DIR/requirements.txt"
BIN_DIR="$SCRIPT_DIR/bin"

NO_KALI=0
USE_VENV=1
WITH_WEB=0
BUILD_TOOLS=0
ASSUME_YES=0
RUN_MODE="auto"      # auto | gui | cli | none

# ---------------------------------------------------------------------------
# argument parsing
# ---------------------------------------------------------------------------
while [ $# -gt 0 ]; do
    case "$1" in
        --no-kali)      NO_KALI=1 ;;
        --no-venv|--system) USE_VENV=0 ;;
        --web)          WITH_WEB=1 ;;
        --build-tools)  BUILD_TOOLS=1 ;;
        --gui)          RUN_MODE="gui" ;;
        --cli)          RUN_MODE="cli" ;;
        --no-run)       RUN_MODE="none" ;;
        -y|--yes)       ASSUME_YES=1 ;;
        -h|--help)      sed -n '2,20p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
        *)              warn "unknown option: $1 (ignored)" ;;
    esac
    shift
done

banner() {
    printf '%s' "$C_GRN"
    cat <<'EOF'
  ____ ______ ______    ______                              _
 |  _ \__  __/ ____|  |  ___|__  _ __ ___ _ __  ___  ___(_) ___
 | |_) | | | | |      | |_ / _ \| '__/ _ \ '_ \/ __|/ _ \ |/ __|
 |  _ <  | | | |____  |  _| (_) | | |  __/ | | \__ \  __/ | (__
 |_| \_\|_|  \_____|  |_|  \___/|_|  \___|_| |_|___/\___|_|\___|
              install.sh :: Bitcoin wallet forensics engine
EOF
    printf '%s' "$C_RST"
}

# ---------------------------------------------------------------------------
# privileges & package manager
# ---------------------------------------------------------------------------
SUDO=""
if [ "$(id -u)" -ne 0 ]; then
    if command -v sudo >/dev/null 2>&1; then
        SUDO="sudo"
    fi
fi

PKG_MGR=""
if command -v apt-get >/dev/null 2>&1; then
    PKG_MGR="apt"
elif command -v dnf >/dev/null 2>&1; then
    PKG_MGR="dnf"
elif command -v pacman >/dev/null 2>&1; then
    PKG_MGR="pacman"
fi

DISTRO="unknown"
if [ -r /etc/os-release ]; then
    # shellcheck disable=SC1091
    . /etc/os-release
    DISTRO="${ID:-unknown}"
fi

apt_install() {
    # apt_install pkg1 pkg2 ...   (best-effort; never aborts the script)
    [ "$PKG_MGR" = "apt" ] || return 0
    local pkgs="$*"
    info "apt-get install: $pkgs"
    if $SUDO apt-get install -y --no-install-recommends $pkgs >/dev/null 2>&1; then
        ok "installed: $pkgs"
    else
        warn "some packages unavailable (skipped): $pkgs"
    fi
}

# ---------------------------------------------------------------------------
# 1. system packages
# ---------------------------------------------------------------------------
install_system_packages() {
    [ "$NO_KALI" -eq 1 ] && { info "skipping system packages (--no-kali)"; return; }

    if [ -z "$PKG_MGR" ]; then
        warn "no supported package manager found; skipping system packages"
        return
    fi

    info "updating package index ..."
    case "$PKG_MGR" in
        apt)    $SUDO apt-get update -y >/dev/null 2>&1 || warn "apt-get update failed (continuing)" ;;
        dnf)    $SUDO dnf -y makecache >/dev/null 2>&1 || warn "dnf makecache failed (continuing)" ;;
        pacman) $SUDO pacman -Sy --noconfirm >/dev/null 2>&1 || warn "pacman -Sy failed (continuing)" ;;
    esac

    case "$PKG_MGR" in
        apt)
            apt_install python3 python3-pip python3-venv python3-tk \
                        git curl ca-certificates build-essential pkg-config \
                        libgmp-dev libssl-dev zlib1g-dev
            # Kali-class Bitcoin / crypto forensics tools (best-effort)
            apt_install hashcat john hashid hash-identifier \
                        binwalk foremost bulk-extractor volatility3 \
                        binutils sqlite3 openssl file
            ;;
        dnf)
            $SUDO dnf install -y python3 python3-pip python3-tkinter git curl \
                gcc gcc-c++ make gmp-devel openssl-devel zlib-devel >/dev/null 2>&1 \
                || warn "dnf python/runtime install incomplete"
            $SUDO dnf install -y hashcat john binwalk binutils sqlite openssl >/dev/null 2>&1 \
                || warn "dnf forensics tools unavailable (optional)"
            ;;
        pacman)
            $SUDO pacman -S --noconfirm python python-pip tk git curl base-devel \
                gmp openssl zlib >/dev/null 2>&1 || warn "pacman install incomplete"
            $SUDO pacman -S --noconfirm hashcat john binwalk binutils sqlite openssl >/dev/null 2>&1 \
                || warn "pacman forensics tools unavailable (optional)"
            ;;
    esac
    ok "system packages step complete"
}

# ---------------------------------------------------------------------------
# 2. python interpreter
# ---------------------------------------------------------------------------
find_python() {
    local cand
    for cand in python3 python3.12 python3.11 python3.10 python3.9 python3.8 python; do
        if command -v "$cand" >/dev/null 2>&1; then
            if "$cand" -c 'import sys; raise SystemExit(0 if sys.version_info[:2] >= (3,8) else 1)' 2>/dev/null; then
                echo "$cand"; return 0
            fi
        fi
    done
    return 1
}

# ---------------------------------------------------------------------------
# 3. python deps
# ---------------------------------------------------------------------------
install_python_deps() {
    local py="$1"
    if [ "$USE_VENV" -eq 1 ]; then
        info "creating virtual environment: $VENV_DIR"
        "$py" -m venv "$VENV_DIR" 2>/dev/null || {
            warn "venv creation failed (python3-venv missing?) - falling back to system python"
            USE_VENV=0
        }
    fi

    if [ "$USE_VENV" -eq 1 ]; then
        PYEXE="$VENV_DIR/bin/python"
        PIPEXE="$VENV_DIR/bin/pip"
    else
        PYEXE="$py"
        PIPEXE="$py -m pip"
    fi

    info "upgrading pip/setuptools/wheel ..."
    $PYEXE -m pip install --upgrade pip setuptools wheel >/dev/null 2>&1 \
        || warn "pip self-upgrade failed (continuing)"

    if [ -f "$REQ_FILE" ]; then
        info "installing requirements.txt ..."
        $PYEXE -m pip install -r "$REQ_FILE" || die "failed to install requirements.txt"
    else
        info "requirements.txt not found; installing core deps directly ..."
        $PYEXE -m pip install "requests>=2.31.0" "tabulate>=0.9.0" "ecdsa>=0.19.0" \
            || die "failed to install core deps"
    fi

    if [ "$WITH_WEB" -eq 1 ]; then
        info "installing web API extras (fastapi, uvicorn) ..."
        $PYEXE -m pip install "fastapi" "uvicorn[standard]" \
            || warn "web extras failed to install"
    fi
    ok "python dependencies installed"
}

# ---------------------------------------------------------------------------
# 4. optional: build GitHub-only key-search tools
# ---------------------------------------------------------------------------
build_github_tools() {
    [ "$BUILD_TOOLS" -eq 0 ] && return 0
    command -v git >/dev/null 2>&1 || { warn "git missing; skipping --build-tools"; return 0; }

    local tools_dir="$SCRIPT_DIR/tools"
    mkdir -p "$tools_dir"
    info "building optional GitHub key-search tools into $tools_dir (best-effort)"

    clone_make() {
        local name="$1" url="$2"
        local dst="$tools_dir/$name"
        if [ -d "$dst/.git" ]; then
            info "  $name already present; pulling"; git -C "$dst" pull --ff-only >/dev/null 2>&1 || true
        else
            git clone --depth 1 "$url" "$dst" >/dev/null 2>&1 || { warn "  clone failed: $name"; return 0; }
        fi
        if [ -f "$dst/Makefile" ]; then
            ( cd "$dst" && make -j"$(nproc 2>/dev/null || echo 2)" >/dev/null 2>&1 ) \
                && ok "  built $name" || warn "  build failed: $name (needs CUDA/OpenCL?)"
        else
            ok "  cloned $name"
        fi
    }

    clone_make "btcrecover"  "https://github.com/3rdIteration/btcrecover.git"
    clone_make "keyhunt"     "https://github.com/albertobsd/keyhunt.git"
    clone_make "Kangaroo"    "https://github.com/JeanLucPons/Kangaroo.git"
    clone_make "VanitySearch" "https://github.com/JeanLucPons/VanitySearch.git"
    clone_make "BitCrack"    "https://github.com/brichard19/BitCrack.git"

    warn "NOTE: keyhunt/Kangaroo/VanitySearch/BitCrack may need CUDA or OpenCL to build."
}

# ---------------------------------------------------------------------------
# 5. launchers
# ---------------------------------------------------------------------------
make_launchers() {
    mkdir -p "$BIN_DIR"

    if [ "$USE_VENV" -eq 1 ]; then
        RUNTIME_PY="$VENV_DIR/bin/python"
    else
        RUNTIME_PY="$(command -v "${PY_BOOT:-python3}")"
    fi

    cat > "$BIN_DIR/btc-forensics" <<EOF
#!/usr/bin/env bash
exec "$RUNTIME_PY" "$SCRIPT_DIR/fingerprinter.py" "\$@"
EOF

    cat > "$BIN_DIR/btc-forensics-gui" <<EOF
#!/usr/bin/env bash
exec "$RUNTIME_PY" "$SCRIPT_DIR/gui.py" "\$@"
EOF

    cat > "$BIN_DIR/btc-kali-toolkit" <<EOF
#!/usr/bin/env bash
exec "$RUNTIME_PY" "$SCRIPT_DIR/kali_toolkit.py" "\$@"
EOF

    chmod +x "$BIN_DIR/btc-forensics" "$BIN_DIR/btc-forensics-gui" "$BIN_DIR/btc-kali-toolkit" 2>/dev/null || true

    # expose on PATH (best-effort)
    local target="/usr/local/bin"
    if [ ! -w "$target" ]; then
        target="$HOME/.local/bin"
        mkdir -p "$target"
    fi
    for b in btc-forensics btc-forensics-gui btc-kali-toolkit; do
        ln -sf "$BIN_DIR/$b" "$target/$b" 2>/dev/null && ok "linked $target/$b" || true
    done

    case ":$PATH:" in
        *":$target:"*) : ;;
        *) warn "add to your shell rc:  export PATH=\"$target:\$PATH\"" ;;
    esac
}

# ---------------------------------------------------------------------------
# 6. verify
# ---------------------------------------------------------------------------
verify_install() {
    info "verifying imports ..."
    "$PYEXE" - <<'PYEOF' || die "import verification failed"
import sys
import fingerprinter, bitcoin_tools, bip39_words
from bitcoin_tools import BIP39Analyzer, WIFKeyTool
assert BIP39Analyzer.validate_mnemonic(" ".join(["abandon"]*11) + " about")["valid"]
assert WIFKeyTool.decode_wif("KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn")["valid"]
print("    core modules OK (python %d.%d)" % sys.version_info[:2])
try:
    import tkinter  # noqa: F401
    print("    tkinter OK (GUI available)")
except Exception:
    print("    tkinter missing (CLI only)")
PYEOF
    ok "verification passed"
}

# ---------------------------------------------------------------------------
# 7. run
# ---------------------------------------------------------------------------
do_run() {
    local mode="$RUN_MODE"
    if [ "$mode" = "auto" ]; then
        if [ -n "${DISPLAY:-}${WAYLAND_DISPLAY:-}" ] && "$PYEXE" -c 'import tkinter' 2>/dev/null; then
            mode="gui"
        else
            mode="cli"
        fi
    fi

    case "$mode" in
        gui)
            if "$PYEXE" -c 'import tkinter' 2>/dev/null; then
                info "launching GUI ..."
                exec "$PYEXE" "$SCRIPT_DIR/gui.py"
            else
                warn "tkinter not available - running CLI instead"
                mode="cli"
            fi
            ;;
    esac

    case "$mode" in
        cli)
            info "running toolchain probe (CLI) ..."
            "$PYEXE" "$SCRIPT_DIR/fingerprinter.py" --kali-detect || true
            echo
            ok "Engine ready. Try:"
            echo "    btc-forensics --help"
            echo "    btc-forensics --kali-detect"
            echo "    btc-forensics --wif-decode <WIF>"
            echo "    btc-forensics --wallet-dat /path/wallet.dat"
            echo "    btc-forensics-gui          # launch the terminal GUI"
            ;;
        none)
            ok "Install complete (not launching)."
            ;;
    esac
}

# ---------------------------------------------------------------------------
# main
# ---------------------------------------------------------------------------
main() {
    banner
    info "project : $SCRIPT_DIR"
    info "distro  : $DISTRO   pkg-manager: ${PKG_MGR:-none}"

    install_system_packages

    PY_BOOT="$(find_python || true)"
    [ -n "$PY_BOOT" ] || die "Python >= 3.8 not found. Install python3 and re-run."
    ok "using interpreter: $PY_BOOT ($("$PY_BOOT" -c 'import platform;print(platform.python_version())'))"

    install_python_deps "$PY_BOOT"
    build_github_tools
    make_launchers
    verify_install

    echo
    ok "=============================================="
    ok " BTC-Forensics-Engine installation complete"
    ok "=============================================="

    do_run
}

main "$@"
