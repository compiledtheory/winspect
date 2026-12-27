#!/usr/bin/env bash
# Helper to run a local PowerShell script on a remote Windows host over an SSH
# ControlMaster socket. Automatically chooses UTF-16LE Base64 -EncodedCommand
# (when <= 7500 chars) or uploads to %TEMP%, executes, and deletes the temp copy.
#
# Usage:
#   ./run-remote-ps1.sh <user@host> <script.ps1> [extra powershell args...]
#
# Prerequisites (run once in your local terminal to authenticate):
#   ssh -MNf -o ControlPath=/tmp/ssh-win-audit.sock <user@host>

set -euo pipefail

if [[ $# -lt 2 ]]; then
    echo "Usage: $0 <user@host> <script.ps1> [script-args...]" >&2
    exit 1
fi

TARGET="$1"
SCRIPT="$2"
shift 2
SOCK="${SSH_CONTROL_PATH:-/tmp/ssh-win-audit.sock}"

if [[ "$TARGET" == -* ]]; then
    echo "Invalid target host (cannot start with '-'): $TARGET" >&2
    exit 1
fi

if [[ ! -S "$SOCK" ]]; then
    echo "SSH control socket not found at $SOCK." >&2
    echo "Open it first in your local terminal:" >&2
    echo "  ssh -MNf -o ControlPath=$SOCK -- $TARGET" >&2
    exit 1
fi

if [[ ! -f "$SCRIPT" ]]; then
    echo "Script not found: $SCRIPT" >&2
    exit 1
fi

if [[ $# -eq 0 ]] && command -v python3 >/dev/null 2>&1; then
    B64=$(python3 -c 'import base64,sys; print(base64.b64encode(open(sys.argv[1],"rb").read().decode("utf-8").encode("utf-16le")).decode())' "$SCRIPT")
    if [[ ${#B64} -le 7500 ]]; then
        exec ssh -o ControlPath="$SOCK" -o BatchMode=yes -- "$TARGET" \
            "powershell -NoProfile -ExecutionPolicy Bypass -EncodedCommand $B64"
    fi
fi

# Safely quote extra PowerShell arguments for cmd.exe / PowerShell invocation
QUOTED_ARGS=""
for arg in "$@"; do
    case "$arg" in
        *$'\n'*|*$'\r'*)
            echo "Refusing argument containing newline character." >&2
            exit 1
            ;;
    esac
    # Reject cmd.exe metacharacters that can break out of double-quoted strings
    if [[ "$arg" == *['"%!&|<>^']* ]]; then
        echo "Refusing argument containing unsafe cmd.exe metacharacter: $arg" >&2
        exit 1
    fi
    QUOTED_ARGS="${QUOTED_ARGS} \"${arg}\""
done

# Fallback for larger scripts or scripts with parameters: upload to user home (%USERPROFILE%), run, delete
REMOTE_NAME="ag_tmp_$(date +%s)_$$_${RANDOM}.ps1"
UPLOADED=0

cleanup() {
    if [[ "$UPLOADED" -eq 1 ]]; then
        ssh -o ControlPath="$SOCK" -o BatchMode=yes -o ConnectTimeout=5 -- "$TARGET" \
            "cmd /c del /f /q \"%USERPROFILE%\\${REMOTE_NAME}\" >nul 2>&1" >/dev/null 2>&1 || true
    fi
}
trap cleanup EXIT INT TERM

scp -q -o ControlPath="$SOCK" -o BatchMode=yes -- "$SCRIPT" "${TARGET}:${REMOTE_NAME}"
UPLOADED=1
set +e
ssh -o ControlPath="$SOCK" -o BatchMode=yes -- "$TARGET" \
    "cmd /v:on /c \"powershell -NoProfile -ExecutionPolicy Bypass -File \"%USERPROFILE%\\${REMOTE_NAME}\"${QUOTED_ARGS} & set EC=!ERRORLEVEL! & del /f /q \"%USERPROFILE%\\${REMOTE_NAME}\" >nul 2>&1 & exit /b !EC!\""
RC=$?
set -e
UPLOADED=0
exit "$RC"
