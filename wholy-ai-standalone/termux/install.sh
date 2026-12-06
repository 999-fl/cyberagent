#!/data/data/com.termux/files/usr/bin/bash
set -euo pipefail

if [[ -z "${PREFIX:-}" || ! -x "$PREFIX/bin/pkg" ]]; then
    echo "Run this installer from Termux, not from a desktop shell." >&2
    exit 1
fi

APP_DIR="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
case "$APP_DIR/" in
    "$HOME"/*) ;;
    *)
        echo "Keep the app under Termux's private home directory ($HOME); shared Android storage cannot run its virtualenv reliably." >&2
        exit 1
        ;;
esac

"$PREFIX/bin/pkg" install -y python python-cryptography termux-services termux-api

if [[ ! -x "$APP_DIR/.venv/bin/python" ]] || ! "$APP_DIR/.venv/bin/python" -c 'import cryptography' >/dev/null 2>&1; then
    "$PREFIX/bin/python" -m venv --clear --system-site-packages "$APP_DIR/.venv"
fi
"$APP_DIR/.venv/bin/python" -c 'import cryptography' >/dev/null

mkdir -p "$HOME/.config/wholy-ai" "$HOME/.local/share/wholy-ai" "$PREFIX/var/service/wholy-ai/log"
printf '%s\n' "$APP_DIR" > "$HOME/.config/wholy-ai/app-dir"
chmod 600 "$HOME/.config/wholy-ai/app-dir"
install -m 755 "$APP_DIR/termux/service/run" "$PREFIX/var/service/wholy-ai/run"
install -m 755 "$APP_DIR/termux/service/log/run" "$PREFIX/var/service/wholy-ai/log/run"

mkdir -p "$HOME/.termux/boot"
install -m 700 "$APP_DIR/termux/boot/start-services" "$HOME/.termux/boot/start-services"

export SVDIR="$PREFIX/var/service"
export LOGDIR="$PREFIX/var/log"
if [[ -r "$PREFIX/etc/profile.d/start-services.sh" ]]; then
    # shellcheck disable=SC1091
    . "$PREFIX/etc/profile.d/start-services.sh"
fi
"$PREFIX/bin/sv-enable" wholy-ai
"$PREFIX/bin/sv" up wholy-ai

printf '\nWholy AI is starting at http://127.0.0.1:8765\n'
printf 'Manage it with: %s/termux/wholy {start|stop|restart|status|logs}\n' "$APP_DIR"
printf 'For boot startup, install and open Termux:Boot once, then disable battery optimization for Termux.\n'
