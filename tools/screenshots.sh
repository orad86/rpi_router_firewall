#!/bin/bash
# Regenerate the README screenshots from the demo server (fake data only).
#
#   bash tools/screenshots.sh
#
# Needs Google Chrome or Chromium (headless). Override with CHROME=/path/to/it.
# Output: docs/images/*.png — open each one and check it before committing.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
OUT="$ROOT/docs/images"
PORT=8099
BASE="http://127.0.0.1:$PORT"

CHROME="${CHROME:-}"
if [ -z "$CHROME" ]; then
    for c in "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome" \
             "$(command -v google-chrome 2>/dev/null || true)" \
             "$(command -v chromium 2>/dev/null || true)" \
             "$(command -v chromium-browser 2>/dev/null || true)"; do
        [ -n "$c" ] && [ -x "$c" ] && CHROME="$c" && break
    done
fi
[ -n "$CHROME" ] || { echo "Chrome/Chromium not found; set CHROME=" >&2; exit 1; }

mkdir -p "$OUT"
python3 "$ROOT/tools/demo_server.py" "$PORT" >/dev/null &
SERVER=$!
trap 'kill $SERVER 2>/dev/null || true' EXIT
for _ in $(seq 1 50); do curl -fs -o /dev/null "$BASE/" && break; sleep 0.1; done

shot() {  # name path width height
    "$CHROME" --headless=new --disable-gpu --hide-scrollbars \
        --force-device-scale-factor=2 --window-size="$3,$4" \
        --screenshot="$OUT/$1.png" "$BASE$2" >/dev/null 2>&1
    echo "  $1.png"
}

# The UI is built for phones. Chrome will not lay a page out narrower than about
# 500 CSS px, which is a large phone, so that is the "phone" width here; the
# pages are taken in a tall window and trimmed afterwards.
shot status-phone    /          500  2600
shot clients-phone   /clients   500  2200
shot wifi-log-phone  /events    500  3000
shot settings-phone  /settings  500  2400
shot status-desktop  /          1100 1500

# Crop the empty bottom and shrink (needs Pillow; skipped quietly without it).
python3 "$ROOT/tools/trim_screenshot.py" "$OUT"/*.png
echo "Done. Review every image for real names or addresses before committing."
