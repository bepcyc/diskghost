#!/usr/bin/env bash
# Build the Tauri GUI with two disposable drive rows and click Scan all twice in Xvfb.
# Run from the repository root with the usual Linux Tauri build dependencies.
set -euo pipefail

root=$(mktemp -d)
restore_gui=false
cleanup() {
    local status=$?
    rm -rf -- "$root"
    if "$restore_gui"; then
        # The test build embeds disposable assets in the regular Cargo target directory.
        env -u TAURI_CONFIG cargo build --locked --manifest-path gui/src-tauri/Cargo.toml || status=1
    fi
    return "$status"
}
trap cleanup EXIT
mkdir -p "$root"/{home,adhoc,indexed,runtime}
chmod 700 "$root/runtime"
cp -R gui/ui "$root/ui"
printf 12345 > "$root/adhoc/first"
printf 345678901 > "$root/indexed/first"
touch -d '1 minute ago' "$root/indexed/first"

python3 - "$root" <<'PY'
import json
from pathlib import Path
import sys

root = Path(sys.argv[1])
app = root / "ui/app.js"
source = app.read_text()
original = "const { invoke } = window.__TAURI__.core;"
assert source.count(original) == 1
rows = [
    dict(path=str(root / kind), label=kind, kind="fixed", total=1024, free=1014, indexed=kind == "indexed")
    for kind in ("adhoc", "indexed")
]
source = source.replace(original, f"""
const {{ invoke: invokeNative }} = window.__TAURI__.core;
const invoke = (command, args) => command === "list_drives"
  ? Promise.resolve({json.dumps(rows)})
  : invokeNative(command, args);
""")
app.write_text(source + """
let contentOrigin = null;
document.addEventListener("mousemove", (event) => {
  contentOrigin = [event.screenX - event.clientX, event.screenY - event.clientY];
}, { once: true });
let reported = "";
setInterval(async () => {
  const button = $("btn-scan-all");
  if (button.disabled || drives.length !== 2) return;
  const target = button.getBoundingClientRect();
  const proof = {
    origin: contentOrigin,
    x: Math.round(target.x + target.width / 2),
    y: Math.round(target.y + target.height / 2),
    jobs: jobs.map(({ kind, root, run, state, view, summary, error }) => ({
      kind, root, run, state, error,
      files: view?.total_files,
      bytes: view?.total_size,
      index: summary && {
        seen: summary.seen, new: summary.new, unchanged: summary.unchanged, sampled: summary.sampled,
      },
    })),
  };
  const fingerprint = JSON.stringify(proof);
  if (fingerprint === reported) return;
  reported = fingerprint;
  await invoke("save_settings", { settings: proof });
}, 100);
""")
print(root / "ui")
PY

restore_gui=true
TAURI_CONFIG=$(python3 -c 'import json,sys; print(json.dumps({"build":{"frontendDist":sys.argv[1]}}))' "$root/ui") \
    cargo build --locked --manifest-path gui/src-tauri/Cargo.toml
binary=$(realpath gui/src-tauri/target/debug/diskghost-gui)
# nix develop adds these library paths for linking, not for launching an uninstalled binary.
if [[ -n ${NIX_LDFLAGS:-} ]]; then
    DISKGHOST_TEST_GTK_LIBS=$(printf '%s\n' "$NIX_LDFLAGS" | awk '{
        for (i = 1; i <= NF; i++) if ($i ~ /^-L\//) print substr($i, 3)
    }' | paste -sd:)
    export DISKGHOST_TEST_GTK_LIBS
fi

# This scenario uses neither portals nor other session D-Bus services.
cat >"$root/session.conf" <<'DBUS'
<busconfig>
  <type>session</type>
  <listen>unix:tmpdir=/tmp</listen>
  <policy context="default">
    <allow send_destination="*" eavesdrop="true"/>
    <allow eavesdrop="true"/>
    <allow own="*"/>
  </policy>
</busconfig>
DBUS

env -u WAYLAND_DISPLAY -u SESSION_MANAGER \
    HOME="$root/home" XDG_CONFIG_HOME="$root/home/.config" XDG_DATA_HOME="$root/home/.local/share" \
    XDG_STATE_HOME="$root/home/.local/state" XDG_CACHE_HOME="$root/home/.cache" XDG_RUNTIME_DIR="$root/runtime" \
    GDK_BACKEND=x11 NO_AT_BRIDGE=1 LIBGL_ALWAYS_SOFTWARE=1 WEBKIT_DISABLE_DMABUF_RENDERER=1 PULSE_SERVER="unix:$root/no-audio" \
    xvfb-run -a -s '-screen 0 2560x1440x24' /usr/bin/dbus-run-session --dbus-daemon=/usr/bin/dbus-daemon --config-file="$root/session.conf" -- bash -s -- "$root" "$binary" <<'INNER'
set -euo pipefail
env LD_LIBRARY_PATH="${DISKGHOST_TEST_GTK_LIBS:-${LD_LIBRARY_PATH:-}}" "$2" >"$1/gui.log" 2>&1 &
gui=$!
trap 'kill "$gui" 2>/dev/null || true; wait "$gui" 2>/dev/null || true' EXIT
proof="$XDG_CONFIG_HOME/org.diskghost.app/settings.json"
if ! timeout 20s xdotool search --sync --onlyvisible --pid "$gui" --name '^Diskghost ' > "$1/window"; then
    cat "$1/gui.log" >&2
    exit 1
fi
read -r window < "$1/window"

python3 - "$1" "$proof" "$window" <<'PY'
from pathlib import Path
import json
import subprocess
import sys
import time

root, proof = map(Path, sys.argv[1:3])
window = sys.argv[3]


def wait_for(predicate):
    for _ in range(150):
        try:
            status = json.loads(proof.read_text())
        except (FileNotFoundError, json.JSONDecodeError):
            time.sleep(0.1)
            continue
        if any(job["state"] == "error" for job in status["jobs"]):
            raise AssertionError(status["jobs"])
        if predicate(status):
            return status
        time.sleep(0.1)
    raise AssertionError(f"Timed out: {proof.read_text() if proof.exists() else 'no UI state'}")


def click(status):
    left, top = status["origin"]
    point = [str(left + status["x"]), str(top + status["y"])]
    subprocess.run(["xdotool", "mousemove", *point, "click", "1"], check=True)


def completed(run):
    result = wait_for(lambda status: len(status["jobs"]) == 2
                      and all(j["state"] == "done" and j["run"] == run for j in status["jobs"]))
    print(json.dumps(result["jobs"]), flush=True)
    return result, {job["kind"]: job for job in result["jobs"]}


wait_for(lambda status: status["jobs"] == [])
# Sample a real pointer event in the webview to include the native titlebar offset.
subprocess.run(["xdotool", "mousemove", "--window", window, "500", "400"], check=True)
click(wait_for(lambda status: status["origin"] is not None))
first_status, first = completed(1)
assert first["scan"]["files"] == 1 and first["scan"]["bytes"] == (root / "adhoc/first").stat().st_blocks * 512, first
assert first["index"]["index"]["new"] == 1, first

(root / "adhoc/second").write_text("0123456789abcdefgh")
(root / "indexed/second").write_text("0123456789abcdefgh")
subprocess.run(["touch", "-d", "1 minute ago", str(root / "indexed/second")], check=True)
click(first_status)
_, second = completed(2)
assert second["scan"]["files"] == 2 and second["scan"]["bytes"] == sum(path.stat().st_blocks * 512 for path in (root / "adhoc").iterdir()), second
assert second["index"]["index"] == {"seen": 2, "new": 1, "unchanged": 1, "sampled": 0}, second
print("Scan all launched twice: new files and bytes observed; unchanged index row reused.")
PY
if grep -iE 'warning|critical' "$1/gui.log"; then
    exit 1
fi
INNER
