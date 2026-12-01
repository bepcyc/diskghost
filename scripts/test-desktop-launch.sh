#!/usr/bin/env bash
# Launch a packaged desktop entry on a private X server and assert it maps a window.
set -euo pipefail

scenario=${2:-fresh}
if [[ $# -lt 1 || $# -gt 2 || ! -r $1 || ! $scenario =~ ^(fresh|duplicate|stale|paste|idle|paste-bus|bus-idle)$ ]]; then
    echo "Usage: $0 /path/to/diskghost-gui.desktop [fresh|duplicate|stale|paste|idle|paste-bus|bus-idle]" >&2
    exit 2
fi
desktop_entry=$(realpath -- "$1")
test_root=$(mktemp -d)
trap 'rm -rf -- "$test_root"' EXIT
mkdir -m 700 "$test_root/home" "$test_root/runtime"
mkdir -p "$test_root/home/.local/share/applications"
ln -s -- "$desktop_entry" "$test_root/home/.local/share/applications/diskghost-gui.desktop"

bus=(/usr/bin/dbus-run-session --dbus-daemon=/usr/bin/dbus-daemon)
if [[ ${DISKGHOST_TEST_MINIMAL_BUS:-1} == 1 ]]; then
    # Keep unrelated desktop services out of the private session.
    mkdir "$test_root/services"
    if [[ $scenario == paste || $scenario == paste-bus ]]; then
        cp /usr/share/dbus-1/services/org.a11y.Bus.service "$test_root/services/"
    fi
    cat >"$test_root/session.conf" <<DBUS
<busconfig>
  <type>session</type>
  <listen>unix:tmpdir=/tmp</listen>
  <servicedir>$test_root/services</servicedir>
  <policy context="default">
    <allow send_destination="*" eavesdrop="true"/>
    <allow eavesdrop="true"/>
    <allow own="*"/>
  </policy>
</busconfig>
DBUS
    bus+=(--config-file="$test_root/session.conf")
fi

env -u WAYLAND_DISPLAY -u SESSION_MANAGER -u NO_AT_BRIDGE -u LOCALE_ARCHIVE \
    HOME="$test_root/home" XDG_CONFIG_HOME="$test_root/home/.config" \
    XDG_DATA_HOME="$test_root/home/.local/share" XDG_STATE_HOME="$test_root/home/.local/state" \
    XDG_CACHE_HOME="$test_root/home/.cache" \
    XDG_SESSION_TYPE=x11 XDG_CURRENT_DESKTOP=GNOME GDK_BACKEND=x11 \
    XDG_RUNTIME_DIR="$test_root/runtime" PULSE_SERVER="unix:$test_root/no-audio" \
    LIBGL_ALWAYS_SOFTWARE=1 \
    xvfb-run -a -s "-screen 0 ${DISKGHOST_TEST_SCREEN:-3440x1440x24}" "${bus[@]}" -- \
    bash -s -- "$test_root" "$scenario" <<'INNER'
set -euo pipefail

no_a11y=${DISKGHOST_TEST_NO_A11Y:-auto}
if [[ $no_a11y == 1 || ( $no_a11y == auto && $2 != paste && $2 != paste-bus ) ]]; then
    export NO_AT_BRIDGE=1 GTK_MODULES=
fi
entry=$XDG_DATA_HOME/applications/diskghost-gui.desktop
bare=${DISKGHOST_TEST_BARE_X11:-0}
launch_from_shell() {
    xdotool key Super+a
    sleep 1
    xdotool type --clearmodifiers Diskghost
    sleep 2
    xdotool key Return
}
if [[ $bare == 1 ]]; then
    gio launch "$entry"
elif [[ -n ${DISKGHOST_TEST_OPENBOX:-} ]]; then
    "$DISKGHOST_TEST_OPENBOX" --sm-disable --startup "touch '$1/window-manager.ready'" \
        >"$1/window-manager.log" 2>&1 &
    window_manager=$!
    trap 'kill "$window_manager" 2>/dev/null || true; wait "$window_manager" 2>/dev/null || true' EXIT
    for ((attempt = 0; attempt < 100; attempt++)); do
        if [[ -f $1/window-manager.ready ]]; then break; fi
        sleep 0.1
    done
    if [[ ! -f $1/window-manager.ready ]]; then
        cat "$1/window-manager.log" >&2
        exit 2
    fi
    gio launch "$entry"
else
    gnome-shell --x11 --sm-disable >"$1/window-manager.log" 2>&1 &
    window_manager=$!
    trap 'kill "$window_manager" 2>/dev/null || true; wait "$window_manager" 2>/dev/null || true' EXIT

    for ((attempt = 0; attempt < 100; attempt++)); do
        if grep -q "GNOME Shell started" "$1/window-manager.log"; then
            break
        fi
        if ! kill -0 "$window_manager" 2>/dev/null; then
            break
        fi
        sleep 0.1
    done
    if ! grep -q "GNOME Shell started" "$1/window-manager.log"; then
        echo "The isolated GNOME window manager did not start" >&2
        cat "$1/window-manager.log" >&2
        exit 2
    fi

    if [[ ${DISKGHOST_TEST_NO_MUTTER_FRAMES:-0} == 1 ]]; then
        frame_pid=
        while read -r child; do
            if [[ $(readlink "/proc/$child/exe" 2>/dev/null) == /usr/libexec/mutter-x11-frames ]] &&
                grep -zFxq "DISPLAY=$DISPLAY" "/proc/$child/environ"; then
                frame_pid=$child
                break
            fi
        done < <(ps -o pid= --ppid "$window_manager" | awk '{print $1}')
        if [[ -z $frame_pid ]]; then
            echo 'Could not verify the private GNOME X11 frame helper' >&2
            exit 2
        fi
        printf 'Stopping private Mutter X11 frame helper PID %s (GNOME PID %s)\n' "$frame_pid" "$window_manager"
        kill -TERM "$frame_pid"
        for ((attempt = 0; attempt < 50; attempt++)); do
            if ! kill -0 "$frame_pid" 2>/dev/null; then break; fi
            sleep 0.1
        done
        if kill -0 "$frame_pid" 2>/dev/null; then
            echo 'Private X11 frame helper remained alive after SIGTERM' >&2
            exit 2
        fi
    fi

    # Activate the installed entry through GNOME's application search.
    launch_from_shell
fi
candidate_windows() {
    local clients hex
    if [[ $bare == 1 ]]; then
        xdotool search --name '^Diskghost ' 2>/dev/null || true
        return
    fi
    clients=$(xprop -root _NET_CLIENT_LIST 2>/dev/null) || return
    [[ $clients == *"window id # "* ]] || return
    clients=${clients#*window id # }
    for hex in $clients; do
        hex=${hex%,}
        [[ $hex =~ ^0x[[:xdigit:]]+$ ]] || continue
        printf '%d\n' "$((16#${hex#0x}))"
    done
}

mapped_window() {
    local window pid details
    while read -r window; do
        details=$(xprop -id "$window" WM_STATE _NET_WM_NAME WM_NAME _NET_WM_PID 2>/dev/null) || continue
        [[ $details == *'= "Diskghost '* ]] || continue
        if [[ $bare != 1 ]]; then
            [[ $details == *"window state: Normal"* ]] || continue
        fi
        pid=$(printf '%s\n' "$details" |
            sed -nE 's/^_NET_WM_PID\(CARDINAL\) = ([0-9]+).*/\1/p' | head -n 1)
        [[ $pid =~ ^[0-9]+$ ]] || continue
        [[ -r /proc/$pid/environ ]] || continue
        if grep -zFxq "GIO_LAUNCHED_DESKTOP_FILE=$entry" "/proc/$pid/environ"; then
            printf '%s %s\n' "$window" "$pid"
        fi
    done < <(candidate_windows)
}

wait_for_window() {
    local records
    for ((attempt = 0; attempt < 125; attempt++)); do
        records=$(mapped_window)
        if [[ -n $records ]]; then
            printf '%s\n' "$records"
            return
        fi
        sleep 0.2
    done
    return 1
}

if ! read -r window pid < <(wait_for_window); then
    echo 'Diskghost did not map its main window within 25 seconds' >&2
    while read -r window; do
        xwininfo -id "$window" | sed -n '/Window id:/p; /Map State/p'
        xprop -id "$window" WM_STATE _NET_WM_STATE _MUTTER_NEEDS_FRAME _NET_FRAME_EXTENTS
        xwininfo -id "$window" -tree | sed -n '/Root window id:/p; /Parent window id:/p'
    done < <(xdotool search --name '^Diskghost ' || true)
    if [[ -f $1/window-manager.log ]]; then tail -20 "$1/window-manager.log" >&2; fi
    exit 1
fi

bus_pid=
if [[ $2 == paste-bus || $2 == bus-idle ]]; then
    bus_pid=$(gdbus call --session --dest org.freedesktop.DBus --object-path /org/freedesktop/DBus \
        --method org.freedesktop.DBus.GetConnectionUnixProcessID org.freedesktop.DBus |
        sed -nE 's/^\(uint32 ([0-9]+),\)$/\1/p')
    if [[ -z $bus_pid || $(ps -p "$bus_pid" -o ppid= | tr -d ' ') != "$PPID" ||
        $(ps -p "$bus_pid" -o comm=) != dbus-daemon ]]; then
        echo 'Could not verify ownership of the private session bus' >&2
        exit 2
    fi
fi

if [[ $2 == fresh ]]; then
    sleep 3
    xwininfo -id "$window" | awk '/Map State: IsViewable/ {print; seen=1} END {exit !seen}'
    printf 'Mapped Diskghost window %s (PID %s)\n' "$window" "$pid"
elif [[ $2 == duplicate ]]; then
    active_window() {
        local xid
        xid=$(xprop -root _NET_ACTIVE_WINDOW | awk '/window id # 0x/ {print $NF}')
        if [[ $xid =~ ^0x[[:xdigit:]]+$ ]]; then
            printf '%d\n' "$xid"
        else
            printf '0\n'
        fi
    }

    wait_for_focus() {
        local expected=$1 stable=0
        for ((attempt = 0; attempt < 75; attempt++)); do
            if [[ $(active_window) == "$expected" ]]; then
                stable=$((stable + 1))
                if ((stable >= 5)); then return 0; fi
            else
                stable=0
            fi
            sleep 0.1
        done
        return 1
    }

    if ! wait_for_focus "$window"; then
        echo 'The first launch did not settle with focus' >&2
        exit 1
    fi
    xdotool windowminimize --sync "$window"
    for ((attempt = 0; attempt < 50; attempt++)); do
        if [[ $(active_window) != "$window" ]] &&
            xprop -id "$window" WM_STATE | grep -q 'window state: Iconic'; then
            break
        fi
        sleep 0.1
    done
    if [[ $(active_window) == "$window" ]] ||
        ! xprop -id "$window" WM_STATE | grep -q 'window state: Iconic'; then
        echo 'Could not verify the primary was minimized before reactivation' >&2
        exit 1
    fi
    if [[ ${DISKGHOST_TEST_GNOME_REPEAT:-0} == 1 ]]; then
        launch_from_shell
    else
        gio launch "$entry"
    fi
    read -r raised_window raised_pid < <(wait_for_window) || {
        echo 'Duplicate launch did not show a window' >&2
        exit 1
    }
    printf 'Duplicate launch showed %s (PID %s), original %s (PID %s)\n' \
        "$raised_window" "$raised_pid" "$window" "$pid"
    if ! wait_for_focus "$window"; then
        echo 'The duplicate activation did not settle with focus on the primary' >&2
        exit 1
    fi
    mapfile -t visible < <(mapped_window)
    active=$(active_window)
    printf 'Active XID %s; %s mapped Diskghost window(s)\n' "$active" "${#visible[@]}"
    [[ $raised_window == "$window" && $raised_pid == "$pid" &&
        $active == "$window" && ${#visible[@]} == 1 ]]
elif [[ $2 == stale ]]; then
    kill -KILL "$pid"
    # X destroys the primary's windows asynchronously after its connection closes.
    # Wait for that destruction before scanning for windows of the replacement.
    for ((attempt = 0; attempt < 50; attempt++)); do
        if ! xwininfo -id "$window" >/dev/null 2>&1; then break; fi
        sleep 0.1
    done
    if xwininfo -id "$window" >/dev/null 2>&1; then
        echo 'The killed Diskghost window is still present' >&2
        exit 1
    fi
    gio launch "$entry"
    read -r reopened_window reopened_pid < <(wait_for_window) || {
        echo 'No window after killing the original instance' >&2
        exit 1
    }
    printf 'Launch after SIGKILL showed %s (PID %s), killed PID %s\n' \
        "$reopened_window" "$reopened_pid" "$pid"
    [[ $reopened_pid != "$pid" ]]
elif [[ $2 == idle || $2 == bus-idle ]]; then
    duration=60
    if [[ $2 == bus-idle ]]; then
        sleep 3
        printf 'Stopping private D-Bus PID %s while GUI PID %s is idle\n' "$bus_pid" "$pid"
        kill -TERM "$bus_pid"
        duration=12
    fi
    for ((second = 0; second < duration; second++)); do
        if ! kill -0 "$pid" 2>/dev/null ||
            ! xwininfo -id "$window" | grep -q 'Map State: IsViewable'; then
            printf 'Diskghost lost its window after %s seconds (PID %s)\n' "$second" "$pid" >&2
            exit 1
        fi
        sleep 1
    done
    printf 'Diskghost stayed running and viewable for %s seconds (PID %s)\n' "$duration" "$pid"
else
    xdotool windowfocus --sync "$window"
    /usr/bin/python3 - "$pid" "$bus_pid" <<'PYTHON'
import os
import signal
import subprocess
import sys
import time

import gi

gi.require_version("Atspi", "2.0")
from gi.repository import Atspi

pid = int(sys.argv[1])
Atspi.init()


def find_named(node, name):
    if node.get_name() == name:
        return node
    for index in range(node.get_child_count()):
        child = node.get_child_at_index(index)
        found = find_named(child, name) if child else None
        if found is not None:
            return found
    return None


def wait_for(name):
    for attempt in range(50):
        os.kill(pid, 0)
        desktop = Atspi.get_desktop(0)
        for index in range(desktop.get_child_count()):
            app = desktop.get_child_at_index(index)
            if app and app.get_process_id() == pid:
                found = find_named(app, name)
                if found is not None:
                    return found
        time.sleep(0.2)
    raise RuntimeError(f"Diskghost control not found: {name}")


button = wait_for("Add location…")
assert button.get_action_iface().do_action(0), "Could not open Add location"
field = wait_for("Path")
component = field.get_component_iface()
assert component.grab_focus(), "Could not focus Add location path"
def set_clipboard(text):
    subprocess.run(
        ["/usr/bin/xclip", "-selection", "clipboard", "-in"],
        input=text.encode(), check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )


def keyboard(*keys):
    subprocess.run(["xdotool", "key", "--clearmodifiers", *keys], check=True)


if sys.argv[2]:
    bus_pid = int(sys.argv[2])
    expected = "adb://fixture:5555//storage/paste proof – Größe"
    set_clipboard(expected)
    print(f"Stopping private D-Bus PID {bus_pid} while the Add location path has focus", flush=True)
    os.kill(pid, 0)
    keyboard("ctrl+a")
    os.kill(bus_pid, signal.SIGTERM)
    keyboard("ctrl+v")
    print("Sent native Ctrl+V to the private X11 display", flush=True)
    time.sleep(0.5)
    os.kill(pid, 0)
    # Copy back through X11, independently of the disconnected accessibility transport.
    set_clipboard("not copied from the field")
    keyboard("ctrl+a", "ctrl+c")
    copied = subprocess.check_output(["/usr/bin/xclip", "-selection", "clipboard", "-out"], text=True)
    assert copied == expected, "The ADB URL did not reach Add location through the X11 Clipboard"
    print(f"Clipboard text reached Add location after private D-Bus shutdown; PID {pid} is alive")
else:
    repeats = int(os.environ.get("DISKGHOST_TEST_PASTE_REPEATS", "1"))
    for index in range(repeats):
        expected = f"/tmp/diskghost paste proof {index} – Größe"
        set_clipboard(expected)
        keyboard("ctrl+a", "ctrl+v")
        for attempt in range(25):
            os.kill(pid, 0)
            if Atspi.Text.get_text(field, 0, -1) == expected:
                break
            time.sleep(0.2)
        else:
            raise RuntimeError(f"Pasted text did not reach Add location on attempt {index + 1}")
    print(f"Clipboard text reached Add location {repeats} time(s); PID {pid} is alive")
PYTHON
fi
INNER
