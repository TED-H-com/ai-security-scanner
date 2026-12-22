"""Exercise the packaged UI in a private Xvfb and D-Bus session on Linux."""

import os
from pathlib import Path
import subprocess
import tempfile
import time

import pyatspi


def wait_for(app, role, name):
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        if app.poll() is not None:
            raise RuntimeError(f"Desktop exited with status {app.returncode}")
        try:
            node = pyatspi.findDescendant(
                pyatspi.Registry.getDesktop(0),
                lambda item: item.getRole() == role and item.name == name,
            )
            if node:
                return node
        except (LookupError, RuntimeError):
            # WebKit replaces accessible nodes during a page transition.
            pass
        time.sleep(0.2)
    raise TimeoutError(f"Desktop did not display {name!r}")


def smoke():
    with tempfile.TemporaryDirectory(prefix="scanner-ui-") as home:
        env = dict(os.environ, HOME=home, LANG="C.UTF-8", LC_ALL="C.UTF-8",
                   NO_AT_BRIDGE="0", GTK_MODULES="gail:atk-bridge", GDK_BACKEND="x11",
                   LIBGL_ALWAYS_SOFTWARE="1", WEBKIT_DISABLE_DMABUF_RENDERER="1")
        for key in ("XDG_CONFIG_HOME", "XDG_CACHE_HOME", "XDG_DATA_HOME", "XDG_STATE_HOME"):
            env.pop(key, None)
        binary = Path(env.get("CARGO_TARGET_DIR", "target")) / "debug" / "ai-security-scanner"
        with subprocess.Popen([binary], env=env, stdin=subprocess.DEVNULL) as app:
            try:
                wait_for(app, pyatspi.ROLE_PUSH_BUTTON, "Scan my environment")
                for button, heading in (
                    ("Settings", "Language"),
                    ("My scans", "No scan projects"),
                    ("Results", "Create or choose a scan project first"),
                    ("New scan", "Company IT environment"),
                ):
                    nav = wait_for(app, pyatspi.ROLE_PUSH_BUTTON, button)
                    if not nav.queryAction().doAction(0):
                        raise RuntimeError(f"Navigation failed for {button}")
                    wait_for(app, pyatspi.ROLE_HEADING, heading)
                    print(f"{button} -> {heading}", flush=True)
            finally:
                app.terminate()
                try:
                    app.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    app.kill()
                    app.wait()


if __name__ == "__main__":
    smoke()
