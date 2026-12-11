# PlatformIO pre-build script: stamps FIRMWARE_VERSION from `git describe` (e.g. v1.0.0, v1.0.0-3-gabc123-dirty).
import subprocess

Import("env")  # noqa: F821  (provided by PlatformIO)


def git_version():
    try:
        return subprocess.check_output(
            ["git", "describe", "--tags", "--always", "--dirty"], stderr=subprocess.DEVNULL, text=True
        ).strip()
    except Exception:
        return "dev"


version = git_version()
env.Append(CPPDEFINES=[("FIRMWARE_VERSION", env.StringifyMacro(version))])  # noqa: F821
print(f"CyberBeacon firmware version: {version}")
