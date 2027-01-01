"""Install released consumers outside the source tree."""
import json
import os
from pathlib import Path
import subprocess
import sys

HERE = Path(__file__).resolve().parent
MODULE = "github.com/supaapps/platform93"


def run(*args):
    subprocess.run(args, check=True)


def check(actual, expected):
    if actual != expected:
        raise ValueError(f"{actual} != {expected}")


def install(version, pins):
    packages = {f"@supaapps/platform93-{name}": pins[name]
                for name in ("sdk", "server", "events")}
    run("npm", "install", "--ignore-scripts", "--no-audit", "--no-fund",
        "--registry=https://registry.npmjs.org", "--save-exact",
        *(f"{name}@{version}" for name in packages))
    lock = json.loads(Path("package-lock.json").read_text())["packages"]
    for name, integrity in packages.items():
        entry = lock["node_modules/" + name]
        check(entry["version"], version)
        check(entry["integrity"], integrity)

    Path("requirements.txt").write_text(
        f"supaapps-platform93-auth=={version} --hash=sha256:{pins['identity_wheel_sha256']}\n"
        f"supaapps-platform93-webhooks=={version} --hash=sha256:{pins['wheel']}\n")
    run(sys.executable, "-m", "venv", "venv")
    run("venv/bin/pip", "download", "--no-deps", "--only-binary=:all:", "--require-hashes",
        "--index-url=https://pypi.org/simple", "-r", "requirements.txt")
    run("venv/bin/pip", "install", "--only-binary=:all:", "--index-url=https://pypi.org/simple",
        *Path(".").glob("*.whl"))

    Path("composer.json").write_text(json.dumps({"require": {"supaapps/platform93": version}}))
    run("composer", "install", "--no-plugins", "--no-scripts", "--no-interaction",
        "--prefer-dist", "--no-progress")
    pkg = next(p for p in json.loads(Path("composer.lock").read_text())["packages"]
               if p["name"] == "supaapps/platform93")
    check(pkg["version"].removeprefix("v"), version)
    for key in ("dist", "source"):
        check(pkg[key]["reference"], pins["composer"])

    Path("go.mod").write_text(f"module consumer\n\ngo 1.26.0\n\nrequire {MODULE} v{version}\n")
    Path("go.sum").write_text(
        f"{MODULE} v{version} {pins['go']}\n{MODULE} v{version}/go.mod {pins['mod']}\n")
    run("go", "mod", "download", MODULE)
    run("go", "mod", "verify")
    print(f"PASS released artifacts {version}", flush=True)


if __name__ == "__main__":
    os.environ.update(GOWORK="off", GOPROXY="https://proxy.golang.org")
    root = Path(sys.argv[1]).resolve()
    os.chdir(root)
    Path("package.json").write_text("{}")
    run("npm", "install", "--no-audit", "--no-fund", "playwright@1.62.1", "esbuild@0.27.3", "yaml@2.8.3")
    run("node_modules/.bin/playwright", "install", "chromium", "--only-shell")
    for version, pins in json.loads((HERE / "releases.json").read_text()).items():
        print(f"Installing {version}", flush=True)
        (root / version).mkdir(exist_ok=True)
        os.chdir(root / version)
        Path("package.json").write_text("{}")
        install(version, pins)
