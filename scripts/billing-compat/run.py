"""Run from the repository root. Never connect to a configured application DB."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

from install import HERE, MODULE, run

ROOT = HERE.parents[1]
BASE = "0.9.1"


def build(work, source, kind):
    replacements = {
        str(source / "internal/httpapi" / f"compat_{name}_test.go"):
        str(HERE / f"{name}.go.txt") for name in ("matrix", kind)
    }
    overlay = work / f"{kind}.json"
    overlay.write_text(json.dumps({"Replace": replacements}))
    subprocess.run(["go", "test", "-mod=readonly", "-overlay", overlay, "-c",
                    "-o", work / kind, "./internal/httpapi"], cwd=source, check=True)


def published_probes(work):
    consumer = work / BASE
    result = subprocess.run(
        [work / "candidate", "-test.v", "-test.run=^Test.*PublishedSDK"],
        env=dict(os.environ, PLATFORM93_PUBLISHED_SDK_DIR=str(consumer),
                 PLATFORM93_RELEASED_SDK=str(consumer / "node_modules/@supaapps/platform93-sdk")),
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    required = {"TestBillingIdentityPublishedSDK", "TestBillingCustomerPublishedSDKDenial",
                "TestPublishedSDKCheckoutSnapshot"}
    passed = {line.split()[2] for line in result.stdout.splitlines()
              if line.startswith("--- PASS: Test")}
    if result.returncode or "--- SKIP:" in result.stdout or not required <= passed:
        print(result.stdout, flush=True)
        raise RuntimeError("incomplete published billing probes")
    for name in sorted(passed):
        print("PASS", BASE, name, flush=True)


def matrix(work):
    # Go matches overlay paths against the physical working directory.
    work = work.resolve()
    os.environ.update(GOWORK="off", CANDIDATE=str(work / "candidate"))
    versions = json.loads((HERE / "releases.json").read_text())
    if not {BASE, "0.9.0", "0.8.0"}.issubset(versions):
        raise RuntimeError("missing release baseline")
    released = Path(subprocess.check_output(
        ["go", "list", "-mod=readonly", "-m", "-f", "{{.Dir}}", MODULE],
        cwd=work / BASE, text=True).strip())
    if released.name != f"platform93@v{BASE}":
        raise RuntimeError("expected released module")
    source = work / "released"
    shutil.copytree(released, source, copy_function=shutil.copyfile)
    shutil.copyfile(HERE / "contracts.mjs", work / "contracts.mjs")
    run("node", work / "contracts.mjs", source, ROOT)
    build(work, source, "baseline")
    build(work, ROOT, "candidate")
    with tempfile.TemporaryDirectory(prefix="billing-", dir="/tmp") as tmp:
        data = Path(tmp) / "data"
        run("initdb", "-D", data, "-U", "owner", "-A", "trust", "--no-locale", "-E", "UTF8")
        run("pg_ctl", "-D", data, "-l", Path(tmp) / "postgres.log",
            "-o", f"-k {tmp} -c listen_addresses='' -F", "-w", "start")
        try:
            run("createuser", "-h", tmp, "-U", "owner", "billing_runtime")
            os.environ.update(PLATFORM93_DATABASE_URL=f"postgres://owner@/postgres?host={tmp}",
                              PLATFORM93_TEST_RUNTIME_URL=f"postgres://billing_runtime@/postgres?host={tmp}")
            for version in versions:
                consumer = work / version
                for file in ("browser.mjs", "machine.mjs", "machine.php", "webhook.py", "machine.go.txt"):
                    shutil.copyfile(HERE / file, consumer / file.removesuffix(".txt"))
                subprocess.run(["go", "build", "-mod=readonly", "-o", "machine", "."],
                               cwd=consumer, check=True)
                os.environ.update(CONSUMER=str(consumer), RELEASE=version)
                result = subprocess.run([work / "baseline", "-test.v", "-test.run=^TestPublishedBilling$"],
                                        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
                incomplete = ("--- SKIP:" in result.stdout or
                              result.stdout.count("--- PASS: TestMigratedBilling") != 3)
                if result.returncode or incomplete:
                    print(result.stdout, flush=True)
                else:
                    for line in result.stdout.splitlines():
                        if line.startswith("PASS "):
                            print(line, flush=True)
                            if os.environ.get("GITHUB_STEP_SUMMARY"):
                                with open(os.environ["GITHUB_STEP_SUMMARY"], "a") as summary:
                                    print("- " + line, file=summary)
                result.check_returncode()
                if incomplete:
                    raise RuntimeError("incomplete billing matrix")
            published_probes(work)
        finally:
            run("pg_ctl", "-D", data, "-m", "immediate", "-w", "stop")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="p93-consumers-") as directory:
        run(sys.executable, HERE / "install.py", directory)
        matrix(Path(directory))
