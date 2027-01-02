"""Generate expected scanner results (CPython) for the web parity run.

Usage: python3 tools/web_parity_expected.py > /tmp/expiry-expected.json

Each case copies one shipped fixture directory into a temp dir (outside
any git repository, so both sides use the plain directory walk) and
runs the scanner with the fixture's own case.json settings. The
absolute scan path printed in the report header is normalised to ROOT
on both sides. The Node script tools/web_parity.mjs runs the same cases
through the browser copy (docs/py/, via Pyodide) and requires the exit
code, stdout and stderr to match exactly after that normalisation.
"""
import contextlib
import io
import json
import os
import shutil
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import expiry_radar  # noqa: E402

FIXTURES = [
    "fault_cert_expired",
    "fault_cert_expiring_30d",
    "fault_jwt_expired_2020",
    "fault_epoch_expired",
    "fault_expired_and_expiring_mix",
    "clean_no_artefacts",
    "clean_jwt_far_future",
]

root = Path(__file__).resolve().parent.parent
out = []
for name in FIXTURES:
    case = json.loads((root / "fixtures" / name / "case.json").read_text())
    with tempfile.TemporaryDirectory() as td:
        scan_dir = Path(td) / "scan"
        shutil.copytree(root / "fixtures" / name, scan_dir)
        old = os.getcwd()
        os.chdir(td)
        try:
            resolved = str(Path("scan").resolve())
            stdout, stderr = io.StringIO(), io.StringIO()
            argv = ["scan", "--now", case["now"], "--days", str(case["days"])]
            try:
                with contextlib.redirect_stdout(stdout), \
                        contextlib.redirect_stderr(stderr):
                    code = expiry_radar.main(argv)
            except SystemExit as exc:
                code = exc.code if isinstance(exc.code, int) else 3
            # JSON mode too: the web page's shareable report is built from it.
            jout = io.StringIO()
            try:
                with contextlib.redirect_stdout(jout), \
                        contextlib.redirect_stderr(io.StringIO()):
                    jcode = expiry_radar.main(argv + ["--json"])
            except SystemExit as exc:
                jcode = exc.code if isinstance(exc.code, int) else 3
        finally:
            os.chdir(old)
    out.append({
        "case": name, "code": code,
        "stdout": stdout.getvalue().replace(resolved, "ROOT"),
        "stderr": stderr.getvalue().replace(resolved, "ROOT"),
        "json_code": jcode,
        "json_stdout": jout.getvalue().replace(resolved, "ROOT"),
    })
print(json.dumps(out))
