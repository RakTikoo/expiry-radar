// Web parity: run the shipped browser copy (docs/py/expiry_radar.py)
// under Pyodide (Node) over the same fixture directories as
// tools/web_parity_expected.py and compare exit code, stdout and stderr
// exactly (scan path normalised to ROOT on both sides).
// Usage: PYODIDE_DIR=/path/to/node_modules/pyodide node tools/web_parity.mjs /tmp/expiry-expected.json
import { readFileSync, readdirSync, statSync } from "node:fs";
import { pathToFileURL } from "node:url";
import { join } from "node:path";

const dir = process.env.PYODIDE_DIR;
if (!dir) { console.error("set PYODIDE_DIR"); process.exit(2); }
const { loadPyodide } = await import(pathToFileURL(dir + "/pyodide.mjs").href);
const pyodide = await loadPyodide({ indexURL: dir + "/" });

pyodide.FS.mkdir("/pkg");
pyodide.FS.writeFile("/pkg/expiry_radar.py", readFileSync("docs/py/expiry_radar.py", "utf8"));
// expiry_radar.py imports ssl at module level, but only its live-probe
// function uses it; repo scanning never touches it. Pyodide has no ssl
// module, so install a stand-in that fails loudly if it is ever called.
// The web page discloses this; the parity cases below prove the scan
// results are unchanged.
pyodide.runPython([
  "import sys, types",
  "_ssl = types.ModuleType('ssl')",
  "class SSLError(OSError):",
  "    pass",
  "_ssl.SSLError = SSLError",
  "_ssl.CERT_NONE = 0",
  "_ssl.PROTOCOL_TLS_CLIENT = 16",
  "def _no_tls(*a, **k):",
  "    raise RuntimeError('TLS probing is not available in the browser build')",
  "_ssl.SSLContext = _no_tls",
  "sys.modules['ssl'] = _ssl",
  "sys.path.insert(0, '/pkg')",
].join("\n"));

const FIXTURES = [
  "fault_cert_expired",
  "fault_cert_expiring_30d",
  "fault_jwt_expired_2020",
  "fault_epoch_expired",
  "fault_expired_and_expiring_mix",
  "clean_no_artefacts",
  "clean_jwt_far_future",
];

function writeTree(fsPath, hostPath) {
  pyodide.FS.mkdir(fsPath);
  for (const entry of readdirSync(hostPath)) {
    const h = join(hostPath, entry);
    const f = fsPath + "/" + entry;
    if (statSync(h).isDirectory()) writeTree(f, h);
    else pyodide.FS.writeFile(f, readFileSync(h));
  }
}

const expected = JSON.parse(readFileSync(process.argv[2], "utf8"));
let fail = 0, ci = 0;
for (const name of FIXTURES) {
  const want = expected.find((e) => e.case === name);
  const caseMeta = JSON.parse(readFileSync("fixtures/" + name + "/case.json", "utf8"));
  const cdir = "/case" + (ci++);
  pyodide.FS.mkdir(cdir);
  writeTree(cdir + "/scan", "fixtures/" + name);
  pyodide.globals.set("caseNow", caseMeta.now);
  pyodide.globals.set("caseDays", String(caseMeta.days));
  pyodide.globals.set("cdir", cdir);
  const got = JSON.parse(pyodide.runPython([
    "import io, json, os, contextlib",
    "os.chdir(cdir)",
    "import expiry_radar",
    "def _run(extra):",
    "    _o, _e = io.StringIO(), io.StringIO()",
    "    try:",
    "        with contextlib.redirect_stdout(_o), contextlib.redirect_stderr(_e):",
    "            _c = expiry_radar.main(['scan', '--now', caseNow, '--days', caseDays] + extra)",
    "    except SystemExit as _x:",
    "        _c = _x.code if isinstance(_x.code, int) else 3",
    "    return _c, _o.getvalue().replace(os.path.abspath('scan'), 'ROOT'), _e.getvalue().replace(os.path.abspath('scan'), 'ROOT')",
    "_c1, _o1, _e1 = _run([])",
    "_c2, _o2, _e2 = _run(['--json'])",
    "json.dumps({'code': _c1, 'stdout': _o1, 'stderr': _e1, 'json_code': _c2, 'json_stdout': _o2})",
  ].join("\n")));
  const diffs = [];
  for (const k of ["code", "stdout", "stderr", "json_code", "json_stdout"]) {
    if (got[k] !== want[k]) diffs.push(k);
  }
  if (diffs.length) {
    fail++;
    console.log("MISMATCH " + name + ": " + diffs.join(", "));
    if (diffs.includes("stdout")) { console.log("  stdout cpython:", JSON.stringify(want.stdout.slice(0, 400))); console.log("  stdout pyodide:", JSON.stringify(got.stdout.slice(0, 400))); }
    if (diffs.includes("json_stdout")) { console.log("  json cpython:", JSON.stringify(want.json_stdout.slice(0, 300))); console.log("  json pyodide:", JSON.stringify(got.json_stdout.slice(0, 300))); }
  }
}
console.log(`web parity: ${FIXTURES.length - fail}/${FIXTURES.length} cases match`);
process.exit(fail ? 1 : 0);
