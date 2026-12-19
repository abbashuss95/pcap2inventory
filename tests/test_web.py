"""The browser page runs this same Python inside Pyodide; check it works in CPython too."""

import base64
import json

import build_web

from conftest import DEMO


def test_page_embeds_package_and_demo():
    page = build_web.build()
    assert f"pyodide/v{build_web.PYODIDE_VERSION}/full/pyodide.js" in page
    assert base64.b64encode(DEMO.read_bytes()).decode()[:200] in page
    assert "PKG_B64_VALUE" not in page and "DEMO_B64_VALUE" not in page


def test_page_python_runs(tmp_path):
    lib = tmp_path / "lib"
    ns = {"PKG_B64": base64.b64encode(build_web.package_zip()).decode()}
    exec(build_web.BOOTSTRAP.replace("/home/pyodide/lib", str(lib)), ns)  # noqa: S102 - our own code
    assert (lib / "pcap2inventory" / "data" / "oui.tsv.gz").exists()
    exec(build_web.RUN, ns)  # noqa: S102
    res = json.loads(ns["run_capture"](str(DEMO), str(tmp_path / "out")))
    assert "report.html" in res["files"] and res["summary"]["assets"] == 19
