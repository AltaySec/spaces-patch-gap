import datetime as dt
import json
from pathlib import Path

import pytest

from spaces_patch_gap.cli import main
from spaces_patch_gap.features import Features, read_code
from spaces_patch_gap.verdict import APPLIES, NOT, UNCLEAR, V, check, overall, pinned, rules

PLAIN = read_code({"app.py": "import gradio as gr\ngr.Interface(f, 'text', 'text').launch()"})


def verdicts(version, f=PLAIN, **kw):
    return {r["cve"]: (v, why) for r, v, why in check(version, f, **kw)}


def test_table_is_complete():
    m = [r for r in rules() if r["scope"] == "main"]
    assert len(m) == 25 and all(r["severity"] in ("HIGH", "CRITICAL") for r in m)
    for r in rules():
        assert r["advisory"].endswith(r["ghsa"]) and r["en"] and r["tr"]
        assert r["official"]["fixed"] or r["official"]["last_affected"]


def test_never_widened():
    """A code range must not reach outside the official range."""
    for r in rules():
        if not r["code"]:
            continue
        lo, hi = r["code"]
        o = r["official"]
        if lo and o["introduced"] != "0":
            assert V(lo) >= V(o["introduced"])
        if o["fixed"]:
            assert V(hi) <= V(o["fixed"])


def test_ci_flaw_never_applies():
    assert verdicts("4.0.0")["CVE-2023-6572"] == (NOT, "not_in_package")


def test_os_rules_depend_on_host():
    assert verdicts("5.10.0")["CVE-2025-23042"][0] == NOT
    assert verdicts("5.10.0", host="windows")["CVE-2025-23042"][0] == APPLIES


def test_newest_advisory_is_off_on_spaces():
    assert verdicts("6.30.0") == {"CVE-2026-134825": (NOT, "disabled_on_spaces")}
    assert verdicts("6.30.0", host="linux")["CVE-2026-134825"][0] == APPLIES


@pytest.mark.parametrize("version,expected", [
    ("3.39.0", APPLIES), ("4.36.0", APPLIES), ("4.44.1", UNCLEAR), ("5.6.0", APPLIES),
    ("5.9.1", NOT), ("6.10.0", NOT), ("6.33.0", "not_flagged"), ("6.20.0", "not_flagged"),
])
def test_plain_text_app(version, expected):
    assert overall(check(version, PLAIN, built=dt.date(2025, 6, 1))) == expected


def test_component_conditions():
    j = read_code({"app.py": "import gradio as gr\ngr.JSON()"})
    assert verdicts("4.30.0", j)["CVE-2024-4941"] == (UNCLEAR, "depends_on_app_output")
    assert verdicts("4.30.0")["CVE-2024-4941"] == (NOT, "component_absent")
    e = read_code({"app.py": "import gradio as gr\ngr.FileExplorer()"})
    assert verdicts("6.10.0", e)["CVE-2026-49119"][0] == APPLIES
    assert verdicts("6.16.0", e) == {}


@pytest.mark.parametrize("name, cve", [("JSON", "CVE-2024-4941"), ("Dataframe", "CVE-2024-10569"), ("Audio", "CVE-2024-10648")])
def test_presence_alone_never_applies_when_the_flaw_needs_the_app_to_return_visitor_input(name, cve):
    f = read_code({"app.py": f"import gradio as gr\ngr.{name}()"})
    assert verdicts("4.30.0", f)[cve] == (UNCLEAR, "depends_on_app_output")
    assert overall(check("4.37.2", f, built=dt.date(2025, 6, 1))) == UNCLEAR


def test_multipart():
    c = "CVE-2024-8966"
    assert verdicts("4.44.1", built=dt.date(2025, 1, 1))[c] == (NOT, "patched_dependency")
    assert verdicts("4.44.1", built=dt.date(2024, 11, 1))[c] == (UNCLEAR, "build_date")
    assert verdicts("4.44.1", requirements="python-multipart==0.0.9")[c][0] == APPLIES
    assert verdicts("5.5.0", built=dt.date(2025, 1, 1))[c][0] == APPLIES
    assert verdicts("5.20.0")[c] == (NOT, "code_absent")


def test_login_and_unknown_code():
    f = Features(uses_gradio=True, auth=True)
    assert overall(check("4.10.0", f)) == UNCLEAR
    assert overall(check("4.10.0", Features())) == UNCLEAR


def test_two_versions():
    same = check("4.10.0", PLAIN, requirements="gradio==4.9.0")
    assert overall(same) == APPLIES
    mixed = check("5.20.0", PLAIN, requirements="gradio==4.9.0")
    assert overall(mixed) == UNCLEAR and any(w == "two_versions" for _, _, w in mixed)


def test_range_that_rules_out_the_sdk_version_is_unclear():
    assert overall(check("4.0.0", PLAIN)) == APPLIES
    assert overall(check("4.0.0", PLAIN, requirements="gradio>=4.44.1")) == UNCLEAR
    assert overall(check("4.0.0", PLAIN, requirements="gradio>=3")) == APPLIES
    assert overall(check("4.0.0", PLAIN, requirements="gradio>=4.44.1", host="linux")) == APPLIES
    assert verdicts("4.0.0", requirements="gradio>=4.44.1")["CVE-2024-34510"][0] == NOT


def test_model_loading_never_builds_a_file_explorer():
    f = read_code({"app.py": "import gradio as gr\ngr.load('models/a/b')"})
    assert verdicts("5.20.0", f)["CVE-2026-49119"] == (NOT, "component_absent")
    assert verdicts("4.30.0", f)["CVE-2024-4941"] == (UNCLEAR, "dynamic_interface")


def test_every_reason_has_text():
    import re
    from spaces_patch_gap import cli, verdict
    used = set(re.findall(r'(?:NOT|UNCLEAR|APPLIES)[^\n]{0,4}, "(\w+)"', Path(verdict.__file__).read_text()))
    assert len(used) >= 17 and used <= set(cli.REASONS["en"]) and set(cli.REASONS["en"]) == set(cli.REASONS["tr"])


def test_pin():
    assert pinned("# x\ngradio==4.1.0  # c\n", "gradio") == "4.1.0"
    assert pinned("gradio[oauth]==4.1.0\n", "gradio") == "4.1.0"
    assert pinned("gradio>=4\ngradio_client==1.0", "gradio") is None


def test_cli(tmp_path, capsys):
    (tmp_path / "README.md").write_text("---\ntitle: x\nsdk: gradio\nsdk_version: 4.10.0\napp_file: main.py\n---\n")
    (tmp_path / "main.py").write_text("import gradio as gr\nfrom ui import build\nbuild()")
    (tmp_path / "ui.py").write_text("import gradio as gr\ndef build():\n    gr.JSON()")
    assert main([str(tmp_path), "--json"]) == 1
    d = json.loads(capsys.readouterr().out)
    assert d["overall"] == APPLIES and {a["cve"]: a["verdict"] for a in d["advisories"]}["CVE-2024-4941"] == UNCLEAR
    r = tmp_path / "requirements.txt"
    r.write_text("gradio==6.34.0\n")
    assert main([str(r), "--lang", "tr"]) == 0
    r.write_text("numpy\n")
    assert main([str(r)]) == 2


def test_checker_has_no_network_code():
    for p in (Path(__file__).parent.parent / "spaces_patch_gap").glob("*.py"):
        s = p.read_text()
        assert not any(w in s for w in ("import requests", "urllib.request", "import socket", "http.client", "huggingface_hub"))


def test_file_read_part_of_file_route_starts_later():
    """CVE-2023-51449 covers two flaws. Only the outgoing-request one exists before 3.33.0."""
    from spaces_patch_gap.verdict import has_effect
    r = next(r for r in rules() if r["cve"] == "CVE-2023-51449")
    assert verdicts("3.20.0")["CVE-2023-51449"][0] == APPLIES
    assert has_effect(r, V("3.20.0"), "outgoing request") and not has_effect(r, V("3.20.0"), "file read")
    assert has_effect(r, V("3.33.0"), "file read") and has_effect(r, V("4.10.0"), "file read")
    assert not has_effect(r, V("4.10.0"), "denial of service")


def test_requirements_only_never_says_component_not_found(tmp_path, capsys):
    """With no app code, rules that depend on the code must stay unclear, not 'does not apply'."""
    r = tmp_path / "requirements.txt"
    r.write_text("gradio==5.23.1\n")
    main([str(r), "--json"])
    got = {a["cve"]: (a["verdict"], a["reason"]) for a in json.loads(capsys.readouterr().out)["advisories"]}
    for cve in ("CVE-2026-49119", "CVE-2026-28416", "CVE-2026-48545"):
        assert got[cve] == (UNCLEAR, "code_not_read")
    assert got["CVE-2026-28414"][0] == NOT
