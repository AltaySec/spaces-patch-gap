"""Turn (version, features, build date, host) into a verdict per advisory.

Official affected ranges are only ever narrowed, never widened.
"""
from __future__ import annotations

import datetime as dt
import json
import re
from functools import lru_cache
from pathlib import Path

from packaging.requirements import InvalidRequirement, Requirement
from packaging.version import InvalidVersion, Version

from .features import Features

APPLIES, UNCLEAR, NOT = "applies", "unclear", "does_not_apply"
MULTIPART_FIXED = Version("0.0.18")
MULTIPART_DATE = dt.date(2024, 11, 29)     # day after python-multipart 0.0.18 reached PyPI
NEVER_FROM_MODEL = {"FileExplorer", "DateTime"}   # gr.load() of a model never builds these (see gradio/external*.py)
HOSTS = ("spaces", "linux", "windows", "macos")


@lru_cache(None)
def V(s):
    try:
        return Version(s)
    except InvalidVersion:
        return None


@lru_cache(None)
def rules():
    return json.loads((Path(__file__).parent / "rules.json").read_text(encoding="utf-8"))["rules"]


def flagged(rule, v: Version) -> bool:
    """What a version-only scanner says."""
    o = rule["official"]
    if o["introduced"] != "0" and v < V(o["introduced"]):
        return False
    return v < V(o["fixed"]) if o["fixed"] else v <= V(o["last_affected"])


def in_code(rng, v: Version) -> bool:
    return (rng[0] is None or v >= V(rng[0])) and v < V(rng[1])


def has_effect(rule, v: Version, name: str) -> bool:
    """Does this effect of the advisory exist in release v? Some advisories cover two flaws added in different releases."""
    if name not in rule["effect"]:
        return False
    start = (rule.get("effect_from") or {}).get(name)
    return start is None or v >= V(start)


def pinned(requirements: str, package: str):
    """Exact pin of a package in requirements text, or None."""
    for line in (requirements or "").splitlines():
        line = re.split(r"\s+#|\s--", line.strip())[0]
        if not line or line.startswith(("#", "-", "git+", "http")):
            continue
        try:
            r = Requirement(line)
        except InvalidRequirement:
            continue
        if r.name.lower().replace("_", "-") == package:
            for s in r.specifier:
                if s.operator in ("==", "===") and "*" not in s.version:
                    return s.version
    return None


def range_excludes(requirements: str, package: str, v: Version) -> bool:
    """True if a requirement line gives a range (not an exact pin) that rules out v."""
    for line in (requirements or "").splitlines():
        line = re.split(r"\s+#|\s--", line.strip())[0]
        try:
            r = Requirement(line)
        except InvalidRequirement:
            continue
        if r.name.lower().replace("_", "-") == package and r.specifier and not r.specifier.contains(v, prereleases=True):
            return True
    return False


def judge(rule, v: Version, f: Features, built: dt.date | None = None, requirements: str = "", host: str = "spaces"):
    """Return (verdict, reason). Call only for rules where flagged() is true."""
    k = rule["kind"]
    if k == "package":
        return NOT, "not_in_package"
    if k == "os" and host in ("spaces", "linux"):
        return NOT, "other_operating_system"
    if k == "spaces" and host == "spaces":
        return NOT, "disabled_on_spaces"
    if k == "local":
        if host == "spaces":
            return NOT, "local_or_share_only"
        if rule["effect"] == "share tunnel" and not f.share:
            return NOT, "local_or_share_only"
    code, need = rule["code"], rule.get("any_of")
    if code and not in_code(code, v):
        old = rule.get("legacy")
        if not old:
            return NOT, "code_absent"
        if not v < V(old["code"][1]):
            return NOT, "code_absent"
        need = old["any_of"]
        if v < V(old["code"][0]):
            return (UNCLEAR, "old_release") if f.components & set(need) else (NOT, "component_absent")
    if f.installs_gradio:
        return UNCLEAR, "version_changed_at_runtime"
    if k == "operator":
        return UNCLEAR, "owner_action"
    if k == "proxy":
        return UNCLEAR, "proxy_behaviour"
    if not f.uses_gradio:
        return UNCLEAR, "gradio_not_seen"
    if f.unread and (k == "load" or need):
        return UNCLEAR, "code_not_read"     # nothing was read, so "not found" would be a false comfort
    if k == "load":
        return (UNCLEAR, "loads_other_space") if f.loads_space else (NOT, "no_space_loaded")
    if k == "multipart":
        pin = V(pinned(requirements, "python-multipart") or "")
        if v < V("5.4.0"):
            if pin is None:
                if built and built >= MULTIPART_DATE:
                    return NOT, "patched_dependency"
                return UNCLEAR, "build_date"
            if pin >= MULTIPART_FIXED:
                return NOT, "patched_dependency"
    if need and not f.components & set(need):
        if f.loads_space or (f.loads_other and not set(need) <= NEVER_FROM_MODEL):
            return UNCLEAR, "dynamic_interface"
        return NOT, "component_absent"
    if rule.get("flow"):
        return UNCLEAR, "depends_on_app_output"
    if f.auth:
        return UNCLEAR, "login_required"
    return APPLIES, "conditions_met"


def check(version: str, f: Features, scope: str = "main", built=None, requirements: str = "", host: str = "spaces"):
    """[(rule, verdict, reason)] for every advisory a version-only scanner would report.

    On Spaces the sdk_version in README.md decides. If requirements.txt pins another
    Gradio release and the two versions lead to different verdicts, the answer is unclear.
    If it gives a range that rules out sdk_version, every condition that depends on the
    release is unclear.
    """
    v = V(version)
    if v is None:
        raise ValueError(f"not a version: {version!r}")
    other = V(pinned(requirements, "gradio") or "")
    if other == v or host != "spaces":
        other = None
    clash = host == "spaces" and other is None and range_excludes(requirements, "gradio", v)
    out = []
    for r in rules():
        if scope != "all" and r["scope"] != scope:
            continue
        a = judge(r, v, f, built, requirements, host) if flagged(r, v) else None
        if clash and a and r["kind"] not in ("package", "os", "local", "spaces"):
            a = (UNCLEAR, "two_versions")
        if other is not None:
            b = judge(r, other, f, built, requirements, host)[0] if flagged(r, other) else NOT
            if b != (a[0] if a else NOT):
                a = (UNCLEAR, "two_versions")
        if a:
            out.append((r, *a))
    return out


def overall(results) -> str:
    s = {x[1] for x in results}
    return "not_flagged" if not s else APPLIES if APPLIES in s else UNCLEAR if UNCLEAR in s else NOT
