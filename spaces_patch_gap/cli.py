"""Check your own Space folder or requirements.txt. Works offline: no network request is made.

    python -m spaces_patch_gap path/to/your-space
    python -m spaces_patch_gap path/to/requirements.txt --host linux
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import subprocess
import sys
from pathlib import Path

from .features import Features, local_imports, read_code
from .verdict import APPLIES, HOSTS, NOT, UNCLEAR, V, check, overall, pinned

REASONS = {
    "en": {
        "conditions_met": "version, code and the stated conditions all match",
        "not_in_package": "the flaw is not in the installed package",
        "other_operating_system": "needs Windows or macOS",
        "disabled_on_spaces": "switched off inside Spaces by Gradio itself",
        "local_or_share_only": "needs a localhost server or a share tunnel",
        "code_absent": "your release does not contain the affected code",
        "component_absent": "the affected component was not found in your code",
        "patched_dependency": "the affected dependency is already the fixed version",
        "no_space_loaded": "your app does not load another Space",
        "loads_other_space": "your app loads another Space; it applies only if that Space is hostile",
        "dynamic_interface": "part of your interface is built at run time, check by hand",
        "depends_on_app_output": "the component is there; it applies only if a visitor controls what your code returns to it",
        "build_date": "depends on when the environment was built; rebuild to be sure",
        "proxy_behaviour": "depends on how the hosting proxy treats headers",
        "owner_action": "harm needs the owner to open an exported file",
        "login_required": "conditions match, but the app has a login",
        "version_changed_at_runtime": "your code installs Gradio itself at run time",
        "gradio_not_seen": "no Gradio import found in the files that were read",
        "old_release": "very old release, not traced in source",
        "two_versions": "README.md and requirements.txt name different Gradio versions",
        "code_not_read": "no app code was read; pass your Space folder to settle this",
    },
    "tr": {
        "conditions_met": "sürüm, kod ve yazılı koşulların hepsi uyuyor",
        "not_in_package": "kusur kurulan pakette değil",
        "other_operating_system": "Windows ya da macOS gerekiyor",
        "disabled_on_spaces": "Gradio bunu Spaces içinde kendisi kapatıyor",
        "local_or_share_only": "yerel sunucu ya da paylaşım tüneli gerekiyor",
        "code_absent": "sürümünde ilgili kod yok",
        "component_absent": "ilgili bileşen kodunda bulunmadı",
        "patched_dependency": "ilgili bağımlılık zaten düzeltilmiş sürümde",
        "no_space_loaded": "uygulaman başka bir Space yüklemiyor",
        "loads_other_space": "uygulaman başka bir Space yüklüyor; yalnız o Space kötü niyetliyse geçerli",
        "dynamic_interface": "arayüzün bir bölümü çalışırken kuruluyor, elle bak",
        "depends_on_app_output": "bileşen var; yalnız kodunun ona döndürdüğü değeri ziyaretçi belirliyorsa geçerli",
        "build_date": "ortamın kurulduğu güne bağlı; emin olmak için yeniden kur",
        "proxy_behaviour": "barındırma vekilinin başlıklara davranışına bağlı",
        "owner_action": "zarar için sahibinin dışa aktarılan dosyayı açması gerekir",
        "login_required": "koşullar uyuyor ama uygulamada giriş var",
        "version_changed_at_runtime": "kodun Gradio'yu çalışırken kendisi kuruyor",
        "gradio_not_seen": "okunan dosyalarda Gradio kullanımı bulunmadı",
        "old_release": "çok eski sürüm, kaynakta izlenmedi",
        "two_versions": "README.md ile requirements.txt farklı Gradio sürümü yazıyor",
        "code_not_read": "uygulama kodu okunmadı; karar için Space klasörünü ver",
    },
}
HEAD = {
    "en": {APPLIES: "APPLIES", UNCLEAR: "UNCLEAR", NOT: "does not apply",
           "sum": "Gradio {v}: a version scanner reports {n} high or critical advisories. {a} apply to this app, {u} are unclear, {d} do not apply.",
           "none": "Gradio {v}: no high or critical advisory covers this version.",
           "note": "This is a reading of your files, not an exploit test. Updating Gradio is still the right fix.",
           "nov": "No Gradio version found. Add sdk_version to README.md, pin gradio==X in requirements.txt, or pass --version."},
    "tr": {APPLIES: "GEÇERLİ", UNCLEAR: "BELİRSİZ", NOT: "geçersiz",
           "sum": "Gradio {v}: sürüm tarayıcısı yüksek ya da kritik {n} açık bildirir. {a} tanesi bu uygulamada geçerli, {u} tanesi belirsiz, {d} tanesi geçersiz.",
           "none": "Gradio {v}: bu sürümü kapsayan yüksek ya da kritik açık yok.",
           "note": "Bu, dosyalarının okunmasıdır; sömürü testi değildir. Doğru çözüm yine Gradio'yu güncellemek.",
           "nov": "Gradio sürümü bulunamadı. README.md içine sdk_version ekle, requirements.txt içinde gradio==X yaz ya da --version ver."},
}


def front_matter(text: str) -> dict:
    out = {}
    if text.startswith("---"):
        for line in text.split("---", 2)[1].splitlines():
            if ":" in line and not line.startswith((" ", "-", "#")):
                k, _, v = line.partition(":")
                out[k.strip()] = v.split(" #")[0].strip().strip("\"'")
    return out


def load_folder(root: Path):
    meta = front_matter((root / "README.md").read_text("utf-8", "replace")) if (root / "README.md").is_file() else {}
    req = (root / "requirements.txt").read_text("utf-8", "replace") if (root / "requirements.txt").is_file() else ""
    skip = {".git", ".venv", "venv", "node_modules", "site-packages"}
    py = {p.relative_to(root).as_posix() for p in root.rglob("*.py") if not skip & set(p.relative_to(root).parts)}
    app = meta.get("app_file") or "app.py"
    files, queue = {}, [app] if app in py else sorted(py)
    while queue and len(files) < 200:
        name = queue.pop(0)
        if name in files:
            continue
        files[name] = (root / name).read_text("utf-8", "replace")
        queue += local_imports(files[name], name, py)
    return meta.get("sdk_version"), files, req


def last_commit(root: Path):
    try:
        s = subprocess.run(["git", "-C", str(root), "log", "-1", "--format=%cs"], capture_output=True, text=True, timeout=10).stdout.strip()
        return dt.date.fromisoformat(s) if s else None
    except (OSError, ValueError, subprocess.SubprocessError):
        return None


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="spaces_patch_gap", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("path", type=Path, help="your Space folder or a requirements.txt")
    p.add_argument("--version", help="Gradio version, if it is not written in the files")
    p.add_argument("--host", choices=HOSTS, help="where the app runs (default: spaces for a folder, linux for requirements.txt)")
    p.add_argument("--built", type=dt.date.fromisoformat, help="day the environment was last built, YYYY-MM-DD")
    p.add_argument("--lang", choices=("en", "tr"), default="en")
    p.add_argument("--json", action="store_true")
    a = p.parse_args(argv)
    if not a.path.exists():
        p.error(f"no such file or folder: {a.path}")
    t = HEAD[a.lang]
    if a.path.is_dir():
        version, files, req = load_folder(a.path)
        f, built, host = read_code(files), a.built or last_commit(a.path), a.host or "spaces"
    else:
        req = a.path.read_text("utf-8", "replace")
        version, built, host = None, a.built, a.host or "linux"
        f = Features(uses_gradio=True, unread=True)           # no code to read: component and loading rules stay unclear
    version = a.version or version or pinned(req, "gradio")
    if not version or V(version) is None:
        print(t["nov"], file=sys.stderr)
        return 2
    res = check(version, f, built=built, requirements=req, host=host)
    n = {k: sum(x[1] == k for x in res) for k in (APPLIES, UNCLEAR, NOT)}
    if a.json:
        print(json.dumps(dict(gradio=version, host=host, overall=overall(res),
              advisories=[dict(id=r["ghsa"], cve=r["cve"], severity=r["severity"], verdict=v, reason=why, advisory=r["advisory"]) for r, v, why in res]), indent=1))
    else:
        print(t["sum"].format(v=version, n=len(res), a=n[APPLIES], u=n[UNCLEAR], d=n[NOT]) if res else t["none"].format(v=version))
        for r, v, why in sorted(res, key=lambda x: (APPLIES, UNCLEAR, NOT).index(x[1])):
            print(f"  {t[v]:<15} {r['cve']:<16} {r['severity'].lower():<9} {REASONS[a.lang][why]}")
            if v != NOT:
                print(f"  {'':<15} {r['advisory']}")
        print(t["note"])
    return 1 if n[APPLIES] else 0


if __name__ == "__main__":
    sys.exit(main())
