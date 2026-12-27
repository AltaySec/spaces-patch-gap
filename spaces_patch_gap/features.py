"""Static reading of app code. Nothing is imported or executed."""
from __future__ import annotations

import ast
import re
import warnings
from dataclasses import dataclass, field

CANON = {
    "json": "JSON", "dataframe": "Dataframe", "numpy": "Dataframe", "matrix": "Dataframe", "list": "Dataframe",
    "pandas": "Dataframe", "array": "Dataframe", "audio": "Audio", "mic": "Audio", "microphone": "Audio",
    "file": "File", "files": "File", "video": "Video", "playablevideo": "Video", "uploadbutton": "UploadButton",
    "model3d": "Model3D", "timeseries": "Timeseries", "fileexplorer": "FileExplorer", "datetime": "DateTime",
}
SUBMODULES = {"components", "inputs", "outputs", "templates", "blocks", "interface", "external"}
PIP_GRADIO = re.compile(r"\bpip3?\b.*?\binstall\b.*?(?<![\w\[/.-])gradio(?=$|[\s\"'=<>~!\[;&|])", re.S)
RUNNERS = {"system", "popen", "run", "call", "check_call", "check_output", "Popen", "main", "getoutput", "getstatusoutput"}


@dataclass
class Features:
    components: set = field(default_factory=set)
    uses_gradio: bool = False
    loads_space: bool = False      # gr.load("spaces/...") or an address we cannot read
    loads_other: bool = False      # gr.load of a model: components are decided at run time
    auth: bool = False
    share: bool = False
    installs_gradio: bool = False
    unread: bool = False           # no app code was given (requirements.txt only)
    unparsed: int = 0


def parse(text: str):
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")        # stray backslashes in other people's strings
        return ast.parse(text.lstrip("\ufeff"))


def canon(name: str):
    return CANON.get(name.lower().replace("_", ""))


class _Reader(ast.NodeVisitor):
    def __init__(self, f: Features):
        self.f, self.mods, self.names, self.assigned = f, set(), {}, {}

    def visit_Import(self, n):
        for a in n.names:
            if a.name.split(".")[0] == "gradio":
                self.f.uses_gradio = True
                self.mods.add(a.asname or "gradio")

    def visit_ImportFrom(self, n):
        if n.module and n.module.split(".")[0] == "gradio" and not n.level:
            self.f.uses_gradio = True
            for a in n.names:
                if a.name in SUBMODULES:
                    self.mods.add(a.asname or a.name)
                elif a.name != "*":
                    self.names[a.asname or a.name] = a.name
                    if canon(a.name):
                        self.f.components.add(canon(a.name))

    def visit_Assign(self, n):
        for t in n.targets:
            if isinstance(t, ast.Name):
                self.assigned.setdefault(t.id, []).append(n.value)
        self.generic_visit(n)

    def chain(self, node):
        """gr.components.JSON -> 'JSON'; None when the root is not gradio."""
        parts = []
        while isinstance(node, ast.Attribute):
            parts.append(node.attr)
            node = node.value
        if not isinstance(node, ast.Name):
            return None
        parts.reverse()
        if node.id in self.mods:
            return [p for p in parts if p not in SUBMODULES]
        if node.id in self.names:
            return [self.names[node.id], *parts]
        return None

    def visit_Attribute(self, n):
        c = self.chain(n)
        if c and canon(c[0]):
            self.f.components.add(canon(c[0]))
        self.generic_visit(n)

    def visit_Call(self, n):
        c = self.chain(n.func) or []
        if c and c[-1] == "load" and c[0] in ("load", "Interface", "Blocks"):
            self._load(n)
        if c and c[-1] in ("Interface", "component", "get_component_instance"):
            nodes = list(n.args[1:3] if c[-1] == "Interface" else n.args[:1])
            nodes += [k.value for k in n.keywords if k.arg in ("inputs", "outputs", "additional_inputs", "additional_outputs")]
            for node in nodes:
                self._strings(node, 0)
        called = n.func.attr if isinstance(n.func, ast.Attribute) else getattr(n.func, "id", None)
        if called in RUNNERS:
            words = " ".join(x.value for a in n.args for x in ast.walk(a) if isinstance(x, ast.Constant) and isinstance(x.value, str))
            if PIP_GRADIO.search(words) or (called == "main" and re.match(r"install\b.*\bgradio(?![\w-])", words)):
                self.f.installs_gradio = True
        if isinstance(n.func, ast.Attribute) and n.func.attr == "launch":
            for k in n.keywords:
                off = isinstance(k.value, ast.Constant) and k.value.value in (None, False)
                if k.arg == "auth" and not off:
                    self.f.auth = True
                if k.arg == "share" and not off:
                    self.f.share = True
        self.generic_visit(n)

    def _strings(self, node, depth):
        for x in ast.walk(node):
            if isinstance(x, ast.Constant) and isinstance(x.value, str) and canon(x.value):
                self.f.components.add(canon(x.value))
            elif isinstance(x, ast.Name) and depth < 3:
                for v in self.assigned.get(x.id, []):
                    if v is not node:
                        self._strings(v, depth + 1)

    def _load(self, n):
        first = n.args[0] if n.args else next((k.value for k in n.keywords if k.arg == "name"), None)
        src = n.args[1] if len(n.args) > 1 else next((k.value for k in n.keywords if k.arg == "src"), None)
        name = first.value if isinstance(first, ast.Constant) and isinstance(first.value, str) else None
        if isinstance(first, ast.JoinedStr) and first.values and isinstance(first.values[0], ast.Constant):
            name = str(first.values[0].value)
        source = src.value if isinstance(src, ast.Constant) else None
        if src is not None and source is None:
            self.f.loads_other = True          # a provider registry object, not a Space
        elif source in ("models", "huggingface") or (name or "").startswith(("models/", "huggingface/", "model/")):
            self.f.loads_other = True
        else:
            self.f.loads_space = True          # a Space, or an address we cannot read


def read_code(files: dict) -> Features:
    """files: {path: text} of the app file and the local modules it imports."""
    f = Features()
    for text in files.values():
        try:
            tree = parse(text)
        except (SyntaxError, ValueError, RecursionError, MemoryError):
            f.unparsed += 1
            _fallback(text, f)
            continue
        r = _Reader(f)
        for node in ast.walk(tree):            # imports first: they may sit below their use
            if isinstance(node, ast.Import):
                r.visit_Import(node)
            elif isinstance(node, ast.ImportFrom):
                r.visit_ImportFrom(node)
            elif isinstance(node, ast.Assign):
                for t in node.targets:
                    if isinstance(t, ast.Name):
                        r.assigned.setdefault(t.id, []).append(node.value)
        try:
            r.visit(tree)
        except RecursionError:
            f.unparsed += 1
            _fallback(text, f)
    return f


def _fallback(text, f):
    if re.search(r"^\s*(import|from)\s+gradio\b", text, re.M):
        f.uses_gradio = True
    for m in re.finditer(r"\b(?:gr|gradio|components|inputs|outputs|templates)\s*\.\s*(\w+)", text):
        if canon(m.group(1)):
            f.components.add(canon(m.group(1)))
    if "Interface" in text:
        for m in re.finditer(r"[\"'](\w+)[\"']", text):
            if canon(m.group(1)):
                f.components.add(canon(m.group(1)))
    if re.search(r"\b(?:gr|gradio|Interface|Blocks)\s*\.\s*load\s*\(", text):
        f.loads_space = True
    if re.search(r"\b(?:system|run|call|Popen|check_call)\s*\([^\n]*pip[^\n]*install[^\n]*(?<![\w\[-])gradio(?![\w-])", text):
        f.installs_gradio = True
    if re.search(r"launch\([^)]*\bauth\s*=\s*(?!None)", text):
        f.auth = True


def local_imports(text: str, here: str, py_files: set) -> list:
    """Repository .py files imported by this file (static, no execution)."""
    base = here.rsplit("/", 1)[0] + "/" if "/" in here else ""
    found = []

    def add(prefix, dotted):
        p = dotted.replace(".", "/")
        for c in (f"{prefix}{p}.py", f"{prefix}{p}/__init__.py"):
            if c in py_files and c not in found:
                found.append(c)
                return True
        return False

    try:
        tree = parse(text)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        for m in re.finditer(r"^\s*(?:from\s+([\w.]+)\s+import|import\s+([\w.]+))", text, re.M):
            mod = (m.group(1) or m.group(2)).strip(".")
            if mod:
                add(base, mod) or add("", mod)
        return found
    for n in ast.walk(tree):
        if isinstance(n, ast.Import):
            for a in n.names:
                add(base, a.name) or add("", a.name)
        elif isinstance(n, ast.ImportFrom):
            prefixes = [base, ""]
            if n.level:
                b = base
                for _ in range(n.level - 1):
                    b = b.rstrip("/").rsplit("/", 1)[0] + "/" if "/" in b.rstrip("/") else ""
                prefixes = [b]
            for pre in prefixes:
                hit = add(pre, n.module) if n.module else False
                for a in n.names:
                    hit = add(pre, (n.module + "." if n.module else "") + a.name) or hit
                if hit:
                    break
    return found
