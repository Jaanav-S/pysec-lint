"""AST-based security linter for Python."""

import argparse
import ast
import json
import re
import sys
from dataclasses import asdict, dataclass
from pathlib import Path

SEVERITY = {"low": 1, "medium": 2, "high": 3}
SECRET_NAME = re.compile(r"(passw(or)?d|secret|token|api_?key|private_?key)", re.I)
TOKEN_NAME = re.compile(r"(token|secret|passw|key|nonce|salt|otp|session)", re.I)
NOSEC = re.compile(r"#\s*nosec\b\s*([A-Z]\d{3}(?:\s*,\s*[A-Z]\d{3})*)?")

DESERIALIZERS = {"pickle.load", "pickle.loads", "cPickle.loads", "marshal.load", "marshal.loads",
                 "shelve.open", "dill.loads", "jsonpickle.decode"}
SHELL_CALLS = {"os.system", "os.popen", "commands.getoutput"}
SUBPROCESS = {"subprocess.run", "subprocess.call", "subprocess.check_call", "subprocess.check_output", "subprocess.Popen"}
WEAK_HASHES = {"hashlib.md5", "hashlib.sha1"}
REQUESTS = {"requests.get", "requests.post", "requests.put", "requests.patch", "requests.delete",
            "requests.request", "requests.head", "httpx.get", "httpx.post", "httpx.Client"}
XML_PARSERS = {"xml.etree.ElementTree.parse", "xml.etree.ElementTree.fromstring", "xml.dom.minidom.parse",
               "xml.dom.minidom.parseString", "xml.sax.parse", "lxml.etree.parse", "lxml.etree.fromstring"}
SAFE_YAML_LOADERS = {"SafeLoader", "CSafeLoader", "BaseLoader"}


@dataclass
class Finding:
    path: str
    line: int
    rule: str
    severity: str
    message: str


def keyword(call, name):
    return next((k.value for k in call.keywords if k.arg == name), None)


def is_true(node):
    return isinstance(node, ast.Constant) and node.value is True


def is_false(node):
    return isinstance(node, ast.Constant) and node.value is False


class Linter(ast.NodeVisitor):
    def __init__(self, path, lines):
        self.path = path
        self.lines = lines
        self.aliases = {}
        self.findings = []

    def report(self, node, rule, severity, message):
        match = NOSEC.search(self.lines[node.lineno - 1]) if node.lineno <= len(self.lines) else None
        if match and (not match.group(1) or rule in match.group(1)):
            return
        self.findings.append(Finding(self.path, node.lineno, rule, severity, message))

    def visit_Import(self, node):
        for alias in node.names:
            self.aliases[alias.asname or alias.name.split(".")[0]] = alias.name if alias.asname else alias.name.split(".")[0]
        self.generic_visit(node)

    def visit_ImportFrom(self, node):
        for alias in node.names:
            self.aliases[alias.asname or alias.name] = f"{node.module}.{alias.name}"
        self.generic_visit(node)

    def qualified(self, func):
        parts = []
        while isinstance(func, ast.Attribute):
            parts.append(func.attr)
            func = func.value
        if not isinstance(func, ast.Name):
            return None
        parts.append(self.aliases.get(func.id, func.id))
        return ".".join(reversed(parts))

    def visit_Call(self, node):
        name = self.qualified(node.func) or ""
        if name in ("eval", "exec", "builtins.eval", "builtins.exec"):
            self.report(node, "S101", "high", f"{name}() runs arbitrary code")
        if name in DESERIALIZERS:
            self.report(node, "S102", "high", f"{name} can execute code when loading untrusted data")
        if name in ("yaml.load", "yaml.load_all"):
            loader = keyword(node, "Loader") or (node.args[1] if len(node.args) > 1 else None)
            loader_name = getattr(loader, "attr", getattr(loader, "id", None))
            if loader_name not in SAFE_YAML_LOADERS:
                self.report(node, "S103", "high", "yaml.load without SafeLoader can construct arbitrary objects; use yaml.safe_load")
        if name in SHELL_CALLS or (name in SUBPROCESS and is_true(keyword(node, "shell"))):
            self.report(node, "S104", "high", f"{name} runs a shell; pass an argument list without shell=True")
        if name in WEAK_HASHES or (name == "hashlib.new" and node.args and isinstance(node.args[0], ast.Constant)
                                   and str(node.args[0].value).lower() in ("md5", "sha1")):
            if not is_false(keyword(node, "usedforsecurity")):
                self.report(node, "S105", "medium", "MD5/SHA-1 are broken for security; use SHA-256 or a password hash")
        if name in REQUESTS and is_false(keyword(node, "verify")):
            self.report(node, "S106", "high", "TLS certificate verification is disabled")
        if name == "tempfile.mktemp":
            self.report(node, "S109", "medium", "mktemp is racy; use tempfile.mkstemp or NamedTemporaryFile")
        if name.endswith(".run") and is_true(keyword(node, "debug")):
            self.report(node, "S110", "high", "debug mode exposes an interactive debugger to anyone who can reach the app")
        if name in XML_PARSERS:
            self.report(node, "S111", "low", f"{name} on untrusted XML is risky; consider defusedxml")
        self.generic_visit(node)

    def visit_Assign(self, node):
        names = [t.id for t in node.targets if isinstance(t, ast.Name)]
        names += [t.attr for t in node.targets if isinstance(t, ast.Attribute)]
        value = node.value
        if isinstance(value, ast.Call):
            called = self.qualified(value.func) or ""
            if called.startswith("random.") and any(TOKEN_NAME.search(n) for n in names):
                self.report(node, "S107", "medium", "random is predictable; use the secrets module for security values")
        if (isinstance(value, ast.Constant) and isinstance(value.value, str) and len(value.value) >= 4
                and any(SECRET_NAME.search(n) for n in names)):
            self.report(node, "S108", "medium", f"possible hard-coded secret in '{names[0]}'")
        self.generic_visit(node)


def lint_source(source, path="<string>"):
    linter = Linter(path, source.splitlines())
    linter.visit(ast.parse(source, filename=path))
    return sorted(linter.findings, key=lambda f: (f.line, f.rule))


def main(argv=None):
    parser = argparse.ArgumentParser(description="Security linter for Python")
    parser.add_argument("paths", nargs="+")
    parser.add_argument("--min-severity", choices=SEVERITY, default="low")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)

    findings = []
    for raw in args.paths:
        p = Path(raw)
        for file in (sorted(p.rglob("*.py")) if p.is_dir() else [p]):
            try:
                findings += lint_source(file.read_text(encoding="utf-8"), str(file))
            except SyntaxError as err:
                print(f"{file}: cannot parse: {err.msg}", file=sys.stderr)
    findings = [f for f in findings if SEVERITY[f.severity] >= SEVERITY[args.min_severity]]
    if args.json:
        print(json.dumps([asdict(f) for f in findings], indent=2))
    else:
        for f in findings:
            print(f"{f.path}:{f.line}: {f.rule} [{f.severity}] {f.message}")
        print(f"{len(findings)} issue(s)")
    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main())
