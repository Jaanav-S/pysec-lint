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
