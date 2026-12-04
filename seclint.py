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
