import textwrap

from seclint import lint_source


def rules(code):
    return [f.rule for f in lint_source(textwrap.dedent(code))]


def test_eval_exec():
    assert rules("eval(x)\nexec(y)") == ["S101", "S101"]


def test_pickle_with_alias():
    assert rules("import pickle as p\np.loads(data)") == ["S102"]


def test_yaml_load():
    assert rules("import yaml\nyaml.load(s)") == ["S103"]
    assert rules("import yaml\nyaml.load(s, Loader=yaml.SafeLoader)") == []
    assert rules("import yaml\nyaml.safe_load(s)") == []


def test_shell_true_through_from_import_alias():
    assert rules("from subprocess import run as r\nr(cmd, shell=True)") == ["S104"]
    assert rules("import subprocess\nsubprocess.run(['ls', '-l'])") == []
    assert rules("import os\nos.system('ls')") == ["S104"]


def test_weak_hashes():
    assert rules("import hashlib\nhashlib.md5(b'x')") == ["S105"]
    assert rules("import hashlib\nhashlib.new('sha1')") == ["S105"]
    assert rules("import hashlib\nhashlib.md5(b'x', usedforsecurity=False)") == []
    assert rules("import hashlib\nhashlib.sha256(b'x')") == []


def test_tls_verification_disabled():
    assert rules("import requests\nrequests.get(url, verify=False)") == ["S106"]
    assert rules("import requests\nrequests.get(url)") == []


def test_random_for_tokens():
    assert rules("import random\nreset_token = random.randint(0, 10**6)") == ["S107"]
    assert rules("import random\ndice = random.randint(1, 6)") == []


def test_hardcoded_secrets():
    assert rules('DB_PASSWORD = "hunter22"') == ["S108"]
    assert rules('password_prompt = ""') == []


def test_mktemp_and_debug():
    assert rules("import tempfile\ntempfile.mktemp()") == ["S109"]
    assert rules("app.run(debug=True)") == ["S110"]


def test_xml_parsing():
    assert rules("import xml.etree.ElementTree as ET\nET.fromstring(body)") == ["S111"]


def test_nosec_suppression():
    assert rules("eval(x)  # nosec") == []
    assert rules("eval(x)  # nosec S105") == ["S101"]
    assert rules("eval(x)  # nosec S101") == []


def test_findings_are_sorted_with_lines():
    findings = lint_source("import os\n\nos.system(a)\neval(b)\n")
    assert [(f.line, f.rule) for f in findings] == [(3, "S104"), (4, "S101")]
