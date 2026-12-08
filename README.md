# pysec-lint

A security linter for Python in the spirit of Bandit: it walks the AST and
flags dangerous calls, resolving import aliases so
`from subprocess import run as r; r(cmd, shell=True)` is still caught.

## Checks

| ID | Finds | Severity |
|---|---|---|
| S101 | `eval()` / `exec()` | high |
| S102 | `pickle`, `marshal`, `shelve` deserialisation | high |
| S103 | `yaml.load` without a safe loader | high |
| S104 | `shell=True`, `os.system`, `os.popen` | high |
| S105 | MD5 / SHA-1 used for security | medium |
| S106 | TLS verification disabled (`verify=False`) | high |
| S107 | `random` used to make tokens, keys or passwords | medium |
| S108 | Hard-coded passwords and secrets | medium |
| S109 | `tempfile.mktemp` race condition | medium |
| S110 | Flask/Werkzeug debug mode enabled | high |
| S111 | Parsing XML with the standard library (XXE / billion laughs) | low |

## Usage

```
python seclint.py src/
python seclint.py app.py --min-severity medium --json
```

## Suppressing

Add `# nosec` to a line, optionally with the ID: `# nosec S105`.

## How alias resolution works

The linter records every `import` and `from ... import` it sees, then
expands a call's name back to its full dotted path (`r` becomes
`subprocess.run`) before matching rules.

## Tests

```
python -m pytest
```
