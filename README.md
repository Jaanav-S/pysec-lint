# pysec-lint

A security linter for Python in the spirit of Bandit: it walks the AST and
flags dangerous calls, resolving import aliases so
`from subprocess import run as r; r(cmd, shell=True)` is still caught.
