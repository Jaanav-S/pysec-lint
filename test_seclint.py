import textwrap

from seclint import lint_source


def rules(code):
    return [f.rule for f in lint_source(textwrap.dedent(code))]
