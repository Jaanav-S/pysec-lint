import textwrap

from seclint import lint_source


def rules(code):
    return [f.rule for f in lint_source(textwrap.dedent(code))]


def test_eval_exec():
    assert rules("eval(x)\nexec(y)") == ["S101", "S101"]


def test_pickle_with_alias():
    assert rules("import pickle as p\np.loads(data)") == ["S102"]
