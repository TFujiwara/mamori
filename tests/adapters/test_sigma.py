"""Tests del adaptador Sigma (borradores de reglas, nivel 1)."""

import re

import pytest
import yaml

from mamori.adapters.sigma import REQUIRED_FIELDS, SigmaAdapter


def test_draft_rule_is_valid_yaml():
    adapter = SigmaAdapter()
    text = adapter.draft_rule(
        title="Regla de prueba",
        description="Detecta X",
        logsource={"category": "process_creation", "product": "windows"},
        detection={
            "selection": {"CommandLine|contains": "mimikatz"},
            "condition": "selection",
        },
        author="tester",
        references=["https://attack.mitre.org/techniques/T1003/"],
        tags=["attack.credential-access"],
    )
    rule = yaml.safe_load(text)
    assert rule["status"] == "test"
    assert rule["author"] == "tester"
    assert re.match(r"\d{4}-\d{2}-\d{2}", rule["date"])
    assert rule["references"] == ["https://attack.mitre.org/techniques/T1003/"]
    assert adapter.validate(rule) == []


@pytest.mark.parametrize("kwargs, match", [
    ({"detection": {}}, "detection"),
    ({"logsource": "no-dict", "detection": {"s": {"a": 1}, "condition": "s"}}, "logsource"),
    ({"detection": {"s": {"a": 1}, "condition": "s"}, "level": "urgent"}, "level"),
])
def test_draft_rejects_invalid_rules(kwargs, match):
    adapter = SigmaAdapter()
    base = {
        "title": "t",
        "description": "d",
        "logsource": {"category": "process_creation"},
        "detection": {"selection": {"CommandLine|contains": "x"}, "condition": "selection"},
    }
    base.update(kwargs)
    with pytest.raises(ValueError, match=match):
        adapter.draft_rule(**base)


def test_validate_reports_missing_contributing_fields():
    adapter = SigmaAdapter()
    problems = adapter.validate({"title": "solo el título"})
    missing = {f"falta el campo '{f}'" for f in REQUIRED_FIELDS if f != "title"}
    assert missing.issubset(set(problems))


def test_shipped_rules_are_valid():
    adapter = SigmaAdapter()
    rules = adapter.list_rules()
    assert rules, "rules/ debería traer al menos una regla"
    for name in rules:
        assert adapter.validate(adapter.read(name)) == [], f"la regla {name} es inválida"


def test_read_cannot_escape_rules_dir():
    adapter = SigmaAdapter(rules_dir="/tmp/mamori_sigma_test")
    # El nombre se reduce a su último segmento: nunca sale de rules_dir.
    with pytest.raises(FileNotFoundError):
        adapter.read("../../etc/passwd")


def test_write_denied():
    adapter = SigmaAdapter()
    with pytest.raises(PermissionError, match="escritura"):
        adapter.write(rule="x", action="deploy")
