import copy
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "api"))
import contract  # noqa: E402


def codes(result):
    return {i["code"] for i in result["issues"]}


def test_clean_weather_sample_scores_high():
    r = contract.analyze(contract.SAMPLES["weather"]["payload"])
    assert r["overall_score"] >= 90, r["issues"]
    assert r["by_severity"]["critical"] == 0


def test_orders_sample_catches_real_problems():
    r = contract.analyze(contract.SAMPLES["orders"]["payload"])
    found = codes(r)
    assert "readonly-lie" in found          # delete_customer claims read-only
    assert "destructive-unmarked" in found
    assert "secret-in-schema" in found      # api_key with a default value
    assert "required-unknown" in found      # order_id required but undeclared
    assert "name-style" in found            # refundOrder
    assert r["overall_score"] < 70


def test_devops_sample_flags_execution_and_payment():
    r = contract.analyze(contract.SAMPLES["devops"]["payload"])
    found = codes(r)
    assert "code-execution" in found
    assert "payment-not-idempotent" in found


def test_accepts_jsonrpc_tools_list_shape():
    payload = {"jsonrpc": "2.0", "id": 1, "result": contract.SAMPLES["weather"]["payload"]}
    r = contract.analyze(payload)
    assert r["tool_count"] == 2


def test_generated_tests_all_behave_as_expected():
    # Clean contracts: every generated case behaves as expected.
    for key in ("weather", "devops"):
        r = contract.analyze(contract.SAMPLES[key]["payload"])
        assert r["test_summary"]["passed"] == r["test_summary"]["total"], key
    # Broken contract: refundOrder requires undeclared order_id, so even a
    # "valid" payload is rejected — the generated tests expose the bug.
    r = contract.analyze(contract.SAMPLES["orders"]["payload"])
    refund = next(t for t in r["tools"] if t["name"] == "refundOrder")
    valid = [t for t in refund["tests"] if t["kind"].startswith("valid")]
    assert valid and all(not t["passed"] for t in valid)


def test_validator_rejects_wrong_types_and_missing():
    schema = {"type": "object", "additionalProperties": False,
              "properties": {"n": {"type": "integer", "minimum": 1}},
              "required": ["n"]}
    assert contract.validate_payload(schema, {"n": 3}) == []
    assert contract.validate_payload(schema, {})
    assert contract.validate_payload(schema, {"n": "3"})
    assert contract.validate_payload(schema, {"n": 0})
    assert contract.validate_payload(schema, {"n": 3, "extra": 1})


def test_diff_detects_breaking_changes():
    old = contract.SAMPLES["weather"]["payload"]["tools"]
    new = copy.deepcopy(old)
    new[0]["inputSchema"]["properties"]["country"] = {"type": "string"}
    new[0]["inputSchema"]["required"].append("country")          # breaking
    new[1]["inputSchema"]["properties"]["days"]["type"] = "string"  # breaking
    d = contract.diff_tools(old, new)
    assert d["breaking"] == 2
    assert d["compatible"] is False
    assert d["semver_bump"] == "major"


def test_diff_minor_for_optional_addition():
    old = contract.SAMPLES["weather"]["payload"]["tools"]
    new = copy.deepcopy(old)
    new[0]["inputSchema"]["properties"]["language"] = {"type": "string"}
    d = contract.diff_tools(old, new)
    assert d["compatible"] is True
    assert d["semver_bump"] == "minor"


def test_bad_payload_raises_clear_error():
    for bad in ('{"nope": 1}', "[]", "not json"):
        try:
            contract.analyze(bad)
            raise AssertionError(f"expected failure for {bad}")
        except Exception as exc:
            assert str(exc)


def test_duplicate_names_flagged():
    tool = contract.SAMPLES["weather"]["payload"]["tools"][0]
    r = contract.analyze({"tools": [tool, dict(tool)]})
    assert "duplicate-name" in codes(r)
