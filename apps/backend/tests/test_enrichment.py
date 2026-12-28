from types import SimpleNamespace
import pytest

from app import advisories, packages


def test_conservative_import_categories():
    from app.weaknesses import classify
    for label in ["XSS", "Reflected XSS", "DOM-based XSS", "Stored Cross-Site Scripting (XSS)"]:
        assert classify(label)["cwe"] == "CWE-79"
    assert classify(" SQLi ")["cwe"] == "CWE-89"
    for label in ["No XSS found", "SQL injection ruled out", "Missing CSP", "XSS prevention"]:
        assert classify(label) is None


def test_gemini_structured_guidance(monkeypatch):
    import json
    from app import assistant
    for name, value in {
        "LLM_ENABLED":"true", "LLM_MODEL":"gemini-3.1-flash-lite",
        "LLM_ENDPOINT":assistant.GEMINI, "GEMINI_API_KEY":"fixture-only",
        "LLM_ALLOWED_HOST":"generativelanguage.googleapis.com",
        "LLM_API_KEY":"wrong-provider",
    }.items():
        monkeypatch.setenv(name,value)

    def exchange(url, body, deadline, key, maximum):
        assert url == assistant.GEMINI and key == "fixture-only"
        assert "store" not in body and body["max_tokens"] == 1300
        schema = body["response_format"]["json_schema"]["schema"]
        assert "$ref" not in json.dumps(schema)
        note = {"text":"Check the policy in staging.", "refs":["E1"]}
        content = json.dumps({"explanation":note,"remediation":[note],"hypotheses":[]})
        return {"choices":[{"finish_reason":"stop","message":{"content":content}}]}

    monkeypatch.setattr(assistant.outbound, "exchange", exchange)
    _, result = assistant.explain({"source":"fixture","checks":[
        {"rule":"HDR02","outcome":"observed","severity":"low"}]},1)
    assert result["explanation"]["refs"] == ["E1"]


@pytest.mark.parametrize("purl,name,group,expected", [
    ("pkg:npm/%40org/tool@1.0.0", "@org/tool", "@org", ("npm","@org/tool")),
    ("pkg:maven/org.demo/widget@1.0.0", "org.demo/widget", "org.demo", ("Maven","org.demo:widget")),
    ("pkg:pypi/lib@1.0.0","lib",None,("PyPI","lib")),
    ("pkg:npm/another@1.0.0","lib",None,None),
    ("pkg:npm/lib@1.0.0?source=x","lib",None,None),
    ("pkg:npm/lib@1.0.1","lib",None,None),
    ("https://fixture.invalid","lib",None,None),
    (None,"lib",None,None)
])
def test_package_profile(purl,name,group,expected):
    component = SimpleNamespace(purl=purl,group=group,version="1.0.0")
    result = packages.coordinate(component,name)
    if expected:
        assert result == {"ecosystem":expected[0],"name":expected[1],"version":"1.0.0"}
    else:
        assert result is None


def test_no_guessing():
    package = {"name":"lib","ecosystem":"npm","version":"1.0.0"}
    entry = {"package":{"name":"lib","ecosystem":"npm"},"versions":["1.0.0"]}
    assert advisories.classify(package, {"affected":[entry],"withdrawn":"2025-01-01"}) == "withdrawn"
    assert advisories.classify(package | {"ecosystem":"PyPI"}, {"affected":[entry]}) == "uncertain"
    assert advisories.classify(package | {"name":"other"}, {"affected":[entry]}) == "uncertain"
    assert advisories.classify(package, {"affected":[{"package":entry["package"],
        "ranges":[{"type":"SEMVER","events":[{"introduced":"0"}]}]}]}) == "uncertain"
    assert advisories.classify(package, {"affected":[entry | {"versions":"1.0.0"}]}) == "uncertain"
