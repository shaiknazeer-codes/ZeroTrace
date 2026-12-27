from types import SimpleNamespace
import pytest

from app import advisories, packages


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
