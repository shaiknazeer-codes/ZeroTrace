"""Closed vocabulary for imported claims. No rule IDs or raw evidence select a class."""

SQL = "CWE-89"
XSS = "CWE-79"
LABELS = {SQL: "SQL injection", XSS: "Cross-site scripting"}
TITLES = {
    "sql injection": (SQL, None), "sqli": (SQL, None),
    "sql injection (sqli)": (SQL, None), "cwe-89": (SQL, None),
    "cwe-79": (XSS, None),
}
for kind in ("", "stored", "reflected", "dom-based", "dom"):
    for name in ("xss", "cross-site scripting", "cross site scripting",
                 "cross-site scripting (xss)", "cross site scripting (xss)"):
        TITLES[(kind + " " + name).strip()] = (
            XSS, "DOM-based" if kind.startswith("dom") else kind.capitalize() or None)


def classify(label, declared=None):
    code, variant = TITLES.get(" ".join(label.lower().split()), (None, None))
    if code and declared and code != declared:
        raise ValueError("Conflicting weakness identifiers")
    code = declared or code
    if not code:
        return None
    name = LABELS[code]
    if variant:
        name = variant + " " + name.lower()
    return {"cwe":code, "name":name, "basis":"declared" if declared else "title"}


def describe(row):
    if row["source"] != "import" or row["ruleset"] != "zerotrace-1":
        return row
    checks = []
    for check in row["checks"]:
        category = classify(check["label"], check.get("cwe"))
        checks.append({**check, "category":category} if category else check)
    return {**row, "checks":checks}
