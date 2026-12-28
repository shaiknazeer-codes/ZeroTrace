"""Reviewed, offline explanations. Uploaded rule IDs never select built-in advice."""


def guide(title, issue, impact, first, second, verify):
    return {"title": title, "issue": issue, "impact": impact,
            "fix_steps": [first, second], "verification": verify}


GUIDES = {
    "TLS01": guide(
        "Older connection security protocol",
        "The recorded connection used a version of TLS older than 1.2. TLS protects data in transit.",
        "Older versions have weaker protections and modern browsers may refuse the connection.",
        "Identify where HTTPS is configured, such as the hosting provider or load balancer.",
        "Enable TLS 1.2 and 1.3 where supported. Check client compatibility before disabling older versions.",
        "Confirm the minimum version in the hosting settings and check a fresh connection in the browser."),
    "TLS02": guide(
        "Certificate validation failed",
        "The certificate failed at least one check for dates, site name or trust.",
        "A visitor may see a browser warning or be unable to confirm the site's identity.",
        "Check the certificate dates, names and issuing chain against the recorded observation.",
        "Renew or reissue the certificate if needed. Install the complete chain and confirm automatic renewal.",
        "Open the exact hostname in a fresh browser session. Confirm the certificate is trusted, in date and matches the site."),
    "HDR01": guide(
        "Missing HTTPS enforcement policy (HSTS)",
        "The response lacks a usable Strict-Transport-Security header. This header tells browsers to remember to use HTTPS.",
        "Without a remembered policy, a browser may start a later visit over unencrypted HTTP.",
        "Confirm the hostname and its resources work over HTTPS, including redirects.",
        "Set Strict-Transport-Security on HTTPS responses with a short max-age first. Extend it after testing.",
        "Check the HTTPS response in browser developer tools for a positive max-age and test that pages still load."),
    "HDR02": guide(
        "Missing Content Security Policy",
        "The response lacks an enforcing Content-Security-Policy header that limits where scripts and other resources can load from.",
        "If unsafe content reaches a page, the browser may have fewer restrictions on running unwanted scripts.",
        "List the scripts, styles and services the site needs. Test a policy with Content-Security-Policy-Report-Only.",
        "Resolve unexpected violations, then enforce the tested policy with the Content-Security-Policy header.",
        "Inspect the response for the enforcing header. Test sign-in, forms and key pages for blocked resources."),
    "HDR03": guide(
        "Missing referrer policy header",
        "The response leaves the browser to choose how much of the current page address to share with other sites.",
        "Depending on browser defaults, links may disclose more page information than intended.",
        "Identify links and integrations that rely on referral information.",
        "Set Referrer-Policy to strict-origin-when-cross-origin, or no-referrer if the site needs no referral data.",
        "Follow a test link to another origin and confirm its request omits the original page path and query."),
    "HDR04": guide(
        "Missing content type protection",
        "The response lacks the X-Content-Type-Options header that tells browsers to respect declared file types.",
        "A browser may interpret a file differently from what the application intended.",
        "Check that scripts, styles and downloads have accurate Content-Type headers.",
        "Set X-Content-Type-Options to nosniff on responses from the application or hosting layer.",
        "Confirm the header in the browser network panel and check that scripts and styles still load."),
    "CK01": guide(
        "Cookie without the Secure flag",
        "At least one recorded cookie lacks Secure, the setting that limits transmission to HTTPS.",
        "If an HTTP connection is possible, the browser could send that cookie without encryption.",
        "Identify the affected cookie by name and confirm the site uses HTTPS throughout.",
        "Enable Secure where the server creates or renews the cookie.",
        "Start a fresh session and check the Secure flag in browser storage. Do not copy cookie values."),
    "CK02": guide(
        "Cookie without the HttpOnly flag",
        "At least one recorded cookie can be read by scripts running on the page.",
        "If it contains a session identifier, unwanted scripts could read it. Some preference cookies need script access.",
        "Check what the cookie stores and whether browser scripts genuinely need to read it.",
        "Set HttpOnly on server-managed session cookies. Keep script-readable preferences separate.",
        "Sign in again and check the HttpOnly flag in browser storage. Test sign-in and sign-out without recording values."),
    "CK03": guide(
        "Cookie without an explicit SameSite policy",
        "At least one cookie has no recognized SameSite setting to control when it accompanies cross-site requests.",
        "Browser defaults vary. Sign-in flows or requests from another site may behave differently than intended.",
        "Identify cross-site flows such as payment returns and external sign-in.",
        "Choose Lax or Strict where appropriate. Use None with Secure only when cross-site use is required.",
        "Inspect the new cookie attributes and test sign-in, external redirects and protected forms.")
}

# Only exact, conventional missing-control titles receive conditional recommendations.
NAMES = {
    "HDR01": ("hsts", "strict-transport-security"),
    "HDR02": ("csp", "content security policy", "content-security-policy"),
    "HDR03": ("referrer-policy", "referrer policy"),
    "HDR04": ("x-content-type-options",),
    "CK01": ("secure cookie flag", "secure flag"),
    "CK02": ("httponly cookie flag", "httponly flag"),
    "CK03": ("samesite cookie attribute", "samesite attribute"),
}
ALIASES = {title: code for code, names in NAMES.items() for name in names
           for title in ("missing "+name, name+" missing", "missing "+name+" header",
                         name+" header missing", name+" header not set")}


def explain(source, rule, label):
    if source != "import":
        return GUIDES[rule]
    code = ALIASES.get(" ".join(label.lower().split()))
    if code:
        item = GUIDES[code]
        return {**item, "issue": "The imported title suggests this issue. Confirm it in the original report. "+item["issue"]}
    return guide(
        label,
        "The supplied report flagged this item. The saved record includes its title and count but no technical proof.",
        "The effect on users is unknown until the affected feature and conditions are confirmed.",
        "Use the finding ID to locate the original report. Confirm the affected component, version and environment.",
        "Ask the component owner to test the documented fix in staging before deploying it.",
        "Repeat the original check under the same conditions. Record the result and confirm normal use still works.")


def imported_weakness(category):
    title = category["name"] + " (" + category["cwe"] + ")"
    basis = "the supplied CWE" if category["basis"] == "declared" else "the imported title"
    prefix = f"Classification based on {basis}. ZeroTrace has not verified this claim. "
    if category["cwe"] == "CWE-89":
        return guide(title, prefix + "The report suggests that user input could change a database query.",
                     "An affected query could expose or change records beyond the user's permissions.",
                     "Confirm the affected code path in the source report. Bind values as query parameters instead of joining strings.",
                     "Allow only predefined column names and sort directions. Limit database permissions to the required operations.",
                     "In staging, test normal values and names with apostrophes. Check that the query structure stays fixed and only authorized rows are returned.")
    return guide(title, prefix + "The report suggests the browser could interpret untrusted text as executable content.",
                 "Page content could change or actions could run with a visitor's permissions.",
                 "Review the affected rendering context. Use framework escaping or textContent for plain text.",
                 "Sanitize required rich HTML with a maintained allowlist sanitizer. Use a content security policy as an extra safeguard.",
                 "In staging, render ordinary text containing angle brackets and quotes. Check that it stays text and that approved formatting still works.")


ADVISORY_ACTIONS = {
    "confirmed": "The package version matches an advisory. Confirm it is deployed, review the listed fixes and test a supported update. Rebuild the inventory to check the installed version.",
    "uncertain": "The match needs confirmation. Compare the deployed package name, ecosystem and version with the affected versions in the advisory before changing it.",
    "unknown": "There is too little data to assess this package. Supply its exact package identifier and installed version, then repeat the advisory review.",
    "no_match": "No matching advisory was returned in this review. Keep the inventory current and repeat the review when versions or advisory data change."
}
