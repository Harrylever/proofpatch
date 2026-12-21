"""CWE and OWASP ASVS 5.0 tags per flaw class. A fixed lookup, never written by a model.

Keyed by the mapper's sink kind, which is decided by code, not by the model's free-text vuln_type.
ASVS requirement IDs and wording were checked against the OWASP/ASVS repository at tag v5.0.0
(5.0/en: V1 Encoding and Sanitization, V5 File Handling, V13 Configuration, V15 Secure Coding and Architecture). IDs are written in
ASVS's own citation form, v5.0.0-<chapter>.<section>.<requirement>.
"""

ASVS_URL = "https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/{file}"

STANDARDS: dict[str, dict] = {
    "sql": {
        "title": "SQL injection",
        "cwe": ("CWE-89", "Improper Neutralization of Special Elements used in an SQL Command ('SQL Injection')"),
        "asvs": ("v5.0.0-1.2.4", "Data selection or database queries (e.g., SQL, HQL, NoSQL, Cypher) use "
                 "parameterized queries, ORMs, entity frameworks, or are otherwise protected from SQL Injection "
                 "and other database injection attacks.", "0x10-V1-Encoding-and-Sanitization.md"),
    },
    "nosql": {
        "title": "NoSQL injection",
        "cwe": ("CWE-943", "Improper Neutralization of Special Elements in Data Query Logic"),
        "asvs": ("v5.0.0-1.2.4", "Data selection or database queries (e.g., SQL, HQL, NoSQL, Cypher) use "
                 "parameterized queries, ORMs, entity frameworks, or are otherwise protected from SQL Injection "
                 "and other database injection attacks.", "0x10-V1-Encoding-and-Sanitization.md"),
    },
    "eval": {
        "title": "Server-side code injection (eval)",
        "cwe": ("CWE-95", "Improper Neutralization of Directives in Dynamically Evaluated Code ('Eval Injection')"),
        "asvs": ("v5.0.0-1.3.2", "The application avoids the use of eval() or other dynamic code execution "
                 "features. Where there is no alternative, any user input being included must be sanitized "
                 "before being executed.", "0x10-V1-Encoding-and-Sanitization.md"),
    },
    "shell": {
        "title": "OS command injection",
        "cwe": ("CWE-78", "Improper Neutralization of Special Elements used in an OS Command ('OS Command Injection')"),
        "asvs": ("v5.0.0-1.2.5", "The application protects against OS command injection and operating system "
                 "calls use parameterized OS queries or use contextual command line output encoding.",
                 "0x10-V1-Encoding-and-Sanitization.md"),
    },
    "path": {
        "title": "Path traversal",
        "cwe": ("CWE-22", "Improper Limitation of a Pathname to a Restricted Directory ('Path Traversal')"),
        "asvs": ("v5.0.0-5.3.2", "When the application creates file paths for file operations, it uses "
                 "internally generated or trusted data instead of user-submitted filenames, or applies strict "
                 "validation and sanitization to them.", "0x14-V5-File-Handling.md"),
    },
    "env_route": {
        "title": "Route only registered outside production",
        "cwe": ("CWE-489", "Active Debug Code"),
        "asvs": ("v5.0.0-13.4.2", "Debug modes are disabled for all components in production environments to "
                 "prevent exposure of debugging features and information leakage.", "0x22-V13-Configuration.md"),
    },
    "ssrf": {
        "title": "Server-side request forgery (SSRF)",
        "cwe": ("CWE-918", "Server-Side Request Forgery (SSRF)"),
        "asvs": ("v5.0.0-1.2.6", "Server-side requests to user-supplied destinations use an allowlist of "
                 "hosts and protocols and block loopback, link-local, metadata and private network targets.",
                 "0x10-V1-Encoding-and-Sanitization.md"),
    },
    "open_redirect": {
        "title": "Open redirect",
        "cwe": ("CWE-601", "URL Redirection to Untrusted Site ('Open Redirect')"),
        "asvs": ("v5.0.0-1.2.2", "Redirect targets are restricted to trusted relative paths or an allowlist "
                 "and are not taken directly from request parameters.", "0x10-V1-Encoding-and-Sanitization.md"),
    },
    "xss": {
        "title": "Cross-site scripting (XSS)",
        "cwe": ("CWE-79", "Improper Neutralization of Input During Web Page Generation ('Cross-site Scripting')"),
        "asvs": ("v5.0.0-1.2.1", "Untrusted data written into an HTML response is contextually output-encoded "
                 "or built through a safe templating API; raw HTML construction is avoided.",
                 "0x10-V1-Encoding-and-Sanitization.md"),
    },
    "ssti": {
        "title": "Server-side template injection (SSTI)",
        "cwe": ("CWE-1336", "Improper Neutralization of Special Elements Used in a Template Engine"),
        "asvs": ("v5.0.0-1.2.3", "Template source is trusted application code; request input is passed only as "
                 "template data, never compiled as a template.", "0x10-V1-Encoding-and-Sanitization.md"),
    },
    "deserialization": {
        "title": "Unsafe deserialization",
        "cwe": ("CWE-502", "Deserialization of Untrusted Data"),
        "asvs": ("v5.0.0-1.2.7", "Serialized data from untrusted sources is not deserialized with formats or "
                 "APIs that can construct arbitrary objects or execute code; safe data formats are used.",
                 "0x10-V1-Encoding-and-Sanitization.md"),
    },
    "prototype_pollution": {
        "title": "Prototype pollution",
        "cwe": ("CWE-1321", "Improperly Controlled Modification of Object Prototype Attributes ('Prototype Pollution')"),
        "asvs": ("v5.0.0-1.2.8", "Object merging and path-setting helpers reject dangerous keys "
                 "(`__proto__`, `constructor`, `prototype`) and only merge trusted key sets.",
                 "0x10-V1-Encoding-and-Sanitization.md"),
    },
    "dep_cve": {
        "title": "Vulnerable third-party dependency",
        "cwe": ("CWE-1104", "Use of Unmaintained Third Party Components"),
        "asvs": ("v5.0.0-15.2.1", "Verify that the application only contains components which have not breached "
                 "the documented update and remediation time frames.", "0x24-V15-Secure-Coding-and-Architecture.md"),
    },
}

# Plain-language report explanations per sink family (the report also shows the CWE/ASVS tags).
FAMILY_EXPLANATIONS = {
    "sql": "Request input is concatenated into SQL text, so it can change the query instead of being a bound value.",
    "nosql": "Request input becomes part of a database query document, so operators or server-side JavaScript can be injected.",
    "eval": "Request input is evaluated as code, so the server executes attacker-chosen expressions.",
    "shell": "Request input becomes part of an operating-system command, so shell metacharacters can run other commands.",
    "path": "Request input is used to build a filesystem path, so it can escape the intended directory.",
    "env_route": "A route exists only outside production, so debug or test functionality may be reachable where it should not be.",
    "ssrf": "Request input controls a URL the server fetches, so the server can be made to call internal or attacker-chosen destinations.",
    "open_redirect": "Request input controls a redirect destination, so users can be sent to an attacker-chosen site.",
    "xss": "Request input is written into an HTML response without context-appropriate encoding, so attacker script can run in a victim's browser.",
    "ssti": "Request input is compiled as template source, so template expressions chosen by the attacker can execute on the server.",
    "deserialization": "Request input is deserialized with an unsafe format, so crafted bytes can construct objects or execute code.",
    "dep_cve": "A pinned third-party package version matches a published security advisory, so the application ships a known-vulnerable component.",
    "prototype_pollution": "Request-controlled keys reach an object merge or path setter, so the JavaScript object prototype can be modified for other code in the process.",
}


def tags_for(kind: str) -> dict | None:
    """{'title', 'cwe': {id, name, url}, 'asvs': {id, text, url}} for a sink kind, or None if unknown."""
    s = STANDARDS.get(kind)
    if not s:
        return None
    cwe_id, cwe_name = s["cwe"]
    asvs_id, asvs_text, asvs_file = s["asvs"]
    return {
        "title": s["title"],
        "cwe": {"id": cwe_id, "name": cwe_name,
                "url": f"https://cwe.mitre.org/data/definitions/{cwe_id.split('-')[1]}.html"},
        "asvs": {"id": asvs_id, "text": asvs_text, "url": ASVS_URL.format(file=asvs_file)},
        "explanation": FAMILY_EXPLANATIONS.get(kind, ""),
    }
