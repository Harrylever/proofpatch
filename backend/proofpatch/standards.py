"""CWE and OWASP ASVS 5.0 tags per flaw class. A fixed lookup, never written by a model.

Keyed by the mapper's sink kind, which is decided by code, not by the model's free-text vuln_type.
ASVS requirement IDs and wording were checked against the OWASP/ASVS repository at tag v5.0.0
(5.0/en: V1 Encoding and Sanitization, V5 File Handling, V13 Configuration). IDs are written in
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
    }
