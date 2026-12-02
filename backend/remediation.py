"""
backend/remediation.py – Security remediations and OWASP descriptions for API-Sentinel.
"""
from __future__ import annotations

OWASP_INFO: dict[str, dict[str, str]] = {
    "API1": {
        "title": "Broken Object Level Authorization (BOLA)",
        "description": "Object-level access controls are missing or improperly validated; attackers manipulate object IDs to access records belonging to other tenants or users.",
        "remediation": "Enforce object-level ownership checks on every request. Validate that the requesting user's identity matches the resource owner (e.g. order.owner_id == current_user.id) at the data layer before querying or updating.",
    },
    "API4": {
        "title": "Unrestricted Resource Consumption",
        "description": "Lack of rate limiting or execution bounds allows excessive traffic that exhausts server CPU, memory, or network bandwidth.",
        "remediation": "Apply sliding-window or token-bucket rate limits per user identity and per IP address. Return HTTP 429 Too Many Requests with a Retry-After header when limits are exceeded.",
    },
    "API6": {
        "title": "Unrestricted Access to Sensitive Business Flows",
        "description": "Automated bots exploit business logic by systematically enumerating sequential IDs, credential stuffing, or bulk scraping.",
        "remediation": "Replace predictable sequential integer IDs with UUIDv4 or encrypted surrogate keys. Implement burst detection, CAPTCHA challenges, or behavioral bot mitigations.",
    },
    "API9": {
        "title": "Improper Inventory Management",
        "description": "Blind spots in API inventory, including undocumented Shadow APIs and outdated, unpatched Zombie API versions still exposed to traffic.",
        "remediation": "Document all live endpoints in openapi/openapi.yaml or remove unlisted routes. For zombie APIs (e.g. /api/v0/), decommission obsolete service handlers and sunset legacy client support.",
    },
}


def get_owasp_description(category: str) -> str:
    """Return the one-line OWASP description for a category code (e.g. 'API1')."""
    info = OWASP_INFO.get(category.upper())
    return info["description"] if info else "OWASP API Security Vulnerability"


def get_remediation(category: str) -> str:
    """Return actionable remediation advice for a category code."""
    info = OWASP_INFO.get(category.upper())
    return info["remediation"] if info else "Implement strict access controls and validate all client input."






"""
backend/remediation.py

Security remediation engine and OWASP API Security Top 10
descriptions for API-Sentinel.

Provides:
- OWASP vulnerability descriptions
- Detailed remediation recommendations
- Security impact explanations
- Implementation guidance
- General remediation fallback
- Structured vulnerability information
"""

from __future__ import annotations

from typing import Any


OWASP_INFO: dict[str, dict[str, str]] = {

    "API1": {
        "title": "Broken Object Level Authorization (BOLA)",
        "description": (
            "Object-level access controls are missing or improperly validated. "
            "Attackers can manipulate object identifiers in API requests to "
            "access, modify, or delete resources belonging to other users or tenants."
        ),
        "impact": (
            "Unauthorized data exposure, account compromise, cross-tenant data "
            "access, and unauthorized modification or deletion of sensitive records."
        ),
        "remediation": (
            "Enforce object-level ownership checks on every request. Validate "
            "that the requesting user's identity matches the resource owner "
            "(e.g. order.owner_id == current_user.id) at the data layer before "
            "querying, updating, or deleting any resource. Never rely only on "
            "client-side authorization."
        ),
        "best_practice": (
            "Implement centralized authorization middleware, deny access by "
            "default, and add automated tests for cross-user and cross-tenant access."
        ),
    },

    "API2": {
        "title": "Broken Authentication",
        "description": (
            "Authentication mechanisms are improperly implemented, allowing "
            "attackers to compromise credentials, exploit weak passwords, "
            "abuse tokens, or impersonate legitimate users."
        ),
        "impact": (
            "Account takeover, unauthorized API access, identity theft, "
            "and exposure of confidential user information."
        ),
        "remediation": (
            "Implement strong authentication mechanisms using secure password "
            "hashing such as Argon2id or bcrypt. Enforce multi-factor authentication, "
            "secure session management, token expiration, and refresh-token rotation. "
            "Protect login endpoints against brute-force attacks."
        ),
        "best_practice": (
            "Never store plaintext passwords. Use short-lived access tokens, "
            "secure token storage, and revoke compromised sessions immediately."
        ),
    },

    "API3": {
        "title": "Broken Object Property Level Authorization",
        "description": (
            "APIs expose sensitive object properties or allow unauthorized "
            "modification of fields that users should not be able to access."
        ),
        "impact": (
            "Sensitive information disclosure, privilege escalation, and "
            "unauthorized modification of account or business-critical properties."
        ),
        "remediation": (
            "Implement property-level authorization and explicitly define "
            "which fields users can read or modify. Use allowlisted request "
            "schemas and response serializers. Prevent mass assignment of "
            "sensitive properties such as role, is_admin, and account_status."
        ),
        "best_practice": (
            "Use separate request and response schemas for different user roles. "
            "Never automatically bind all client-supplied fields to database models."
        ),
    },

    "API4": {
        "title": "Unrestricted Resource Consumption",
        "description": (
            "Lack of rate limiting, request-size restrictions, or execution "
            "bounds allows excessive traffic that exhausts server CPU, memory, "
            "database connections, or network bandwidth."
        ),
        "impact": (
            "Denial of service, increased infrastructure costs, service outages, "
            "and degraded API performance."
        ),
        "remediation": (
            "Apply sliding-window or token-bucket rate limits per user identity "
            "and IP address. Restrict request payload sizes, pagination limits, "
            "file uploads, and expensive operations. Return HTTP 429 Too Many "
            "Requests with a Retry-After header when limits are exceeded."
        ),
        "best_practice": (
            "Monitor resource consumption, configure request timeouts, and "
            "apply appropriate limits to expensive database queries and endpoints."
        ),
    },

    "API5": {
        "title": "Broken Function Level Authorization",
        "description": (
            "Authorization checks are missing or incorrectly implemented "
            "at the function or endpoint level, allowing ordinary users to "
            "execute administrative or privileged operations."
        ),
        "impact": (
            "Privilege escalation, unauthorized administrative actions, "
            "configuration changes, and compromise of critical API functionality."
        ),
        "remediation": (
            "Implement role-based or attribute-based access control for every "
            "sensitive endpoint. Verify permissions on the server side before "
            "executing administrative operations. Deny access by default and "
            "separate administrative routes from standard user functionality."
        ),
        "best_practice": (
            "Maintain centralized permission policies and regularly test "
            "authorization boundaries across all user roles."
        ),
    },

    "API6": {
        "title": "Unrestricted Access to Sensitive Business Flows",
        "description": (
            "Automated bots exploit sensitive business processes by performing "
            "bulk account creation, credential stuffing, automated purchases, "
            "sequential ID enumeration, or large-scale data scraping."
        ),
        "impact": (
            "Financial losses, fraudulent transactions, inventory manipulation, "
            "account abuse, and disruption of legitimate business operations."
        ),
        "remediation": (
            "Implement business-flow-specific rate limits, behavioral analysis, "
            "abuse detection, and automated bot mitigation. Apply CAPTCHA or "
            "additional verification where appropriate. Monitor unusual request "
            "patterns and restrict repeated sensitive operations."
        ),
        "best_practice": (
            "Use transaction limits, anomaly detection, audit logging, and "
            "risk-based verification for sensitive business workflows."
        ),
    },

    "API7": {
        "title": "Server Side Request Forgery (SSRF)",
        "description": (
            "An API accepts user-controlled URLs or remote resource references "
            "without sufficient validation, allowing attackers to make the "
            "server send requests to unintended internal or external systems."
        ),
        "impact": (
            "Internal network exposure, cloud metadata theft, unauthorized "
            "service access, and potential compromise of internal infrastructure."
        ),
        "remediation": (
            "Validate and allowlist destination hosts, protocols, and ports. "
            "Block requests to loopback, private, link-local, and cloud metadata "
            "addresses. Disable unnecessary redirect following and validate "
            "resolved IP addresses to mitigate DNS rebinding."
        ),
        "best_practice": (
            "Use outbound network restrictions and dedicated request-handling "
            "services for user-supplied URLs."
        ),
    },

    "API8": {
        "title": "Security Misconfiguration",
        "description": (
            "APIs contain insecure default settings, unnecessary exposed "
            "services, verbose error messages, missing security headers, "
            "or incorrectly configured access controls."
        ),
        "impact": (
            "Information disclosure, unauthorized access, increased attack "
            "surface, and exposure of sensitive infrastructure details."
        ),
        "remediation": (
            "Disable debug mode in production, remove unused endpoints, "
            "configure secure HTTP headers, enforce TLS, restrict CORS "
            "origins, and prevent sensitive information from appearing in "
            "error responses. Regularly review server and framework configurations."
        ),
        "best_practice": (
            "Use hardened deployment configurations, security baselines, "
            "dependency updates, and automated configuration audits."
        ),
    },

    "API9": {
        "title": "Improper Inventory Management",
        "description": (
            "Blind spots in API inventory include undocumented shadow APIs, "
            "outdated service versions, forgotten endpoints, and unpatched "
            "zombie API versions that remain accessible."
        ),
        "impact": (
            "Exposure of outdated functionality, exploitation of unpatched "
            "vulnerabilities, unauthorized access, and an expanded attack surface."
        ),
        "remediation": (
            "Maintain an accurate inventory of all live API endpoints and "
            "versions. Document endpoints in OpenAPI specifications, identify "
            "shadow APIs, and remove obsolete routes. Decommission zombie "
            "APIs such as /api/v0/ and implement controlled API version sunset policies."
        ),
        "best_practice": (
            "Perform regular endpoint discovery, maintain API ownership records, "
            "and continuously monitor externally exposed API services."
        ),
    },

    "API10": {
        "title": "Unsafe Consumption of APIs",
        "description": (
            "Applications trust data received from third-party APIs without "
            "proper validation, sanitization, or security verification."
        ),
        "impact": (
            "Injection vulnerabilities, malicious data processing, service "
            "compromise, and exploitation through trusted external integrations."
        ),
        "remediation": (
            "Validate and sanitize all third-party API responses. Enforce "
            "strict schemas, verify TLS certificates, configure request timeouts, "
            "and restrict external service permissions. Never assume that "
            "data received from a trusted API is automatically safe."
        ),
        "best_practice": (
            "Use schema validation, dependency monitoring, secure integration "
            "patterns, and controlled outbound communication."
        ),
    },
}


def get_owasp_description(category: str) -> str:
    """Return the OWASP vulnerability description."""
    info = OWASP_INFO.get(category.upper().strip())
    return (
        info["description"]
        if info
        else "OWASP API Security Vulnerability: Further investigation required."
    )


def get_remediation(category: str) -> str:
    """Return actionable remediation advice."""
    info = OWASP_INFO.get(category.upper().strip())
    return (
        info["remediation"]
        if info
        else (
            "Implement strict access controls, validate all client input, "
            "review API security configurations, and perform a security assessment."
        )
    )


def get_owasp_title(category: str) -> str:
    """Return the OWASP vulnerability title."""
    info = OWASP_INFO.get(category.upper().strip())
    return info["title"] if info else "Unknown OWASP Category"


def get_owasp_impact(category: str) -> str:
    """Return the potential security impact."""
    info = OWASP_INFO.get(category.upper().strip())
    return (
        info["impact"]
        if info
        else "Potential unauthorized access, data exposure, or service disruption."
    )


def get_best_practice(category: str) -> str:
    """Return recommended security best practices."""
    info = OWASP_INFO.get(category.upper().strip())
    return (
        info["best_practice"]
        if info
        else "Follow secure coding practices and conduct regular security testing."
    )


def get_owasp_info(category: str) -> dict[str, Any]:
    """
    Return complete OWASP information for a category.

    Returns an empty dictionary for unsupported categories.
    """
    info = OWASP_INFO.get(category.upper().strip())
    return dict(info) if info else {}


def get_all_owasp_categories() -> list[str]:
    """Return all supported OWASP category codes."""
    return list(OWASP_INFO.keys())


def get_all_remediations() -> dict[str, dict[str, str]]:
    """Return the complete OWASP remediation database."""
    return {
        category: dict(info)
        for category, info in OWASP_INFO.items()
    }

