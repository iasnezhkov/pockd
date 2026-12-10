# SPDX-FileCopyrightText: 2026 pockd Contributors
# SPDX-License-Identifier: Apache-2.0

import os
import re

REDACTION_TEMPLATE = "[pockd-redacted:%s]"
MAX_SNIPPET = 48


class Rule:
    def __init__(self, name, pattern, reason):
        self.name = name
        self.pattern = pattern
        self.reason = reason


class Finding:
    def __init__(self, rule, line, reason, snippet):
        self.rule = rule
        self.line = line
        self.reason = reason
        self.snippet = snippet

    def describe(self):
        return "%s at line %d: %s" % (self.rule, self.line, self.reason)


def _compile(*fragments, **options):
    return re.compile("".join(fragments), options.get("flags", 0))


_ASSIGN = r"\b\s*[:=]\s*(?![\"']?[$])[\"']?"

RULES = [
    Rule(
        "private-key",
        _compile(r"-----BEGIN ", r"(?:[A-Z0-9]+ )*", r"PRIVATE KEY", r"(?: BLOCK)?-----"),
        "embedded private key material",
    ),
    Rule(
        "openssh-key",
        _compile(r"\bb3BlbnNzaC1rZX", r"ktdjEAAAAA"),
        "embedded openssh private key body",
    ),
    Rule(
        "pockd-token",
        _compile(r"\bpockd", r"[._-]", r"token", _ASSIGN, r"[A-Za-z0-9]{32,}", flags=re.I),
        "pockd pairing token assignment",
    ),
    Rule(
        "anthropic-key",
        _compile(r"\bsk-ant-", r"[A-Za-z0-9_-]{24,}"),
        "Anthropic API key",
    ),
    Rule(
        "openai-key",
        _compile(r"\bsk-(?:proj-)?", r"[A-Za-z0-9_-]{32,}"),
        "OpenAI API key",
    ),
    Rule(
        "stripe-key",
        _compile(r"\b(?:sk|rk)", r"_live_", r"[A-Za-z0-9]{16,}"),
        "Stripe live secret key",
    ),
    Rule(
        "github-token",
        _compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_", r"[A-Za-z0-9]{32,}"),
        "GitHub access token",
    ),
    Rule(
        "github-pat",
        _compile(r"\bgithub", r"_pat_", r"[A-Za-z0-9_]{32,}"),
        "GitHub fine-grained token",
    ),
    Rule(
        "npm-token",
        _compile(r"\bnpm", r"_", r"[A-Za-z0-9]{36}\b"),
        "npm access token",
    ),
    Rule(
        "aws-access-key-id",
        _compile(r"\b(?:AKIA|ASIA|ABIA|ACCA)", r"[0-9A-Z]{16}\b"),
        "AWS access key id",
    ),
    Rule(
        "aws-secret-key",
        _compile(r"\baws", r"_secret_access_key", _ASSIGN, r"[A-Za-z0-9/+=]{24,}", flags=re.I),
        "AWS secret access key assignment",
    ),
    Rule(
        "gcp-api-key",
        _compile(r"\bAIza", r"[0-9A-Za-z_-]{35}\b"),
        "Google Cloud API key",
    ),
    Rule(
        "gcp-service-account",
        _compile(r"\"type\"\s*:\s*\"service", r"_account\""),
        "Google Cloud service account key",
    ),
    Rule(
        "slack-token",
        _compile(r"\bxox[abprs]-", r"[A-Za-z0-9-]{16,}"),
        "Slack API token",
    ),
    Rule(
        "slack-webhook",
        _compile(r"\bhooks\.slack\.com", r"/services/", r"[A-Za-z0-9/_+-]{20,}"),
        "Slack incoming webhook url",
    ),
    Rule(
        "authorization-bearer",
        _compile(r"\bauthorization", r"\s*:\s*", r"bearer\s+", r"[A-Za-z0-9._-]{20,}",
                 flags=re.I),
        "bearer credential in an authorization header",
    ),
    Rule(
        "url-credentials",
        _compile(r"://", r"[^:@/\s]+", r":[^@/\s]{8,}@"),
        "credential embedded in a url",
    ),
    Rule(
        "password-assignment",
        _compile(r"\b(?:password|passwd|passphrase|client", r"[._-]?secret)", _ASSIGN,
                 r"[^\s\"']{8,}", flags=re.I),
        "password or client secret assignment",
    ),
    Rule(
        "bearer-assignment",
        _compile(r"\b(?:api", r"[._-]?key|secret", r"[._-]?key|access", r"[._-]?token|auth",
                 r"[._-]?token|token)", _ASSIGN, r"[A-Za-z0-9_+/-]{24,}", flags=re.I),
        "credential assignment",
    ),
]

RULES_BY_NAME = {rule.name: rule for rule in RULES}

FORBIDDEN_BASENAMES = {
    ".env",
    ".env.local",
    ".env.production",
    ".envrc",
    ".git-credentials",
    ".netrc",
    ".npmrc",
    ".pgpass",
    ".pypirc",
    "credentials",
    "credentials.json",
    "id_dsa",
    "id_ecdsa",
    "id_ed25519",
    "id_rsa",
    "pockd.token",
}

FORBIDDEN_SUFFIXES = {
    ".env",
    ".jks",
    ".key",
    ".keystore",
    ".p12",
    ".pem",
    ".pfx",
    ".ppk",
}

FORBIDDEN_PATH_SUFFIXES = (
    "/.aws/credentials",
    "/.docker/config.json",
)


def classify_path(path):
    normalized = path.replace("\\", "/")
    lowered = normalized.lower()
    base = os.path.basename(lowered)
    if base in FORBIDDEN_BASENAMES:
        return "secret-file"
    if base.startswith(".env.") or base.endswith(".env") or ".env." in base:
        return "secret-file"
    suffix = os.path.splitext(base)[1]
    if suffix in FORBIDDEN_SUFFIXES:
        return "secret-file"
    for marker in FORBIDDEN_PATH_SUFFIXES:
        if lowered.endswith(marker) or lowered == marker.lstrip("/"):
            return "secret-file"
    return None


def scan_paths(paths):
    found = []
    for path in paths:
        kind = classify_path(path)
        if kind is not None:
            found.append((path, kind))
    return found


def _snippet(line):
    trimmed = line.strip()
    if len(trimmed) <= MAX_SNIPPET:
        return trimmed
    return trimmed[:MAX_SNIPPET] + "..."


def scan_text(text, rules=None):
    active = RULES if rules is None else rules
    findings = []
    for number, line in enumerate(text.splitlines(), 1):
        for rule in active:
            if rule.pattern.search(line):
                findings.append(Finding(rule.name, number, rule.reason, _snippet(line)))
    return findings


def redact_text(text, rules=None):
    active = RULES if rules is None else rules
    manifest = {}
    out = text
    for rule in active:
        replacement = REDACTION_TEMPLATE % rule.name
        count = 0

        def substitute(match):
            return replacement

        out, count = rule.pattern.subn(substitute, out)
        if count:
            manifest[rule.name] = manifest.get(rule.name, 0) + count
    return out, manifest


def manifest_lines(manifest):
    return ["%s x%d" % (name, manifest[name]) for name in sorted(manifest)]
