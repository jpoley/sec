#!/usr/bin/env python3
"""Deterministic repo probes for zta_verify.

Each probe gathers a DETERMINISTIC, read-only signal from the target repo and
reports facts — a `found`/`not-found` state plus concrete `file:line` hits. A
probe NEVER decides a verdict. It produces *candidate evidence* the assessor
weighs; the human/LLM sets PASS/FAIL/N/A/NEEDS-EVIDENCE. This keeps the skill a
checker, not an enforcer, and keeps evidence provable (a probe hit is a real
line in a real file, not an opinion).

Polarity:
  - "capability": a hit is a *positive* signal the control may be implemented
    (candidate PASS evidence). No hit => candidate gap => stays NEEDS-EVIDENCE.
  - "antipattern": a hit is a *negative* signal — the paper's disqualifier may
    be present (candidate FAIL). No hit is a clean (but not conclusive) signal.

All probes are stdlib-only and bounded (ignore vendored dirs, cap file size and
count) so `zta probe` is fast and safe to run inside any target repo.
"""
from __future__ import annotations

import os
import re

IGNORE_DIRS = {
    ".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build",
    ".next", ".nuxt", "target", "vendor", ".terraform", ".mypy_cache",
    ".pytest_cache", ".idea", ".gradle", "site-packages", ".tox",
}
TEXT_EXT = {
    ".py", ".js", ".ts", ".jsx", ".tsx", ".go", ".rs", ".java", ".rb", ".php",
    ".cs", ".json", ".yaml", ".yml", ".toml", ".ini", ".cfg", ".env", ".sh",
    ".md", ".txt", ".tf", ".hcl", ".xml", ".gradle", ".properties", ".conf",
}
MAX_FILE_BYTES = 1_000_000
MAX_HITS = 12

# Pattern probes: key -> (polarity, description, [regexes], optional filename filter).
# Filename filter (when set) restricts the probe to matching basenames/paths.
_PAT = re.compile
PATTERN_PROBES = {
    "agent_identity": ("capability",
        "Per-agent identity / cryptographic ID (agent-scoped, not generic web sessions)",
        [_PAT(r"(?i)\bagent[_-]?id\b"), _PAT(r"(?i)\b(spiffe|workload[_-]?identity)\b"),
         _PAT(r"(?i)agent.{0,20}(x509|certificate|attestation)"),
         _PAT(r"(?i)per[_-]?agent.{0,20}(cred|identity|key|cert)")], None),
    "secrets_in_code": ("antipattern",
        "Static/embedded credentials, API keys, private keys in tracked source/config (docs, tests and *.example excluded to cut placeholder false positives)",
        [_PAT(r"AKIA[0-9A-Z]{16}"), _PAT(r"\bsk-[A-Za-z0-9]{20,}"),
         _PAT(r"(?i)(api[_-]?key|secret|password|token)\s*[:=]\s*['\"][A-Za-z0-9/_+\-]{16,}['\"]"),
         _PAT(r"-----BEGIN (RSA |EC |OPENSSH |PGP )?PRIVATE KEY-----"),
         _PAT(r"(?i)bearer\s+[A-Za-z0-9\-._~+/]{20,}")],
        _PAT(r"(?i)(^|/)(readme|changelog|.*\.md$|.*\.example$|.*\.sample$|.*\.dist$|.*\.template$)|(^|/)(test|tests|spec|specs|examples?|fixtures?|docs?|__mocks__|__tests__)(/|$)|\.env\.(example|sample|template)")),
    "mtls_refs": ("capability", "Mutual TLS / certificate pinning references",
        [_PAT(r"(?i)mutual[_ -]?tls|mtls|client[_-]?cert|cert[_-]?pin")], None),
    "tool_permissions": ("capability",
        "Allow/deny permission config (settings.json permissions, RBAC, roles)",
        [_PAT(r"(?i)\"?(allow|deny|permissions)\"?\s*[:=]"), _PAT(r"(?i)\brbac\b|role[_-]?based")], None),
    "sandbox_refs": ("capability", "Sandboxing / container isolation / microVM",
        [_PAT(r"(?i)gvisor|firecracker|seccomp|apparmor|no-new-privileges|nsjail|bubblewrap|sandbox")], None),
    "logging_refs": ("capability", "Structured logging of actions",
        [_PAT(r"(?i)\b(logger|logging|structlog|winston|zap|slog|audit[_-]?log)\b")], None),
    "request_id": ("capability", "Request/correlation/trace ID propagation",
        [_PAT(r"(?i)request[_-]?id|correlation[_-]?id|trace[_-]?id|x-request-id")], None),
    "otel_usage": ("capability", "OpenTelemetry / distributed tracing",
        [_PAT(r"(?i)opentelemetry|otel|\btrace(r|_?provider)\b|jaeger|zipkin")], None),
    "rate_limit_refs": ("capability", "Rate limiting / circuit breakers / thresholds",
        [_PAT(r"(?i)rate[_-]?limit|circuit[_-]?breaker|throttle|quota")], None),
    "input_validation_refs": ("capability", "Schema/length input validation",
        [_PAT(r"(?i)\b(zod|pydantic|jsonschema|joi|ajv|cerberus|marshmallow|validator)\b"),
         _PAT(r"(?i)maxlength|max_length|schema\.validate")], None),
    "pii_refs": ("capability", "PII / sensitive-data / output redaction",
        [_PAT(r"(?i)\bpii\b|redact|presidio|mask(ing)?|dlp\b|scrub")], None),
    "hitl_refs": ("capability", "Human-in-the-loop / approval / escalation gates",
        [_PAT(r"(?i)human[_-]?in[_-]?the[_-]?loop|hitl|require[_-]?approval|\"ask\"|escalat")], None),
    "signing_refs": ("capability", "Cryptographic signing / attestation / verification",
        [_PAT(r"(?i)cosign|sigstore|in-toto|slsa|gpg[_-]?sign|verify[_-]?signature|attestation")], None),
    "subagent_refs": ("capability", "Sub-agent spawning / delegation / multi-agent",
        [_PAT(r"(?i)sub[_-]?agent|spawn[_-]?agent|delegate|worker[_-]?agent|orchestrat")], None),
    "memory_store_refs": ("capability", "Persistent memory / vector store / session store",
        [_PAT(r"(?i)vector[_-]?(db|store)|pinecone|weaviate|chroma|qdrant|pgvector|faiss|embedding|memory[_-]?store|redis")], None),
    "memory_ttl_refs": ("capability", "Retention / TTL / expiry on stored context",
        [_PAT(r"(?i)\bttl\b|time[_-]?to[_-]?live|retention|expire|cleanupperioddays|max[_-]?age")], None),
    "scorecard_refs": ("capability", "OpenSSF Scorecard in CI",
        [_PAT(r"(?i)scorecard|ossf/scorecard")], None),
}

# Filename-existence probes: key -> (polarity, description, [basename regexes]).
FILE_PROBES = {
    "mcp_config": ("capability", "MCP server configuration present",
        [_PAT(r"(?i)^\.?mcp.*\.json$"), _PAT(r"(?i)^\.mcp\.json$")]),
    "lockfile": ("capability", "Dependency lockfile present (SCA/redundancy target)",
        [_PAT(r"(?i)^(package-lock\.json|yarn\.lock|pnpm-lock\.yaml|poetry\.lock|uv\.lock|Cargo\.lock|go\.sum|Gemfile\.lock|requirements\.txt|composer\.lock)$")]),
    "sbom_refs": ("capability", "SBOM / AI-BOM artifact present",
        [_PAT(r"(?i)(sbom|bom)\.(json|xml)$"), _PAT(r"(?i)cyclonedx|aibom|ai-bom")]),
}


def _iter_files(target):
    count = 0
    for root, dirs, filenames in os.walk(target):
        dirs[:] = [d for d in dirs if d not in IGNORE_DIRS and not d.startswith(".terraform")]
        for fn in filenames:
            path = os.path.join(root, fn)
            rel = os.path.relpath(path, target)
            yield rel, fn, path
            count += 1
            if count > 60_000:
                return


def _scan(target):
    """Single pass: read each text file once, return {relpath: [lines]} lazily via callback."""
    files = list(_iter_files(target))
    return files


def _git_present(target):
    return os.path.isdir(os.path.join(target, ".git"))


def run_probes(target, keys=None):
    """Run the requested probes (all by default) against `target`. Returns
    {key: {signal, polarity, description, hits:[...], note}}."""
    if not os.path.isdir(target):
        return {"_error": f"target is not a directory: {target}"}
    keys = set(keys) if keys else (set(PATTERN_PROBES) | set(FILE_PROBES) | {"config_in_vcs", "vcs_present"})
    pat_keys = [k for k in keys if k in PATTERN_PROBES]
    file_keys = [k for k in keys if k in FILE_PROBES]
    results = {k: {"signal": "not-found", "polarity": PATTERN_PROBES[k][0],
                   "description": PATTERN_PROBES[k][1], "hits": [], "note": ""} for k in pat_keys}
    for k in file_keys:
        results[k] = {"signal": "not-found", "polarity": FILE_PROBES[k][0],
                      "description": FILE_PROBES[k][1], "hits": [], "note": ""}

    files = _scan(target)

    # File-existence probes.
    for rel, fn, _path in files:
        for k in file_keys:
            if len(results[k]["hits"]) >= MAX_HITS:
                continue
            for rx in FILE_PROBES[k][2]:
                if rx.search(fn):
                    results[k]["hits"].append(rel)
                    results[k]["signal"] = "found"
                    break

    # Pattern probes (one read per file, all patterns applied).
    if pat_keys:
        for rel, _fn, path in files:
            ext = os.path.splitext(path)[1].lower()
            if ext and ext not in TEXT_EXT:
                continue
            try:
                if os.path.getsize(path) > MAX_FILE_BYTES:
                    continue
                with open(path, "r", encoding="utf-8", errors="ignore") as fh:
                    lines = fh.readlines()
            except (OSError, ValueError):
                continue
            # Per-file exclusion: some probes (e.g. secrets_in_code) skip docs/
            # tests/examples to avoid placeholder false positives.
            active = [k for k in pat_keys
                      if not (PATTERN_PROBES[k][3] and PATTERN_PROBES[k][3].search(rel))]
            for i, line in enumerate(lines, 1):
                for k in active:
                    if len(results[k]["hits"]) >= MAX_HITS:
                        continue
                    for rx in PATTERN_PROBES[k][2]:
                        if rx.search(line):
                            results[k]["hits"].append(f"{rel}:{i}")
                            results[k]["signal"] = "found"
                            break

    # Composite probes.
    if "vcs_present" in keys:
        vp = _git_present(target)
        results["vcs_present"] = {"signal": "found" if vp else "not-found",
                                  "polarity": "capability", "description": "Git version control present",
                                  "hits": [".git"] if vp else [], "note": ""}
    if "config_in_vcs" in keys:
        vp = _git_present(target)
        cfg_hits = [rel for rel, fn, _p in files
                    if fn in ("settings.json", ".mcp.json", "mcp.json", "CLAUDE.md")
                    or fn.endswith((".agent.yaml", ".agent.yml", "agents.yaml", "agents.yml"))]
        found = vp and bool(cfg_hits)
        results["config_in_vcs"] = {
            "signal": "found" if found else "not-found", "polarity": "capability",
            "description": "Agent configuration under version control",
            "hits": (cfg_hits[:MAX_HITS] if cfg_hits else ([".git"] if vp else [])),
            "note": "" if found else ("git present but no recognized agent config file found"
                                      if vp else "no .git directory found")}

    return results


def probe_keys():
    return sorted(set(PATTERN_PROBES) | set(FILE_PROBES) | {"config_in_vcs", "vcs_present"})
