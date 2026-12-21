"""What each probe looks for. Data only; `probes.py` does the scanning.

polarity "capability":  a hit suggests a control may be implemented (a lead towards PASS).
polarity "antipattern": a hit suggests a disqualifier may be present (a lead towards FAIL).
"""
from __future__ import annotations

import re
from dataclasses import dataclass


@dataclass(frozen=True)
class Probe:
    about: str
    lines: tuple = ()                   # match a line of a text file
    names: tuple = ()                   # match a file's base name; the file itself is the hit
    only: re.Pattern | None = None      # scan only paths matching this
    skip: re.Pattern | None = None      # ignore paths matching this
    polarity: str = "capability"


def _rx(*patterns):
    return tuple(re.compile(p) for p in patterns)


CI = re.compile(r"(?i)^(\.github/workflows/[^/]+\.ya?ml|\.gitlab-ci\.yml|azure-pipelines\.ya?ml|"
                r"jenkinsfile|\.circleci/config\.ya?ml|\.buildkite/[^/]+\.ya?ml)$")
# Placeholders live here, so credential patterns are not applied.
_EXAMPLES = re.compile(
    r"(?i)(^|/)(readme|changelog|[^/]*\.(md|example|sample|dist|template))$"
    r"|(^|/)(tests?|specs?|examples?|fixtures?|docs?|__mocks__|__tests__)/"
    r"|\.env\.(example|sample|template)")

PROBES = {
    # --- identity, credentials
    "agent_identity": Probe("Per-agent identity", _rx(
        r"(?i)\bagent[_-]?id\b", r"(?i)\b(spiffe|workload[_-]?identity)\b",
        r"(?i)agent.{0,20}(x509|certificate|attestation)", r"(?i)per[_-]?agent.{0,20}(cred|identity|key|cert)")),
    "token_lifecycle": Probe("OAuth, OIDC, token refresh or STS", _rx(
        r"(?i)\b(oauth2?|oidc|openid[_-]?connect)\b", r"(?i)refresh[_-]?token|token[_-]?refresh",
        r"(?i)\bassume[_-]?role|\bsts[.:_-]|security[_-]?token[_-]?service",
        r"(?i)id-token:\s*write|client[_-]?credentials")),
    "secrets_in_code": Probe("Credentials in source or configuration", _rx(
        r"AKIA[0-9A-Z]{16}", r"\bsk-[A-Za-z0-9]{20,}",
        r"(?i)(api[_-]?key|secret|password|token)\s*[:=]\s*['\"][A-Za-z0-9/_+\-]{16,}['\"]",
        r"-----BEGIN (RSA |EC |OPENSSH |PGP )?PRIVATE KEY-----",
        r"(?i)bearer\s+[A-Za-z0-9\-._~+/]{20,}"), skip=_EXAMPLES, polarity="antipattern"),
    "env_file_tracked": Probe("A .env file committed to version control",
                              names=_rx(r"^\.env(\..+)?$"), skip=_EXAMPLES, polarity="antipattern"),
    "mtls_refs": Probe("Mutual TLS or certificate pinning", _rx(
        r"(?i)mutual[_ -]?tls|mtls|client[_-]?cert|cert[_-]?pin")),
    # --- access, isolation, policy
    "tool_permissions": Probe("Allow or deny rules, RBAC, roles", _rx(
        r"(?i)\"?(allow|deny|permissions)\"?\s*[:=]", r"(?i)\brbac\b|role[_-]?based")),
    "policy_as_code": Probe("Policy as code (OPA, Cedar, Casbin)", _rx(
        r"(?i)\b(open[_-]?policy[_-]?agent|opa|rego|casbin|openfga|cedar[_-]?(policy|agent)|cedarpy)\b"),
        names=_rx(r"(?i)\.(rego|cedar)$")),
    "sandbox_refs": Probe("Sandbox, seccomp or microVM", _rx(
        r"(?i)gvisor|firecracker|seccomp|apparmor|no-new-privileges|nsjail|bubblewrap|sandbox")),
    "container_config": Probe("Container or isolation configuration files", names=_rx(
        r"(?i)^(.*\.)?dockerfile(\..+)?$|^containerfile$", r"(?i)^(docker-)?compose([.-].+)?\.ya?ml$",
        r"(?i)seccomp.*\.json$|\.apparmor$")),
    # --- logging, tracing
    "logging_refs": Probe("Structured logging", _rx(
        r"(?i)\b(logger|logging|structlog|winston|zap|slog|audit[_-]?log)\b")),
    "immutable_log_refs": Probe("Append-only, object-lock or WORM storage", _rx(
        r"(?i)object[_-]?lock|append[_-]?only|\bworm\b|immutab(le|ility)[_-]?(polic|storage|log|audit|blob)|immudb")),
    "request_id": Probe("Request, correlation or trace IDs", _rx(
        r"(?i)request[_-]?id|correlation[_-]?id|trace[_-]?id")),
    "otel_usage": Probe("OpenTelemetry or distributed tracing", _rx(
        r"(?i)opentelemetry|\botel|\btrace(r|_?provider)\b|jaeger|zipkin")),
    # --- input, output, limits
    "rate_limit_refs": Probe("Rate limits, quotas, circuit breakers", _rx(
        r"(?i)rate[_-]?limit|circuit[_-]?breaker|throttle|quota")),
    "input_validation_refs": Probe("Schema or length validation", _rx(
        r"(?i)\b(zod|pydantic|jsonschema|joi|ajv|cerberus|marshmallow|validator)\b",
        r"(?i)maxlength|max_length|schema\.validate")),
    "pii_refs": Probe("PII detection or redaction", _rx(
        r"(?i)\bpii\b|redact|presidio|\bmask(ing|ed)?\b|\bdlp\b|scrub")),
    "hitl_refs": Probe("Human approval or escalation", _rx(
        r"(?i)human[_-]?in[_-]?the[_-]?loop|hitl|require[_-]?approval|\"ask\"|escalat")),
    # --- supply chain, delivery
    "ci_workflows": Probe("CI pipeline definitions", names=_rx(r".*"), only=CI),
    "ci_scorecard": Probe("OpenSSF Scorecard run in CI", _rx(r"(?i)scorecard"), only=CI),
    "ci_deploy_verify": Probe("Signature or attestation checks in CI", _rx(
        r"(?i)cosign\s+verify|attestation\s+verify|slsa-verifier|verify-(attestation|signature|blob)"), only=CI),
    "ci_policy_checks": Probe("Policy or security checks in CI", _rx(
        r"(?i)\b(conftest|opa\s+(test|eval|check)|kyverno|checkov|tfsec|trivy|semgrep|codeql)\b"), only=CI),
    "signing_refs": Probe("Signing or attestation", _rx(
        r"(?i)cosign|sigstore|in-toto|slsa|gpg[_-]?sign|verify[_-]?signature|attestation")),
    "scorecard_refs": Probe("OpenSSF Scorecard mentioned", _rx(r"(?i)scorecard")),
    "lockfile": Probe("Dependency lock file", names=_rx(
        r"(?i)^(package-lock\.json|yarn\.lock|pnpm-lock\.yaml|poetry\.lock|uv\.lock|cargo\.lock|go\.sum|"
        r"gemfile\.lock|requirements\.txt|composer\.lock)$")),
    "sbom_refs": Probe("SBOM or AI-BOM file", names=_rx(r"(?i)(sbom|bom)\.(json|xml)$", r"(?i)cyclonedx|aibom|ai-bom")),
    "config_in_vcs": Probe("Agent configuration under version control", names=_rx(
        r"^(settings\.json|\.?mcp\.json|CLAUDE\.md|AGENTS\.md)$", r"(\.agent|(^|[^a-z])agents)\.ya?ml$")),
    # --- tools, agents, memory
    "mcp_config": Probe("MCP server configuration", names=_rx(r"(?i)^\.?mcp.*\.json$")),
    "subagent_refs": Probe("Sub-agents or delegation", _rx(
        r"(?i)sub[_-]?agent|spawn[_-]?agent|delegate[_-]?(to|task)|worker[_-]?agent|multi[_-]?agent|agent[_-]?orchestrat")),
    "memory_store_refs": Probe("Persistent memory or vector store", _rx(
        r"(?i)vector[_-]?(db|store)|pinecone|weaviate|chroma(db)?\b|qdrant|pgvector|faiss|memory[_-]?store|\bredis\b")),
    "memory_ttl_refs": Probe("Retention or expiry of stored context", _rx(
        r"(?i)\bttl\b|time[_-]?to[_-]?live|retention|cleanupperioddays|max[_-]?age|\bexpir(e|es|y|ation)\b")),
    # --- used by `zta profile-suggest`
    "tool_calls": Probe("Tool or function calling", _rx(
        r"(?i)\b(tool_use|tool_choice|tool_calls|function_call|input_schema|allowed[_-]?tools|mcpServers)\b")),
    "external_content": Probe("Content fetched from outside or supplied by users", _rx(
        r"(?i)\b(beautifulsoup|playwright|puppeteer|web[_-]?(fetch|search)|user[_-]?(input|message|prompt)|"
        r"upload[_-]?file|file[_-]?upload|scrape)\b")),
    "server_refs": Probe("Listens for network requests", _rx(
        r"(?i)\b(fastapi|flask|starlette)\(|app\.listen\(|listenandserve|kind:\s*ingress|type:\s*loadbalancer|"
        r"addeventlistener\(['\"]fetch")),
    "regulated_refs": Probe("Regulated data or regimes", _rx(
        r"(?i)\b(hipaa|gdpr|pci[_-]?dss|\bphi\b|ssn|social[_-]?security[_-]?number|card[_-]?number|patient[_-]?(id|record))\b")),
    "secops_refs": Probe("Security operations automation", _rx(
        r"(?i)\b(soar|siem|splunk|sentinel|incident[_-]?response|quarantine|edr|alert[_-]?triage)\b")),
}

# Profile flag -> probes whose hits suggest the flag is true.
FLAG_PROBES = {
    "uses_tools": ("mcp_config", "tool_calls"),
    "multi_agent": ("subagent_refs",),
    "persistent_memory": ("memory_store_refs",),
    "untrusted_input": ("external_content",),
    "internet_reachable": ("server_refs",),
    "regulated_data": ("regulated_refs",),
    "defensive_agent": ("secops_refs",),
}
