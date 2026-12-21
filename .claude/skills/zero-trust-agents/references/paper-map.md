# Control → paper section index

Every control's `paper_anchor` points into the bundled source paper
(`zta_verify/data/zero-trust-for-ai-agents.md`, mirrored from `docs/zero-trust-for-ai-agents.md`).
Cite these anchors in every finding so the reader can trace the verdict back to
the official document. Generated from `controls.json` — regenerate if it changes.

## IDN — Agent identity and authentication

| Control | Tier | Capability | Paper section |
|---------|------|------------|---------------|
| `ZT-IDN-1F` | foundation | Unique cryptographic identifiers for each agent instance | [#agent-identity-verification](#agent-identity-verification) |
| `ZT-IDN-1E` | enterprise | Certificate-based authentication with full lifecycle management | [#agent-identity-verification](#agent-identity-verification) |
| `ZT-IDN-1A` | advanced | Hardware-backed identity with attestation | [#agent-identity-verification](#agent-identity-verification) |
| `ZT-IDN-2F` | foundation | Short-lived tokens issued by an identity provider, with automatic refresh | [#service-authentication](#service-authentication) |
| `ZT-IDN-2E` | enterprise | Mutual TLS with certificate pinning | [#service-authentication](#service-authentication) |
| `ZT-IDN-2A` | advanced | Hardware-bound credentials with attested issuance | [#service-authentication](#service-authentication) |

## ACC — Access control and privilege management

| Control | Tier | Capability | Paper section |
|---------|------|------------|---------------|
| `ZT-ACC-1F` | foundation | Role-based access control (RBAC) with deny-by-default | [#permission-models](#permission-models) |
| `ZT-ACC-1E` | enterprise | Attribute-based access control (ABAC) with context-aware policies | [#permission-models](#permission-models) |
| `ZT-ACC-1A` | advanced | Continuous authorization with real-time policy evaluation | [#permission-models](#permission-models) |
| `ZT-ACC-2F` | foundation | Static least-privilege roles per agent function | [#privilege-scoping](#privilege-scoping) |
| `ZT-ACC-2E` | enterprise | Dynamic privilege adjustment based on task requirements | [#privilege-scoping](#privilege-scoping) |
| `ZT-ACC-2A` | advanced | Just-In-Time (JIT) and Just-Enough-Administration (JEA) with automatic expiration | [#privilege-scoping](#privilege-scoping) |
| `ZT-ACC-3F` | foundation | Identity-based isolation of agent workloads, backed by network segmentation | [#resource-boundaries](#resource-boundaries) |
| `ZT-ACC-3E` | enterprise | Sandboxed execution environments per agent | [#resource-boundaries](#resource-boundaries) |
| `ZT-ACC-3A` | advanced | Hardware isolation with confidential computing | [#resource-boundaries](#resource-boundaries) |

## OBS — Observability and auditing

| Control | Tier | Capability | Paper section |
|---------|------|------------|---------------|
| `ZT-OBS-1F` | foundation | Comprehensive logs of agent actions with timestamps and context | [#action-logging](#action-logging) |
| `ZT-OBS-1E` | enterprise | Immutable audit trails with integrity verification | [#action-logging](#action-logging) |
| `ZT-OBS-1A` | advanced | Real-time streaming to SIEM with correlation capabilities | [#action-logging](#action-logging) |
| `ZT-OBS-2F` | foundation | Request IDs linking agent actions to triggering events | [#traceability](#traceability) |
| `ZT-OBS-2E` | enterprise | Distributed tracing across multi-agent workflows | [#traceability](#traceability) |
| `ZT-OBS-2A` | advanced | Full provenance chains from input to output with intermediate steps | [#traceability](#traceability) |

## MON — Behavioral monitoring and response

| Control | Tier | Capability | Paper section |
|---------|------|------------|---------------|
| `ZT-MON-1F` | foundation | Manual definition of expected agent behavior patterns | [#baseline-establishment](#baseline-establishment) |
| `ZT-MON-1E` | enterprise | Automated baseline learning from normal operations | [#baseline-establishment](#baseline-establishment) |
| `ZT-MON-1A` | advanced | Continuous baseline refinement with drift detection | [#baseline-establishment](#baseline-establishment) |
| `ZT-MON-2F` | foundation | Threshold-based alerts for obvious deviations, backed by an automated first-pass triage | [#anomaly-detection](#anomaly-detection) |
| `ZT-MON-2E` | enterprise | Statistical anomaly detection with tunable sensitivity | [#anomaly-detection](#anomaly-detection) |
| `ZT-MON-2A` | advanced | Machine learning-based behavioral analysis with contextual awareness | [#anomaly-detection](#anomaly-detection) |
| `ZT-MON-3F` | foundation | Alerting to security teams for investigation, with model-drafted triage context | [#automated-response](#automated-response) |
| `ZT-MON-3E` | enterprise | Automatic containment actions, including session termination and access revocation | [#automated-response](#automated-response) |
| `ZT-MON-3A` | advanced | Orchestrated response playbooks with graduated escalation | [#automated-response](#automated-response) |

## IOC — Input validation and output controls

| Control | Tier | Capability | Paper section |
|---------|------|------------|---------------|
| `ZT-IOC-1F` | foundation | Basic input validation and length limits | [#input-sanitization](#input-sanitization) |
| `ZT-IOC-1E` | enterprise | Content filtering with known attack pattern detection | [#input-sanitization](#input-sanitization) |
| `ZT-IOC-1A` | advanced | Multi-layer validation with constitutional classifiers and spotlighting | [#input-sanitization](#input-sanitization) |
| `ZT-IOC-2F` | foundation | Output filtering for sensitive data patterns | [#output-filtering](#output-filtering) |
| `ZT-IOC-2E` | enterprise | Semantic analysis of outputs before delivery | [#output-filtering](#output-filtering) |
| `ZT-IOC-2A` | advanced | Human-in-the-loop approval for high-risk actions | [#output-filtering](#output-filtering) |

## INT — Integrity and recovery

| Control | Tier | Capability | Paper section |
|---------|------|------------|---------------|
| `ZT-INT-1F` | foundation | Version-controlled agent configurations | [#configuration-integrity](#configuration-integrity) |
| `ZT-INT-1E` | enterprise | Signed configurations with deployment verification | [#configuration-integrity](#configuration-integrity) |
| `ZT-INT-1A` | advanced | Immutable infrastructure with attestation | [#configuration-integrity](#configuration-integrity) |
| `ZT-INT-2F` | foundation | Documented rollback procedures | [#recovery-capabilities](#recovery-capabilities) |
| `ZT-INT-2E` | enterprise | Automated rollback with health checks | [#recovery-capabilities](#recovery-capabilities) |
| `ZT-INT-2A` | advanced | Self-healing systems with automatic remediation | [#recovery-capabilities](#recovery-capabilities) |

## GOV — AI governance policies

| Control | Tier | Capability | Paper section |
|---------|------|------------|---------------|
| `ZT-GOV-1F` | foundation | Documented acceptable use and incident response policies | [#ai-governance-policies](#ai-governance-policies) |
| `ZT-GOV-1E` | enterprise | Formal governance framework with stakeholder oversight | [#ai-governance-policies](#ai-governance-policies) |
| `ZT-GOV-1A` | advanced | Continuous policy enforcement with automated compliance checking | [#ai-governance-policies](#ai-governance-policies) |

## REQ — Phase 1 — Identify requirements

| Control | Tier | Capability | Paper section |
|---------|------|------------|---------------|
| `ZT-REQ-1` | foundation | Define regulatory requirements, operational goals, and constraints with stakeholder alignment | [#phase-1-identify-requirements](#phase-1-identify-requirements) |

## SUP — Phase 2 — Manage supply chain risks

| Control | Tier | Capability | Paper section |
|---------|------|------------|---------------|
| `ZT-SUP-1` | foundation | Maintain an AI-BOM tracking model provenance, training dataset lineage, and fine-tuning parameters | [#phase-2-manage-supply-chain-risks](#phase-2-manage-supply-chain-risks) |
| `ZT-SUP-2` | foundation | Score every dependency for supply-chain health signals in CI | [#phase-2-manage-supply-chain-risks](#phase-2-manage-supply-chain-risks) |
| `ZT-SUP-3` | foundation | Audit the dependency tree for redundant/overlapping libraries | [#phase-2-manage-supply-chain-risks](#phase-2-manage-supply-chain-risks) |
| `ZT-SUP-4` | enterprise | Use reachability analysis to remediate only exploitable vulnerabilities | [#phase-2-manage-supply-chain-risks](#phase-2-manage-supply-chain-risks) |
| `ZT-SUP-5` | enterprise | Cryptographically sign models and software with runtime verification | [#phase-2-manage-supply-chain-risks](#phase-2-manage-supply-chain-risks) |
| `ZT-SUP-6` | foundation | Assess the security practices of tool/model providers before adoption | [#phase-2-manage-supply-chain-risks](#phase-2-manage-supply-chain-risks) |

## BND — Phase 3 — Define agent boundaries

| Control | Tier | Capability | Paper section |
|---------|------|------------|---------------|
| `ZT-BND-1` | foundation | Document and enforce approved and prohibited agent actions at a granular level | [#phase-3-define-agent-boundaries](#phase-3-define-agent-boundaries) |
| `ZT-BND-2` | foundation | Define escalation triggers that require human review before proceeding | [#phase-3-define-agent-boundaries](#phase-3-define-agent-boundaries) |
| `ZT-BND-3` | foundation | Identify the effective blast radius and apply the impossible-vs-tedious test | [#phase-3-define-agent-boundaries](#phase-3-define-agent-boundaries) |

## PIJ — Phase 4 — Defend against prompt injection

| Control | Tier | Capability | Paper section |
|---------|------|------------|---------------|
| `ZT-PIJ-1` | foundation | Treat all natural-language inputs as untrusted and isolate them (spotlighting) | [#phase-4-defend-against-prompt-injection](#phase-4-defend-against-prompt-injection) |
| `ZT-PIJ-2` | enterprise | Add a constitutional-classifier detection layer over prompts and responses | [#phase-4-defend-against-prompt-injection](#phase-4-defend-against-prompt-injection) |
| `ZT-PIJ-3` | foundation | Limit who and what can interact with the agentic system | [#phase-4-defend-against-prompt-injection](#phase-4-defend-against-prompt-injection) |

## TOOL — Phase 5 — Secure tool access

| Control | Tier | Capability | Paper section |
|---------|------|------------|---------------|
| `ZT-TOOL-1` | foundation | Allow-list approved tools per agent function with deny-by-default, enforced both in-agent and out-of-agent via tool authentication | [#phase-5-secure-tool-access](#phase-5-secure-tool-access) |
| `ZT-TOOL-2` | foundation | Restrict what each permitted tool is allowed to do | [#phase-5-secure-tool-access](#phase-5-secure-tool-access) |
| `ZT-TOOL-3` | foundation | Validate tool call arguments before execution, on both agent and tool side | [#phase-5-secure-tool-access](#phase-5-secure-tool-access) |
| `ZT-TOOL-4` | enterprise | Sandbox tool execution and add rate limiting / circuit breakers for resource exhaustion | [#phase-5-secure-tool-access](#phase-5-secure-tool-access) |
| `ZT-TOOL-5` | foundation | Pause high-risk tool invocations for human review with clear action descriptions and logged decisions | [#phase-5-secure-tool-access](#phase-5-secure-tool-access) |

## CRED — Phase 6 — Protect agent credentials

| Control | Tier | Capability | Paper section |
|---------|------|------------|---------------|
| `ZT-CRED-1` | foundation | Give each agent instance unique credentials, never shared, injected at runtime from a secrets manager | [#phase-6-protect-agent-credentials](#phase-6-protect-agent-credentials) |
| `ZT-CRED-2` | foundation | Verify identity and authorization of other agents before accepting delegated tasks | [#phase-6-protect-agent-credentials](#phase-6-protect-agent-credentials) |

## MEM — Phase 7 — Safeguard agent memory

| Control | Tier | Capability | Paper section |
|---------|------|------------|---------------|
| `ZT-MEM-1` | foundation | Enforce strict memory boundaries between sessions and users | [#phase-7-safeguard-agent-memory](#phase-7-safeguard-agent-memory) |
| `ZT-MEM-2` | enterprise | Validate persisted context integrity at every retrieval, with source attribution and tamper-resistant hashes | [#phase-7-safeguard-agent-memory](#phase-7-safeguard-agent-memory) |
| `ZT-MEM-3` | foundation | Apply time-to-live and expiry to sensitive/unverified context, with versioned stores for rollback | [#phase-7-safeguard-agent-memory](#phase-7-safeguard-agent-memory) |

## MEA — Phase 8 — Measure what matters

| Control | Tier | Capability | Paper section |
|---------|------|------------|---------------|
| `ZT-MEA-1` | foundation | Instrument dwell time and alert coverage before anything else | [#phase-8-measure-what-matters](#phase-8-measure-what-matters) |
| `ZT-MEA-2` | foundation | Measure detection speed from anomaly occurrence to human awareness; target within an hour for critical systems | [#phase-8-measure-what-matters](#phase-8-measure-what-matters) |
| `ZT-MEA-3` | enterprise | Be able to trace any agent action back to its triggering input and explain the response | [#phase-8-measure-what-matters](#phase-8-measure-what-matters) |
| `ZT-MEA-4` | enterprise | Track behavioral conformance against baselines and flag drift | [#phase-8-measure-what-matters](#phase-8-measure-what-matters) |

## DEF — Part V — Defensive operations

| Control | Tier | Capability | Paper section |
|---------|------|------------|---------------|
| `ZT-DEF-1` | foundation | Give every inbound alert an automated first-pass investigation before a human sees it | [#put-a-model-at-the-front-of-your-alert-queue](#put-a-model-at-the-front-of-your-alert-queue) |
| `ZT-DEF-2` | enterprise | Map detection coverage against MITRE ATT&CK, prioritizing lateral movement and credential access | [#map-detection-coverage-against-mitre-attck](#map-detection-coverage-against-mitre-attck) |
| `ZT-DEF-3` | enterprise | Rehearse an order-of-magnitude increase in simultaneous incidents | [#run-a-tabletop-for-five-simultaneous-incidents-not-one](#run-a-tabletop-for-five-simultaneous-incidents-not-one) |
| `ZT-DEF-4` | foundation | Pre-authorize emergency containment and change procedures | [#establish-emergency-change-procedures-in-advance](#establish-emergency-change-procedures-in-advance) |
| `ZT-DEF-5` | enterprise | Apply Zero Trust to defensive/SOAR agents: verified integrity, limited blast radius, clear escalation paths | [#trust-through-verification-for-defensive-agents](#trust-through-verification-for-defensive-agents) |
