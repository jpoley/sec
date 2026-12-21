# ASVS 5.0 levels and verification mechanisms

Each requirement has one minimum level. Levels are cumulative: L2 includes all
of L1, and L3 includes everything. This differs from ASVS 4.0.3, which had other
numbering and separate per-level columns, so do not carry 4.0.3 IDs over.

Run `asvs stats --level L1` (or L2, L3) for the exact counts.

## Choosing a level

- **L1**: a first baseline for any application.
- **L2**: the default, for applications that handle sensitive data.
- **L3**: high-value or high-assurance applications (payments, health, critical
  infrastructure), or when a contract requires it.

## How each chapter is verified

- **tool**: the scanner output alone settles the requirement.
- **hybrid**: a tool helps, but someone must also reason about what it cannot see.
- **inspection**: read the code, configuration or design.

The most specific entry wins: requirement, then section, then chapter. This table
is generated from `asvs_verify/data/tool-map.json`.

<!-- generated: mechanisms -->
| Chapter | Name | Mechanism | Section and requirement overrides |
|---|---|---|---|
| V1 | Encoding and Sanitization | hybrid | none |
| V2 | Validation and Business Logic | hybrid | inspection: V2.1 |
| V3 | Web Frontend Security | hybrid | inspection: V3.1, V3.3, V3.5; tool: V3.4.1, V3.4.4 |
| V4 | API and Web Service | hybrid | none |
| V5 | File Handling | hybrid | inspection: V5.1 |
| V6 | Authentication | inspection | none |
| V7 | Session Management | hybrid | inspection: V7.1 |
| V8 | Authorization | inspection | none |
| V9 | Self-contained Tokens | hybrid | none |
| V10 | OAuth and OIDC | inspection | none |
| V11 | Cryptography | hybrid | inspection: V11.1 |
| V12 | Secure Communication | hybrid | tool: V12.1.1, V12.1.2; inspection: V12.1.3 |
| V13 | Configuration | hybrid | inspection: V13.1, V13.3 |
| V14 | Data Protection | hybrid | inspection: V14.1 |
| V15 | Secure Coding and Architecture | hybrid | inspection: V15.1, V15.2, V15.3, V15.4 |
| V16 | Security Logging and Error Handling | inspection | none |
| V17 | WebRTC | inspection | none |
<!-- /generated -->

Tool details are in `references/types.md`.
