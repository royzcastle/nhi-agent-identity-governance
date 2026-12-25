# NHI & AI Agent Identity Governance Engine

[![CI](https://github.com/royzcastle/nhi-agent-identity-governance/actions/workflows/ci.yml/badge.svg)](https://github.com/royzcastle/nhi-agent-identity-governance/actions/workflows/ci.yml)
[![Interactive Sandbox](https://img.shields.io/badge/Live%20Sandbox-IGA%20%2F%20PAM%20%2F%20NHI-4f46e5)](https://royzcastle.github.io/projects/iga-pam/)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

**Zero-dependency Python reference governance engine for Non-Human Identities (NHI), Autonomous AI Agent Scoped Delegation, Segregation of Duties (SoD), Zero-Standing-Privilege (ZSP) JIT PAM Elevation, and Behavioral Anomaly Risk Scoring.**

> **Interactive Governance Sandbox:** [IGA, PAM & AI Agent Identity Sandbox](https://royzcastle.github.io/projects/iga-pam/)

## Problem Statement
Financial institutions and enterprises deploying autonomous AI agents face a rapid explosion of **Non-Human Identities (NHIs)** — service accounts, MCP connectors, API tokens, and agent personas. Traditional IAM assumes human login lifecycles, leaving four critical blind spots:
1. **Confused-Deputy Privilege Escalation**: Agents inherit overly broad static API keys instead of attenuated, purpose-bound, short-lived warrants delegated from an authenticated human sponsor.
2. **Cross-Entity Segregation of Duties (SoD) Violations**: A human plus their delegated AI agent combine toxic entitlements (e.g., *Create Vendor* + *Approve Payment*) undetected by legacy IGA rules.
3. **Standing Privileged Access**: Production database, cloud, or SAP emergency roles remain permanently active rather than gated by Zero-Standing-Privilege (ZSP) Just-in-Time dual approval.
4. **Orphan NHIs & Tool-Fanout Bursts**: Unowned agent credentials or compromised agents trigger abnormal off-hours entitlement spikes without automated risk scoring and revocation.

## Architecture Overview

```mermaid
flowchart TB
    H["Human Sponsor (Active JML)"] -->|Attenuated Scope + TTL| W["HMAC-SHA256 Delegation Warrant"]
    W --> SOD["SoD & Orphan NHI Policy Engine"]
    SOD --> JIT["Zero-Standing-Privilege JIT PAM State Machine"]
    JIT --> RISK["Composite Behavioral & Entitlement Risk Scorer"]
    RISK -->|Score >= 75| REV["Auto-Revoke / Step-Up Dual Control"]
    RISK -->|Score < 75| ALLOW["Scoped Auditable Execution"]
```

## Core Modules (`nhi_governance/`)
| Module | Capability |
| :--- | :--- |
| `delegation_token.py` | Issues and validates HMAC-SHA256 delegated agent warrants enforcing **strict permission attenuation** (agent scope must be a subset of human sponsor scope), purpose binding, and hard TTL ceiling. |
| `sod_engine.py` | Evaluates toxic entitlement pairs across both individual identities and `(Human Sponsor + Delegated Agent)` composite graphs; detects orphan NHIs whose human owner departed (JML Leaver). |
| `jit_pam.py` | Zero-Standing-Privilege (ZSP) elevation workflow enforcing dual-control approval (requester != approver), mandatory ticket reference, bounded lease duration, and automatic expiry revocation. |
| `anomaly_scorer.py` | Deterministic explainable risk scoring (0–100) combining peer-group entitlement drift, off-hours access, geo-velocity, and agent tool-fanout burst rate, mapping to `ALLOW`, `STEP_UP_MFA`, or `AUTO_REVOKE`. |

## Quick Start
```bash
python examples/run_nhi_audit.py
python -m unittest discover -s tests -v
```

## Confidentiality & Scope Notice
All identities, rules, and risk weights are synthetic reference models aligned with enterprise IAM/IGA/PAM & financial governance concepts. No proprietary employer IP or live customer data is contained herein.
