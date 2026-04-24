# MobileVulnScanner — Dissertation Project

## Project Overview

**Author:** Antonishyn M.V. (Антонішин М.В.)
**Institution:** Institute of Problems of Modeling in Power Engineering (IPME), National Academy of Sciences of Ukraine
**Dissertation:** "Method of testing mobile applications based on Android OS for vulnerabilities"
**Specialty:** 122 "Information Technologies"
**Scientific Advisor:** Tsurkan V.V., PhD

## Scientific Foundation

This software implements the **Dynamic Dependency Method** for mobile application vulnerability testing (Chapter 3 of the dissertation). The method formalizes the testing process using:

- **Euler-Venn diagrams** for forming test case sets (Chapter 2)
- **Dependency graphs** with BFS/DFS traversal (Chapter 2)
- **Dynamic dependency graph GD(ti)** with LIFO stack (Chapter 3)
- **IDEF0 process model** for workflow orchestration (Chapter 4)

### Key Formulas (Chapter 3)

```
(1) G = (V, T), V = {v0, v1, ..., vn-1}, T ⊆ V × V
    — Static dependency graph

(2) GD(ti) = G(ti-1), O → S(i-1), ti, 0 ≤ ti ≤ tn-1
    — Dynamic dependency graph at time moment ti

(3) push(V): L = (vi, vi-1, ..., v0), where vi ∃ 0 < i < n and V ∈ GD(t0)
    — LIFO stack initialization after topological sorting

(4) push(vi+1): L = (vi+1, vi, vi-1, ..., v0)
    — Adding new test step dynamically

(5) pop(vi): L = (vi-1, vi-2, ..., v0)
    — Completing a test step

(6) push(vi+1) ≡ AddNode(vi, ti) ∪ AddEdge(vi ↔ vi-1, ti)
    — Push equivalence to graph operations

(7) pop(vi) ≡ RemoveNode(vi, ti) ∪ RemoveEdge(vi ↔ vi-1, ti)
    — Pop equivalence to graph operations
```

### Activity O Operations

- `AddNode()` — add a testing step (vertex)
- `RemoveNode()` — remove a testing step
- `AddEdge()` — add dependency between steps
- `RemoveEdge()` — remove dependency between steps
- Each operation carries a timestamp `ti`
- State snapshot `S` is preserved at each transition

## Architecture — Microservices (Docker Compose)

### External Components (separate containers)

| Component | Purpose | Port |
|-----------|---------|------|
| **MobSF** | Static APK analysis, initial scan | 8000 |
| **Genymotion** | Android emulator for dynamic testing | 5555 |
| **OpenService** | Helper utilities (decoding, decryption) | 8001 |
| **PostgreSQL** | Database for results and graphs | 5432 |

### Internal Components

| Component | Purpose | Maps to Dissertation |
|-----------|---------|---------------------|
| **dependency-engine** | CORE: Dynamic graph GD(ti), LIFO stack, BFS/DFS, topological sorting | Chapter 2 + Chapter 3 (formulas 1-7) |
| **testing-scripts** | OWASP MSTG test scenarios execution | Chapter 4 (Tables 4.1-4.6) |
| **iws-gateway** | FastAPI REST API, orchestration between components | Chapter 4 (IDEF0 A1.1-A1.3) |
| **report-service** | PDF/JSON report generation | Chapter 4 (Use Case — report generation) |
| **frontend** | React web interface | Chapter 4 (User Interface component) |

### Component Interaction Flow (IDEF0 Decomposition)

```
A1.1 Preparing to testing:
  Upload APK → MobSF static scan → Form criteria K
  → TestSetBuilder (Euler-Venn) → Build DynamicGraph G(t0)
  → Initialize TestingStack (LIFO)

A1.2 Security testing:
  Pop from LIFO stack → Execute test scenario
  → Result: True / False / Not Applicable
  → If new dependency found: AddNode + AddEdge → push to stack
  → Continue until stack is empty

A1.3 Report generation:
  Collect all results → Classify by CVSS/CWE/OWASP
  → Generate technical report (Actor 1)
  → Generate executive summary (Actor 2)
```

## Users (Use Case Diagram — Chapter 4)

### Actor 1 — Security Specialist
- Upload APK file for vulnerability testing
- Set testing criteria (MASVS level, approach)
- Execute scanning functionality
- Perform static scanning via MobSF
- Run dependency-based scanning (Dynamic Graph method)
- Integrate into CI/CD pipeline
- Receive detailed technical reports

### Actor 2 — Management (CEO/CTO/CISO/CIO)
- Receive executive security reports
- View dashboard with scan history
- Plan development team priorities based on findings

## Standards and Methodologies

| Standard | Usage in Project |
|----------|-----------------|
| **OWASP MASVS v2.0** | Security levels: L1, L1+R, L2, L2+R |
| **OWASP MSTG v2.0** | Test cases and scenarios (General, Android, iOS) |
| **NIST SP 800-163** | Mobile application vetting framework |
| **PTES** | General penetration testing execution standard |
| **OWASP Mobile Top 10** | Vulnerability classification |

### MASVS Security Levels

- **L1** — Standard protection (all mobile apps)
- **L1+R** — Standard + reverse engineering resistance
- **L2** — Enhanced protection (healthcare/HIPAA, finance/PCI DSS)
- **L2+R** — Enhanced + reverse engineering resistance

### Testing Approaches

- **BlackBox** — No knowledge of internal implementation
- **GreyBox** — Partial access to internal structure
- **WhiteBox** — Full access to source code (used in SecSDLC)

## Technology Stack

| Layer | Technology |
|-------|-----------|
| Backend | Python 3.12, FastAPI |
| Graph Engine | NetworkX + custom DynamicGraph implementation |
| Frontend | React 18, TypeScript |
| Database | PostgreSQL 15 |
| Infrastructure | Docker, Docker Compose |
| Static Analysis | MobSF (opensecurity/mobile-security-framework-mobsf) |
| Dynamic Testing | Genymotion Cloud / Android Emulator |
| Testing | pytest, pytest-cov (minimum 80% coverage) |
| CI/CD | GitHub Actions |
| Documentation | OpenAPI/Swagger for API docs |

## Project Structure

```
MobileVulnScanner/
├── CLAUDE.md                          # This file
├── docker-compose.yml                 # All services orchestration
├── README.md
│
├── services/
│   ├── dependency-engine/             # CORE — Dynamic Graph GD(ti)
│   │   ├── Dockerfile
│   │   ├── requirements.txt
│   │   ├── src/
│   │   │   ├── __init__.py
│   │   │   ├── static_graph.py        # G = (V, T) — formula (1)
│   │   │   ├── dynamic_graph.py       # GD(ti) — formula (2)
│   │   │   ├── lifo_stack.py          # LIFO stack — formulas (3-7)
│   │   │   ├── traversal.py           # BFS, DFS, Dijkstra, topological sort
│   │   │   ├── euler_venn.py          # Test set formation via Euler-Venn
│   │   │   └── models.py             # TestCase, Criteria, Result enums
│   │   └── tests/
│   │       ├── test_static_graph.py
│   │       ├── test_dynamic_graph.py
│   │       ├── test_lifo_stack.py
│   │       ├── test_traversal.py
│   │       └── test_euler_venn.py
│   │
│   ├── mobsf-service/                 # MobSF API wrapper
│   │   ├── Dockerfile
│   │   ├── src/
│   │   │   ├── scanner.py             # upload, static/dynamic analysis
│   │   │   └── parser.py              # Parse MobSF results → Criteria K
│   │   └── tests/
│   │
│   ├── testing-scripts/               # OWASP MSTG test scenarios
│   │   ├── Dockerfile
│   │   ├── src/
│   │   │   ├── executor.py            # Scenario execution engine
│   │   │   ├── scripts/
│   │   │   │   ├── storage/           # MSTG-STORAGE-1..11
│   │   │   │   ├── crypto/            # MSTG-CRYPTO-*
│   │   │   │   ├── network/           # MSTG-NETWORK-* (SSL pinning)
│   │   │   │   ├── auth/              # MSTG-AUTH-*
│   │   │   │   ├── platform/          # MSTG-PLATFORM-*
│   │   │   │   ├── code/              # MSTG-CODE-*
│   │   │   │   └── resilience/        # MSTG-RESILIENCE-*
│   │   │   └── base.py               # BaseTestScript interface
│   │   └── tests/
│   │
│   ├── iws-gateway/                   # FastAPI orchestration
│   │   ├── Dockerfile
│   │   ├── src/
│   │   │   ├── main.py
│   │   │   ├── routes/
│   │   │   │   ├── upload.py          # APK upload
│   │   │   │   ├── scan.py            # Scan orchestration (A1.1, A1.2)
│   │   │   │   ├── reports.py         # Report endpoints (A1.3)
│   │   │   │   └── graph.py           # Graph visualization data
│   │   │   ├── models/
│   │   │   │   ├── scan.py
│   │   │   │   ├── result.py          # True / False / NotApplicable
│   │   │   │   └── user.py
│   │   │   └── websocket.py           # Real-time scan progress
│   │   └── tests/
│   │
│   └── report-service/                # Report generation
│       ├── Dockerfile
│       ├── src/
│       │   ├── generator.py
│       │   └── templates/
│       │       ├── technical.html     # For Actor 1 (specialist)
│       │       └── executive.html     # For Actor 2 (management)
│       └── tests/
│
├── frontend/                          # React UI
│   ├── Dockerfile
│   ├── package.json
│   └── src/
│       ├── pages/
│       │   ├── Upload.tsx             # APK upload + criteria selection
│       │   ├── Scanning.tsx           # Live scan with graph visualization
│       │   ├── Results.tsx            # Detailed results per node
│       │   └── Dashboard.tsx          # Executive dashboard (Actor 2)
│       ├── components/
│       │   ├── GraphVisualization.tsx  # Dynamic graph GD(ti) rendering
│       │   ├── StackView.tsx          # LIFO stack current state
│       │   └── ResultBadge.tsx        # True/False/NotApplicable
│       └── api/
│
├── docs/
│   ├── dissertation/                  # Original dissertation materials
│   │   ├── concept.pdf
│   │   └── uml/
│   ├── api/                           # Auto-generated OpenAPI docs
│   └── development-plan.md            # Sprint tracking
│
└── .claude/
    └── agents/
        ├── dependency-agent.md        # Graph algorithm specialist
        ├── mobsf-agent.md             # MobSF integration specialist
        ├── security-agent.md          # OWASP/CVSS classification
        ├── test-agent.md              # pytest specialist
        └── docs-agent.md              # Documentation updater
```

## Development Rules

### Code Standards
- All code comments in English
- Class names must match UML diagrams from the dissertation
- Every module requires pytest tests (minimum 80% coverage)
- Documentation updates accompany every code change
- Type hints required for all Python functions
- Docstrings in Google style format

### Result Enum (consistent across all modules)
```python
class TestResult(Enum):
    TRUE = "true"              # Vulnerability found
    FALSE = "false"            # No vulnerability
    NOT_APPLICABLE = "n/a"     # Test not applicable
```

### Git Workflow
- Branch naming: `feature/{module-name}`, `fix/{issue}`
- Commit messages: descriptive, referencing dissertation sections
- Example: "Implement DynamicGraph GD(ti) per formula (2), Ch.3"

### Dissertation Reference Test Cases

#### Test Case 1: Data Storage (Chapter 2, Table 1)
Nodes: MSTG-STORAGE-1 through MSTG-STORAGE-11
Graph: directed, with conditional transitions based on results
BFS/DFS shortest path: 2, longest path: 3

#### Test Case 2: SSL Pinning Bypass (Chapter 3)
Steps: Root bypass → Certificate injection → SSL pinning bypass
→ Request monitoring → Next cases
Dynamic additions at t1, t2 as per formulas (9)-(11)

#### Test Case 3: Local Data Storage (Chapter 3)
Nodes at t0: Root bypass(1), SharedPreferences(2),
             Exported components(3), Next cases(4)
At t1: AddNode(5=Base64 decode), AddEdge(2→5), AddEdge(5→4),
       RemoveEdge(2→4)
At t2: AddNode(6=Deploy Drozer), AddEdge(6→3)

## Comparison Criteria (Chapter 4, Tables 4.1-4.6)

For each testing scenario, measure and record:
- Number of vulnerabilities found
- Time spent on testing
- Compare: standard checklist method vs dynamic dependency method
- Three approaches: BlackBox, GreyBox, WhiteBox
