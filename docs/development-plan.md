# Development Plan — MobileVulnScanner

## Sprint 1 — Infrastructure (current)
- [x] Project structure per CLAUDE.md
- [x] docker-compose: MobSF + PostgreSQL + service stubs
- [ ] MobSF health check integration test

## Sprint 2 — dependency-engine core
- [ ] StaticGraph unit tests (≥80% coverage)
- [ ] DynamicGraph + LIFO stack implementation
- [ ] BFS/DFS/topological sort tests

## Sprint 3 — iws-gateway API
- [ ] APK upload endpoint
- [ ] Scan orchestration (A1.1, A1.2 IDEF0)
- [ ] WebSocket scan progress

## Sprint 4 — testing-scripts
- [ ] MSTG-STORAGE-1..11 scripts
- [ ] MSTG-NETWORK-3 (SSL pinning)
- [ ] MSTG-CRYPTO-* scripts

## Sprint 5 — Report & Frontend
- [ ] PDF/HTML report generation
- [ ] React UI — Upload, Scanning, Results, Dashboard pages
