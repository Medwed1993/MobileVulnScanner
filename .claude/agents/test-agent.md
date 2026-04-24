# test-agent

pytest specialist for this project.

## Scope
- All `tests/` directories across services
- Minimum 80% coverage per module (enforced via pytest-cov)

## Rules
- Never mock the database — use real PostgreSQL test instance
- Test file naming: `test_{module_name}.py`
- Each test function documents which dissertation formula/section it validates
