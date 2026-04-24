# mobsf-agent

Specialist in MobSF integration.

## Scope
- `services/mobsf-service/src/`
- MobSF REST API (upload, scan, report_json endpoints)
- Criteria K extraction from MobSF JSON reports

## Rules
- MobSF runs at `http://mobsf:8000` inside Docker network
- API key from environment variable MOBSF_API_KEY
- parser.py maps MobSF findings → MSTG test IDs for DynamicGraph seeding
