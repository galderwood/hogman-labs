# Changelog

All notable changes to `hogman-labs` are documented in this file.

## [0.1.0] - 2026-12-29

### Added
- Initial repository setup (MIT license, `CODEOWNERS`, and GitHub Actions CI running offline Python unit tests across Python 3.11 and 3.13).
- `hogpool/`: stdlib-only multi-host compute router (`router.py`) and mock OpenAI/Ollama worker (`mock_worker.py`) built on Hogman `api.sock` + `dial.sock` + `listen --http-identity`, with offline unit tests (`hogpool/tests/test_hogpool.py`).
- `ticketsd/`: standalone peer-hosted dual-socket SQLite WAL ticket and work-coordination daemon (`ticketsd/server.py`, `store.py`, `client.py`, `cli.py`) built on `hogman listen --http-identity`, with offline unit tests (`ticketsd/tests/test_ticketsd.py`).
