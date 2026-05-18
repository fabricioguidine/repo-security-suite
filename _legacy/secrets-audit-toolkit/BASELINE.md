# Baseline scan — 2026-05-17

First sweep of every repo accessible to the PAT belonging to `fabricioguidine`.

## Scope

- 11 local clones in `C:\Users\fabri\Documents\repos\`
- 3 owned remote-only repos (cloned to scan)
- 22 collaborator/class repos (cloned to scan)
- **Total: 36 repos**, scanning full git history each

## Findings

| Source | Raw count | Real secrets |
|---|---:|---:|
| Owned repos (local + remote) | 3 | **0** |
| Collab/class repos | 138 | **0** |
| **Total** | **141** | **0** |

## False-positive breakdown

| # | Repo | File | What it actually is |
|---|---|---|---|
| 1 | `fabricioguidine/api-param-coverage` | `tests/unit/cli/test_cli_utils.py:126` | Test placeholder `gsk_test12345678901234567890` — clearly fake |
| 2 | `fabricioguidine/remote-desk` | `desktop/config.example.json:5` | Example value `minha-senha-secreta-456` (PT-BR: "my-secret-password") |
| 3 | `fabricioguidine/remote-desk` | `CLAUDE.md:166` | Same placeholder referenced in docs |
| 4-139 | `JulianaHansen/hack-meridian` | `frontend/data/html/*.html`, `frontend/pages/*.html` | Cloudflare Web Analytics beacons (`data-cf-beacon`) scraped from third-party sites — public by design |
| 140-141 | `JulianaHansen/hack-meridian` | `frontend/data/html/f22cd72*.html`, `frontend/data/reskinned/f22cd72*.html` | Expired Apple JWT (`exp: 1764627687` = Dec 2025) scraped from an apple.com page |

## Action items

- [ ] Nothing to remediate — no real secrets leaked.
- [ ] Revoke the PAT used for this scan (was pasted into chat: `ghp_7XOM...`). Audit log: https://github.com/settings/security-log
- [ ] Optionally: scrub `hack-meridian/frontend/data/` and `frontend/pages/` from the repo, or add `.gitleaksignore` upstream so future scans are quiet. This requires owner (`JulianaHansen`) cooperation.

## Repos scanned (all 36)

```
fabricioguidine/api-param-coverage
fabricioguidine/cnpj-downloader
fabricioguidine/data-structures-analysis
fabricioguidine/design-patterns-with-java
fabricioguidine/egera-generator
fabricioguidine/fabricioguidine.github.io
fabricioguidine/graphs-optimization
fabricioguidine/lexical-analyzer
fabricioguidine/mosaic-pixel-matrixator
fabricioguidine/pdf-word-counter
fabricioguidine/sisifus-analytics
alphasights-interviews/mid-level-qa-automation-engineer-fabricioguidine
dduartevla/trabalhofinal
DeboraIRDuarte/HQManager
FelippeLobo/PetTop
Fernandagsilva/flappyBird
idddfreitas/inflix-android
idddfreitas/inflix-ios
idddfreitas/inflix-mock
JulianaHansen/hack-meridian
ufjf-dcc193/ufjf-dcc193-2023-1-atv1-fabricioguidine
ufjf-dcc193/ufjf-dcc193-2023-1-atv2-fabricioguidine
ufjf-dcc193/ufjf-dcc193-2023-1-atv3-fabricioguidine
ufjf-dcc193/ufjf-dcc193-2023-1-atv4-fabricioguidine
ufjf-dcc193/ufjf-dcc193-2023-1-atv5-fabricioguidine
ufjf-dcc193/ufjf-dcc193-2023-1-atv7-fabricioguidine
ufjf-dcc193/ufjf-dcc193-2023-1-atv8-fabricioguidine
ufjf-dcc193/ufjf-dcc193-2023-1-atv10-fabricio-debora-e-rodrigo
ufjf-dcc196/dcc196-2022-1-atv7-fabricioguidine
ufjf-dcc196/ufjf-dcc196-2022-1-atv1-fabricioguidine
ufjf-dcc196/ufjf-dcc196-2022-1-atv2-fabricioguidine
ufjf-dcc196/ufjf-dcc196-2022-1-atv3-fabricioguidine
ufjf-dcc196/ufjf-dcc196-2022-1-atv4-fabricioguidine
ufjf-dcc196/ufjf-dcc196-2022-1-atv5-fabricioguidine
ufjf-dcc196/ufjf-dcc196-2022-atv6-fabricioguidine
yaghomattos/ControleCompromissos
```
