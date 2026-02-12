# Demon's Fruit

Demon's Fruit is a clean, fast CLI for API recon and safe testing. It bundles doc discovery,
endpoint fuzzing, OpenAPI parsing, auth matrix checks, SSTI/mass‑assign probes, JS scanning,
Wayback seeding, and reporting—without forcing a complex workflow.

## Quick Start

Install:

```bash
pip install -e .
api-recon --help
```

Run via the root script:

```bash
python api-recon.py --help
```

## One‑Line Runs (Clean)

Unauthenticated quick recon (safe):

```bash
python api-recon.py combo https://api.example.com --use-seclists --profile polite
```

Full recon (unauthenticated):

```bash
python api-recon.py full --base-url https://api.example.com --use-seclists --report report.md
```

Full recon (authenticated, all features):

```bash
python api-recon.py full --base-url https://api.example.com \
  --config config.yml --openapi-file ./openapi.json \
  --include-matrix --include-body-fuzz --include-js-scan \
  --use-seclists --i-am-authorized --telegram \
  --profile normal --report report.md
```

Public + authenticated in one shot (two reports):

```bash
python api-recon.py dual --base-url https://api.example.com \
  --config config.yml --openapi-file ./openapi.json \
  --include-matrix --include-body-fuzz --include-js-scan \
  --use-seclists --i-am-authorized \
  --report-public report-public.md --report-auth report-auth.md
```

OpenAPI only:

```bash
python api-recon.py openapi-run --spec-file ./openapi.json \
  --base-url https://api.example.com --limit 100 --capture-dir captures
```

## Config (Easy)

Generate a ready config with the wizard:

```bash
python api-recon.py config-init
```

Use the examples:

- `.env_example` → copy to `.env`
- `config.yml_example` → copy to `config.yml`

The root script (`python api-recon.py`) loads `.env` automatically.

## AI Review (OpenAI)

Summarize a report with safe, authorized‑only guidance:

```bash
python api-recon.py ai-review --report report.md
```

Set these in `.env`:

```env
OPENAI_API_KEY=sk-...
OPENAI_MODEL=gpt-4.1-mini
```

## Commands (All Features)

Recon & discovery:
- `docs` — API doc discovery (OpenAPI/Swagger/GraphQL)
- `dirs` — directory/path fuzzing
- `params` — query param fuzzing
- `methods` — HTTP method probing
- `wayback` — archived path seeding
- `combo` — docs → dirs → methods → params
- `full` — end‑to‑end recon + report

OpenAPI:
- `openapi` — parse and list endpoints
- `openapi-gen` — generate sample requests
- `openapi-run` — execute generated requests
- `openapi-coverage` — compare spec vs results
- `baseline-save` — save baseline snapshots
- `baseline-diff` — compare against a baseline

Auth & access tests (authorized only):
- `matrix` — auth matrix by identity
- `idor` — compare object access (two identities)
- `mass-assign` — JSON field fuzzing
- `ssti` — safe SSTI probe

Other tools:
- `login` — login flow to extract token/cookies
- `jwt` — decode + sanity‑check JWTs
- `js-scan` — scan JS for endpoints/secrets/GraphQL/WS
- `chaos` — ProjectDiscovery subdomains (API key)
- `wordlists` — show built‑in + SecLists
- `seclists-sync` — download SecLists files
- `config-init` — interactive config writer
- `dual` — public + authenticated `full` runs (two reports)
- `ai-review` — AI summary of a report

## Wordlists (SecLists)

Sync once:

```bash
python api-recon.py seclists-sync
```

Use larger API wordlists:

```bash
python api-recon.py dirs https://api.example.com --use-seclists
python api-recon.py params https://api.example.com /v1/users --use-seclists
python api-recon.py full --base-url https://api.example.com --use-seclists --report report.md
```

## Reports

`full` supports Markdown, JSON, and HTML:

```bash
python api-recon.py full --base-url https://api.example.com --report report.md --report-format md
python api-recon.py full --base-url https://api.example.com --report report.json --report-format json
python api-recon.py full --base-url https://api.example.com --report report.html --report-format html
```

## Plugins

Minimal plugin example:

```python
def run(ctx):
    ctx["notes"].append("Custom plugin executed.")
    ctx["sections"].append(("Plugin Findings", ["Key", "Value"], [["example", "ok"]]))
```

Run it:

```bash
python api-recon.py full --base-url https://api.example.com --plugin plugins/my_plugin.py
```

## Notes

- Use `--i-am-authorized` for any auth/mutation tests.
- If you see rate limits, lower `--rate` or use `--profile polite`.
- `--use-seclists` enables much larger API wordlists for deeper coverage.
- Use `-v` before the command to see request/response progress (example: `api-recon -v full ...`).
