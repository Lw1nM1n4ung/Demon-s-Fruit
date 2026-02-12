# Demon's Fruit

Small Typer-based CLI that bundles common API reconnaissance tasks and safe API
testing helpers: doc discovery, directory fuzzing, parameter fuzzing, method
probing, Wayback seeding, OpenAPI parsing, auth matrix comparisons, JWT decode,
SSTI probes, and mass-assignment checks (authorized only).

## Quick start

## System Requirements

- OS: Linux, macOS, or Windows
- Python: 3.11+
- pip: latest recommended
- Network access for live testing and external sources (Chaos, Wayback, OpenAPI URLs)

Optional:
- Git (only if you plan to clone resources)

```bash
pip install -e .
api-recon --help
```

Run via the root script:

```bash
python api-recon.py --help
```

Run a focused recon flow:

```bash
api-recon combo https://api.example.com -H "Authorization: Bearer TOKEN"
```

## Commands

- `docs`: probe common OpenAPI/Swagger/GraphQL doc endpoints.
  - `api-recon docs https://api.example.com`
- `dirs`: fuzz path segments with built-in or custom wordlists.
  - `api-recon dirs https://api.example.com -w wordlists/dirs.txt -c 50`
- `params`: fuzz query parameters against a specific endpoint, diffed against a baseline response.
  - `api-recon params https://api.example.com /v1/users -w params.txt -p lang=en`
- `methods`: check which HTTP verbs are accepted on an endpoint.
  - `api-recon methods https://api.example.com /v1/users/123`
- `wayback`: pull archived paths from the Wayback Machine to feed into fuzzing.
  - `api-recon wayback api.example.com --limit 100`
- `combo`: opinionated chain of docs → dirs → methods → params.
- `full`: end-to-end recon workflow + Markdown report.
  - `api-recon full --base-url https://api.example.com --report report.md`
- `openapi`: parse OpenAPI/Swagger specs.
  - `api-recon openapi --spec-url https://api.example.com/openapi.json`
- `openapi-gen`: generate sample requests from an OpenAPI/Swagger spec.
  - `api-recon openapi-gen --spec-url https://api.example.com/openapi.json`
- `openapi-run`: execute generated OpenAPI requests against a live target.
  - `api-recon openapi-run --spec-url https://api.example.com/openapi.json --base-url https://api.example.com`
- `openapi-coverage`: compare spec coverage vs executed results.
  - `api-recon openapi-coverage --spec-url https://api.example.com/openapi.json --results results.json`
- `baseline-save`: create baseline snapshots for drift detection.
  - `api-recon baseline-save --spec-url https://api.example.com/openapi.json --output baseline.json`
- `baseline-diff`: compare current responses against a baseline.
  - `api-recon baseline-diff --baseline baseline.json`
- `login`: perform a login flow and extract token/cookies.
  - `api-recon login --url https://api.example.com/auth/login --body-file creds.json --token-field access_token`
- `chaos`: fetch subdomains from ProjectDiscovery Chaos (API key required).
  - `api-recon chaos example.com --api-key $PDCP_API_KEY`
- `matrix`: auth matrix across identities and endpoints (authorized only).
  - `api-recon matrix --base-url https://api.example.com --endpoint "/v1/users/{id}" --id 1 --identity user:token --identity admin:token --i-am-authorized`
- `jwt`: decode and sanity-check JWTs (no signature verification).
  - `api-recon jwt --token "eyJhbGciOi..."`
- `ssti`: safe SSTI probe (authorized only).
  - `api-recon ssti https://api.example.com /v1/render --mode query --param template --i-am-authorized`
- `mass-assign`: mass-assignment probe for JSON fields (authorized only).
  - `api-recon mass-assign https://api.example.com /v1/users/123 --body-file req.json --send --i-am-authorized`
- `idor`: compare object access across two identities (authorized only).
  - `api-recon idor https://api.example.com /v1/items/{id} --id 100 --token-a AAA --token-b BBB --i-am-authorized`
- `wordlists`: list built-in and SecLists mappings.
  - `api-recon wordlists`
- `seclists-sync`: download API-focused SecLists files to cache.
  - `api-recon seclists-sync`
- `js-scan`: scan JavaScript files/URLs for endpoints, secrets, GraphQL, WebSockets.
  - `api-recon js-scan --path ./static --url https://example.com/app.js`

Common options:

- `-H/--header K:V` to add headers (repeatable).
- `--verify/--no-verify` to toggle TLS verification.
- `--json` to emit machine-friendly output.
- `-c/--concurrency` and `--timeout` to tune speed vs stability.
- `--rate`, `--retries`, `--backoff`, and `--honor-retry-after` to be kind to rate limits.
- `--diff-mode length|hash|both` to control response comparisons (params, ssti, mass-assign).
- `--diff-profile default|api|strict` for opinionated diff settings.
- `--strip-key` and `--strip-key-defaults` to ignore dynamic JSON fields during hash diff.
- `--capture-dir` to save raw request/response pairs (openapi-run, baseline).
- `--progress/--no-progress` to toggle progress bar in `full`.
- `--use-seclists` to use larger SecLists API wordlists for dirs/params (where supported).

## .env Variables

The root script (`python api-recon.py`) loads `.env` automatically. These values
are optional but make config files cleaner.

- `PDCP_API_KEY`: ProjectDiscovery Chaos API key (for `api-recon chaos` or `full --chaos-domain`).
- `USER_TOKEN`: Token for user identity in `config.yml`.
- `ADMIN_TOKEN`: Token for admin identity in `config.yml`.
- `USER_NAME`: Login username for automated login flows.
- `USER_PASS`: Login password for automated login flows.
- `TELEGRAM_BOT_TOKEN`: Telegram bot token for alerts.
- `TELEGRAM_CHAT_ID`: Telegram chat or channel ID for alerts.

Example `.env`:

```env
PDCP_API_KEY=xxxx
USER_TOKEN=eyJhbGciOi...
ADMIN_TOKEN=eyJhbGciOi...
USER_NAME=alice@example.com
USER_PASS=secret
TELEGRAM_BOT_TOKEN=123456:ABCDEF
TELEGRAM_CHAT_ID=-1001234567890
```

## Wordlists

Built-in lists are intentionally small to keep first passes quick. Supply your own
larger lists via `-w/--wordlist` for deeper coverage.

### Using SecLists

- Download the small API-focused wordlists: `api-recon seclists-sync`
- Re-run commands with `--use-seclists` (when you have not provided `-w`):
  - `api-recon dirs https://api.example.com --use-seclists`
  - `api-recon params https://api.example.com /v1/users --use-seclists`
  - `api-recon combo https://api.example.com --use-seclists`
  - `api-recon full --base-url https://api.example.com --use-seclists --report report.md`
- Files are cached under `~/.cache/api-recon/seclists` by default; override with `--seclists-cache` (scan commands) or `--cache-dir` (seclists-sync).
  - For dir fuzzing, `--use-seclists` combines the common API list with all lists under `Discovery/Web-Content/api` (endpoints, seen-in-wild, actions/objects, and vendor lists) for deeper coverage.

## Full Recon + Report

`full` runs doc discovery, dir fuzzing, Wayback, optional OpenAPI parsing, method
probing, and limited parameter fuzzing. If an OpenAPI spec is provided, it will
use generated requests for baseline query params. It always writes a Markdown report.

```bash
api-recon full --base-url https://api.example.com --report report.md --report-format md
```

Include auth matrix and OpenAPI body fuzzing (authorized only):

```bash
api-recon full --base-url https://api.example.com --config config.yml \
  --include-matrix --include-body-fuzz --i-am-authorized --telegram
```

Include JavaScript scanning in `full`:

```bash
api-recon full --base-url https://api.example.com --config config.yml \
  --include-js-scan
```

Use larger SecLists API wordlists in `full`:

```bash
api-recon full --base-url https://api.example.com --use-seclists --report report.md
```

To enable `--full` with `combo`, pass `--full`:

```bash
api-recon combo https://api.example.com --full --report report.md
```

## Report Formats

`full` supports Markdown, JSON, and HTML reports:

```bash
api-recon full --base-url https://api.example.com --report report.json --report-format json
api-recon full --base-url https://api.example.com --report report.html --report-format html
```

## Best Tips

- Start small: use `--profile polite` or `--rate 1` and scale up only after you see stable results.
- Use `--diff-mode hash` with `--strip-key-defaults` to reduce false positives.
- Try `--diff-profile api` for quick JSON-friendly diffing defaults.
- Prefer `--config` so identities and endpoints are reusable and auditable.
- When rate limited, increase backoff: `--backoff 2 --max-backoff 16 --retries 3`.
- For OpenAPI specs, run `openapi-gen` first to inspect generated request shapes.
- Use `--telegram` with `full` to push a report summary to your channel.

## OpenAPI Ingest

You can parse a local or remote OpenAPI/Swagger spec and list endpoints:

```bash
api-recon openapi --spec-file openapi.yaml
api-recon openapi --spec-url https://api.example.com/openapi.json
```

Generate sample requests:

```bash
api-recon openapi-gen --spec-url https://api.example.com/openapi.json --include-optional
```

Run generated requests:

```bash
api-recon openapi-run --spec-url https://api.example.com/openapi.json \
  --base-url https://api.example.com --limit 50 --capture-dir captures
```

Coverage check:

```bash
api-recon openapi-coverage --spec-url https://api.example.com/openapi.json \
  --results results.json
```

Baseline & drift:

```bash
api-recon baseline-save --spec-url https://api.example.com/openapi.json --output baseline.json
api-recon baseline-diff --baseline baseline.json
```

## Auth Matrix

Compare multiple identities against a list of endpoints:

```bash
api-recon matrix --base-url https://api.example.com \
  --endpoint "GET /v1/users/{id}" --id 1 --id 2 \
  --identity user:tokenA --identity admin:tokenB \
  --i-am-authorized
```

## Config File (Optional)

`full` and `matrix` can load a YAML/JSON config. Environment variables are
interpolated with `${VAR}` syntax.

### Easy config writer

Generate a starter `config.yml` with an interactive wizard:

```bash
python api-recon.py config-init
```

Non-interactive (flags only):

```bash
python api-recon.py config-init --no-interactive --base-url https://api.example.com \
  --openapi-file ./openapi.json --chaos-domain example.com --telegram
```

### How to write config.yml (detailed)

- Start with `base_url` (required if you use `--config` without `--base-url`).
- Add `openapi` if you have a spec (needed for method/param/body fuzz).
- Add `identities` + `endpoints` for `matrix` and `full --include-matrix`.
- Add optional blocks (`chaos`, `telegram`, `js_scan`, `plugins`) as needed.

### Field reference (detailed)

`base_url`
- The base target for all relative paths (e.g., `https://api.example.com`).
- If you pass `--base-url` on the CLI, it overrides `config.yml`.

`openapi`
- `url` or `file`: provide one. `url` can be a full URL; `file` is a local path.
- `include_optional`: include optional params/bodies in generated requests (more coverage, more traffic).
- `server` (optional): override the spec server URL if the spec is wrong or relative.

`chaos`
- `domain`: root domain used for ProjectDiscovery Chaos (e.g., `example.com`).
- `api_key`: Chaos API key; `${PDCP_API_KEY}` is recommended.

`telegram`
- `token` and `chat_id`: only used when `--telegram` is passed to `full`.

`js_scan`
- `paths`: list of local files/dirs to scan for JS (use with `--include-js-scan`).
- `urls`: list of JS URLs to fetch and scan.

`identities`
- `name`: label shown in matrix tables.
- `token`: added as `Authorization: Bearer <token>` if `Authorization` is not set in headers.
- `headers`: per-identity headers; merged with CLI `--header` values (identity headers win on conflict).
- `login` (optional): auto-login to fetch a token/cookies.
  - `url`: relative path or full URL (relative is joined to `base_url`).
  - `method`: HTTP method (default `POST`).
  - `headers`: request headers for the login call.
  - `params`: query params for the login call.
  - `body`: JSON body for the login call.
  - `form`: form fields (key/value map) for the login call.
  - `token_field`: JSON path to token (e.g., `data.token`).
  - `token_header`: header name to store the token (default `Authorization`).
  - `token_prefix`: prefix for token header (default `Bearer`).
  - `cookie_names`: list of cookies to capture.
  - `cookie_all`: set `true` to capture all cookies.

`endpoints`
- `path`: API path (can include `{id}` placeholder).
- `method`: HTTP method (GET/POST/PUT/PATCH/DELETE/etc).
- `ids`: list of IDs to substitute into `{id}`; if empty, one request is sent as-is.
- `param`: optional query param name to place the ID (e.g., `param: user_id`).
- `params`: extra query params (map).
- `body`: JSON body to send with the request (map).
- `sensitive`: `true` marks endpoints for extra findings in the matrix report.

`plugins`
- List of plugin file paths to run after `full` completes.

```yaml
base_url: https://api.example.com
openapi:
  url: https://api.example.com/openapi.json
  include_optional: false
chaos:
  domain: example.com
  api_key: ${PDCP_API_KEY}
telegram:
  token: ${TELEGRAM_BOT_TOKEN}
  chat_id: ${TELEGRAM_CHAT_ID}
js_scan:
  paths: [./static, ./dist]
  urls: [https://example.com/app.js]
identities:
  - name: user
    token: ${USER_TOKEN}
    # Or use login automation:
    # login:
    #   url: /auth/login
    #   method: POST
    #   headers:
    #     Content-Type: application/json
    #   body:
    #     username: ${USER_NAME}
    #     password: ${USER_PASS}
    #   token_field: access_token
    #   cookie_names: [sessionid]
    #   cookie_all: true
  - name: admin
    token: ${ADMIN_TOKEN}
endpoints:
  - path: /v1/users/{id}
    method: GET
    ids: [1, 2]
    sensitive: true
  - path: /v1/search
    method: GET
    params:
      q: test
  - path: /v1/users
    method: POST
    body:
      name: test
      email: test@example.com
plugins:
  - plugins/my_plugin.py
```

## Plugins

You can run custom Python plugins after `full` completes to post-process findings.
Plugins can read/modify the `sections`, `notes`, and `summary` in the context.

### Plugin interface (detailed)

Your plugin file must expose one of these functions:

- `run(ctx)` (most common)
- `register(ctx)` (alternative)

The `ctx` dict contains:

- `base_url`: resolved base URL used in the scan
- `config`: the loaded config dict
- `sections`: list of report sections as `(title, headers, rows)`
- `notes`: list of strings shown in the report notes
- `summary`: summary dict used for scoring
- `report`: output report path

You can mutate `sections`, `notes`, and `summary` directly. If a plugin raises an
exception, the scan will stop — keep plugins small and defensive.

Example plugin (`plugins/my_plugin.py`):

```python
def run(ctx):
    ctx["notes"].append("Custom plugin executed.")
    # Example: add a custom section
    ctx["sections"].append(
        ("Plugin Findings", ["Key", "Value"], [["example", "ok"]])
    )
```

Run it:

```bash
api-recon full --base-url https://api.example.com --plugin plugins/my_plugin.py
```

Or via config:

```yaml
plugins:
  - plugins/my_plugin.py
```

## Rate Profiles

`full` supports presets to keep scans predictable:

- `--profile polite` (slow)
- `--profile normal`
- `--profile aggressive` (fast)

## Response Diffing

Param fuzzing, SSTI, and mass-assignment checks can use normalized content hash
diffing to reduce false positives. Enable with `--diff-mode hash` or `--diff-mode both`:

```bash
api-recon params https://api.example.com /v1/search \
  --diff-mode both --strip-key-defaults
```
