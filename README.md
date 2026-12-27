# kith-memory-service

Standalone personal long-term memory infrastructure designed to outlive any single AI harness, model, or semantic retrieval engine.

## Architecture

- **Zero runtime dependencies**: `src/` imports only `node:*` built-ins and relative modules. Every source file is kept `<= 300` lines with zero import cycles (enforced by `npm run check:arch`).
- **Canonical Data Layer**: SQLite WAL + FTS5 + content-addressed blob store, decoupled from table layout via versioned JSONL archives (`spec/schemas/v1/`, `spec/golden/v1/`).
- **Cross-Generation Verification**: Independent Python 3 standard-library reader in `reference-reader/reference_reader.py`.
- **Replaceable Sidecar & Cognition Engines**: Optional Hindsight sidecar and async OpenAI-compatible cognition extractor with pre-egress sensitivity gates.
- **Dual Protocol Surface**:
  - **MCP (`POST /mcp`)**: model-facing recall, timeline, source inspection, reflection, event recording, correction, and forget tools.
  - **HTTP API (`/v1/*`)**: event sync, blob streaming, constraints, identities, digests, health telemetry, and admin archive/extraction operations.

## Roles

| Role | MCP Tools | HTTP Access |
| --- | --- | --- |
| `supervisor-reader` | `memory_recall`, `memory_timeline`, `memory_source`, `memory_reflect` | `/v1/health`, `/v1/identities` (GET), `/v1/digests`, `/v1/constraints/active`, blob GET |
| `work-scoped-reader` | `memory_recall`, `memory_timeline`, `memory_source` (scoped to `workId` + `global`) | `/v1/health`, `/v1/identities` (GET), `/v1/constraints/active`, scoped blob GET |
| `harness-client` | `memory_recall`, `memory_timeline`, `memory_source`, `memory_reflect`, `memory_record_event` (`assistant_note` only), `memory_correct` (no `memory_forget`) | `/v1/health`, `/v1/sync/events` (`backfill` only, sourceId locked), `/v1/identities` (GET/POST), `/v1/digests`, `/v1/constraints/active`, blob GET (no `/v1/admin/*`) |
| `sync-writer` | `memory_record_event` | `/v1/health`, `/v1/sync/events`, `/v1/sync/changes`, `/v1/blobs/*` (PUT/GET), `/v1/identities`, `/v1/works`, `/v1/constraints/active` |
| `mutator` | All 7 MCP tools including `memory_forget` | Reader routes + `/v1/constraints/active` |
| `admin` | All 7 MCP tools | All routes including `/v1/admin/*` |

Every token can optionally restrict readable data classes via `--allowed-sensitivities public,work,private`. Filtering is enforced in SQL before FTS pagination limits so restricted rows never crowd out authorized results.

## Quick Start

```bash
npm install
npm run check:arch
npm run typecheck
npm test
python3 reference-reader/reference_reader.py verify --json spec/golden/v1
```

## CLI

```bash
# Issue a token for an external harness (AGY, Codex, etc.)
node dist/cli.js token-issue /path/to/data owner_default harness-client \
  --source-id agy_local \
  --allowed-sensitivities public,work,private \
  --label client-agy

# Export / verify / restore canonical JSONL archives
node dist/cli.js export /path/to/data /path/to/archive
node dist/cli.js verify /path/to/archive
node dist/cli.js export-tombstones /path/to/data /path/to/tombstones.jsonl
node dist/cli.js import /path/to/archive /path/to/restored --tombstones /path/to/tombstones.jsonl

# Offline query & provenance trace (no daemon required)
node dist/cli.js query /path/to/data owner_default "SQLite"
node dist/cli.js trace /path/to/data owner_default memory mem_123

# Incremental transcript sync for AGY & Codex (dry-run by default recommended)
node scripts/sync-harnesses.mjs --dry-run
```

## Multi-Harness Integration (via MCP Gateway)

External coding harnesses connect through your local MCP Gateway routes (never directly to `:3195/mcp`) using `stdio-shim.mjs` with `MCP_GATEWAY_TOKEN_FILE` and `MCP_GATEWAY_TOKEN_KEY` so client configs contain zero plaintext secrets.
