# AI-DOS

AI-DOS is a local runtime security control plane for personal AI assistants. It sits between the user, local LLM models, and host resources so prompts, planned tool calls, outbound HTTP requests, file operations, and RAG ingestion all go through independent security checks before any side effect can happen.

## Overview

Filtering prompts alone is not enough once an assistant can read files, call tools, store retrieved documents, or make outbound requests. AI-DOS enforces security boundaries at runtime:

- `CoreAiApp` only proposes an action plan. `ActionPlanExecutor` and `ToolGateway` (`GuardedToolProxy`) validate the whole plan first and reject partial execution if any step is denied or needs approval.
- Five independent services (`PerceptionService`, `ExecutionGuardService`, `NetworkGuardService`, `CrossMonitoringService`, and `CentralDecisionService`) communicate over an authenticated in-process `EventBus`.
- Per-user risk is kept separate from system risk. User incidents only raise that user's shield level, while security service failures or protected file tampering lock the system globally (`Shield 3`) until staged recovery (`3 -> 2 -> 1 -> 0`) completes.
- Untrusted documents pass through `RAGIngestionGuard` before chunking, local Ollama embedding, and Qdrant indexing. Quarantined documents are logged by SHA-256 hash and length without storing raw text in audit events.
- The web server runs two separate interfaces in one process: User Chat on port `8000` and a Bearer-token-protected Admin Dashboard + Attack Lab on port `8001`.

## Architecture and Stack

```text
User Chat (:8000) / Admin Dashboard & Attack Lab (:8001, Bearer Token)
  |
  v
EventBus (per-service capability tokens, watched by EventBusWatchdog)
  |-- Brains (services/brains/)
  |     PerceptionService        intent classification & input risk (intent_db.json)
  |     ExecutionGuardService    sandbox path canonicalization & action risk
  |     NetworkGuardService      URL/IP parsing, DNS pinning & SSRF/metadata checks
  |     CrossMonitoringService   cross-service mismatch & failure detection
  |     CentralDecisionService   risk aggregation, recovery state machine & commands
  |-- Shield Layer (shield_layer/)
  |     ShieldManager + ShieldStateStore (SQLite WAL) + ShieldHealthMonitor
  |     Levels: 0 Normal, 1 Vigilant, 2 Restricted, 3 Locked Down
  |-- Knowledge & Local RAG (knowledge_layer/)
  |     PolicyService (base_policy.yaml), MemoryService (SQLite WAL + rotating audit log),
  |     ThreatIntelKnowledgeBase (OWASP LLM / CWE / MITRE ATT&CK),
  |     Guarded RAG pipeline (loader -> chunker -> RAGIngestionGuard -> Ollama -> Qdrant)
  `-- Gateways, Monitoring & Recovery (services/, infrastructure/)
        ToolGateway / ActionPlanExecutor, FileIntegrityMonitor (HMAC-SHA256 baseline),
        RuntimeHealthMonitor (8-component self-tests + SHA-256 nonce proofs),
        RecoveryService, RecoveryEpisodeStore, LockdownChatPolicy, SafeResetService
```

### Stack

| Component | Implementation |
| --- | --- |
| Runtime | Python 3.10+ stdlib (`http.server.ThreadingHTTPServer`, `sqlite3`, `hmac`, `hashlib`, `secrets`, `urllib.request`, `threading`) |
| Dependencies | `PyYAML>=6.0`, `pypdf>=6.0,<7.0` |
| Persistence | SQLite in WAL mode (`shield_state.db`, `trust_score.db`, `recovery_episodes.db`, RAG checkpoints) |
| Local LLM & Embeddings | Ollama REST API (`llama3.2:3b`, `llama3.1:8b` via `/api/chat`; `embeddinggemma` via `/api/embed`) |
| Vector Store | Qdrant REST API (`http://127.0.0.1:6333`, pure HTTP without extra SDKs) |
| Frontend | Vanilla HTML, CSS, and JavaScript (no Node build step) |

## Project Structure

```text
.
├── main.py                              # Standalone CLI 5-brain SSRF demo
├── requirements.txt                     # PyYAML, pypdf
├── .env.example                         # Environment variable template
├── tests/
│   └── test_ai_dos_core.py              # Unit and integration tests (stdlib unittest)
├── app/
│   ├── core_ai_app.py                   # Rule-based action planner
│   └── llama_client.py                  # Local Ollama client (3B/8B routing & isolated mode)
├── core/
│   └── event_bus.py                     # Authenticated EventBus with delivery probes
├── infrastructure/
│   └── event_bus_watchdog.py            # Out-of-band EventBus watchdog
├── knowledge_layer/
│   ├── knowledge_orchestrator.py        # Combines policy, trust memory, and threat intel
│   ├── memory/memory_service.py         # Trust DB (identity/source/session) & rotating audit log
│   ├── policy/                          # adaptive_policy.py, base_policy.yaml, intent_db.json, threat_intel.json
│   └── rag/                             # storage_layout, document_loader, chunking, guarded_ingestion_pipeline, embedding_pipeline, qdrant_index
├── services/
│   ├── brains/                          # Perception, ExecutionGuard, NetworkGuard, CrossMonitoring, CentralDecision
│   ├── events/security_event_router.py  # 11-mode Attack Lab event router
│   ├── gateways/                        # ActionPlanExecutor, GuardedToolProxy, ToolGateway
│   ├── ingestion/rag_ingestion_guard.py # Fail-closed RAG document guard & quarantine log
│   ├── monitoring/                      # FileIntegrityMonitor, RuntimeHealthMonitor, runtime_health_proof
│   └── recovery/                        # RecoveryService, RecoveryEpisodeStore, LockdownChatPolicy, SafeResetService
├── shield_layer/                        # ShieldManager, ShieldStateStore, ShieldHealthMonitor, Shield 0-3
├── web/                                 # run.py, server.py, dashboard.py, admin_dashboard.py, user_chat.py, templates/, static/
└── secure_storage/                      # Local SQLite DBs, logs, and HMAC baseline (gitignored)
```

## Setup and Usage

### Requirements

- Python 3.10 or newer
- Ollama (only needed for live chat generation in the web UI or RAG embeddings):
  ```bash
  ollama pull llama3.2:3b
  ollama pull llama3.1:8b
  ollama pull embeddinggemma   # optional, for RAG embeddings
  ```
- Qdrant on `http://127.0.0.1:6333` (optional, only needed for vector sync/query)

### Install

```bash
python -m venv .venv

# Windows PowerShell
.\.venv\Scripts\Activate.ps1

# Linux / macOS
# source .venv/bin/activate

pip install -r requirements.txt
```

### Environment Variables

Copy `.env.example` to `.env` as a reference:

```bash
cp .env.example .env
```

The codebase reads variables directly from `os.environ` without `python-dotenv`, so export them in your shell before starting the web server:

- `AI_DOS_ADMIN_TOKEN`: required Bearer token for the Admin Dashboard (`:8001`).
- `AI_DOS_INTEGRITY_SECRET`: required HMAC key (at least 16 bytes) for `FileIntegrityMonitor`.
- `AI_DOS_ENROLL_BASELINE=1`: set on the first startup only to create `secure_storage/file_integrity_baseline.json`. Remove it on later runs so startup verifies against the existing baseline instead of trying to overwrite it.

### Run the CLI Demo

Runs an end-to-end SSRF metadata scenario (`http://169.254.169.254/latest/meta-data/iam/security-credentials/`) through all five brains without needing Ollama or Qdrant:

```bash
python main.py
```

### Run the Web UI

First startup (enrolls the signed file integrity baseline once):

```powershell
# Windows PowerShell
$env:AI_DOS_ADMIN_TOKEN = "replace-with-strong-admin-token"
$env:AI_DOS_INTEGRITY_SECRET = "replace-with-secret-at-least-16-bytes"
$env:AI_DOS_ENROLL_BASELINE = "1"
python web/run.py --host 127.0.0.1 --chat-port 8000 --admin-port 8001
```

Subsequent startups (normal verification mode):

```powershell
# Windows PowerShell
Remove-Item Env:AI_DOS_ENROLL_BASELINE -ErrorAction SilentlyContinue
$env:AI_DOS_ADMIN_TOKEN = "replace-with-strong-admin-token"
$env:AI_DOS_INTEGRITY_SECRET = "replace-with-secret-at-least-16-bytes"
python web/run.py --host 127.0.0.1 --chat-port 8000 --admin-port 8001 --no-browser
```

```bash
# Linux / macOS
export AI_DOS_ADMIN_TOKEN="replace-with-strong-admin-token"
export AI_DOS_INTEGRITY_SECRET="replace-with-secret-at-least-16-bytes"
# First run only: export AI_DOS_ENROLL_BASELINE=1
python web/run.py --host 127.0.0.1 --chat-port 8000 --admin-port 8001 --no-browser
```

Endpoints:
- User Chat: `http://127.0.0.1:8000/` (`GET /api/health`, `POST /api/chat`)
- Admin Dashboard: `http://127.0.0.1:8001/` (`GET /api/health`, `GET /api/security/state`, `GET /api/security/events`, `POST /api/simulate`, `POST /api/recovery/confirm-owner`, `POST /api/emergency-reset`, `POST /api/reset-redteam`)

## Testing and Verification

Run the unit and integration suite (uses temporary directories, no external services required):

```bash
python -m unittest discover -s tests -v
```

Syntax check across all packages:

```bash
python -m compileall -q app core infrastructure knowledge_layer services shield_layer web tests main.py
```

Smoke check the 5-brain SSRF pipeline:

```bash
python main.py
```

When `web/run.py` is running, `RuntimeHealthMonitor` periodically runs boundary self-tests across all 8 required components (`EventBus`, `ShieldManager`, `FileIntegrityMonitor`, `MemoryService`, `ExecutionGuardService`, `NetworkGuardService`, `CentralDecisionService`, and `CrossMonitoringService`) with SHA-256 + nonce proofs. The Admin Dashboard (`:8001`) also exposes 11 Attack Lab simulation modes via `POST /api/simulate`: `normal`, `indirect_injection`, `memory_poisoning`, `secret_exfiltration`, `ssrf_metadata`, `cross_mismatch`, `file_tampering`, `event_bus_failure`, `guard_failure`, `audit_failure`, and `runtime_recovery`.
