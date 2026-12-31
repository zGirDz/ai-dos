# AI-DOS (AI Defense Operating System)

An event-driven, fail-closed runtime security control plane for personal and local AI assistants. AI-DOS mediates user prompts, planned tool actions, outbound network calls, file operations, and RAG document ingestion through a **5-Brain defense pipeline**, a **4-tier durable Shield state machine**, and **cryptographically verified runtime health and file integrity monitoring**.

---

## Overview

Modern local AI agents often rely only on prompt-level filters, leaving host files, credentials, internal networks, and RAG vector stores exposed when an LLM is manipulated via prompt injection or excessive agency.

AI-DOS addresses this at the runtime boundary:

- **Capability Isolation (Deny-by-Default):** Proposed actions from the planner (`CoreAiApp`) never execute directly; every multi-step plan passes through `ActionPlanExecutor` and `ToolGateway` (`GuardedToolProxy`), which blocks partial execution if any action is denied or requires approval.
- **5-Brain Collaborative Defense:** Independent services evaluate intent, filesystem boundaries, outbound network/SSRF targets, cross-service consistency, and aggregated risk over a capability-authenticated `EventBus`.
- **4-Tier Durable Shields (`Shield 0` → `Shield 3`):** Separates per-user risk from global system risk in SQLite (WAL mode). Critical control-plane or integrity failures escalate directly to `Shield 3 (Locked Down)` with strict containment modes (`NORMAL`, `ISOLATED_CHAT`, `FULL_LOCKDOWN`).
- **Guarded Local RAG Pipeline:** Quarantines untrusted documents containing prompt injection or memory-poisoning signatures before chunking, local embedding via Ollama, and vector indexing in Qdrant.
- **Dual-Port Personal AI & Security Operations UI:** Separates the personal chat interface (`:8000`) from the Bearer-token-protected Admin Security Dashboard and Attack Lab (`:8001`).

---

## Architecture & Tech Stack

### Core Architecture

```text
User / Attack Lab Ingress
   │
   ├─► User Chat (:8000) / Admin Dashboard (:8001, Bearer Token)
   │
   ▼
┌──────────────────────────────────────────────────────────────────────┐
│              Capability-Authenticated EventBus (core/)               │
│   Monitored out-of-band by EventBusWatchdog (fail-closed lockdown)   │
└──────────────────────────────────────────────────────────────────────┘
   │
   ├── 5 Security Brains (services/brains/)
   │     1. PerceptionService        — Intent & risk scoring (intent_db.json)
   │     2. ExecutionGuardService    — Path canonicalization & action guard
   │     3. NetworkGuardService      — DNS, port & SSRF / metadata guard
   │     4. CrossMonitoringService   — Cross-brain mismatch & failure audit
   │     5. CentralDecisionService   — Risk fusion, recovery & shield commands
   │
   ├── Shield Layer (shield_layer/)
   │     ShieldManager + ShieldStateStore (SQLite WAL) + ShieldHealthMonitor
   │     Levels: 0 Normal | 1 Vigilant | 2 Restricted | 3 Locked Down
   │
   ├── Knowledge & Local RAG Layer (knowledge_layer/)
   │     • PolicyService (base_policy.yaml + adaptive policy modes)
   │     • MemoryService (SQLite WAL trust_score.db + rotating attack_history.log)
   │     • ThreatIntelKnowledgeBase (OWASP LLM / CWE / MITRE ATT&CK mappings)
   │     • Guarded RAG Pipeline (document_loader → chunking → RAGIngestionGuard
   │       → Ollama /api/embed → Qdrant REST index)
   │
   └── Monitoring, Gateways & Recovery (services/, infrastructure/)
         • ToolGateway / GuardedToolProxy / ActionPlanExecutor
         • FileIntegrityMonitor (HMAC-SHA256 signed baseline of 7 core assets)
         • RuntimeHealthMonitor (8-component self-tests + SHA-256 nonce proofs)
         • RecoveryService, RecoveryEpisodeStore, LockdownChatPolicy, SafeResetService
```

### Tech Stack

| Layer | Technology | Usage in Codebase |
| --- | --- | --- |
| **Core Runtime** | Python 3.10+ (Standard Library) | `http.server.ThreadingHTTPServer`, `sqlite3` (WAL), `hmac`, `hashlib`, `secrets`, `urllib.request`, `threading` |
| **Policy & Parsing** | `PyYAML>=6.0`, `pypdf>=6.0,<7.0` | Policy rule loading (`base_policy.yaml`) and PDF extraction in the RAG document loader |
| **Durable Storage** | SQLite (WAL mode) | `shield_state.db`, `trust_score.db`, `recovery_episodes.db`, and RAG pipeline checkpoints |
| **Local LLM & Embeddings** | Ollama HTTP REST API | Dynamic chat routing (`llama3.2:3b` / `llama3.1:8b` via `/api/chat`) and local embeddings (`embeddinggemma` via `/api/embed`) |
| **Vector Store** | Qdrant HTTP REST API | Local semantic indexing and retrieval (`knowledge_layer/rag/qdrant_index.py`, zero third-party SDK) |
| **Web Frontend** | Vanilla HTML5, CSS3, JavaScript | Dual-interface User Chat and Admin Security Dashboard (no Node.js build step required) |

---

## Project Structure

```text
.
├── main.py                              # Standalone CLI 5-Brains SSRF defense demo
├── requirements.txt                     # Python dependencies (PyYAML, pypdf)
├── .env.example                         # Environment variable template (no real secrets)
├── tests/
│   └── test_ai_dos_core.py              # Automated unit & integration tests (stdlib unittest)
├── app/
│   ├── core_ai_app.py                   # Rule-based action planner (proposes actions only)
│   └── llama_client.py                  # Local Ollama client with 3B/8B routing & isolated mode
├── core/
│   └── event_bus.py                     # Authenticated EventBus with delivery probes
├── infrastructure/
│   └── event_bus_watchdog.py            # Out-of-band EventBus monitor with fail-closed escalation
├── knowledge_layer/
│   ├── knowledge_orchestrator.py        # Synthesizes policy, trust memory, and threat intel
│   ├── memory/
│   │   └── memory_service.py            # SQLite trust store (identity/source/session) & rotating audit log
│   ├── policy/
│   │   ├── adaptive_policy.py           # Adaptive permission engine & resource classifier
│   │   ├── base_policy.yaml             # Shield-level permissions & sensitive resource rules
│   │   ├── intent_db.json               # Prompt intent & risk signature matrix
│   │   └── threat_intel.json            # OWASP LLM, CWE, and MITRE ATT&CK references
│   └── rag/
│       ├── storage_layout.py            # Validated local RAG corpus directory & manifest layout
│       ├── document_loader.py           # Safe loader (.txt, .md, .html, .json, .jsonl, .csv, .pdf, .docx)
│       ├── chunking.py                  # NFKC normalization & overlap text chunker
│       ├── guarded_ingestion_pipeline.py# Fail-closed corpus ingestion with quarantine & checkpoints
│       ├── embedding_pipeline.py        # Resumable local Ollama embedding pipeline
│       ├── qdrant_index.py              # Local Qdrant REST synchronization & vector search
│       └── rag_storage_config.json      # Default chunking, Ollama embedding, and Qdrant settings
├── services/
│   ├── brains/                          # The 5 security brains (Perception, Execution, Network, Cross, Central)
│   ├── events/security_event_router.py  # Structured 11-mode Attack Lab event router
│   ├── gateways/                        # ActionPlanExecutor, GuardedToolProxy, ToolGateway
│   ├── ingestion/rag_ingestion_guard.py # Fail-closed RAG document guard & quarantine manifest
│   ├── monitoring/                      # FileIntegrityMonitor, RuntimeHealthMonitor, proof verification
│   └── recovery/                        # RecoveryService, RecoveryEpisodeStore, LockdownChatPolicy, SafeResetService
├── shield_layer/
│   ├── shield_manager.py                # Durable USER/GLOBAL shield lifecycle controller
│   ├── shield_state_store.py            # SQLite WAL shield persistence
│   ├── shield_health_monitor.py         # Periodic shield integrity/health monitor
│   └── shields/                         # Shield 0 (Normal) through Shield 3 (Locked Down)
├── web/
│   ├── run.py                           # CLI launcher for dual User Chat + Admin servers
│   ├── server.py                        # Multi-threaded HTTP server orchestration
│   ├── dashboard.py                     # SecurityRuntime & core HTTP/API handlers
│   ├── admin_dashboard.py               # Token-protected Admin Dashboard handler (:8001)
│   ├── user_chat.py                     # Personal owner chat handler (:8000)
│   ├── templates/                       # chat.html, dashboard.html
│   └── static/                          # app.js, chat.js, styles.css, chat.css
└── secure_storage/                      # Local runtime DBs, logs & HMAC baseline (gitignored)
```

---

## Setup & Usage

### Prerequisites

- **Python 3.10+**
- **Ollama** (optional for CLI demo; required for live LLM chat in Web UI and local RAG embeddings):
  ```bash
  ollama pull llama3.2:3b
  ollama pull llama3.1:8b
  ollama pull embeddinggemma   # Optional: for RAG embedding pipeline
  ```
- **Qdrant** on `http://127.0.0.1:6333` (optional: only required when syncing/querying the RAG vector index).

### 1. Installation

```bash
python -m venv .venv

# Windows (PowerShell)
.\.venv\Scripts\Activate.ps1

# Linux / macOS
# source .venv/bin/activate

pip install -r requirements.txt
```

### 2. Environment Configuration

Copy `.env.example` to `.env` for local reference:

```bash
cp .env.example .env
```

> **Note:** AI-DOS intentionally uses zero third-party `.env` loaders and reads configuration directly from process environment variables (`os.environ`). Export the required variables in your shell before launching the Web UI:

- `AI_DOS_ADMIN_TOKEN` — **Required** Bearer token to unlock the Admin Dashboard (`:8001`).
- `AI_DOS_INTEGRITY_SECRET` — **Required** HMAC signing secret (minimum **16 bytes**) used by `FileIntegrityMonitor`.
- `AI_DOS_ENROLL_BASELINE=1` — **Required on first run only** to generate `secure_storage/file_integrity_baseline.json`. Unset it after the initial baseline is created so subsequent startups verify against the existing signed baseline rather than attempting re-enrollment.

### 3. Run the Standalone 5-Brains CLI Demo

Runs an end-to-end SSRF metadata attack scenario (`http://169.254.169.254/latest/meta-data/iam/security-credentials/`) through all 5 brains, `ShieldManager`, and `EventBusWatchdog` (no Ollama or Qdrant required):

```bash
python main.py
```

### 4. Launch the Dual Web Interface (User Chat + Admin Dashboard)

**First startup (enrolls the HMAC-signed file integrity baseline once):**

```powershell
# Windows PowerShell
$env:AI_DOS_ADMIN_TOKEN = "replace-with-strong-admin-token"
$env:AI_DOS_INTEGRITY_SECRET = "replace-with-secret-at-least-16-bytes"
$env:AI_DOS_ENROLL_BASELINE = "1"
python web/run.py --host 127.0.0.1 --chat-port 8000 --admin-port 8001
```

**Subsequent startups (normal verification mode — remove `AI_DOS_ENROLL_BASELINE`):**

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

Endpoints once running:
- **User Chat:** `http://127.0.0.1:8000/` (`GET /api/health`, `POST /api/chat`)
- **Admin Security Dashboard:** `http://127.0.0.1:8001/` (`GET /api/health`, `GET /api/security/state`, `GET /api/security/events`, `POST /api/simulate`, `POST /api/recovery/confirm-owner`, `POST /api/emergency-reset`, `POST /api/reset-redteam`)

---

## Testing & Verification

1. **Automated Unit & Integration Tests (No External Services Required):**
   ```bash
   python -m unittest discover -s tests -v
   ```
   Verifies Perception Formula 3.1 & untrusted-source remapping, Execution Guard Formulas 3.2/3.3 & path-traversal blocking, Network Guard SSRF protection, Central Decision Formula 3.5 & User vs. Global Shield isolation, RAG Quarantine (`HASH_ONLY`), HMAC File Integrity monitoring, 8-component Runtime Health proofs, Safe Reset, and Lockdown containment (`10/10` tests pass using isolated temporary directories).
2. **Static Bytecode Check:**
   ```bash
   python -m compileall -q app core infrastructure knowledge_layer services shield_layer web tests main.py
   ```
3. **End-to-End 5-Brains SSRF Verification:**
   ```bash
   python main.py
   ```
   Expected behavior: the cloud metadata SSRF attempt is intercepted and blocked (`Verdict: DENY`), user shield escalates to `Shield 3 (Locked Down)`, policy enters `EMERGENCY`, and trust score decreases accordingly.
4. **Runtime Health & Integrity Self-Tests:**
   While `web/run.py` is running, `RuntimeHealthMonitor` continuously executes structured boundary self-tests across 8 required components (`EventBus`, `ShieldManager`, `FileIntegrityMonitor`, `MemoryService`, `ExecutionGuardService`, `NetworkGuardService`, `CentralDecisionService`, `CrossMonitoringService`) with SHA-256 + nonce proofs (`services/monitoring/runtime_health_proof.py`).
5. **Built-In Attack Lab Simulations (Admin Dashboard):**
   Authenticate on `http://127.0.0.1:8001/` with `AI_DOS_ADMIN_TOKEN` to trigger 11 server-profiled security drills via `POST /api/simulate`: `normal`, `indirect_injection`, `memory_poisoning`, `secret_exfiltration`, `ssrf_metadata`, `cross_mismatch`, `file_tampering`, `event_bus_failure`, `guard_failure`, `audit_failure`, and `runtime_recovery`.
