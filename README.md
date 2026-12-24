# FactoryOps Guardian — Master AI Agent for Smart Factory Operations

Independent AI intelligence and multi-agent orchestration layer connecting to the existing **FactoryOps** Supabase database, Advanced RAG application, and predictive maintenance / anomaly detection ML services.

## Architecture Decision

- **Single Production Backend (Live Runtime, Port 3000)**: **Express + TypeScript** (`server.ts`, `/server/`) running `@langchain/langgraph`, `@google/genai`, and `@supabase/supabase-js`. Do **not** run a competing backend alongside it.
- **Frontend**: React, TypeScript, Vite, Tailwind CSS, Recharts (`/src/`).
- **Optional Python Reference (`/backend/`)**: Kept strictly as a syntax-verified FastAPI blueprint and drop-in adapter snippet (`backend/app/integrations/rag/rag_service.py`) to expose your existing Python RAG or ML microservices over HTTP if they do not yet have REST routes.

## Environment Variables

Configure secrets via **Settings > Secrets** (never hardcode credentials):

- `GEMINI_API_KEY` — Gemini LLM reasoning for Master Agent, Investigation Engine, and Decision Engine
- `SUPABASE_URL`, `SUPABASE_ANON_KEY`, `SUPABASE_SERVICE_ROLE_KEY` — Existing FactoryOps Supabase project (schema discovered dynamically via PostgREST OpenAPI; zero duplicate tables)
- `FACTORYOPS_SCHEMA_MAP` (optional JSON) — Override discovered domain table mappings if needed
- `RAG_API_URL`, `RAG_API_KEY`, `RAG_QUERY_PATH` (optional) — Existing Advanced RAG application endpoint (when offline, Knowledge Agent falls back read-only to Supabase `sops` and `rag_documents`)
- `ML_API_URL`, `ML_API_KEY` (optional) — Existing predictive maintenance / anomaly detection ML inference service (`GET /health`, `POST /predict/summary`)
- `GUARDIAN_APPROVAL_PASSCODE` (optional, recommended in production) — Fixed server-side manager passcode gating approvals, rejections, revisions, technician assignment, and resolution verification (if unset, supports one-time scrypt-hashed first-run claim in the Approval Center)
- `GUARDIAN_TECHNICIAN_PASSCODE` (optional, recommended in production) — Fixed server-side technician passcode gating Technician Workspace status updates (cannot perform manager approvals)
- `ALLOWED_ORIGINS` (optional) — Comma-separated exact origin allowlist (e.g., existing FactoryOps domain) for cross-origin API calls; wildcards (`*`) are ignored
- `MONITORING_ENABLED`, `MONITORING_INTERVAL_MINUTES`, `SCHEDULER_INTERVAL_MINUTES` (optional) — Periodic database polling scheduler controls (defaults to `false`, `15`, `30`)

## Build & Deployment (Local or Single-Service Render)

- Install dependencies: `npm install`
- Type check: `npm run lint` (`tsc --noEmit`)
- Build frontend bundle: `npm run build` (`vite build`)
- Run production server (Node 22+): `NODE_ENV=production npm start` (`node server.ts`) — or `npm run dev` (`tsx server.ts`)
- Health check endpoint: `GET /api/health` (booleans/modes only, zero secrets)
- **Render Blueprint**: Connect the repository to Render and use `/render.yaml` (single Node 22 web service serving both `/api/*` and the compiled Vite SPA from `dist/`). Fill in all `sync: false` environment variables in the Render dashboard.
- **Persistent State Note**: Guardian stores workflow history (investigations, drafts, notifications, monitoring alerts, and conversation threads) in `data/guardian-state.json`. On Render's default ephemeral filesystem, this file resets on redeploy/restart unless you attach a Render Persistent Disk mounted at the `data/` directory. (Official FactoryOps records such as `work_orders` are written directly to Supabase.)
- Optional Python adapter syntax check: `python3 -m py_compile backend/app/core/config.py backend/app/integrations/rag/rag_service.py backend/app/integrations/supabase/schema_discovery.py backend/app/workflows/guardian_graph.py backend/app/main.py`
