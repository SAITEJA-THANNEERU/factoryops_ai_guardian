"""Standalone FastAPI entry point for FactoryOps Guardian Python backend."""
from fastapi import FastAPI
from pydantic import BaseModel, Field

from app.integrations.rag.rag_service import AdvancedRagService
from app.integrations.supabase.schema_discovery import discover_schema
from app.workflows.guardian_graph import build_guardian_graph

app = FastAPI(
    title="FactoryOps Guardian API",
    description="Master AI Agent & LangGraph Orchestration Layer for Smart Factory Operations",
    version="1.0.0",
)

guardian_graph = build_guardian_graph()
rag_service = AdvancedRagService()


class ChatRequest(BaseModel):
    message: str = Field(..., min_length=2, max_length=2000)


@app.get("/api/health")
async def health():
    return {"status": "ok", "service": "factoryops-guardian-python"}


@app.get("/api/guardian/schema")
async def get_schema():
    return await discover_schema()


@app.get("/api/guardian/rag/status")
async def get_rag_status():
    return await rag_service.health_check()


@app.post("/api/guardian/chat")
async def chat_guardian(body: ChatRequest):
    result = await guardian_graph.ainvoke({"user_query": body.message})
    return {
        "summary": result.get("summary"),
        "agentsActivated": result.get("completed_agents", []),
        "findings": result.get("findings", {}),
        "sopReferences": result.get("sop_references", []),
    }
