"""
FactoryOps Guardian — Advanced RAG Integration Interface (`rag_service.py`)

Connects the Knowledge Agent to the existing Python LangChain / HuggingFace /
FAISS / Supabase Advanced RAG application without rebuilding embeddings,
re-ingesting documents, or replacing existing retrieval chains.

Includes an optional FastAPI adapter snippet at the bottom if the existing
RAG application does not yet expose an HTTP endpoint.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, List, Optional
from urllib.parse import urlparse

import httpx

from app.core.config import get_settings


BLOCKED_HOSTS = {"169.254.169.254", "metadata.google.internal", "metadata.goog"}


@dataclass
class SopReference:
    id: str
    title: str
    source: str
    excerpt: str
    section: Optional[str] = None
    relevance_score: Optional[float] = None


@dataclass
class RagQueryResponse:
    connected: bool
    status: str  # "connected" | "not_configured" | "error"
    references: List[SopReference] = field(default_factory=list)
    answer_summary: Optional[str] = None
    message: str = ""


class AdvancedRagService:
    """Clean HTTP client interface for the existing FactoryOps Advanced RAG app."""

    def __init__(self, timeout_seconds: float = 8.0) -> None:
        self.timeout_seconds = timeout_seconds

    def _validate_url(self, raw_url: str) -> str:
        parsed = urlparse(raw_url)
        if parsed.scheme not in ("http", "https"):
            raise ValueError("RAG_API_URL must use http or https scheme.")
        host = (parsed.hostname or "").lower()
        if host in BLOCKED_HOSTS:
            raise ValueError("Blocked metadata host in RAG_API_URL.")
        return raw_url.rstrip("/")

    async def health_check(self) -> dict[str, Any]:
        settings = get_settings()
        if not settings.rag_api_url:
            return {
                "state": "not_configured",
                "message": "RAG_API_URL is unset. Pending connection to existing Advanced RAG app.",
            }
        try:
            base = self._validate_url(settings.rag_api_url)
            headers = (
                {"Authorization": f"Bearer {settings.rag_api_key}"}
                if settings.rag_api_key
                else {}
            )
            async with httpx.AsyncClient(timeout=4.5) as client:
                resp = await client.get(f"{base}/health", headers=headers)
            if resp.status_code == 200:
                return {"state": "connected", "message": "Connected to existing Advanced RAG API."}
            return {"state": "error", "message": f"RAG /health returned HTTP {resp.status_code}."}
        except Exception as exc:  # noqa: BLE001
            return {"state": "error", "message": f"RAG health check failed: {exc}"}

    async def query_sops(
        self,
        query: str,
        machine_id: Optional[str] = None,
        top_k: int = 5,
    ) -> RagQueryResponse:
        settings = get_settings()
        if not settings.rag_api_url:
            return RagQueryResponse(
                connected=False,
                status="not_configured",
                message="RAG_API_URL not set. Connect existing Advanced RAG service to retrieve SOPs.",
            )

        try:
            base = self._validate_url(settings.rag_api_url)
            endpoint = base if base.endswith("/query") else f"{base}/api/rag/query"
            headers = {"Content-Type": "application/json"}
            if settings.rag_api_key:
                headers["Authorization"] = f"Bearer {settings.rag_api_key}"

            async with httpx.AsyncClient(timeout=self.timeout_seconds) as client:
                resp = await client.post(
                    endpoint,
                    headers=headers,
                    json={"query": query, "machine_id": machine_id, "top_k": top_k},
                )
                resp.raise_for_status()
                payload = resp.json()

            raw_sources = payload.get("sources") or payload.get("documents") or []
            refs = [
                SopReference(
                    id=str(item.get("id") or f"sop-{idx + 1}"),
                    title=str(item.get("title") or item.get("source") or f"SOP {idx + 1}"),
                    source=str(item.get("source") or item.get("title") or "FactoryOps RAG"),
                    section=item.get("section"),
                    excerpt=str(
                        item.get("excerpt")
                        or item.get("content")
                        or item.get("page_content")
                        or ""
                    ),
                    relevance_score=item.get("score"),
                )
                for idx, item in enumerate(raw_sources)
            ]
            return RagQueryResponse(
                connected=True,
                status="connected",
                references=refs,
                answer_summary=payload.get("answer") or payload.get("summary"),
                message=f"Retrieved {len(refs)} SOP reference(s) from Advanced RAG.",
            )
        except Exception as exc:  # noqa: BLE001
            return RagQueryResponse(
                connected=False,
                status="error",
                message=f"Advanced RAG query failed: {exc}",
            )


# -----------------------------------------------------------------------------
# Optional FastAPI Endpoint Adapter for Existing Advanced RAG Application
# Mount this router inside your existing RAG app without altering retrieval logic:
#
#   from fastapi import APIRouter
#   from pydantic import BaseModel
#
#   rag_router = APIRouter(prefix="/api/rag", tags=["FactoryOps RAG Adapter"])
#
#   class RagQueryIn(BaseModel):
#       query: str
#       machine_id: str | None = None
#       top_k: int = 5
#
#   @rag_router.post("/query")
#   async def query_existing_rag(body: RagQueryIn):
#       # Call your existing LangChain/FAISS/Supabase chain directly here
#       result = existing_rag_chain.invoke({"query": body.query, "machine_id": body.machine_id})
#       return {
#           "answer": result.get("answer"),
#           "sources": [
#               {
#                   "title": doc.metadata.get("title", doc.metadata.get("source", "SOP")),
#                   "source": doc.metadata.get("source", "SOP"),
#                   "section": doc.metadata.get("section"),
#                   "excerpt": doc.page_content[:500],
#               }
#               for doc in result.get("source_documents", [])[: body.top_k]
#           ],
#       }
# -----------------------------------------------------------------------------
