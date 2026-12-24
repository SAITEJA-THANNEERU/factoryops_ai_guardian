"""
FactoryOps Guardian — Python LangGraph Master Agent StateGraph Blueprint.
Mirrors the live TypeScript LangGraph StateGraph in /server/workflows/guardianGraph.ts.
"""
from __future__ import annotations

from typing import Any, Dict, List, Optional, TypedDict

from langgraph.graph import END, START, StateGraph

from app.integrations.rag.rag_service import AdvancedRagService
from app.integrations.supabase.schema_discovery import discover_schema


class GuardianState(TypedDict, total=False):
    user_query: str
    target_machine: Optional[str]
    required_agents: List[str]
    completed_agents: List[str]
    schema: Dict[str, Any]
    findings: Dict[str, Any]
    sop_references: List[Dict[str, Any]]
    summary: str


def _route_next(state: GuardianState) -> str:
    required = state.get("required_agents", [])
    completed = set(state.get("completed_agents", []))
    for agent in ("maintenance", "incident", "production", "knowledge"):
        if agent in required and agent not in completed:
            return f"{agent}_agent"
    return "investigation_engine"


async def intent_understanding(state: GuardianState) -> GuardianState:
    q = state["user_query"].lower()
    agents: List[str] = []
    if any(k in q for k in ("maintenance", "health", "failure", "work order", "underperform", "repair")):
        agents.append("maintenance")
    if any(k in q for k in ("incident", "critical", "alert", "defect", "happened", "recurring")):
        agents.append("incident")
    if any(k in q for k in ("production", "output", "drop", "underperform", "report", "performing")):
        agents.append("production")
    if any(k in q for k in ("sop", "manual", "troubleshoot", "procedure", "how to", "why")):
        agents.append("knowledge")
    if not agents:
        agents = ["production", "maintenance"]

    schema = await discover_schema()
    return {"required_agents": agents, "completed_agents": [], "schema": schema, "findings": {}}


async def maintenance_agent(state: GuardianState) -> GuardianState:
    findings = dict(state.get("findings", {}))
    findings["maintenance"] = {
        "table": state.get("schema", {}).get("domainMapping", {}).get("maintenance"),
        "status": state.get("schema", {}).get("status", "not_configured"),
    }
    return {"completed_agents": [*state.get("completed_agents", []), "maintenance"], "findings": findings}


async def incident_agent(state: GuardianState) -> GuardianState:
    findings = dict(state.get("findings", {}))
    findings["incident"] = {
        "table": state.get("schema", {}).get("domainMapping", {}).get("incidents"),
        "status": state.get("schema", {}).get("status", "not_configured"),
    }
    return {"completed_agents": [*state.get("completed_agents", []), "incident"], "findings": findings}


async def production_agent(state: GuardianState) -> GuardianState:
    findings = dict(state.get("findings", {}))
    findings["production"] = {
        "table": state.get("schema", {}).get("domainMapping", {}).get("production"),
        "status": state.get("schema", {}).get("status", "not_configured"),
    }
    return {"completed_agents": [*state.get("completed_agents", []), "production"], "findings": findings}


async def knowledge_agent(state: GuardianState) -> GuardianState:
    rag = AdvancedRagService()
    res = await rag.query_sops(state["user_query"], machine_id=state.get("target_machine"))
    return {
        "completed_agents": [*state.get("completed_agents", []), "knowledge"],
        "sop_references": [ref.__dict__ for ref in res.references],
    }


async def investigation_engine(state: GuardianState) -> GuardianState:
    agents_run = ", ".join(state.get("completed_agents", []))
    return {
        "summary": (
            f"Completed conditional LangGraph investigation via [{agents_run}]. "
            f"Supabase status: {state.get('schema', {}).get('status', 'not_configured')}."
        )
    }


def build_guardian_graph():
    graph = StateGraph(GuardianState)
    graph.add_node("intent_understanding", intent_understanding)
    graph.add_node("maintenance_agent", maintenance_agent)
    graph.add_node("incident_agent", incident_agent)
    graph.add_node("production_agent", production_agent)
    graph.add_node("knowledge_agent", knowledge_agent)
    graph.add_node("investigation_engine", investigation_engine)

    routing_map = {
        "maintenance_agent": "maintenance_agent",
        "incident_agent": "incident_agent",
        "production_agent": "production_agent",
        "knowledge_agent": "knowledge_agent",
        "investigation_engine": "investigation_engine",
    }

    graph.add_edge(START, "intent_understanding")
    graph.add_conditional_edges("intent_understanding", _route_next, routing_map)
    graph.add_conditional_edges("maintenance_agent", _route_next, routing_map)
    graph.add_conditional_edges("incident_agent", _route_next, routing_map)
    graph.add_conditional_edges("production_agent", _route_next, routing_map)
    graph.add_conditional_edges("knowledge_agent", _route_next, routing_map)
    graph.add_edge("investigation_engine", END)
    return graph.compile()
