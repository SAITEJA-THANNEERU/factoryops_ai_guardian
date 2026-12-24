"""
Live PostgREST OpenAPI schema discovery for the existing FactoryOps Supabase project.
Never invents tables or columns.
"""
from __future__ import annotations

import re
from typing import Any, Dict, List, Optional

import httpx

from app.core.config import get_settings

DOMAIN_PATTERNS: Dict[str, List[str]] = {
    "machines": [r"^machines?$", r"equipment", r"assets?$", r"machine_"],
    "production": [r"production", r"output", r"throughput", r"oee", r"anomal"],
    "maintenance": [r"maintenance", r"service_log", r"pm_schedule", r"repairs?"],
    "incidents": [r"incident", r"alert", r"downtime", r"triage", r"fault"],
    "work_orders": [r"work_?order", r"tickets?", r"dispatch"],
    "quality_defects": [r"defect", r"quality", r"inspection", r"vision", r"scrap"],
    "predictions": [r"predict", r"failure_?risk", r"health_?score", r"forecast", r"rul"],
}


def _infer_role(table_name: str) -> Optional[str]:
    for role, patterns in DOMAIN_PATTERNS.items():
        if any(re.search(pat, table_name, re.IGNORECASE) for pat in patterns):
            return role
    return None


async def discover_schema() -> Dict[str, Any]:
    settings = get_settings()
    api_key = settings.supabase_service_role_key or settings.supabase_anon_key
    if not settings.supabase_url or not api_key:
        return {
            "status": "not_configured",
            "tables": [],
            "domainMapping": {role: None for role in DOMAIN_PATTERNS},
            "missingRequirements": [
                "SUPABASE_URL",
                "SUPABASE_SERVICE_ROLE_KEY or SUPABASE_ANON_KEY",
            ],
        }

    url = f"{settings.supabase_url.rstrip('/')}/rest/v1/"
    headers = {
        "apikey": api_key,
        "Authorization": f"Bearer {api_key}",
        "Accept": "application/openapi+json",
    }

    async with httpx.AsyncClient(timeout=8.0) as client:
        resp = await client.get(url, headers=headers)
        resp.raise_for_status()
        doc = resp.json()

    definitions = doc.get("definitions", {})
    tables = []
    mapping: Dict[str, Optional[str]] = {role: None for role in DOMAIN_PATTERNS}

    for table_name in sorted(definitions.keys()):
        definition = definitions[table_name] or {}
        required_cols = set(definition.get("required") or [])
        props = definition.get("properties") or {}
        columns = [
            {
                "name": col_name,
                "type": col_meta.get("type", "unknown"),
                "format": col_meta.get("format"),
                "nullable": col_name not in required_cols,
            }
            for col_name, col_meta in props.items()
        ]
        role = _infer_role(table_name)
        if role and mapping[role] is None:
            mapping[role] = table_name
        tables.append(
            {
                "name": table_name,
                "columns": columns,
                "inferredRole": role,
            }
        )

    return {
        "status": "connected",
        "tables": tables,
        "domainMapping": mapping,
        "missingRequirements": [],
    }
