"""Server-side environment configuration for FactoryOps Guardian FastAPI backend."""
from functools import lru_cache
from typing import Optional
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    app_name: str = "FactoryOps Guardian API"
    gemini_api_key: Optional[str] = None
    gemini_model: str = "gemini-4-hydrogen"

    # Shared FactoryOps Supabase project (never recreate or duplicate)
    supabase_url: Optional[str] = None
    supabase_anon_key: Optional[str] = None
    supabase_service_role_key: Optional[str] = None
    factoryops_schema_map: Optional[str] = None

    # Existing Advanced RAG application (future connection)
    rag_api_url: Optional[str] = None
    rag_api_key: Optional[str] = None

    # Existing FactoryOps ML services
    ml_api_url: Optional[str] = None
    ml_api_key: Optional[str] = None


@lru_cache
def get_settings() -> Settings:
    return Settings()
