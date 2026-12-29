import type {
  AgentExecutionStep,
  SchemaDiscoveryResult,
  SopReference,
} from '../../src/types/guardian.ts';
import { queryExistingRagService } from '../integrations/rag/ragService.ts';
import type { RagIdentityContext } from '../core/ragJwt.ts';
import {
  queryRagDocumentsFromSupabase,
  querySopsFromSupabase,
} from '../integrations/supabase/factoryDataService.ts';

export interface KnowledgeAgentOutput {
  step: AgentExecutionStep;
  sopReferences: SopReference[];
  ragAnswerSummary: string | null;
  limitations: string[];
}

/**
 * Specialized Knowledge Agent:
 * 1. Always queries the existing external Advanced RAG application via ragService.ts first
 *    using the caller's verified Guardian server-session identity (`ragIdentity`).
 * 2. Never rebuilds embeddings or pretends external RAG is connected when it returns error/404.
 * 3. If external RAG is unavailable or unauthenticated, transparently queries BOTH the confirmed
 *    FactoryOps `sops` table (structured SOPs) AND existing `rag_documents` chunks (read-only
 *    keyword match) in Supabase so operators still receive real documentation references with honest provenance.
 */
export async function runKnowledgeAgent(params: {
  query: string;
  targetMachine: string | null;
  factoryFilter?: string | null;
  sessionId?: string | null;
  schema?: SchemaDiscoveryResult;
  ragIdentity?: RagIdentityContext | null;
}): Promise<KnowledgeAgentOutput> {
  const start = Date.now();
  const limitations: string[] = [];

  const ragRes = await queryExistingRagService(params.query, {
    sessionId: params.sessionId ?? null,
    machineId: params.targetMachine,
    topK: 5,
    ragIdentity: params.ragIdentity ?? null,
  });

  if (ragRes.connected && (ragRes.references.length > 0 || Boolean(ragRes.answerSummary))) {
    return {
      step: {
        node: 'knowledge_agent',
        agent: 'knowledge',
        status: 'executed',
        durationMs: Date.now() - start,
        summary: ragRes.message,
        recordsRetrieved: ragRes.references.length,
      },
      sopReferences: ragRes.references,
      ragAnswerSummary: ragRes.answerSummary,
      limitations,
    };
  }

  // External Advanced RAG is unconfigured or returned error (e.g. Railway HTTP 404 fallback)
  limitations.push(`External Advanced RAG: ${ragRes.message}`);

  const searchText = `${params.query} ${params.targetMachine ?? ''}`;
  const [dbSops, dbRagDocs] = await Promise.all([
    querySopsFromSupabase(searchText, params.schema, params.factoryFilter),
    queryRagDocumentsFromSupabase(searchText, params.schema, 3, params.factoryFilter),
  ]);

  const combinedRefs: SopReference[] = [];
  if (dbSops.available) combinedRefs.push(...dbSops.references);
  if (dbRagDocs.available) combinedRefs.push(...dbRagDocs.references);

  if (combinedRefs.length > 0) {
    const parts: string[] = [];
    if (dbSops.available && dbSops.references.length > 0) {
      parts.push(`${dbSops.references.length} SOP(s) from '${dbSops.tableName}'`);
    }
    if (dbRagDocs.available && dbRagDocs.references.length > 0) {
      parts.push(`${dbRagDocs.references.length} doc chunk(s) from '${dbRagDocs.tableName}'`);
    }
    return {
      step: {
        node: 'knowledge_agent',
        agent: 'knowledge',
        status: 'executed',
        durationMs: Date.now() - start,
        summary: `Retrieved ${parts.join(' + ')} (read-only Supabase fallback; external RAG unavailable).`,
        recordsRetrieved: combinedRefs.length,
      },
      sopReferences: combinedRefs,
      ragAnswerSummary: null,
      limitations,
    };
  }

  if (!dbSops.available) {
    limitations.push(`Supabase SOP lookup: ${dbSops.note}`);
  }
  if (!dbRagDocs.available) {
    limitations.push(`Supabase rag_documents lookup: ${dbRagDocs.note}`);
  }

  return {
    step: {
      node: 'knowledge_agent',
      agent: 'knowledge',
      status: 'degraded',
      durationMs: Date.now() - start,
      summary: ragRes.message,
      recordsRetrieved: 0,
    },
    sopReferences: [],
    ragAnswerSummary: null,
    limitations,
  };
}
