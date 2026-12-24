import { ThinkingLevel, Type } from '@google/genai';
import type {
  AgentName,
  EvidenceItem,
  PriorityLevel,
  RiskLevel,
  SchemaDiscoveryResult,
  SopReference,
} from '../../src/types/guardian.ts';
import { generateGuardianContent } from '../core/geminiClient.ts';
import { makeId } from './guardianStore.ts';

export interface InvestigationConversationContext {
  activeMachine: string | null;
  conversationSummary: string;
  timeWindowDays: number | null;
  previousInvestigationSummary: string | null;
  recentTurns: Array<{ role: 'user' | 'guardian'; content: string }>;
}

export interface InvestigationSynthesisInput {
  userQuery: string;
  targetMachine: string | null;
  agentsActivated: AgentName[];
  schema: SchemaDiscoveryResult;
  confirmedFacts: EvidenceItem[];
  modelPredictions: EvidenceItem[];
  sopReferences: SopReference[];
  rawDataBundle: Record<string, unknown>;
  limitations: string[];
  conversationContext?: InvestigationConversationContext;
  reusedContextFromId?: string | null;
}

export interface InvestigationSynthesisOutput {
  problemDescription: string;
  machineStatus: string;
  productionImpact: string;
  maintenanceImpact: string;
  maintenanceHistorySummary: string;
  incidentHistorySummary: string;
  predictiveMaintenanceSummary: string;
  contradictions: string[];
  missingData: string[];
  followUpSuggestions: string[];
  conversationSummary: string;
  priority: PriorityLevel;
  riskLevel: RiskLevel;
  confirmedFactSummaries: Array<{ source: string; summary: string }>;
  modelPredictionSummaries: Array<{ source: string; summary: string }>;
  aiHypotheses: Array<{ source: string; summary: string }>;
  recommendedNextSteps: string[];
  guardianNarrative: string;
}

/**
 * Combines outputs from activated specialized agents using Gemini (server-side)
 * while enforcing strict separation between:
 * 1. Confirmed database facts (ONLY from actual Supabase rows)
 * 2. Model predictions (ONLY from actual ML API / predictions table)
 * 3. AI-generated hypotheses (explicitly labeled, never presented as confirmed diagnosis)
 * Surfaces contradictions, missing information, maintenance impact, and follow-up suggestions.
 */
export async function synthesizeInvestigation(
  input: InvestigationSynthesisInput
): Promise<InvestigationSynthesisOutput> {
  const systemInstruction = `You are FactoryOps Guardian's Investigation Engine, an enterprise industrial operations AI.
CRITICAL INTEGRITY RULES:
1. NEVER invent, fabricate, or hallucinate factory metrics, machine temperatures, downtime numbers, work order IDs, incident counts, or SOP titles that are NOT present in the supplied database/ML/RAG payload.
2. If the database, ML, or external RAG service is unavailable or returned 0 records, explicitly state that real data is unavailable or pending connection without inventing numbers.
3. Strictly separate:
   - confirmedFactSummaries: ONLY facts directly verified in the provided Supabase rows. Empty array if no database rows were retrieved.
   - modelPredictionSummaries: ONLY predictions directly returned by the ML API or Supabase predictions table. Empty array if unavailable.
   - aiHypotheses: Possible root causes or operational considerations clearly framed as hypotheses to verify, NEVER as confirmed root causes.
4. Identify contradictions (e.g., machine shows healthy score while open incidents or output shortfalls exist) and missingData (e.g., ML predictions unconfigured, external RAG offline, no records inside requested time window).
5. When conversationContext is provided, directly address the follow-up in continuity with previous turns (e.g. explaining what changed, honoring timeWindowDays, referencing the active machine naturally).
6. Provide 3 concise, practical followUpSuggestions (natural-language questions the operator could click next).
7. Update conversationSummary in 1-2 factual sentences capturing the active machine, key finding, and open investigation status.
8. Keep guardianNarrative concise, executive, industrial-grade, and directly responsive to the user's question.`;

  const promptPayload = {
    userQuery: input.userQuery,
    targetMachine: input.targetMachine,
    timeWindowDays: input.conversationContext?.timeWindowDays ?? null,
    reusedContextFromId: input.reusedContextFromId ?? null,
    conversationContext: input.conversationContext
      ? {
          activeMachine: input.conversationContext.activeMachine,
          conversationSummary: input.conversationContext.conversationSummary,
          previousInvestigationSummary: input.conversationContext.previousInvestigationSummary,
          recentTurns: input.conversationContext.recentTurns.slice(-4),
        }
      : null,
    agentsActivated: input.agentsActivated,
    supabaseConnected: input.schema.status === 'connected',
    discoveredTables: input.schema.tables.map((t) => ({
      name: t.name,
      role: t.inferredRole,
      rowCount: t.rowCount,
    })),
    limitations: input.limitations,
    confirmedFactsFromAgents: input.confirmedFacts.map((f) => ({
      source: f.source,
      summary: f.summary,
    })),
    retrievedData: input.rawDataBundle,
    sopReferences: input.sopReferences,
  };

  const jsonText = await generateGuardianContent({
    contents: `Analyze the following multi-agent operational evidence and return a structured investigation JSON.\n\n${JSON.stringify(
      promptPayload,
      null,
      2
    ).slice(0, 30000)}`,
    config: {
      systemInstruction,
      thinkingConfig: { thinkingLevel: ThinkingLevel.LOW },
      responseMimeType: 'application/json',
      responseSchema: {
        type: Type.OBJECT,
        properties: {
          problemDescription: { type: Type.STRING },
          machineStatus: { type: Type.STRING },
          productionImpact: { type: Type.STRING },
          maintenanceImpact: { type: Type.STRING },
          maintenanceHistorySummary: { type: Type.STRING },
          incidentHistorySummary: { type: Type.STRING },
          predictiveMaintenanceSummary: { type: Type.STRING },
          contradictions: { type: Type.ARRAY, items: { type: Type.STRING } },
          missingData: { type: Type.ARRAY, items: { type: Type.STRING } },
          followUpSuggestions: { type: Type.ARRAY, items: { type: Type.STRING } },
          conversationSummary: { type: Type.STRING },
          priority: {
            type: Type.STRING,
            enum: ['P1', 'P2', 'P3', 'P4'],
          },
          riskLevel: {
            type: Type.STRING,
            enum: ['low', 'medium', 'high', 'critical'],
          },
          confirmedFactSummaries: {
            type: Type.ARRAY,
            items: {
              type: Type.OBJECT,
              properties: {
                source: { type: Type.STRING },
                summary: { type: Type.STRING },
              },
              required: ['source', 'summary'],
            },
          },
          modelPredictionSummaries: {
            type: Type.ARRAY,
            items: {
              type: Type.OBJECT,
              properties: {
                source: { type: Type.STRING },
                summary: { type: Type.STRING },
              },
              required: ['source', 'summary'],
            },
          },
          aiHypotheses: {
            type: Type.ARRAY,
            items: {
              type: Type.OBJECT,
              properties: {
                source: { type: Type.STRING },
                summary: { type: Type.STRING },
              },
              required: ['source', 'summary'],
            },
          },
          recommendedNextSteps: {
            type: Type.ARRAY,
            items: { type: Type.STRING },
          },
          guardianNarrative: { type: Type.STRING },
        },
        required: [
          'problemDescription',
          'machineStatus',
          'productionImpact',
          'maintenanceImpact',
          'maintenanceHistorySummary',
          'incidentHistorySummary',
          'predictiveMaintenanceSummary',
          'contradictions',
          'missingData',
          'followUpSuggestions',
          'conversationSummary',
          'priority',
          'riskLevel',
          'confirmedFactSummaries',
          'modelPredictionSummaries',
          'aiHypotheses',
          'recommendedNextSteps',
          'guardianNarrative',
        ],
      },
    },
  });

  const parsed = JSON.parse(jsonText) as InvestigationSynthesisOutput;

  // Hard guard: if Supabase was NOT connected, never let LLM invent confirmed database facts
  if (input.schema.status !== 'connected') {
    parsed.confirmedFactSummaries = [];
  }
  // Hard guard: if no real ML predictions were returned by agents, never let LLM fabricate model predictions
  if (input.modelPredictions.length === 0) {
    parsed.modelPredictionSummaries = [];
  }

  parsed.contradictions = Array.isArray(parsed.contradictions) ? parsed.contradictions : [];
  parsed.missingData = Array.isArray(parsed.missingData) ? parsed.missingData : [];
  parsed.followUpSuggestions = Array.isArray(parsed.followUpSuggestions)
    ? parsed.followUpSuggestions.slice(0, 4)
    : [];

  return parsed;
}

export function buildEvidenceItems(
  category: EvidenceItem['category'],
  items: Array<{ source: string; summary: string }>,
  machineRef?: string | null
): EvidenceItem[] {
  const now = new Date().toISOString();
  return items.map((item) => ({
    id: makeId('EV'),
    category,
    source: item.source,
    summary: item.summary,
    machineRef: machineRef ?? undefined,
    timestamp: now,
  }));
}
