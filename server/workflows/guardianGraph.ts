import { Annotation, END, START, StateGraph } from '@langchain/langgraph';
import { ThinkingLevel, Type } from '@google/genai';
import type {
  AgentExecutionStep,
  AgentName,
  ApprovalItem,
  EvidenceItem,
  InvestigationRecord,
  RecommendationRecord,
  SchemaDiscoveryResult,
  SopReference,
} from '../../src/types/guardian.ts';
import { generateGuardianContent } from '../core/geminiClient.ts';
import { discoverFactoryOpsSchema } from '../integrations/supabase/schemaDiscovery.ts';
import { runMaintenanceAgent } from '../agents/maintenanceAgent.ts';
import { runIncidentAgent } from '../agents/incidentAgent.ts';
import { runProductionAgent } from '../agents/productionAgent.ts';
import { runKnowledgeAgent } from '../agents/knowledgeAgent.ts';
import { DENY_ALL_FACTORY_SCOPE } from '../core/auth.ts';
import type { RagIdentityContext } from '../core/ragJwt.ts';
import {
  buildEvidenceItems,
  synthesizeInvestigation,
  type InvestigationSynthesisOutput,
} from '../services/investigationEngine.ts';
import { generatePrioritizedRecommendations } from '../services/decisionEngine.ts';
import {
  appendActivity,
  makeId,
  saveApprovalItem,
  saveInvestigation,
  saveRecommendations,
} from '../services/guardianStore.ts';

export interface GuardianConversationContext {
  conversationId: string;
  activeMachine: string | null;
  conversationSummary: string;
  recentTurns: Array<{ role: 'user' | 'guardian'; content: string }>;
  lastInvestigation: InvestigationRecord | null;
  /** Server-derived scope from authenticated Guardian session ONLY — never from client body */
  factoryFilter?: string | null;
  ownerUserId?: string | null;
  actorName?: string | null;
  ragIdentity?: RagIdentityContext | null;
}

interface IntentClassification {
  intentSummary: string;
  targetMachine: string | null;
  timeWindowDays: number | null;
  activateMaintenance: boolean;
  activateIncident: boolean;
  activateProduction: boolean;
  activateKnowledge: boolean;
  reuseLastInvestigation: boolean;
  needsClarification: boolean;
  clarificationQuestion: string | null;
  routingRationale: string;
}

const GuardianStateAnnotation = Annotation.Root({
  userQuery: Annotation<string>(),
  investigationId: Annotation<string>(),
  conversationContext: Annotation<GuardianConversationContext | null>({
    reducer: (_prev, next) => next,
    default: () => null,
  }),
  schema: Annotation<SchemaDiscoveryResult | null>({
    reducer: (_prev, next) => next,
    default: () => null,
  }),
  intentSummary: Annotation<string>({
    reducer: (_prev, next) => next,
    default: () => '',
  }),
  targetMachine: Annotation<string | null>({
    reducer: (_prev, next) => next,
    default: () => null,
  }),
  timeWindowDays: Annotation<number | null>({
    reducer: (_prev, next) => next,
    default: () => null,
  }),
  reusedContextFromId: Annotation<string | null>({
    reducer: (_prev, next) => next,
    default: () => null,
  }),
  needsClarification: Annotation<boolean>({
    reducer: (_prev, next) => next,
    default: () => false,
  }),
  clarificationQuestion: Annotation<string | null>({
    reducer: (_prev, next) => next,
    default: () => null,
  }),
  requiredAgents: Annotation<AgentName[]>({
    reducer: (_prev, next) => next,
    default: () => [],
  }),
  completedAgents: Annotation<AgentName[]>({
    reducer: (prev, next) => Array.from(new Set([...prev, ...next])),
    default: () => [],
  }),
  executionTrace: Annotation<AgentExecutionStep[]>({
    reducer: (prev, next) => [...prev, ...next],
    default: () => [],
  }),
  confirmedFacts: Annotation<EvidenceItem[]>({
    reducer: (prev, next) => [...prev, ...next],
    default: () => [],
  }),
  modelPredictions: Annotation<EvidenceItem[]>({
    reducer: (prev, next) => [...prev, ...next],
    default: () => [],
  }),
  sopReferences: Annotation<SopReference[]>({
    reducer: (prev, next) => [...prev, ...next],
    default: () => [],
  }),
  rawDataBundle: Annotation<Record<string, unknown>>({
    reducer: (prev, next) => ({ ...prev, ...next }),
    default: () => ({}),
  }),
  limitations: Annotation<string[]>({
    reducer: (prev, next) => Array.from(new Set([...prev, ...next])),
    default: () => [],
  }),
  synthesis: Annotation<InvestigationSynthesisOutput | null>({
    reducer: (_prev, next) => next,
    default: () => null,
  }),
  investigation: Annotation<InvestigationRecord | null>({
    reducer: (_prev, next) => next,
    default: () => null,
  }),
  recommendations: Annotation<RecommendationRecord[]>({
    reducer: (_prev, next) => next,
    default: () => [],
  }),
  stagedApprovals: Annotation<ApprovalItem[]>({
    reducer: (_prev, next) => next,
    default: () => [],
  }),
  guardianResponse: Annotation<string>({
    reducer: (_prev, next) => next,
    default: () => '',
  }),
  conversationSummary: Annotation<string>({
    reducer: (_prev, next) => next,
    default: () => '',
  }),
  followUpSuggestions: Annotation<string[]>({
    reducer: (_prev, next) => next,
    default: () => [],
  }),
});

type GuardianGraphState = typeof GuardianStateAnnotation.State;

function getNextPendingAgent(state: GuardianGraphState): string {
  if (state.needsClarification) {
    return END;
  }
  const ordered: AgentName[] = ['maintenance', 'incident', 'production', 'knowledge'];
  for (const agent of ordered) {
    if (state.requiredAgents.includes(agent) && !state.completedAgents.includes(agent)) {
      return `${agent}_agent`;
    }
  }
  return 'investigation_engine';
}

async function intentUnderstandingNode(
  state: GuardianGraphState
): Promise<Partial<GuardianGraphState>> {
  const start = Date.now();
  const schema = await discoverFactoryOpsSchema();
  const ctx = state.conversationContext;

  const ctxBlock = ctx
    ? `\nConversation Context:
- Active machine from prior turns: ${ctx.activeMachine ?? 'None'}
- Rolling summary: ${ctx.conversationSummary || 'New conversation'}
- Last investigation ID: ${ctx.lastInvestigation?.id ?? 'None'} (machine: ${ctx.lastInvestigation?.affectedMachine ?? 'Plant-wide'}, agents already run: ${ctx.lastInvestigation?.agentsInvolved.join(', ') ?? 'None'})
- Recent turns:
${ctx.recentTurns
  .slice(-4)
  .map((t) => `  [${t.role}] ${t.content.slice(0, 220)}`)
  .join('\n')}`
    : '\nConversation Context: None (first turn)';

  const jsonText = await generateGuardianContent({
    contents: `Classify this smart factory operations query using conversation context and select ONLY the minimum necessary specialized agents.
Query: "${state.userQuery}"${ctxBlock}

Rules:
1. Pronoun & context resolution: If the user says "it", "that machine", "this equipment", or asks a follow-up without naming a machine (e.g., "What happened to it last week?", "Are there previous incidents?", "Which SOP should the technician follow?", "Generate a work order draft"), resolve targetMachine from Active machine in Conversation Context.
2. timeWindowDays: Extract numeric days if requested ("yesterday" -> 1, "last week" -> 7, "last month" -> 30), else null.
3. reuseLastInvestigation: Set true ONLY when a Last investigation exists for the SAME targetMachine AND the user is simply asking "What should we do?" or "Generate a maintenance work-order draft" without requesting a new domain agent (e.g. incidents or SOPs that were NOT already run). When true, leave activateMaintenance/Incident/Production/Knowledge false unless a missing domain is explicitly needed.
4. needsClarification: Set true ONLY if the query is genuinely ambiguous AND cannot be resolved from Conversation Context (e.g., "Fix it" or "Check that machine" with NO Active machine and NO specific problem). Provide a single short, helpful clarificationQuestion. NEVER ask for clarification on broad plant-wide questions like "How is my factory performing today?" or "What should we prioritize today?".
5. Conditional domain activation (only activate what is needed):
   - activateMaintenance: machine health, failure risk, overdue/pending maintenance, work orders, spare parts, machine underperformance.
   - activateIncident: incidents, critical alerts, recurring problems, defects, "what happened to Machine X", previous incidents.
   - activateProduction: production output, planned vs actual, OEE, downtime, underperformance, daily factory summary/operations report, recurring production problems.
   - activateKnowledge: SOPs, manuals, troubleshooting steps, technician procedures, "which SOP should the technician follow".`,
    config: {
      systemInstruction:
        'You are the Master Intent Router for FactoryOps Guardian. Resolve conversational follow-ups accurately, avoid unnecessary database queries, and ask for clarification only when genuinely ambiguous.',
      thinkingConfig: { thinkingLevel: ThinkingLevel.LOW },
      responseMimeType: 'application/json',
      responseSchema: {
        type: Type.OBJECT,
        properties: {
          intentSummary: { type: Type.STRING },
          targetMachine: { type: Type.STRING, nullable: true },
          timeWindowDays: { type: Type.INTEGER, nullable: true },
          activateMaintenance: { type: Type.BOOLEAN },
          activateIncident: { type: Type.BOOLEAN },
          activateProduction: { type: Type.BOOLEAN },
          activateKnowledge: { type: Type.BOOLEAN },
          reuseLastInvestigation: { type: Type.BOOLEAN },
          needsClarification: { type: Type.BOOLEAN },
          clarificationQuestion: { type: Type.STRING, nullable: true },
          routingRationale: { type: Type.STRING },
        },
        required: [
          'intentSummary',
          'activateMaintenance',
          'activateIncident',
          'activateProduction',
          'activateKnowledge',
          'reuseLastInvestigation',
          'needsClarification',
          'routingRationale',
        ],
      },
    },
  });

  const parsed = JSON.parse(jsonText) as IntentClassification;

  const targetMachine =
    parsed.targetMachine && parsed.targetMachine.trim().toLowerCase() !== 'null'
      ? parsed.targetMachine.trim()
      : ctx?.activeMachine ?? null;

  const timeWindowDays =
    typeof parsed.timeWindowDays === 'number' && parsed.timeWindowDays > 0
      ? Math.min(parsed.timeWindowDays, 365)
      : null;

  // Handle genuine ambiguity gracefully without wasting DB queries
  if (parsed.needsClarification && parsed.clarificationQuestion) {
    appendActivity({
      category: 'agent_routing',
      actor: 'FactoryOps Guardian',
      title: 'Requested clarification on ambiguous query',
      details: parsed.clarificationQuestion,
      relatedId: state.investigationId,
      factoryId: ctx?.factoryFilter ?? null,
      ownerUserId: ctx?.ownerUserId ?? null,
      severity: 'info',
    });

    return {
      schema,
      intentSummary: parsed.intentSummary,
      targetMachine,
      timeWindowDays,
      needsClarification: true,
      clarificationQuestion: parsed.clarificationQuestion,
      guardianResponse: parsed.clarificationQuestion,
      followUpSuggestions: [
        'Which machines require immediate attention?',
        'Show all critical incidents.',
        'How is my factory performing today?',
      ],
      executionTrace: [
        {
          node: 'intent_understanding',
          agent: 'master',
          status: 'executed',
          durationMs: Date.now() - start,
          summary: `Requested clarification (no redundant DB queries executed).`,
          recordsRetrieved: 0,
        },
      ],
    };
  }

  const requiredAgents: AgentName[] = [];
  if (parsed.activateMaintenance) requiredAgents.push('maintenance');
  if (parsed.activateIncident) requiredAgents.push('incident');
  if (parsed.activateProduction) requiredAgents.push('production');
  if (parsed.activateKnowledge) requiredAgents.push('knowledge');

  const lastInv = ctx?.lastInvestigation ?? null;
  const sameFactoryAsContext =
    ctx?.factoryFilter !== DENY_ALL_FACTORY_SCOPE &&
    (!ctx?.factoryFilter || (lastInv?.factoryId ?? null) === ctx.factoryFilter);
  const canReuse =
    Boolean(parsed.reuseLastInvestigation) &&
    Boolean(lastInv) &&
    sameFactoryAsContext &&
    (lastInv?.affectedMachine ?? null) === targetMachine;

  let reusedContextFromId: string | null = null;
  let carriedFacts: EvidenceItem[] = [];
  let carriedPredictions: EvidenceItem[] = [];
  let carriedSops: SopReference[] = [];
  let carriedBundle: Record<string, unknown> = {};

  if (canReuse && lastInv) {
    reusedContextFromId = lastInv.id;
    carriedFacts = lastInv.confirmedFacts;
    carriedPredictions = lastInv.modelPredictions;
    carriedSops = lastInv.sopReferences;
    carriedBundle = {
      reusedInvestigation: {
        id: lastInv.id,
        problemDescription: lastInv.problemDescription,
        machineStatus: lastInv.machineStatus,
        productionImpact: lastInv.productionImpact,
        maintenanceImpact: lastInv.maintenanceImpact,
        maintenanceHistorySummary: lastInv.maintenanceHistorySummary,
        incidentHistorySummary: lastInv.incidentHistorySummary,
        priority: lastInv.priority,
        riskLevel: lastInv.riskLevel,
      },
    };
    // Remove agents already present in the reused investigation so we don't repeat DB calls
    for (const prevAgent of lastInv.agentsInvolved) {
      const idx = requiredAgents.indexOf(prevAgent);
      if (idx >= 0) requiredAgents.splice(idx, 1);
    }
  } else if (requiredAgents.length === 0) {
    requiredAgents.push('production', 'maintenance');
  }

  const allAgents: AgentName[] = ['maintenance', 'incident', 'production', 'knowledge'];
  const skippedSteps: AgentExecutionStep[] = allAgents
    .filter((a) => !requiredAgents.includes(a))
    .map((agent) => ({
      node: `${agent}_agent`,
      agent,
      status: 'skipped',
      durationMs: 0,
      summary:
        reusedContextFromId && lastInv?.agentsInvolved.includes(agent)
          ? `Reused verified findings from ${reusedContextFromId} (avoided duplicate DB query).`
          : `Skipped by conditional router (not required for intent: ${parsed.intentSummary}).`,
      recordsRetrieved: 0,
    }));

  appendActivity({
    category: 'agent_routing',
    actor: 'FactoryOps Guardian',
    title: reusedContextFromId
      ? `Follow-up reused ${reusedContextFromId}${requiredAgents.length ? ` + [${requiredAgents.join(', ')}]` : ''}`
      : `Routed query to ${requiredAgents.join(', ')}`,
    details: `${parsed.routingRationale}${targetMachine ? ` · Target: ${targetMachine}` : ''}${
      timeWindowDays ? ` · Window: ${timeWindowDays}d` : ''
    }`,
    relatedId: state.investigationId,
    factoryId: ctx?.factoryFilter ?? null,
    ownerUserId: ctx?.ownerUserId ?? null,
    severity: 'info',
  });

  return {
    schema,
    intentSummary: parsed.intentSummary,
    targetMachine,
    timeWindowDays,
    reusedContextFromId,
    requiredAgents,
    confirmedFacts: carriedFacts,
    modelPredictions: carriedPredictions,
    sopReferences: carriedSops,
    rawDataBundle: carriedBundle,
    executionTrace: [
      {
        node: 'intent_understanding',
        agent: 'master',
        status: 'executed',
        durationMs: Date.now() - start,
        summary: reusedContextFromId
          ? `Reused ${reusedContextFromId}; newly activated [${requiredAgents.join(', ') || 'none'}]. ${parsed.routingRationale}`
          : `Activated [${requiredAgents.join(', ')}]. ${parsed.routingRationale}`,
        recordsRetrieved: carriedFacts.length,
      },
      ...skippedSteps,
    ],
  };
}

async function maintenanceAgentNode(
  state: GuardianGraphState
): Promise<Partial<GuardianGraphState>> {
  const schema = state.schema ?? (await discoverFactoryOpsSchema());
  const out = await runMaintenanceAgent({
    query: state.userQuery,
    targetMachine: state.targetMachine,
    factoryFilter: state.conversationContext?.factoryFilter ?? null,
    schema,
  });
  return {
    completedAgents: ['maintenance'],
    executionTrace: [out.step],
    confirmedFacts: out.confirmedFacts,
    modelPredictions: out.modelPredictions,
    rawDataBundle: { maintenance: out.rawContext },
    limitations: out.limitations,
  };
}

async function incidentAgentNode(
  state: GuardianGraphState
): Promise<Partial<GuardianGraphState>> {
  const schema = state.schema ?? (await discoverFactoryOpsSchema());
  const out = await runIncidentAgent({
    query: state.userQuery,
    targetMachine: state.targetMachine,
    factoryFilter: state.conversationContext?.factoryFilter ?? null,
    schema,
  });
  return {
    completedAgents: ['incident'],
    executionTrace: [out.step],
    confirmedFacts: out.confirmedFacts,
    rawDataBundle: { incidents: out.rawContext },
    limitations: out.limitations,
  };
}

async function productionAgentNode(
  state: GuardianGraphState
): Promise<Partial<GuardianGraphState>> {
  const schema = state.schema ?? (await discoverFactoryOpsSchema());
  const out = await runProductionAgent({
    query: state.userQuery,
    targetMachine: state.targetMachine,
    factoryFilter: state.conversationContext?.factoryFilter ?? null,
    schema,
  });
  return {
    completedAgents: ['production'],
    executionTrace: [out.step],
    confirmedFacts: out.confirmedFacts,
    modelPredictions: out.modelPredictions,
    rawDataBundle: { production: out.rawContext },
    limitations: out.limitations,
  };
}

async function knowledgeAgentNode(
  state: GuardianGraphState
): Promise<Partial<GuardianGraphState>> {
  const schema = state.schema ?? (await discoverFactoryOpsSchema());
  const out = await runKnowledgeAgent({
    query: state.userQuery,
    targetMachine: state.targetMachine,
    factoryFilter: state.conversationContext?.factoryFilter ?? null,
    sessionId: state.conversationContext?.conversationId ?? state.investigationId,
    schema,
    ragIdentity: state.conversationContext?.ragIdentity ?? null,
  });
  return {
    completedAgents: ['knowledge'],
    executionTrace: [out.step],
    sopReferences: out.sopReferences,
    rawDataBundle: {
      knowledge: {
        sopReferences: out.sopReferences,
        ragAnswerSummary: out.ragAnswerSummary,
      },
    },
    limitations: out.limitations,
  };
}

async function investigationEngineNode(
  state: GuardianGraphState
): Promise<Partial<GuardianGraphState>> {
  const start = Date.now();
  const schema = state.schema ?? (await discoverFactoryOpsSchema());
  const ctx = state.conversationContext;

  const synthesis = await synthesizeInvestigation({
    userQuery: state.userQuery,
    targetMachine: state.targetMachine,
    agentsActivated: Array.from(
      new Set([
        ...(state.reusedContextFromId && ctx?.lastInvestigation
          ? ctx.lastInvestigation.agentsInvolved
          : []),
        ...state.requiredAgents,
      ])
    ),
    schema,
    confirmedFacts: state.confirmedFacts,
    modelPredictions: state.modelPredictions,
    sopReferences: state.sopReferences,
    rawDataBundle: state.rawDataBundle,
    limitations: state.limitations,
    reusedContextFromId: state.reusedContextFromId,
    conversationContext: ctx
      ? {
          activeMachine: ctx.activeMachine,
          conversationSummary: ctx.conversationSummary,
          timeWindowDays: state.timeWindowDays,
          previousInvestigationSummary: ctx.lastInvestigation?.problemDescription ?? null,
          recentTurns: ctx.recentTurns,
        }
      : undefined,
  });

  // Deduplicate reused facts so summaries never bloat
  const combinedFacts = state.reusedContextFromId
    ? state.confirmedFacts
    : [
        ...state.confirmedFacts,
        ...buildEvidenceItems('confirmed_fact', synthesis.confirmedFactSummaries, state.targetMachine),
      ];
  const combinedPredictions = state.reusedContextFromId
    ? state.modelPredictions
    : [
        ...state.modelPredictions,
        ...buildEvidenceItems(
          'model_prediction',
          synthesis.modelPredictionSummaries,
          state.targetMachine
        ),
      ];
  const aiHypotheses = buildEvidenceItems(
    'ai_hypothesis',
    synthesis.aiHypotheses,
    state.targetMachine
  );

  const now = new Date().toISOString();
  const agentsInvolved = Array.from(
    new Set([
      ...(state.reusedContextFromId && ctx?.lastInvestigation
        ? ctx.lastInvestigation.agentsInvolved
        : []),
      ...state.requiredAgents,
    ])
  );

  const step: AgentExecutionStep = {
    node: 'investigation_engine',
    agent: 'investigation_engine',
    status: 'executed',
    durationMs: Date.now() - start,
    summary: `Synthesized ${combinedFacts.length} fact(s), ${combinedPredictions.length} prediction(s), ${aiHypotheses.length} hypothesis item(s), ${synthesis.contradictions.length} contradiction(s).`,
    recordsRetrieved: combinedFacts.length + combinedPredictions.length,
  };

  const investigation: InvestigationRecord = {
    id: state.investigationId,
    query: state.userQuery,
    problemDescription: synthesis.problemDescription,
    affectedMachine: state.targetMachine,
    machineStatus: synthesis.machineStatus,
    productionImpact: synthesis.productionImpact,
    maintenanceImpact: synthesis.maintenanceImpact,
    maintenanceHistorySummary: synthesis.maintenanceHistorySummary,
    incidentHistorySummary: synthesis.incidentHistorySummary,
    predictiveMaintenanceSummary: synthesis.predictiveMaintenanceSummary,
    contradictions: synthesis.contradictions,
    missingData: synthesis.missingData,
    conversationId: ctx?.conversationId ?? null,
    timeWindowDays: state.timeWindowDays,
    factoryId: ctx?.factoryFilter && ctx.factoryFilter !== DENY_ALL_FACTORY_SCOPE ? ctx.factoryFilter : null,
    ownerUserId: ctx?.ownerUserId ?? null,
    priority: synthesis.priority,
    riskLevel: synthesis.riskLevel,
    agentsInvolved,
    status: 'open',
    confirmedFacts: combinedFacts,
    modelPredictions: combinedPredictions,
    aiHypotheses,
    sopReferences: state.sopReferences,
    recommendedNextSteps: synthesis.recommendedNextSteps,
    executionTrace: [...state.executionTrace, step],
    createdAt: now,
    updatedAt: now,
  };

  return {
    synthesis,
    investigation,
    guardianResponse: synthesis.guardianNarrative,
    conversationSummary: synthesis.conversationSummary,
    followUpSuggestions: synthesis.followUpSuggestions,
    executionTrace: [step],
  };
}

async function decisionEngineNode(
  state: GuardianGraphState
): Promise<Partial<GuardianGraphState>> {
  const start = Date.now();
  const schema = state.schema ?? (await discoverFactoryOpsSchema());
  if (!state.synthesis) {
    return { recommendations: [] };
  }

  const recommendations = await generatePrioritizedRecommendations({
    investigationId: state.investigationId,
    userQuery: state.userQuery,
    targetMachine: state.targetMachine,
    factoryFilter: state.conversationContext?.factoryFilter ?? null,
    ownerUserId: state.conversationContext?.ownerUserId ?? null,
    synthesis: state.synthesis,
    schema,
    limitations: state.limitations,
  });

  const step: AgentExecutionStep = {
    node: 'decision_engine',
    agent: 'decision_engine',
    status: 'executed',
    durationMs: Date.now() - start,
    summary: `Generated ${recommendations.length} prioritized recommendation(s) with draft operational actions.`,
    recordsRetrieved: recommendations.length,
  };

  return {
    recommendations,
    executionTrace: [step],
  };
}

async function humanApprovalLayerNode(
  state: GuardianGraphState
): Promise<Partial<GuardianGraphState>> {
  const start = Date.now();
  const stagedApprovals: ApprovalItem[] = [];
  const now = new Date().toISOString();

  // Stage highest-priority draft recommendations into the Human Approval Queue (never auto-execute!)
  const updatedRecommendations = state.recommendations.map((rec) => {
    const approvalId = makeId('APR');
    const approvalItem: ApprovalItem = {
      id: approvalId,
      recommendationId: rec.id,
      investigationId: state.investigationId,
      actionType: rec.draftAction.actionType,
      title: rec.draftAction.title,
      targetMachine: rec.draftAction.targetMachine,
      priority: rec.priority,
      riskLevel: rec.riskLevel,
      suggestedAssignee: rec.draftAction.suggestedAssignee,
      summary: rec.draftAction.summary,
      reason: rec.reason,
      steps: rec.draftAction.steps,
      targetTable: rec.draftAction.targetTable,
      proposedFields: rec.draftAction.proposedFields,
      status: 'pending',
      reviewedBy: null,
      reviewNotes: null,
      reviewedAt: null,
      factoryId: rec.factoryId ?? state.conversationContext?.factoryFilter ?? null,
      ownerUserId: rec.ownerUserId ?? state.conversationContext?.ownerUserId ?? null,
      executionResult: null,
      createdAt: now,
    };
    saveApprovalItem(approvalItem);
    stagedApprovals.push(approvalItem);
    return {
      ...rec,
      approvalItemId: approvalId,
      approvalStatus: 'pending_review' as const,
    };
  });

  const step: AgentExecutionStep = {
    node: 'human_approval_layer',
    agent: 'approval_layer',
    status: 'executed',
    durationMs: Date.now() - start,
    summary: `Staged ${stagedApprovals.length} operational draft(s) in Approval Center awaiting human review. Zero automated writes executed.`,
    recordsRetrieved: stagedApprovals.length,
  };

  let savedInvestigation = state.investigation;
  if (savedInvestigation) {
    const derivedFactoryId =
      savedInvestigation.factoryId ??
      stagedApprovals.find((a) => a.factoryId)?.factoryId ??
      state.conversationContext?.factoryFilter ??
      null;
    savedInvestigation = {
      ...savedInvestigation,
      factoryId: derivedFactoryId,
      status: stagedApprovals.length > 0 ? 'awaiting_approval' : 'open',
      executionTrace: [...state.executionTrace, step],
      updatedAt: now,
    };
    saveInvestigation(savedInvestigation);
  }

  saveRecommendations(updatedRecommendations);

  appendActivity({
    category: 'investigation',
    actor: 'FactoryOps Guardian',
    title: `Investigation ${state.investigationId} completed`,
    details: `${savedInvestigation?.problemDescription ?? state.userQuery} · ${stagedApprovals.length} draft action(s) queued for manager review.`,
    relatedId: state.investigationId,
    factoryId: savedInvestigation?.factoryId ?? state.conversationContext?.factoryFilter ?? null,
    ownerUserId: state.conversationContext?.ownerUserId ?? null,
    severity:
      savedInvestigation?.riskLevel === 'critical'
        ? 'critical'
        : savedInvestigation?.riskLevel === 'high'
          ? 'warning'
          : 'info',
  });

  return {
    investigation: savedInvestigation,
    recommendations: updatedRecommendations,
    stagedApprovals,
    executionTrace: [step],
  };
}

const routingMap = {
  maintenance_agent: 'maintenance_agent',
  incident_agent: 'incident_agent',
  production_agent: 'production_agent',
  knowledge_agent: 'knowledge_agent',
  investigation_engine: 'investigation_engine',
  [END]: END,
} as const;

const guardianWorkflow = new StateGraph(GuardianStateAnnotation)
  .addNode('intent_understanding', intentUnderstandingNode)
  .addNode('maintenance_agent', maintenanceAgentNode)
  .addNode('incident_agent', incidentAgentNode)
  .addNode('production_agent', productionAgentNode)
  .addNode('knowledge_agent', knowledgeAgentNode)
  .addNode('investigation_engine', investigationEngineNode)
  .addNode('decision_engine', decisionEngineNode)
  .addNode('human_approval_layer', humanApprovalLayerNode)
  .addEdge(START, 'intent_understanding')
  .addConditionalEdges('intent_understanding', getNextPendingAgent, routingMap)
  .addConditionalEdges('maintenance_agent', getNextPendingAgent, routingMap)
  .addConditionalEdges('incident_agent', getNextPendingAgent, routingMap)
  .addConditionalEdges('production_agent', getNextPendingAgent, routingMap)
  .addConditionalEdges('knowledge_agent', getNextPendingAgent, routingMap)
  .addEdge('investigation_engine', 'decision_engine')
  .addEdge('decision_engine', 'human_approval_layer')
  .addEdge('human_approval_layer', END)
  .compile();

export interface GuardianRunResult {
  investigation: InvestigationRecord | null;
  recommendations: RecommendationRecord[];
  stagedApprovals: ApprovalItem[];
  guardianResponse: string;
  agentsActivated: AgentName[];
  executionTrace: AgentExecutionStep[];
  limitations: string[];
  resolvedMachine: string | null;
  reusedContextFromId: string | null;
  needsClarification: boolean;
  followUpSuggestions: string[];
  contradictions: string[];
  missingData: string[];
  conversationSummary: string;
}

export async function runGuardianOrchestration(
  userQuery: string,
  conversationContext?: GuardianConversationContext | null
): Promise<GuardianRunResult> {
  const investigationId = makeId('INV');

  appendActivity({
    category: 'guardian_query',
    actor: conversationContext?.actorName ?? 'Operations User',
    title: 'Submitted operational query to Guardian',
    details: userQuery,
    relatedId: investigationId,
    factoryId: conversationContext?.factoryFilter ?? null,
    ownerUserId: conversationContext?.ownerUserId ?? null,
    severity: 'info',
  });

  const finalState = await guardianWorkflow.invoke({
    userQuery,
    investigationId,
    conversationContext: conversationContext ?? null,
  });

  if (finalState.needsClarification) {
    return {
      investigation: null,
      recommendations: [],
      stagedApprovals: [],
      guardianResponse: finalState.guardianResponse,
      agentsActivated: [],
      executionTrace: finalState.executionTrace,
      limitations: [],
      resolvedMachine: finalState.targetMachine,
      reusedContextFromId: null,
      needsClarification: true,
      followUpSuggestions: finalState.followUpSuggestions,
      contradictions: [],
      missingData: [],
      conversationSummary: conversationContext?.conversationSummary ?? '',
    };
  }

  if (!finalState.investigation) {
    throw new Error('Guardian workflow completed without producing an investigation record.');
  }

  return {
    investigation: finalState.investigation,
    recommendations: finalState.recommendations,
    stagedApprovals: finalState.stagedApprovals,
    guardianResponse: finalState.guardianResponse,
    agentsActivated: finalState.investigation.agentsInvolved,
    executionTrace: finalState.investigation.executionTrace,
    limitations: finalState.limitations,
    resolvedMachine: finalState.targetMachine,
    reusedContextFromId: finalState.reusedContextFromId,
    needsClarification: false,
    followUpSuggestions: finalState.followUpSuggestions,
    contradictions: finalState.investigation.contradictions ?? [],
    missingData: finalState.investigation.missingData ?? [],
    conversationSummary: finalState.conversationSummary,
  };
}
