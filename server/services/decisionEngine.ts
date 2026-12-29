import { ThinkingLevel, Type } from '@google/genai';
import type {
  DraftActionPayload,
  PriorityLevel,
  RecommendationRecord,
  RiskLevel,
  SchemaDiscoveryResult,
} from '../../src/types/guardian.ts';
import { generateGuardianContent } from '../core/geminiClient.ts';
import { makeId } from './guardianStore.ts';
import { resolveFactoryContextForMachine } from '../integrations/supabase/factoryDataService.ts';
import type { InvestigationSynthesisOutput } from './investigationEngine.ts';

interface RawRecommendationDraft {
  title: string;
  reason: string;
  recommendedAction: string;
  riskLevel: RiskLevel;
  priority: PriorityLevel;
  priorityRationale: string;
  supportingEvidence: string[];
  expectedBenefit: string;
  sparePartsNote: string | null;
  actionType: DraftActionPayload['actionType'];
  suggestedAssignee: string;
  summary: string;
  steps: string[];
}

function buildSchemaCompliantFields(params: {
  actionType: DraftActionPayload['actionType'];
  title: string;
  summary: string;
  priority: PriorityLevel;
  targetMachine: string | null;
  suggestedAssignee: string | null;
  factoryCtx: { factoryId: string | null; machineName: string | null; lineId: string | null; lineName: string | null };
}): Record<string, string | number | boolean | null> {
  const generatedId = makeId(
    params.actionType === 'work_order'
      ? 'WO-GRD'
      : params.actionType === 'incident_report'
        ? 'INC-GRD'
        : 'MNT-GRD'
  );
  const nowIso = new Date().toISOString();
  const todayDate = nowIso.slice(0, 10);

  if (params.actionType === 'work_order') {
    return {
      id: generatedId,
      work_order_id: generatedId,
      factory_id: params.factoryCtx.factoryId,
      machine_id: params.targetMachine ?? 'PLANT',
      machine_name: params.factoryCtx.machineName,
      line_id: params.factoryCtx.lineId,
      line_name: params.factoryCtx.lineName,
      title: params.title,
      problem_description: params.summary,
      priority: params.priority === 'P1' ? 'Critical' : params.priority === 'P2' ? 'High' : params.priority === 'P3' ? 'Medium' : 'Low',
      status: 'Open',
      work_order_type: 'Corrective',
      assigned_to: params.suggestedAssignee,
      technician_name: params.suggestedAssignee,
      creation_timestamp: nowIso,
    };
  }

  if (params.actionType === 'incident_report') {
    return {
      id: generatedId,
      incident_id: generatedId,
      factory_id: params.factoryCtx.factoryId,
      machine_id: params.targetMachine,
      machine_name: params.factoryCtx.machineName,
      line_id: params.factoryCtx.lineId,
      line_name: params.factoryCtx.lineName,
      title: params.title,
      description: params.summary,
      problem_description: params.summary,
      severity: params.priority === 'P1' ? 'Critical' : params.priority === 'P2' ? 'High' : params.priority === 'P3' ? 'Medium' : 'Low',
      status: 'Open',
      date: todayDate,
      reported_by: 'FactoryOps Guardian (Human Approved)',
      reported_at: nowIso,
    };
  }

  if (params.actionType === 'maintenance_schedule') {
    return {
      id: generatedId,
      maintenance_id: generatedId,
      factory_id: params.factoryCtx.factoryId,
      machine_id: params.targetMachine,
      machine_name: params.factoryCtx.machineName,
      line_id: params.factoryCtx.lineId,
      maintenance_type: 'Preventive',
      type: 'Preventive',
      priority: params.priority === 'P1' ? 'Critical' : params.priority === 'P2' ? 'High' : params.priority === 'P3' ? 'Medium' : 'Low',
      status: 'Scheduled',
      scheduled_date: todayDate,
      description: params.summary,
      problem_description: params.summary,
      technician_name: params.suggestedAssignee,
      technician: params.suggestedAssignee,
    };
  }

  return {
    title: params.title,
    description: params.summary,
    priority: params.priority,
    status: 'open',
    machine_id: params.targetMachine,
    assigned_to: params.suggestedAssignee,
  };
}

/**
 * Decision Engine:
 * Scores operational issues across severity, machine criticality, production impact,
 * failure risk, incident history, existing work orders, spare parts, and maintenance urgency.
 * Never fabricates financial or production benefit numbers.
 */
export async function generatePrioritizedRecommendations(params: {
  investigationId: string;
  userQuery: string;
  targetMachine: string | null;
  factoryFilter?: string | null;
  ownerUserId?: string | null;
  synthesis: InvestigationSynthesisOutput;
  schema: SchemaDiscoveryResult;
  limitations: string[];
}): Promise<RecommendationRecord[]> {
  const workOrderTable = params.schema.domainMapping.work_orders;
  const incidentsTable = params.schema.domainMapping.incidents;
  const maintenanceTable = params.schema.domainMapping.maintenance;

  const factoryCtx = await resolveFactoryContextForMachine(
    params.targetMachine,
    params.schema,
    params.factoryFilter
  );

  const systemInstruction = `You are FactoryOps Guardian's Decision Engine.
Generate 1 to 3 prioritized, practical operational recommendations based strictly on the investigation synthesis.
RULES:
1. Every recommendation MUST include a concrete reason and a priorityRationale referencing: Incident Severity, Machine Criticality, Production Impact, Maintenance Urgency, Machine Health, Existing Work Orders, Recurring Incidents, or Spare Parts Availability.
2. NEVER assume an unverified hypothesis is a confirmed root cause; phrase diagnostic actions as inspections/verifications when evidence is incomplete.
3. For expectedBenefit: ONLY state a measurable impact when backed by actual provided metrics (e.g., addressing a specific unit shortfall or downtime total in the data). Otherwise write "Qualitative risk reduction — baseline impact unmeasured in database." NEVER invent dollar savings or percentage gains.
4. For sparePartsNote: note any relevant low-stock part mentioned in the facts, or null if none apply.
5. Each recommendation includes a human-approvable draft action (work_order, incident_report, maintenance_schedule, technician_assignment, or notification).
6. Never fabricate specific sensor measurements or database IDs that were not provided.`;

  const payload = {
    userQuery: params.userQuery,
    targetMachine: params.targetMachine,
    machineContext: factoryCtx,
    synthesis: params.synthesis,
    limitations: params.limitations,
    connectedWriteTables: {
      work_orders: workOrderTable,
      incidents: incidentsTable,
      maintenance: maintenanceTable,
    },
  };

  const jsonText = await generateGuardianContent({
    contents: `Produce prioritized operational recommendations and draft action payloads for human approval:\n\n${JSON.stringify(
      payload,
      null,
      2
    ).slice(0, 22000)}`,
    config: {
      systemInstruction,
      thinkingConfig: { thinkingLevel: ThinkingLevel.LOW },
      responseMimeType: 'application/json',
      responseSchema: {
        type: Type.OBJECT,
        properties: {
          recommendations: {
            type: Type.ARRAY,
            items: {
              type: Type.OBJECT,
              properties: {
                title: { type: Type.STRING },
                reason: { type: Type.STRING },
                recommendedAction: { type: Type.STRING },
                riskLevel: { type: Type.STRING, enum: ['low', 'medium', 'high', 'critical'] },
                priority: { type: Type.STRING, enum: ['P1', 'P2', 'P3', 'P4'] },
                priorityRationale: { type: Type.STRING },
                supportingEvidence: { type: Type.ARRAY, items: { type: Type.STRING } },
                expectedBenefit: { type: Type.STRING },
                sparePartsNote: { type: Type.STRING, nullable: true },
                actionType: {
                  type: Type.STRING,
                  enum: [
                    'work_order',
                    'incident_report',
                    'maintenance_schedule',
                    'technician_assignment',
                    'notification',
                  ],
                },
                suggestedAssignee: { type: Type.STRING },
                summary: { type: Type.STRING },
                steps: { type: Type.ARRAY, items: { type: Type.STRING } },
              },
              required: [
                'title',
                'reason',
                'recommendedAction',
                'riskLevel',
                'priority',
                'priorityRationale',
                'supportingEvidence',
                'expectedBenefit',
                'actionType',
                'suggestedAssignee',
                'summary',
                'steps',
              ],
            },
          },
        },
        required: ['recommendations'],
      },
    },
  });

  const parsed = JSON.parse(jsonText) as { recommendations?: RawRecommendationDraft[] };
  const rawList = Array.isArray(parsed.recommendations) ? parsed.recommendations.slice(0, 3) : [];
  const now = new Date().toISOString();

  return rawList.map((item) => {
    const targetTable =
      item.actionType === 'work_order'
        ? workOrderTable
        : item.actionType === 'incident_report'
          ? incidentsTable
          : item.actionType === 'maintenance_schedule'
            ? maintenanceTable
            : null;

    const proposedFields = buildSchemaCompliantFields({
      actionType: item.actionType,
      title: item.title,
      summary: item.summary,
      priority: item.priority,
      targetMachine: params.targetMachine,
      suggestedAssignee: item.suggestedAssignee || null,
      factoryCtx,
    });

    return {
      id: makeId('REC'),
      investigationId: params.investigationId,
      title: item.title,
      reason: item.reason,
      recommendedAction: item.recommendedAction,
      riskLevel: item.riskLevel,
      priority: item.priority,
      priorityRationale: item.priorityRationale,
      affectedMachine: params.targetMachine,
      supportingEvidence: item.supportingEvidence,
      expectedBenefit: item.expectedBenefit || null,
      sparePartsNote: item.sparePartsNote || null,
      requiresApproval: true,
      approvalStatus: 'pending_review',
      approvalItemId: null,
      draftAction: {
        actionType: item.actionType,
        title: item.title,
        targetMachine: params.targetMachine,
        priority: item.priority,
        riskLevel: item.riskLevel,
        suggestedAssignee: item.suggestedAssignee || null,
        summary: item.summary,
        steps: item.steps,
        targetTable,
        proposedFields,
      },
      factoryId: factoryCtx.factoryId ?? params.factoryFilter ?? null,
      ownerUserId: params.ownerUserId ?? null,
      createdAt: now,
    };
  });
}
