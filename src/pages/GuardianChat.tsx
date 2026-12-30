import { useEffect, useRef, useState } from 'react';
import {
  AlertTriangle,
  ArrowRight,
  BookOpen,
  ChevronDown,
  ChevronUp,
  Cpu,
  Mic,
  MicOff,
  Pause,
  Play,
  Plus,
  Send,
  Shield,
  Square,
  Trash2,
  Volume2,
  VolumeX,
} from 'lucide-react';
import type { Dispatch, SetStateAction } from 'react';
import type {
  ConversationSession,
  ConversationSummary,
  GuardianChatMessage,
  ManagerAuthStatus,
} from '../types/guardian';
import { guardianApi } from '../services/guardianApi';
import { useVoiceAgent } from '../hooks/useVoiceAgent';
import { isNavTabAllowed } from '../utils/rbac';

interface GuardianChatProps {
  conversations: ConversationSummary[];
  activeConversation: ConversationSession | null;
  messages: GuardianChatMessage[];
  machines?: Array<{ id: string; name: string }>;
  mlConfigured?: boolean;
  authStatus?: ManagerAuthStatus;
  authToken?: string | null;
  pendingMachineContext?: string | null;
  pendingPrompt?: string | null;
  onConsumePendingContext?: () => void;
  onSelectConversation: (conversationId: string) => void;
  onNewConversation: () => void;
  onDeleteConversation: (conversationId: string) => void;
  onMessagesChange: Dispatch<SetStateAction<GuardianChatMessage[]>>;
  onAfterRun: (updatedConversation: ConversationSession) => void;
  onNavigate: (tab: string) => void;
}

const DEFAULT_PROMPTS = [
  'How is my factory performing today?',
  'Which machines require immediate attention?',
  'Show all critical incidents.',
  'Investigate recurring problems affecting production.',
  'What maintenance activities are overdue?',
  "Generate a summary of today's factory operations.",
];

export function GuardianChat({
  conversations,
  activeConversation,
  messages,
  machines = [],
  mlConfigured = false,
  authStatus,
  authToken = null,
  pendingMachineContext,
  pendingPrompt,
  onConsumePendingContext,
  onSelectConversation,
  onNewConversation,
  onDeleteConversation,
  onMessagesChange,
  onAfterRun,
  onNavigate,
}: GuardianChatProps) {
  const [input, setInput] = useState('');
  const [selectedMachine, setSelectedMachine] = useState('');
  const [sending, setSending] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [lastFailedQuery, setLastFailedQuery] = useState<string | null>(null);
  const [expandedTraceIds, setExpandedTraceIds] = useState<Record<string, boolean>>({});
  const bottomRef = useRef<HTMLDivElement | null>(null);
  const activeConvIdRef = useRef<string | null>(activeConversation?.id ?? null);
  const isAuthenticated = Boolean(authStatus?.authenticated && authToken);

  const voice = useVoiceAgent({
    onFinalTranscript: (transcript) => {
      setInput((prev) => (prev.trim() ? `${prev.trim()} ${transcript}` : transcript));
    },
  });

  useEffect(() => {
    const nextId = activeConversation?.id ?? null;
    if (activeConvIdRef.current !== nextId) {
      activeConvIdRef.current = nextId;
      voice.stopSpeaking();
      voice.stopListening();
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [activeConversation?.id]);

  useEffect(() => {
    if (pendingMachineContext !== undefined && pendingMachineContext !== null) {
      setSelectedMachine(pendingMachineContext);
    }
    if (pendingPrompt) {
      setInput(pendingPrompt);
    }
    if (pendingMachineContext || pendingPrompt) {
      onConsumePendingContext?.();
    }
  }, [pendingMachineContext, pendingPrompt, onConsumePendingContext]);

  const effectiveMachine = selectedMachine || activeConversation?.activeMachine || '';

  const suggestedPrompts = effectiveMachine
    ? [
        `Why is Machine ${effectiveMachine} underperforming?`,
        'What happened to it last week?',
        'Are there previous incidents?',
        'Which SOP should the technician follow?',
        'Generate a maintenance work-order draft.',
      ]
    : DEFAULT_PROMPTS;

  useEffect(() => {
    bottomRef.current?.scrollIntoView({ behavior: 'smooth' });
  }, [messages.length, sending]);

  async function handleSubmit(promptText?: string) {
    const rawQuery = (promptText ?? input).trim();
    if (!rawQuery || sending) return;
    if (!isAuthenticated) {
      setError('Sign in as a Manager or Technician before sending queries to Guardian.');
      return;
    }

    voice.stopListening();
    voice.stopSpeaking();

    const explicitlySelected = selectedMachine.trim();
    const query =
      explicitlySelected && !rawQuery.toLowerCase().includes(explicitlySelected.toLowerCase())
        ? `[Machine ${explicitlySelected}] ${rawQuery}`
        : rawQuery;

    setSending(true);
    setError(null);
    setLastFailedQuery(null);
    if (!promptText) setInput('');

    const requestConvId = activeConversation?.id ?? null;
    const tempId = `TEMP-${Date.now()}`;
    const optimisticUser: GuardianChatMessage = {
      id: tempId,
      role: 'user',
      content: query,
      timestamp: new Date().toISOString(),
    };
    onMessagesChange((prev) => [...prev, optimisticUser]);

    try {
      const res = await guardianApi.sendChatMessage(
        query,
        requestConvId,
        authToken
      );
      if (activeConvIdRef.current === requestConvId || !requestConvId) {
        activeConvIdRef.current = res.conversation.id;
        onMessagesChange((prev) => [
          ...prev.filter((m) => m.id !== tempId),
          res.userMessage,
          res.guardianMessage,
        ]);
      }
      setExpandedTraceIds((prev) => ({ ...prev, [res.guardianMessage.id]: true }));
      if (voice.autoSpeak && voice.ttsSupported) {
        voice.speakText(res.guardianMessage.id, res.guardianMessage.content);
      }
      onAfterRun(res.conversation);
    } catch (err: unknown) {
      onMessagesChange((prev) => prev.filter((m) => m.id !== tempId));
      setError(err instanceof Error ? err.message : 'Guardian query failed');
      setLastFailedQuery(rawQuery);
    } finally {
      setSending(false);
    }
  }

  function toggleTrace(id: string) {
    setExpandedTraceIds((prev) => ({ ...prev, [id]: !prev[id] }));
  }

  return (
    <div className="flex flex-col h-[calc(100vh-10.5rem)] min-h-[580px] rounded-xl border border-[#E5EAE8] bg-white overflow-hidden shadow-[0_1px_2px_rgba(23,33,43,0.04)]">
      {/* Header strip */}
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-[#E5EAE8] bg-white px-5 py-3.5 shrink-0">
        <div className="flex items-center gap-3 min-w-0">
          <span className="inline-flex h-8 w-8 items-center justify-center rounded-lg bg-[#EAF5FA] text-[#087EAF] shrink-0">
            <Shield className="h-4 w-4" />
          </span>
          <div className="min-w-0">
            <h1 className="text-[15px] font-semibold text-[#17212B]">
              FactoryOps Guardian Conversation
            </h1>
            <p className="text-[12px] text-[#64748B] truncate">
              Multi-turn context memory · Selective LangGraph routing · Human-in-the-loop governance
            </p>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0">
          {voice.ttsSupported && (
            <button
              type="button"
              onClick={() => {
                if (voice.autoSpeak) {
                  voice.setAutoSpeak(false);
                  voice.stopSpeaking();
                } else {
                  voice.setAutoSpeak(true);
                }
              }}
              aria-pressed={voice.autoSpeak}
              title={voice.autoSpeak ? 'Disable automatic voice responses' : 'Read Guardian responses aloud automatically'}
              className={`inline-flex items-center gap-1.5 rounded-lg border px-2.5 py-1.5 text-[12px] font-medium transition-colors whitespace-nowrap shrink-0 ${
                voice.autoSpeak
                  ? 'border-[#BAE6FD] bg-[#EAF5FA] text-[#087EAF]'
                  : 'border-[#E5EAE8] bg-white text-[#64748B] hover:bg-[#F4F7F6] hover:text-[#17212B]'
              }`}
            >
              {voice.autoSpeak ? <Volume2 className="h-3.5 w-3.5" /> : <VolumeX className="h-3.5 w-3.5" />}
              {voice.autoSpeak ? 'Auto-Speak On' : 'Auto-Speak Off'}
            </button>
          )}

          {conversations.length > 0 && (
            <select
              aria-label="Select conversation thread"
              value={activeConversation?.id ?? ''}
              onChange={(e) => {
                voice.stopSpeaking();
                voice.stopListening();
                onSelectConversation(e.target.value);
              }}
              className="rounded-lg border border-[#E5EAE8] bg-[#F4F7F6] px-2.5 py-1.5 text-[12px] text-[#17212B] focus:bg-white focus:border-[#087EAF] focus:outline-none max-w-[200px]"
            >
              {conversations.map((c) => (
                <option key={c.id} value={c.id}>
                  {c.title} ({c.messageCount})
                </option>
              ))}
            </select>
          )}

          <button
            onClick={() => {
              voice.stopSpeaking();
              voice.stopListening();
              setSelectedMachine('');
              setError(null);
              onNewConversation();
            }}
            className="inline-flex items-center gap-1 rounded-lg border border-[#E5EAE8] bg-white px-2.5 py-1.5 text-[12px] font-medium text-[#17212B] hover:bg-[#F4F7F6] transition-colors whitespace-nowrap shrink-0"
          >
            <Plus className="h-3.5 w-3.5 text-[#087EAF]" />
            New Thread
          </button>

          {machines.length > 0 && (
            <select
              aria-label="Filter query to machine"
              value={selectedMachine}
              onChange={(e) => setSelectedMachine(e.target.value)}
              className="rounded-lg border border-[#E5EAE8] bg-[#F4F7F6] px-2.5 py-1.5 text-[12px] text-[#17212B] focus:bg-white focus:border-[#087EAF] focus:outline-none max-w-[200px]"
            >
              <option value="">Auto / All Machines</option>
              {machines.map((m) => (
                <option key={m.id} value={m.id}>
                  {m.id} — {m.name}
                </option>
              ))}
            </select>
          )}

          {activeConversation && (
            <button
              onClick={() => onDeleteConversation(activeConversation.id)}
              title="Delete current conversation thread"
              aria-label="Delete current conversation thread"
              className="inline-flex items-center gap-1 rounded-lg border border-[#E5EAE8] bg-white px-2.5 py-1.5 text-[12px] font-medium text-[#64748B] hover:border-[#FECDD3] hover:bg-[#FFF1F2] hover:text-[#E11D48] transition-colors whitespace-nowrap shrink-0"
            >
              <Trash2 className="h-3.5 w-3.5" />
              Delete
            </button>
          )}
        </div>
      </div>

      {/* Sign-in Prompt when unauthenticated (POST /chat requires verified session) */}
      {!isAuthenticated && (
        <div className="border-b border-[#FDE68A] bg-[#FFFBEB] px-5 py-3 flex flex-wrap items-center justify-between gap-3 text-[12px] text-[#78350F] shrink-0">
          <div className="flex items-center gap-2">
            <AlertTriangle className="h-4 w-4 text-[#D97706] shrink-0" />
            <span>
              Guardian Chat requires a signed-in FactoryOps session so queries stay scoped to your
              authorized factory.
            </span>
          </div>
          <div className="flex items-center gap-2 shrink-0">
            <button
              type="button"
              onClick={() => onNavigate('approvals')}
              className="rounded-lg bg-[#087EAF] px-3 py-1.5 text-[11px] font-semibold text-white hover:bg-[#086B96] transition-colors whitespace-nowrap"
            >
              Manager Sign-In
            </button>
            <button
              type="button"
              onClick={() => onNavigate('technician')}
              className="rounded-lg border border-[#FDE68A] bg-white px-3 py-1.5 text-[11px] font-semibold text-[#B45309] hover:bg-[#FEF3C7] transition-colors whitespace-nowrap"
            >
              Technician Sign-In
            </button>
          </div>
        </div>
      )}

      {/* Retained Conversation Context Strip */}
      {activeConversation &&
        (activeConversation.activeMachine ||
          activeConversation.lastInvestigationId ||
          activeConversation.summary) && (
          <div className="border-b border-[#E5EAE8] bg-[#EAF5FA]/50 px-5 py-2 text-[11px] text-[#475569] flex flex-wrap items-center gap-x-3 gap-y-1 shrink-0">
            <span className="font-semibold text-[#087EAF]">Retained Context:</span>
            {activeConversation.activeMachine && (
              <span className="rounded bg-white border border-[#BAE6FD] px-1.5 py-0.5 font-mono font-semibold text-[#087EAF]">
                Machine {activeConversation.activeMachine}
              </span>
            )}
            {activeConversation.lastInvestigationId && (
              <span className="rounded bg-white border border-[#E5EAE8] px-1.5 py-0.5 font-mono text-[#17212B]">
                {activeConversation.lastInvestigationId}
              </span>
            )}
            {activeConversation.summary && (
              <span className="truncate max-w-2xl text-[#64748B]">
                {activeConversation.summary}
              </span>
            )}
          </div>
        )}

      {/* Messages area */}
      <div className="flex-1 overflow-y-auto bg-[#FAFCF9] px-5 sm:px-6 py-5 space-y-5">
        {messages.length === 0 ? (
          <div className="mx-auto max-w-3xl py-8 space-y-6">
            <div className="space-y-2 text-center sm:text-left">
              <p className="text-[12px] font-semibold uppercase tracking-wider text-[#087EAF]">
                Central Operations Intelligence
              </p>
              <h2 className="text-[20px] font-semibold text-[#17212B]">
                Ask FactoryOps Guardian about plant performance, equipment risk, or active incidents
              </h2>
              <p className="text-[13px] text-[#64748B] leading-relaxed">
                Guardian remembers active machine and investigation context across follow-up turns,
                separates confirmed database facts from hypotheses, asks clarifying questions when
                needed, and stages proposed actions for human approval.
              </p>
            </div>

            <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2">
              {suggestedPrompts.map((prompt) => (
                <button
                  key={prompt}
                  onClick={() => handleSubmit(prompt)}
                  disabled={sending}
                  className="text-left rounded-xl border border-[#E5EAE8] bg-white px-4 py-3 text-[13px] font-medium text-[#17212B] shadow-[0_1px_2px_rgba(23,33,43,0.03)] hover:border-[#087EAF] hover:bg-[#EAF5FA]/40 hover:text-[#087EAF] transition-colors"
                >
                  {prompt}
                </button>
              ))}
            </div>
          </div>
        ) : (
          messages.map((msg) => (
            <div
              key={msg.id}
              className={
                msg.role === 'user'
                  ? 'ml-auto max-w-2xl rounded-xl border border-[#E2E8F0] bg-[#F1F5F9] px-4 py-3'
                  : 'max-w-4xl space-y-4 rounded-xl border border-[#E5EAE8] bg-white p-5 shadow-[0_1px_2px_rgba(23,33,43,0.04)]'
              }
            >
              {/* Meta line */}
              <div className="flex flex-wrap items-center justify-between gap-2 text-[12px] text-[#64748B]">
                <div className="flex flex-wrap items-center gap-2">
                  <span
                    className={`font-semibold ${
                      msg.role === 'user' ? 'text-[#17212B]' : 'text-[#087EAF]'
                    }`}
                  >
                    {msg.role === 'user' ? 'Operations User' : 'FactoryOps Guardian'}
                  </span>
                  {msg.investigationId && (
                    <span className="rounded bg-[#EAF5FA] border border-[#BAE6FD] px-1.5 py-0.5 font-mono text-[11px] font-medium text-[#087EAF]">
                      {msg.investigationId}
                    </span>
                  )}
                  {msg.resolvedMachine && (
                    <span className="rounded bg-[#F4F7F6] border border-[#E5EAE8] px-1.5 py-0.5 font-mono text-[11px] text-[#17212B]">
                      {msg.resolvedMachine}
                    </span>
                  )}
                  {msg.reusedContextFromId && (
                    <span className="rounded bg-[#ECFDF5] border border-[#A7F3D0] px-1.5 py-0.5 text-[11px] font-medium text-[#059669]">
                      Reused {msg.reusedContextFromId}
                    </span>
                  )}
                  {msg.needsClarification && (
                    <span className="rounded bg-[#FFFBEB] border border-[#FDE68A] px-1.5 py-0.5 text-[11px] font-medium text-[#B45309]">
                      Clarification Requested
                    </span>
                  )}
                  {msg.agentsActivated && msg.agentsActivated.length > 0 && (
                    <span className="text-[11px] text-[#64748B]">
                      Agents:{' '}
                      <strong className="font-medium text-[#17212B]">
                        {msg.agentsActivated
                          .map((a) => a.charAt(0).toUpperCase() + a.slice(1))
                          .join(', ')}
                      </strong>
                    </span>
                  )}
                </div>
                <div className="flex items-center gap-2 shrink-0">
                  {msg.role === 'guardian' && voice.ttsSupported && (
                    <div className="inline-flex items-center gap-1">
                      {voice.speakingMessageId === msg.id ? (
                        <>
                          <button
                            type="button"
                            onClick={() => (voice.isPaused ? voice.resumeSpeaking() : voice.pauseSpeaking())}
                            aria-label={voice.isPaused ? 'Resume reading response' : 'Pause reading response'}
                            className="inline-flex items-center gap-1 rounded border border-[#BAE6FD] bg-[#EAF5FA] px-2 py-0.5 text-[11px] font-medium text-[#087EAF] hover:bg-[#d8eef7] transition-colors whitespace-nowrap"
                          >
                            {voice.isPaused ? <Play className="h-3 w-3" /> : <Pause className="h-3 w-3" />}
                            {voice.isPaused ? 'Resume' : 'Pause'}
                          </button>
                          <button
                            type="button"
                            onClick={() => voice.stopSpeaking()}
                            aria-label="Stop reading response"
                            className="inline-flex items-center gap-1 rounded border border-[#E5EAE8] bg-white px-2 py-0.5 text-[11px] font-medium text-[#64748B] hover:bg-[#F4F7F6] hover:text-[#17212B] transition-colors whitespace-nowrap"
                          >
                            <Square className="h-2.5 w-2.5" />
                            Stop
                          </button>
                        </>
                      ) : (
                        <button
                          type="button"
                          onClick={() => voice.speakText(msg.id, msg.content)}
                          aria-label="Read Guardian response aloud"
                          className="inline-flex items-center gap-1 rounded border border-[#E5EAE8] bg-white px-2 py-0.5 text-[11px] font-medium text-[#64748B] hover:border-[#BAE6FD] hover:bg-[#EAF5FA] hover:text-[#087EAF] transition-colors whitespace-nowrap"
                        >
                          <Volume2 className="h-3 w-3" />
                          Listen
                        </button>
                      )}
                    </div>
                  )}
                  <span className="font-mono tabular-nums text-[11px] text-[#94A3B8]">
                    {new Date(msg.timestamp).toLocaleTimeString([], {
                      hour: '2-digit',
                      minute: '2-digit',
                      second: '2-digit',
                    })}
                  </span>
                </div>
              </div>

              {/* Primary Narrative */}
              <div className="text-[13.5px] leading-relaxed text-[#17212B] whitespace-pre-wrap">
                {msg.content}
              </div>

              {/* Contradictions & Missing Data */}
              {((msg.contradictions && msg.contradictions.length > 0) ||
                (msg.missingData && msg.missingData.length > 0)) && (
                <div className="grid grid-cols-1 gap-3 border-t border-[#E5EAE8] pt-3 md:grid-cols-2 text-[12px]">
                  {msg.contradictions && msg.contradictions.length > 0 && (
                    <div className="rounded-lg border border-[#FDE68A] bg-[#FFFBEB]/60 p-3">
                      <p className="font-semibold text-[#B45309]">Identified Contradictions</p>
                      <ul className="mt-1 space-y-1 text-[#78350F]">
                        {msg.contradictions.map((c, idx) => (
                          <li key={idx}>• {c}</li>
                        ))}
                      </ul>
                    </div>
                  )}
                  {msg.missingData && msg.missingData.length > 0 && (
                    <div className="rounded-lg border border-[#E5EAE8] bg-[#F8FAFC] p-3">
                      <p className="font-semibold text-[#475569]">Missing / Unavailable Data</p>
                      <ul className="mt-1 space-y-1 text-[#64748B]">
                        {msg.missingData.map((m, idx) => (
                          <li key={idx}>• {m}</li>
                        ))}
                      </ul>
                    </div>
                  )}
                </div>
              )}

              {/* Data Limitations Notice */}
              {msg.dataLimitations && msg.dataLimitations.length > 0 && (
                <div className="rounded-lg border border-[#FDE68A] bg-[#FFFBEB]/50 px-3.5 py-2.5">
                  <div className="flex items-center gap-1.5 text-[12px] font-semibold text-[#B45309]">
                    <AlertTriangle className="h-3.5 w-3.5 shrink-0 text-[#F59E0B]" />
                    Integration & Data Availability Notes
                  </div>
                  <ul className="mt-1 space-y-1 text-[12px] text-[#78350F]">
                    {msg.dataLimitations.map((lim, idx) => (
                      <li key={idx}>• {lim}</li>
                    ))}
                  </ul>
                </div>
              )}

              {/* Structured Epistemic Evidence Cards */}
              {msg.role === 'guardian' &&
                ((msg.confirmedFacts && msg.confirmedFacts.length > 0) ||
                  (msg.modelPredictions && msg.modelPredictions.length > 0) ||
                  (msg.aiHypotheses && msg.aiHypotheses.length > 0)) && (
                  <div className="grid grid-cols-1 gap-3 border-t border-[#E5EAE8] pt-4 md:grid-cols-3">
                    <div className="rounded-lg border border-[#A7F3D0] bg-[#ECFDF5]/40 p-3">
                      <p className="text-[12px] font-semibold text-[#059669]">
                        Confirmed DB Facts ({msg.confirmedFacts?.length ?? 0})
                      </p>
                      {msg.confirmedFacts && msg.confirmedFacts.length > 0 ? (
                        <ul className="mt-2 space-y-1.5 text-[12px] text-[#17212B]">
                          {msg.confirmedFacts.map((ev) => (
                            <li key={ev.id} className="leading-relaxed">
                              <span className="font-medium text-[#059669]">{ev.source}: </span>
                              {ev.summary}
                            </li>
                          ))}
                        </ul>
                      ) : (
                        <p className="mt-2 text-[12px] text-[#64748B]">
                          No confirmed database rows retrieved.
                        </p>
                      )}
                    </div>

                    <div className="rounded-lg border border-[#BAE6FD] bg-[#EAF5FA]/40 p-3">
                      <p className="text-[12px] font-semibold text-[#087EAF]">
                        Model Predictions ({msg.modelPredictions?.length ?? 0})
                      </p>
                      {msg.modelPredictions && msg.modelPredictions.length > 0 ? (
                        <ul className="mt-2 space-y-1.5 text-[12px] text-[#17212B]">
                          {msg.modelPredictions.map((ev) => (
                            <li key={ev.id} className="leading-relaxed">
                              <span className="font-medium text-[#087EAF]">{ev.source}: </span>
                              {ev.summary}
                            </li>
                          ))}
                        </ul>
                      ) : (
                        <p className="mt-2 text-[12px] text-[#64748B]">
                          {mlConfigured
                            ? 'No ML model predictions returned for this query.'
                            : 'No ML model predictions returned (ML API not configured).'}
                        </p>
                      )}
                    </div>

                    <div className="rounded-lg border border-[#FDE68A] bg-[#FFFBEB]/40 p-3">
                      <p className="text-[12px] font-semibold text-[#B45309]">
                        AI Hypotheses ({msg.aiHypotheses?.length ?? 0})
                      </p>
                      {msg.aiHypotheses && msg.aiHypotheses.length > 0 ? (
                        <ul className="mt-2 space-y-1.5 text-[12px] text-[#17212B]">
                          {msg.aiHypotheses.map((ev) => (
                            <li key={ev.id} className="leading-relaxed">
                              {ev.summary}
                            </li>
                          ))}
                        </ul>
                      ) : (
                        <p className="mt-2 text-[12px] text-[#64748B]">None generated.</p>
                      )}
                    </div>
                  </div>
                )}

              {/* SOP & Documentation References */}
              {msg.sopReferences && msg.sopReferences.length > 0 && (
                <div className="rounded-lg border border-[#BAE6FD] bg-[#F0F9FF]/60 p-3.5">
                  <div className="flex items-center gap-1.5 text-[12px] font-semibold text-[#087EAF]">
                    <BookOpen className="h-3.5 w-3.5" />
                    Retrieved SOP & Manual References ({msg.sopReferences.length})
                  </div>
                  <div className="mt-2 space-y-2 divide-y divide-[#BAE6FD]/60">
                    {msg.sopReferences.map((sop) => (
                      <div key={sop.id} className="pt-2 first:pt-0 text-[12px] text-[#17212B]">
                        <span className="font-semibold">{sop.title}</span>
                        {sop.section && <span className="text-[#64748B]"> · {sop.section}</span>}
                        {sop.source && (
                          <span className="ml-1.5 rounded bg-white px-1.5 py-0.5 text-[10px] font-medium text-[#087EAF] border border-[#BAE6FD]">
                            {sop.source}
                          </span>
                        )}
                        <p className="mt-0.5 text-[#475569] leading-relaxed">{sop.excerpt}</p>
                      </div>
                    ))}
                  </div>
                </div>
              )}

              {/* Recommendations staged for Human Approval */}
              {msg.recommendations && msg.recommendations.length > 0 && (
                <div className="border-t border-[#E5EAE8] pt-3 space-y-2">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <p className="text-[12px] font-semibold text-[#17212B]">
                      Prioritized Recommendations Staged for Approval ({msg.recommendations.length})
                    </p>
                    {isNavTabAllowed(
                      'approvals',
                      authStatus?.authenticated ? authStatus.ragRole : null,
                      authStatus?.authenticated ? authStatus.role : null
                    ) && (
                      <button
                        onClick={() => onNavigate('approvals')}
                        className="inline-flex items-center gap-1 text-[12px] font-semibold text-[#087EAF] hover:text-[#086B96]"
                      >
                        Review in Approval Center
                        <ArrowRight className="h-3.5 w-3.5" />
                      </button>
                    )}
                  </div>
                  <div className="space-y-2">
                    {msg.recommendations.map((rec) => (
                      <div
                        key={rec.id}
                        className="rounded-lg border border-[#E5EAE8] bg-[#FAFCF9] px-3.5 py-2.5 text-[12px]"
                      >
                        <div className="flex flex-wrap items-center gap-2">
                          <span className="rounded bg-[#EAF5FA] px-1.5 py-0.5 font-mono font-semibold text-[#087EAF]">
                            {rec.priority}
                          </span>
                          <span className="font-semibold text-[#17212B]">{rec.title}</span>
                          <span className="rounded bg-[#FFFBEB] border border-[#FDE68A] px-1.5 py-0.5 text-[11px] font-medium text-[#B45309]">
                            Risk: {rec.riskLevel.toUpperCase()}
                          </span>
                          <span className="text-[#64748B]">· Awaiting Manager Approval</span>
                        </div>
                        <p className="mt-1 text-[#475569]">{rec.reason}</p>
                      </div>
                    ))}
                  </div>
                </div>
              )}

              {/* Clickable Follow-Up Suggestions */}
              {msg.role === 'guardian' &&
                msg.followUpSuggestions &&
                msg.followUpSuggestions.length > 0 && (
                  <div className="border-t border-[#E5EAE8] pt-3 space-y-2">
                    <p className="text-[11px] font-semibold uppercase tracking-wider text-[#64748B]">
                      Suggested Follow-Up Questions
                    </p>
                    <div className="flex flex-wrap gap-2">
                      {msg.followUpSuggestions.map((prompt) => (
                        <button
                          key={prompt}
                          disabled={sending}
                          onClick={() => handleSubmit(prompt)}
                          className="rounded-lg border border-[#E5EAE8] bg-white px-3 py-1.5 text-left text-[12px] font-medium text-[#17212B] hover:border-[#087EAF] hover:bg-[#EAF5FA] hover:text-[#087EAF] disabled:opacity-50 transition-colors"
                        >
                          {prompt}
                        </button>
                      ))}
                    </div>
                  </div>
                )}

              {/* LangGraph Execution Trace Toggle */}
              {msg.executionTrace && msg.executionTrace.length > 0 && (
                <div className="border-t border-[#E5EAE8] pt-3">
                  <button
                    onClick={() => toggleTrace(msg.id)}
                    className="inline-flex items-center gap-1.5 text-[12px] font-medium text-[#64748B] hover:text-[#087EAF] transition-colors"
                  >
                    <Cpu className="h-3.5 w-3.5 text-[#087EAF]" />
                    LangGraph Execution Trace ({msg.executionTrace.length} nodes)
                    {expandedTraceIds[msg.id] ? (
                      <ChevronUp className="h-3.5 w-3.5" />
                    ) : (
                      <ChevronDown className="h-3.5 w-3.5" />
                    )}
                  </button>
                  {expandedTraceIds[msg.id] && (
                    <div className="mt-2.5 overflow-x-auto rounded-lg border border-[#E5EAE8]">
                      <table className="w-full text-left text-[12px]">
                        <thead className="border-b border-[#E5EAE8] bg-[#F8FAFC] text-[11px] uppercase tracking-wider text-[#64748B]">
                          <tr>
                            <th className="px-3 py-2 font-semibold">Graph Node</th>
                            <th className="px-3 py-2 font-semibold">Status</th>
                            <th className="px-3 py-2 font-semibold text-right">Records</th>
                            <th className="px-3 py-2 font-semibold text-right">Time</th>
                            <th className="px-3 py-2 font-semibold">Detail</th>
                          </tr>
                        </thead>
                        <tbody className="divide-y divide-[#E5EAE8] bg-white">
                          {msg.executionTrace.map((step, idx) => (
                            <tr key={`${step.node}-${idx}`}>
                              <td className="px-3 py-2 font-mono font-medium text-[#17212B]">
                                {step.node}
                              </td>
                              <td
                                className={`px-3 py-2 font-semibold capitalize ${
                                  step.status === 'executed'
                                    ? 'text-[#059669]'
                                    : step.status === 'skipped'
                                      ? 'text-[#94A3B8]'
                                      : step.status === 'degraded'
                                        ? 'text-[#D97706]'
                                        : 'text-[#E11D48]'
                                }`}
                              >
                                {step.status}
                              </td>
                              <td className="px-3 py-2 font-mono tabular-nums text-right text-[#17212B]">
                                {step.recordsRetrieved}
                              </td>
                              <td className="px-3 py-2 font-mono tabular-nums text-right text-[#64748B]">
                                {step.durationMs}ms
                              </td>
                              <td className="px-3 py-2 text-[#64748B]">{step.summary}</td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  )}
                </div>
              )}
            </div>
          ))
        )}

        {sending && (
          <div className="max-w-3xl rounded-xl border border-[#BAE6FD] bg-white p-5 space-y-2 shadow-[0_1px_2px_rgba(23,33,43,0.04)]">
            <div className="flex items-center gap-2 text-[12px] font-semibold text-[#087EAF]">
              <span className="inline-block h-2 w-2 rounded-full bg-[#087EAF] animate-pulse" />
              FactoryOps Guardian · Orchestrating LangGraph Workflow
            </div>
            <p className="text-[13px] text-[#64748B]">
              Resolving conversation context, routing to required specialized agents, querying
              discovered FactoryOps tables, and synthesizing structured recommendations...
            </p>
          </div>
        )}

        {error && (
          <div className="max-w-3xl flex flex-wrap items-center justify-between gap-3 rounded-xl border border-[#FECDD3] bg-[#FFF1F2] px-4 py-3 text-[13px] text-[#BE123C]">
            <span>{error}</span>
            {lastFailedQuery && (
              <button
                onClick={() => handleSubmit(lastFailedQuery)}
                disabled={sending}
                className="rounded-lg border border-[#FECDD3] bg-white px-3 py-1 text-[12px] font-semibold text-[#BE123C] hover:bg-[#FFE4E6] transition-colors whitespace-nowrap"
              >
                Retry Query
              </button>
            )}
          </div>
        )}

        <div ref={bottomRef} />
      </div>

      {/* Input composer with Voice STT controls */}
      <form
        onSubmit={(e) => {
          e.preventDefault();
          handleSubmit();
        }}
        className="border-t border-[#E5EAE8] bg-white p-3.5 sm:p-4 space-y-2 shrink-0"
      >
        {voice.isListening && (
          <div className="flex items-center justify-between gap-3 rounded-lg border border-[#BAE6FD] bg-[#EAF5FA] px-3 py-2 text-[12px] text-[#087EAF]">
            <div className="flex items-center gap-2 min-w-0">
              <span className="inline-flex h-2.5 w-2.5 rounded-full bg-[#E11D48] animate-pulse motion-reduce:animate-none shrink-0" />
              <span className="font-medium shrink-0">Listening...</span>
              {voice.interimText && (
                <span className="truncate text-[#17212B] italic">“{voice.interimText}”</span>
              )}
            </div>
            <button
              type="button"
              onClick={voice.stopListening}
              className="rounded border border-[#BAE6FD] bg-white px-2.5 py-1 text-[11px] font-semibold text-[#087EAF] hover:bg-[#f0f9ff] whitespace-nowrap shrink-0"
            >
              Stop Mic
            </button>
          </div>
        )}

        {voice.voiceError && (
          <div className="flex items-center justify-between gap-3 rounded-lg border border-[#FECDD3] bg-[#FFF1F2] px-3 py-2 text-[12px] text-[#BE123C]">
            <span>{voice.voiceError}</span>
            <button
              type="button"
              onClick={voice.clearVoiceError}
              className="text-[11px] font-semibold underline shrink-0"
            >
              Dismiss
            </button>
          </div>
        )}

        <div className="flex items-center gap-2.5">
          <button
            type="button"
            disabled={sending || !voice.sttSupported}
            onClick={() => (voice.isListening ? voice.stopListening() : voice.startListening())}
            title={
              !voice.sttSupported
                ? 'Voice input is not supported in this browser'
                : voice.isListening
                  ? 'Stop listening'
                  : 'Speak your question'
            }
            aria-label={voice.isListening ? 'Stop voice input' : 'Start voice input'}
            className={`inline-flex h-[42px] w-[42px] items-center justify-center rounded-lg border transition-colors shrink-0 disabled:opacity-40 disabled:cursor-not-allowed ${
              voice.isListening
                ? 'border-[#FECDD3] bg-[#FFF1F2] text-[#E11D48] hover:bg-[#FFE4E6]'
                : 'border-[#E5EAE8] bg-[#F4F7F6] text-[#475569] hover:border-[#087EAF] hover:bg-[#EAF5FA] hover:text-[#087EAF]'
            }`}
          >
            {voice.isListening ? <MicOff className="h-4 w-4" /> : <Mic className="h-4 w-4" />}
          </button>
          <input
            type="text"
            value={input}
            onChange={(e) => setInput(e.target.value)}
            placeholder={
              voice.isListening
                ? 'Speak clearly — transcript will appear here...'
                : effectiveMachine
                  ? `Ask a follow-up about ${effectiveMachine} or request a work-order draft...`
                  : 'Ask Guardian about machine health, production drops, critical incidents, or pending maintenance...'
            }
            disabled={sending}
            className="flex-1 rounded-lg border border-[#E5EAE8] bg-[#F4F7F6] px-4 py-2.5 text-[13px] text-[#17212B] placeholder:text-[#94A3B8] focus:bg-white focus:border-[#087EAF] focus:outline-none focus:ring-2 focus:ring-[#087EAF]/15"
          />
          <button
            type="submit"
            disabled={sending || !input.trim()}
            className="inline-flex items-center gap-2 rounded-lg bg-[#087EAF] px-4 py-2.5 text-[13px] font-medium text-white shadow-xs hover:bg-[#086B96] disabled:opacity-50 disabled:cursor-not-allowed transition-colors whitespace-nowrap shrink-0"
          >
            <Send className="h-4 w-4" />
            {sending ? 'Investigating...' : 'Run Guardian'}
          </button>
        </div>
      </form>
    </div>
  );
}
