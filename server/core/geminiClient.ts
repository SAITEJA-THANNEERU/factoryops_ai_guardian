import { GoogleGenAI, type GenerateContentParameters } from '@google/genai';
import { getEnvConfig } from './config.ts';

export const GUARDIAN_GEMINI_MODEL = 'gemini-4-hydrogen';
export const GUARDIAN_FALLBACK_MODEL = 'gemini-3.5-flash-lite';

let cachedClient: GoogleGenAI | null = null;
let cachedKey: string | null = null;

export function getGeminiClient(): GoogleGenAI | null {
  const { geminiApiKey } = getEnvConfig();
  if (!geminiApiKey) return null;
  if (!cachedClient || cachedKey !== geminiApiKey) {
    cachedClient = new GoogleGenAI({
      apiKey: geminiApiKey,
      httpOptions: {
        headers: {
          'User-Agent': 'aistudio-build',
        },
      },
    });
    cachedKey = geminiApiKey;
  }
  return cachedClient;
}

export function isGeminiConfigured(): boolean {
  return Boolean(getEnvConfig().geminiApiKey);
}

function withTimeout<T>(promise: Promise<T>, ms: number, label: string): Promise<T> {
  return new Promise<T>((resolve, reject) => {
    const timer = setTimeout(() => {
      reject(new Error(`TIMEOUT: ${label} exceeded ${ms}ms`));
    }, ms);
    promise.then(
      (value) => {
        clearTimeout(timer);
        resolve(value);
      },
      (err) => {
        clearTimeout(timer);
        reject(err);
      }
    );
  });
}

/**
 * Calls Gemini with bounded latency and automatic failover from primary
 * gemini-4-hydrogen to live gemini-3.5-flash-lite during transient 503/high-demand spikes.
 * Never masks missing keys or total API failure with fake/hardcoded outputs.
 */
export async function generateGuardianContent(
  params: Omit<GenerateContentParameters, 'model'> & { model?: string }
): Promise<string> {
  const client = getGeminiClient();
  if (!client) {
    throw new Error(
      'GEMINI_API_KEY is not configured on the server. Set GEMINI_API_KEY in Settings > Secrets.'
    );
  }

  const primaryModel = params.model ?? GUARDIAN_GEMINI_MODEL;
  const candidateModels =
    primaryModel === GUARDIAN_FALLBACK_MODEL
      ? [primaryModel, primaryModel]
      : [primaryModel, GUARDIAN_FALLBACK_MODEL, GUARDIAN_FALLBACK_MODEL];

  let lastError: unknown = null;

  for (let i = 0; i < candidateModels.length; i++) {
    const modelName = candidateModels[i];
    const isRetryOnSameModel = i > 0 && candidateModels[i] === candidateModels[i - 1];
    if (isRetryOnSameModel) {
      await new Promise((resolve) => setTimeout(resolve, 2500));
    }
    const timeoutMs = i === 0 ? 12_000 : 25_000;

    try {
      const response = await withTimeout(
        client.models.generateContent({
          ...params,
          model: modelName,
        }),
        timeoutMs,
        modelName
      );
      return (response.text ?? '').trim();
    } catch (err: unknown) {
      lastError = err;
      const message = err instanceof Error ? err.message : String(err);
      const isTransient =
        message.includes('503') ||
        message.includes('500') ||
        message.includes('429') ||
        message.includes('RESOURCE_EXHAUSTED') ||
        message.includes('UNAVAILABLE') ||
        message.includes('DEADLINE_EXCEEDED') ||
        message.includes('TIMEOUT');

      if (!isTransient || i === candidateModels.length - 1) {
        break;
      }
    }
  }

  const errMsg = lastError instanceof Error ? lastError.message : 'Gemini request failed';
  if (errMsg.includes('429') || errMsg.includes('RESOURCE_EXHAUSTED')) {
    throw new Error(
      'Gemini API rate/quota limit temporarily reached. Please wait a few seconds and retry.'
    );
  }
  if (errMsg.includes('503') || errMsg.includes('UNAVAILABLE')) {
    throw new Error(
      'AI reasoning model is temporarily experiencing high demand (503). Please wait a moment and retry.'
    );
  }
  if (errMsg.includes('TIMEOUT') || errMsg.includes('DEADLINE_EXCEEDED')) {
    throw new Error(
      'AI reasoning request timed out while waiting for the model. Please retry.'
    );
  }
  throw new Error(`Gemini API error: ${errMsg}`);
}
