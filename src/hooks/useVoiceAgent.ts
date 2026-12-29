import { useCallback, useEffect, useRef, useState } from 'react';

interface SpeechRecognitionAlternativeLike {
  transcript: string;
}

interface SpeechRecognitionResultLike {
  isFinal: boolean;
  0: SpeechRecognitionAlternativeLike;
}

interface SpeechRecognitionEventLike {
  resultIndex: number;
  results: ArrayLike<SpeechRecognitionResultLike>;
}

interface SpeechRecognitionErrorEventLike {
  error: string;
}

interface SpeechRecognitionLike {
  continuous: boolean;
  interimResults: boolean;
  lang: string;
  onstart: (() => void) | null;
  onend: (() => void) | null;
  onerror: ((event: SpeechRecognitionErrorEventLike) => void) | null;
  onresult: ((event: SpeechRecognitionEventLike) => void) | null;
  start: () => void;
  stop: () => void;
  abort: () => void;
}

type SpeechRecognitionConstructor = new () => SpeechRecognitionLike;

function getSpeechRecognitionCtor(): SpeechRecognitionConstructor | null {
  if (typeof window === 'undefined') return null;
  const w = window as unknown as {
    SpeechRecognition?: SpeechRecognitionConstructor;
    webkitSpeechRecognition?: SpeechRecognitionConstructor;
  };
  return w.SpeechRecognition ?? w.webkitSpeechRecognition ?? null;
}

function stripMarkdownForSpeech(raw: string): string {
  return raw
    .replace(/```[\s\S]*?```/g, ' ')
    .replace(/`([^`]+)`/g, '$1')
    .replace(/\*\*([^*]+)\*\*/g, '$1')
    .replace(/\*([^*]+)\*/g, '$1')
    .replace(/^#+\s*/gm, '')
    .replace(/\[([^\]]+)\]\([^)]+\)/g, '$1')
    .replace(/[•|]/g, ', ')
    .replace(/\s+/g, ' ')
    .trim();
}

export interface UseVoiceAgentOptions {
  onFinalTranscript?: (text: string) => void;
  onInterimTranscript?: (text: string) => void;
}

export function useVoiceAgent(options: UseVoiceAgentOptions = {}) {
  const { onFinalTranscript, onInterimTranscript } = options;
  const onFinalRef = useRef(onFinalTranscript);
  const onInterimRef = useRef(onInterimTranscript);
  onFinalRef.current = onFinalTranscript;
  onInterimRef.current = onInterimTranscript;

  const recognitionRef = useRef<SpeechRecognitionLike | null>(null);
  const utteranceRef = useRef<SpeechSynthesisUtterance | null>(null);

  const [sttSupported] = useState(() => Boolean(getSpeechRecognitionCtor()));
  const [ttsSupported] = useState(
    () => typeof window !== 'undefined' && 'speechSynthesis' in window && 'SpeechSynthesisUtterance' in window
  );

  const [isListening, setIsListening] = useState(false);
  const [interimText, setInterimText] = useState('');
  const [voiceError, setVoiceError] = useState<string | null>(null);

  const [autoSpeak, setAutoSpeakState] = useState<boolean>(() => {
    try {
      return typeof window !== 'undefined' && window.localStorage.getItem('guardian.autoSpeak') === 'true';
    } catch {
      return false;
    }
  });
  const setAutoSpeak = useCallback((value: boolean) => {
    setAutoSpeakState(value);
    try {
      window.localStorage.setItem('guardian.autoSpeak', value ? 'true' : 'false');
    } catch {
      // ignore storage quota or privacy-mode errors
    }
  }, []);
  const [speakingMessageId, setSpeakingMessageId] = useState<string | null>(null);
  const [isPaused, setIsPaused] = useState(false);

  const stopSpeaking = useCallback(() => {
    if (!ttsSupported) return;
    try {
      window.speechSynthesis.cancel();
    } catch {
      // ignore synthesis teardown errors
    }
    utteranceRef.current = null;
    setSpeakingMessageId(null);
    setIsPaused(false);
  }, [ttsSupported]);

  const stopListening = useCallback(() => {
    const rec = recognitionRef.current;
    if (rec) {
      try {
        rec.stop();
      } catch {
        // ignore if already stopped
      }
    }
    setIsListening(false);
    setInterimText('');
  }, []);

  const clearVoiceError = useCallback(() => setVoiceError(null), []);

  const startListening = useCallback(() => {
    const Ctor = getSpeechRecognitionCtor();
    if (!Ctor) {
      setVoiceError('Voice input is not supported in this browser. Try Chrome, Edge, or Safari.');
      return;
    }
    if (typeof window !== 'undefined' && !window.isSecureContext) {
      setVoiceError('Microphone input requires a secure HTTPS connection.');
      return;
    }

    // Stop any active speech output so the microphone does not capture Guardian playback
    stopSpeaking();
    setVoiceError(null);
    setInterimText('');

    if (recognitionRef.current) {
      try {
        recognitionRef.current.abort();
      } catch {
        // ignore
      }
    }

    const rec = new Ctor();
    rec.continuous = false;
    rec.interimResults = true;
    rec.lang = typeof navigator !== 'undefined' && navigator.language ? navigator.language : 'en-US';

    rec.onstart = () => {
      setIsListening(true);
      setVoiceError(null);
    };

    rec.onresult = (event) => {
      let interim = '';
      let finalChunk = '';
      for (let i = event.resultIndex; i < event.results.length; i += 1) {
        const res = event.results[i];
        const transcript = res?.[0]?.transcript ?? '';
        if (res.isFinal) {
          finalChunk += `${transcript} `;
        } else {
          interim += transcript;
        }
      }
      const cleanInterim = interim.trim();
      setInterimText(cleanInterim);
      if (cleanInterim) {
        onInterimRef.current?.(cleanInterim);
      }
      const cleanFinal = finalChunk.trim();
      if (cleanFinal) {
        onFinalRef.current?.(cleanFinal);
      }
    };

    rec.onerror = (event) => {
      const code = event?.error || 'unknown';
      if (code === 'not-allowed' || code === 'service-not-allowed') {
        setVoiceError(
          'Microphone access was denied. Allow microphone permission in your browser (and if embedded, open in a dedicated tab).'
        );
      } else if (code === 'no-speech') {
        setVoiceError('No speech detected. Tap the microphone and speak clearly.');
      } else if (code === 'audio-capture') {
        setVoiceError('No working microphone was detected on this device.');
      } else if (code === 'network') {
        setVoiceError('Speech recognition network error. Check your connection and retry.');
      } else if (code !== 'aborted') {
        setVoiceError(`Voice input error (${code}).`);
      }
      setIsListening(false);
      setInterimText('');
    };

    rec.onend = () => {
      setIsListening(false);
      setInterimText('');
    };

    recognitionRef.current = rec;
    try {
      rec.start();
    } catch {
      setIsListening(false);
      setVoiceError('Could not start microphone listening. Please try again.');
    }
  }, [stopSpeaking]);

  const speakText = useCallback(
    (messageId: string, rawText: string) => {
      if (!ttsSupported) {
        setVoiceError('Speech playback is not supported in this browser.');
        return;
      }
      const cleanText = stripMarkdownForSpeech(rawText);
      if (!cleanText) return;

      // Always cancel previous utterance to prevent overlapping speech
      try {
        window.speechSynthesis.cancel();
      } catch {
        // ignore
      }

      const utterance = new SpeechSynthesisUtterance(cleanText.slice(0, 4000));
      utterance.rate = 1.0;
      utterance.pitch = 1.0;
      utterance.onend = () => {
        setSpeakingMessageId(null);
        setIsPaused(false);
        utteranceRef.current = null;
      };
      utterance.onerror = () => {
        setSpeakingMessageId(null);
        setIsPaused(false);
        utteranceRef.current = null;
      };

      utteranceRef.current = utterance;
      setSpeakingMessageId(messageId);
      setIsPaused(false);

      try {
        window.speechSynthesis.speak(utterance);
      } catch {
        setSpeakingMessageId(null);
        setIsPaused(false);
        setVoiceError('Unable to play voice response in this browser.');
      }
    },
    [ttsSupported]
  );

  const pauseSpeaking = useCallback(() => {
    if (!ttsSupported || !speakingMessageId) return;
    try {
      window.speechSynthesis.pause();
      setIsPaused(true);
    } catch {
      // ignore
    }
  }, [ttsSupported, speakingMessageId]);

  const resumeSpeaking = useCallback(() => {
    if (!ttsSupported || !speakingMessageId) return;
    try {
      window.speechSynthesis.resume();
      setIsPaused(false);
    } catch {
      // ignore
    }
  }, [ttsSupported, speakingMessageId]);

  useEffect(() => {
    return () => {
      try {
        recognitionRef.current?.abort();
      } catch {
        // ignore
      }
      if (ttsSupported) {
        try {
          window.speechSynthesis.cancel();
        } catch {
          // ignore
        }
      }
    };
  }, [ttsSupported]);

  return {
    sttSupported,
    ttsSupported,
    isListening,
    interimText,
    voiceError,
    autoSpeak,
    speakingMessageId,
    isPaused,
    setAutoSpeak,
    clearVoiceError,
    startListening,
    stopListening,
    speakText,
    pauseSpeaking,
    resumeSpeaking,
    stopSpeaking,
  };
}
