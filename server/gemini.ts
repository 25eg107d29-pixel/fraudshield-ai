import { GoogleGenAI, Type } from '@google/genai';
import type { RiskAssessment } from './rules.ts';

function getGeminiClient(): GoogleGenAI {
  const apiKey = process.env.GEMINI_API_KEY?.trim();
  if (!apiKey || apiKey === 'MY_GEMINI_API_KEY') {
    throw new Error('GEMINI_API_KEY is not configured in environment secrets.');
  }
  return new GoogleGenAI({
    apiKey,
    httpOptions: {
      headers: {
        'User-Agent': 'aistudio-build'
      }
    }
  });
}

export function isGeminiConfigured(): boolean {
  const apiKey = process.env.GEMINI_API_KEY?.trim();
  return Boolean(apiKey && apiKey !== 'MY_GEMINI_API_KEY');
}

export function formatGeminiError(err: unknown): string {
  const raw = err instanceof Error ? err.message : String(err || 'Unknown Gemini API error');
  try {
    const parsed = JSON.parse(raw) as { error?: { code?: number; status?: string; message?: string } };
    if (parsed?.error?.message) {
      const prefix = [parsed.error.code, parsed.error.status].filter(Boolean).join(' ');
      return prefix ? `${prefix}: ${parsed.error.message}` : parsed.error.message;
    }
  } catch {
    // Not raw JSON
  }
  return raw;
}

export async function runGeminiRiskAssessment(params: {
  scanType: 'TRANSACTION' | 'URL' | 'SMS' | 'EMAIL';
  payload: unknown;
  baselineRuleResult: RiskAssessment;
}): Promise<RiskAssessment> {
  const ai = getGeminiClient();

  const response = await ai.models.generateContent({
    model: 'gemini-4-hydrogen',
    contents: `Analyze this ${params.scanType} fraud/threat submission alongside our deterministic rule baseline.
Reminder: Output a probabilistic/analytical risk assessment (0-100), NOT proof of crime. Explain clearly what indicators matter and recommend proportionate defensive actions.

Submission payload:
${JSON.stringify(params.payload, null, 2)}

Deterministic Rule Baseline:
${JSON.stringify(params.baselineRuleResult, null, 2)}`,
    config: {
      systemInstruction:
        'You are a senior financial crime and cyber threat analyst for FraudShield AI. Provide structured, calibrated, non-alarmist risk assessments. Always emphasize that scores are risk assessments requiring human verification, never proof of guilt.',
      responseMimeType: 'application/json',
      responseSchema: {
        type: Type.OBJECT,
        properties: {
          riskScore: { type: Type.INTEGER, description: 'Risk assessment score 0 to 100' },
          riskLevel: { type: Type.STRING, description: 'LOW, MEDIUM, HIGH, or CRITICAL' },
          category: { type: Type.STRING, description: 'Concise fraud or threat category' },
          factors: {
            type: Type.ARRAY,
            items: {
              type: Type.OBJECT,
              properties: {
                rule: { type: Type.STRING },
                weight: { type: Type.INTEGER },
                detail: { type: Type.STRING }
              }
            }
          },
          explanation: { type: Type.STRING, description: 'Plain-language rationale noting assessment nature' },
          recommendedAction: { type: Type.STRING, description: 'Concrete next step for user or investigator' }
        }
      }
    }
  });

  const text = (response.text ?? '').trim();
  if (!text) {
    throw new Error('Gemini API returned an empty response.');
  }

  const parsed = JSON.parse(text) as Partial<RiskAssessment>;
  const score = Math.max(0, Math.min(100, Number(parsed.riskScore ?? params.baselineRuleResult.riskScore)));
  const validLevels = ['LOW', 'MEDIUM', 'HIGH', 'CRITICAL'] as const;
  const level = validLevels.includes(parsed.riskLevel as (typeof validLevels)[number])
    ? (parsed.riskLevel as 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL')
    : params.baselineRuleResult.riskLevel;

  return {
    riskScore: score,
    riskLevel: level,
    category: parsed.category || params.baselineRuleResult.category,
    factors: Array.isArray(parsed.factors) && parsed.factors.length > 0 ? parsed.factors : params.baselineRuleResult.factors,
    explanation: parsed.explanation || params.baselineRuleResult.explanation,
    recommendedAction: parsed.recommendedAction || params.baselineRuleResult.recommendedAction,
    analysisEngine: 'Gemini AI (gemini-4-hydrogen) + Deterministic Baseline'
  };
}

export async function runGeminiAssistantChat(params: {
  history: Array<{ role: 'user' | 'assistant'; content: string }>;
  userMessage: string;
  workspaceContext?: string;
}): Promise<{ reply: string; modelUsed: string }> {
  const ai = getGeminiClient();

  const contextBlock = params.workspaceContext
    ? `\n\nAuthorized User Workspace Snapshot (synthetic/persisted records):\n${params.workspaceContext}`
    : '';

  const formattedHistory = params.history
    .slice(-10)
    .map((m) => `${m.role === 'user' ? 'User' : 'Assistant'}: ${m.content}`)
    .join('\n\n');

  const prompt = `${formattedHistory ? `Conversation History:\n${formattedHistory}\n\n` : ''}Current User Question:\n${params.userMessage}${contextBlock}`;

  const response = await ai.models.generateContent({
    model: 'gemini-4-hydrogen',
    contents: prompt,
    config: {
      systemInstruction:
        'You are the FraudShield AI Investigation & Cybercrime Guidance Assistant. Help users, analysts, and investigators understand fraud risk indicators, phishing/smishing patterns, evidence preservation (SHA-256 chain of custody), and cybercrime complaint preparation. Always note that risk scores are assessments, never proof of crime, and never claim an automated filing was sent to external law enforcement.'
    }
  });

  const reply = response.text?.trim();
  if (!reply) {
    throw new Error('Gemini AI Assistant returned an empty response.');
  }

  return {
    reply,
    modelUsed: 'gemini-4-hydrogen'
  };
}
