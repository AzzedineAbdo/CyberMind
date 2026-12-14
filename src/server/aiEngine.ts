import { GoogleGenAI, Type, ThinkingLevel } from '@google/genai';

function getAiClient(): GoogleGenAI {
  const apiKey = process.env.GEMINI_API_KEY;
  if (!apiKey) {
    throw new Error('GEMINI_API_KEY is not configured in environment secrets.');
  }
  return new GoogleGenAI({
    apiKey,
    httpOptions: {
      headers: {
        'User-Agent': 'aistudio-build',
      },
    },
  });
}

export interface StructuredVulnerabilityAiAnalysis {
  plainLanguageExplanation: string;
  technicalExplanation: string;
  cvssRationale: string;
  cweReference: string;
  owaspCategory: string;
  exploitabilityAssessment: string;
  businessImpact: string;
  falsePositiveLikelihood: 'Low' | 'Medium' | 'High';
  falsePositiveReasoning: string;
  priorityScore: number;
  remediationSteps: string[];
  secureCodeExample: string;
  verifiedVsAssumptions: string;
}

export type AiLanguage = 'en' | 'ar';

function languageInstruction(language?: AiLanguage): string {
  return language === 'ar'
    ? 'Respond in clear, professional Arabic for all explanations, summaries, rationales, and recommendations, while keeping technical identifiers (CVE, CWE, CVSS, HTTP header names, domain names, and code snippets) accurate in English.'
    : 'Respond in clear, professional English.';
}

export class AiUpstreamError extends Error {
  statusCode: number;
  constructor(message: string, statusCode = 503) {
    super(message);
    this.name = 'AiUpstreamError';
    this.statusCode = statusCode;
  }
}

function parseAiErrorInfo(err: unknown): { code: number; message: string; transient: boolean } {
  const raw = err instanceof Error ? err.message : String(err);
  let code = (err as { status?: number; code?: number })?.status ?? (err as { code?: number })?.code ?? 0;
  let msg = raw;

  try {
    const parsed = JSON.parse(raw) as { error?: { code?: number; message?: string; status?: string } };
    if (parsed?.error) {
      code = parsed.error.code ?? code;
      msg = parsed.error.message ?? raw;
    }
  } catch {
    // raw message is not JSON
  }

  const lower = `${raw} ${msg}`.toLowerCase();
  const transient =
    code === 503 ||
    code === 500 ||
    code === 502 ||
    code === 504 ||
    lower.includes('unavailable') ||
    lower.includes('high demand') ||
    lower.includes('overloaded') ||
    lower.includes('econnreset') ||
    lower.includes('etimedout');

  return { code, message: msg, transient };
}

async function callGeminiWithRetry(
  ai: GoogleGenAI,
  request: Parameters<GoogleGenAI['models']['generateContent']>[0],
) {
  const modelsToTry: Array<{ model: string; keepThinking: boolean }> = [
    { model: request.model, keepThinking: true },
    { model: request.model, keepThinking: true },
    { model: 'gemini-3.5-flash-lite', keepThinking: false },
  ];

  let lastErr: unknown;
  for (let attempt = 0; attempt < modelsToTry.length; attempt += 1) {
    const candidate = modelsToTry[attempt];
    try {
      const nextConfig = { ...(request.config ?? {}) };
      if (!candidate.keepThinking && 'thinkingConfig' in nextConfig) {
        delete (nextConfig as { thinkingConfig?: unknown }).thinkingConfig;
      }
      return await ai.models.generateContent({
        ...request,
        model: candidate.model,
        config: nextConfig,
      });
    } catch (err) {
      lastErr = err;
      const info = parseAiErrorInfo(err);
      if (!info.transient || attempt === modelsToTry.length - 1) {
        if (info.code === 429) {
          throw new AiUpstreamError(
            'AI rate or quota limit reached. Wait briefly and retry, or check Settings > Secrets.',
            429,
          );
        }
        if (info.code === 403 || info.code === 400) {
          throw new AiUpstreamError(
            `AI request rejected (${info.code}): ${info.message}`,
            info.code,
          );
        }
        if (info.transient) {
          throw new AiUpstreamError(
            'The AI service is temporarily experiencing high demand (503). Please retry in a few seconds.',
            503,
          );
        }
        throw err;
      }
      const backoffMs = 600 * (attempt + 1) + Math.floor(Math.random() * 350);
      await new Promise((r) => setTimeout(r, backoffMs));
    }
  }
  throw lastErr;
}

export async function analyzeVulnerabilityWithAi(
  vuln: {
    id: number;
    title: string;
    severity: string;
    cvssScore: string;
    cveId: string;
    cweId: string;
    owaspCategory: string;
    affectedAsset: string;
    module: string;
    sourceTool: string;
    description: string;
    technicalDetails: string;
    evidence: string;
    remediation: string;
  },
  language: AiLanguage = 'en',
): Promise<StructuredVulnerabilityAiAnalysis> {
  const ai = getAiClient();

  const prompt = [
    'Analyze the following security finding strictly based on the observed evidence.',
    'Do NOT invent CVEs, scan outputs, or exploit claims that are not supported by the provided evidence.',
    'Clearly separate verified facts in the evidence from assumptions requiring manual verification.',
    '',
    `Finding ID: ${vuln.id}`,
    `Title: ${vuln.title}`,
    `Reported Severity: ${vuln.severity} (CVSS: ${vuln.cvssScore})`,
    `CVE: ${vuln.cveId || 'None specified'} | CWE: ${vuln.cweId || 'None specified'} | OWASP: ${vuln.owaspCategory || 'Unspecified'}`,
    `Module: ${vuln.module} | Source Tool: ${vuln.sourceTool}`,
    `Affected Asset: ${vuln.affectedAsset}`,
    `Description: ${vuln.description}`,
    `Technical Details: ${vuln.technicalDetails}`,
    `Observed Evidence:\n${vuln.evidence || 'No raw evidence attached'}`,
    `Current Remediation Note: ${vuln.remediation}`,
  ].join('\n');

  const response = await callGeminiWithRetry(ai, {
    model: 'gemini-4-hydrogen',
    contents: prompt,
    config: {
      systemInstruction: `You are CyberMind AI, a principal defensive cybersecurity architect. Provide accurate, evidence-grounded vulnerability analysis, false-positive assessment, prioritization, and defensive remediation. ${languageInstruction(language)}`,
      thinkingConfig: { thinkingLevel: ThinkingLevel.MEDIUM },
      responseMimeType: 'application/json',
      responseSchema: {
        type: Type.OBJECT,
        properties: {
          plainLanguageExplanation: { type: Type.STRING },
          technicalExplanation: { type: Type.STRING },
          cvssRationale: { type: Type.STRING },
          cweReference: { type: Type.STRING },
          owaspCategory: { type: Type.STRING },
          exploitabilityAssessment: { type: Type.STRING },
          businessImpact: { type: Type.STRING },
          falsePositiveLikelihood: { type: Type.STRING, enum: ['Low', 'Medium', 'High'] },
          falsePositiveReasoning: { type: Type.STRING },
          priorityScore: { type: Type.INTEGER, description: 'Remediation priority 1-100 based on severity, evidence, and exposure' },
          remediationSteps: { type: Type.ARRAY, items: { type: Type.STRING } },
          secureCodeExample: { type: Type.STRING },
          verifiedVsAssumptions: { type: Type.STRING },
        },
        required: [
          'plainLanguageExplanation',
          'technicalExplanation',
          'cvssRationale',
          'cweReference',
          'owaspCategory',
          'exploitabilityAssessment',
          'businessImpact',
          'falsePositiveLikelihood',
          'falsePositiveReasoning',
          'priorityScore',
          'remediationSteps',
          'secureCodeExample',
          'verifiedVsAssumptions',
        ],
      },
    },
  });

  const text = response.text?.trim();
  if (!text) {
    throw new Error('AI engine returned an empty analysis response.');
  }
  return JSON.parse(text) as StructuredVulnerabilityAiAnalysis;
}

export interface PortfolioCorrelationResult {
  prioritizedOrder: Array<{
    vulnerabilityId: number;
    title: string;
    priorityRank: number;
    rationale: string;
  }>;
  potentialDuplicates: Array<{
    findingIds: number[];
    reason: string;
  }>;
  falsePositiveCandidates: Array<{
    vulnerabilityId: number;
    reason: string;
  }>;
  strategicInsights: string[];
}

export async function correlateProjectFindingsWithAi(
  projectName: string,
  vulns: Array<{
    id: number;
    title: string;
    severity: string;
    cvssScore: string;
    cweId: string;
    affectedAsset: string;
    sourceTool: string;
    status: string;
    evidence: string;
  }>,
  language: AiLanguage = 'en',
): Promise<PortfolioCorrelationResult> {
  const ai = getAiClient();
  const compact = vulns.slice(0, 40).map((v) => ({
    id: v.id,
    title: v.title,
    severity: v.severity,
    cvss: v.cvssScore,
    cwe: v.cweId,
    asset: v.affectedAsset,
    tool: v.sourceTool,
    status: v.status,
    evidencePreview: v.evidence.slice(0, 200),
  }));

  const response = await callGeminiWithRetry(ai, {
    model: 'gemini-4-hydrogen',
    contents: `Analyze and correlate these vulnerabilities for project "${projectName}":\n${JSON.stringify(compact, null, 2)}`,
    config: {
      systemInstruction: `You are CyberMind AI correlation engine. Identify duplicate findings across scanners, prioritize remediation order using severity/exposure/evidence, flag potential false positives, and provide concise defensive insights. Only reference provided IDs. ${languageInstruction(language)}`,
      thinkingConfig: { thinkingLevel: ThinkingLevel.MEDIUM },
      responseMimeType: 'application/json',
      responseSchema: {
        type: Type.OBJECT,
        properties: {
          prioritizedOrder: {
            type: Type.ARRAY,
            items: {
              type: Type.OBJECT,
              properties: {
                vulnerabilityId: { type: Type.INTEGER },
                title: { type: Type.STRING },
                priorityRank: { type: Type.INTEGER },
                rationale: { type: Type.STRING },
              },
              required: ['vulnerabilityId', 'title', 'priorityRank', 'rationale'],
            },
          },
          potentialDuplicates: {
            type: Type.ARRAY,
            items: {
              type: Type.OBJECT,
              properties: {
                findingIds: { type: Type.ARRAY, items: { type: Type.INTEGER } },
                reason: { type: Type.STRING },
              },
              required: ['findingIds', 'reason'],
            },
          },
          falsePositiveCandidates: {
            type: Type.ARRAY,
            items: {
              type: Type.OBJECT,
              properties: {
                vulnerabilityId: { type: Type.INTEGER },
                reason: { type: Type.STRING },
              },
              required: ['vulnerabilityId', 'reason'],
            },
          },
          strategicInsights: { type: Type.ARRAY, items: { type: Type.STRING } },
        },
        required: ['prioritizedOrder', 'potentialDuplicates', 'falsePositiveCandidates', 'strategicInsights'],
      },
    },
  });

  const text = response.text?.trim();
  if (!text) throw new Error('AI correlation returned empty response.');
  return JSON.parse(text) as PortfolioCorrelationResult;
}

export async function generateExecutiveSummaryWithAi(
  project: { name: string; organization: string; authorizedDomains: string[] },
  vulns: Array<{ id: number; title: string; severity: string; status: string; affectedAsset: string; cweId: string }>,
  language: AiLanguage = 'en',
): Promise<string> {
  const ai = getAiClient();
  const counts = vulns.reduce<Record<string, number>>((acc, v) => {
    acc[v.severity] = (acc[v.severity] ?? 0) + 1;
    return acc;
  }, {});

  const response = await callGeminiWithRetry(ai, {
    model: 'gemini-4-hydrogen',
    contents: [
      `Write a concise, executive-ready cybersecurity assessment summary for:`,
      `Project: ${project.name} (${project.organization})`,
      `Authorized Scope: ${project.authorizedDomains.join(', ') || 'See project scope'}`,
      `Total Findings: ${vulns.length} | Severity Breakdown: ${JSON.stringify(counts)}`,
      `Top Findings:\n${vulns
        .slice(0, 15)
        .map((v) => `- [${v.severity}] ${v.title} (${v.affectedAsset}) - Status: ${v.status}`)
        .join('\n')}`,
    ].join('\n'),
    config: {
      systemInstruction: `You are a Principal Security Consultant writing an executive summary for a security assessment report. Be factual, concise (2-3 paragraphs), and cite only observed findings. ${languageInstruction(language)}`,
    },
  });

  return response.text?.trim() ?? 'Executive summary unavailable.';
}

export async function chatWithSecurityAssistant(params: {
  question: string;
  projectContext: {
    name: string;
    organization: string;
    authorizedDomains: string[];
    assetsCount: number;
  } | null;
  vulnerabilities: Array<{
    id: number;
    title: string;
    severity: string;
    cvssScore: string;
    cweId: string;
    affectedAsset: string;
    status: string;
    sourceTool: string;
    evidence: string;
  }>;
  history: Array<{ role: 'user' | 'assistant'; content: string }>;
  language?: AiLanguage;
}): Promise<string> {
  const ai = getAiClient();

  const contextBlock = params.projectContext
    ? [
        `Active Project: ${params.projectContext.name} (${params.projectContext.organization})`,
        `Authorized Scope: ${params.projectContext.authorizedDomains.join(', ') || 'None'}`,
        `Registered Assets: ${params.projectContext.assetsCount}`,
        `Active Vulnerabilities (${params.vulnerabilities.length} total, showing up to 25):`,
        ...params.vulnerabilities.slice(0, 25).map(
          (v) =>
            `[ID:${v.id}] (${v.severity}, CVSS ${v.cvssScore}, ${v.cweId || 'No CWE'}, Status: ${v.status}, Tool: ${v.sourceTool}) ${v.title} @ ${v.affectedAsset} | Evidence: ${v.evidence.slice(0, 140)}`,
        ),
      ].join('\n')
    : 'No active project selected yet.';

  const historyText = params.history
    .slice(-6)
    .map((m) => `${m.role === 'user' ? 'Analyst' : 'CyberMind AI'}: ${m.content}`)
    .join('\n\n');

  const prompt = [
    '=== GROUNDED WORKSPACE TELEMETRY ===',
    contextBlock,
    '',
    historyText ? `=== PRIOR CONVERSATION ===\n${historyText}\n` : '',
    `=== ANALYST QUESTION ===\n${params.question}`,
  ]
    .filter(Boolean)
    .join('\n');

  const response = await callGeminiWithRetry(ai, {
    model: 'gemini-4-hydrogen',
    contents: prompt,
    config: {
      systemInstruction: `You are CyberMind AI Security Assistant. Answer questions about vulnerabilities, prioritization, duplicate detection, business impact, and remediation using ONLY verified data from the workspace telemetry. Clearly distinguish verified evidence from general security best-practice guidance. Never fabricate CVE numbers or scan outputs, and never provide offensive exploit payloads. ${languageInstruction(params.language)}`,
      thinkingConfig: { thinkingLevel: ThinkingLevel.LOW },
    },
  });

  return response.text?.trim() ?? 'No response generated.';
}
