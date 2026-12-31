import type { AuditSummary, CustomRule, DocumentFormat, FindingDecision } from '../security/types.ts'

export const QUESTION_ONLY_FILE_NAME = 'question-only'

export interface PublicModel {
  id: string
  openCodeModel: string
  name: string
  provider: string
  description: string
  family: string
  openWeights: boolean
  capabilities: {
    tools: boolean
    reasoning: boolean
    reasoningEffort: string[]
    structuredOutput: boolean
  }
  modalities: { input: string[]; output: string[] }
  limit: { context: number | null; output: number | null }
  cost: {
    input: number | null
    output: number | null
    cacheRead: number | null
    cacheWrite: number | null
  }
  go: {
    monthlyUsage: { go: number | null; goPlus: number | null; goTeams: number | null } | null
    training: boolean | null
    zdr: boolean | null
    limitedRegions: boolean | null
    featured: boolean
  }
  default: boolean
}

export interface UsageMeter {
  status: string
  percent: number
  resetsAt: string
}

export interface UsageResponse {
  demo: boolean
  configured: boolean
  plan?: string
  usage: {
    rolling: UsageMeter
    weekly: UsageMeter
    monthly: UsageMeter
  } | null
  error?: string
}

export interface ModelsResponse {
  demo: boolean
  models: PublicModel[]
  defaultModel: string
}

export interface PublicConfig {
  demoMode: boolean
  demoAutoloadFixture: boolean
  aiMode: 'demo' | 'live' | 'disabled'
  aiEnabled: boolean
  maxUploadMb: number
  maxAttachmentMb: number
  retentionMinutes: number
  defaultModel: string
  appVersion: string
  reason: string | null
}

export interface AuditReport {
  summary: AuditSummary
}

export interface SessionSummary {
  id: string
  title: string
  project: string
  model: string
  fileName: string
  artifactSha256: string
  createdAt: string
  updatedAt: string
  demo: boolean
  audit: AuditSummary | null
}

export type ResponseImageMime = 'image/png' | 'image/jpeg' | 'image/gif' | 'image/webp'

export interface ChatImage {
  mimeType: ResponseImageMime
  dataBase64: string
  alt?: string
}

export interface ChatMessage {
  role: 'user' | 'assistant'
  content: string
  /** Safe inline raster images returned by the model (data URLs only; remote URLs are ignored). */
  images?: ChatImage[]
}

export interface SessionDetail {
  session: SessionSummary
  messages: ChatMessage[]
}

export interface ApprovalInput {
  approved: boolean
  approvedAt: string
  unreviewedHighConfidence: number
}

export interface PayloadPolicyInput {
  profile: 'strict' | 'balanced' | 'internal' | 'custom'
  pii: { emails: boolean; usernames: boolean; ips: boolean; hostnames: boolean }
  entropy: { enabled: boolean; threshold: number; minLength: number }
  customRules: CustomRule[]
  allowlistCount?: number
}

export interface AiRequestPayload {
  question: string
  model: string
  project?: string
  sessionId?: string | null
  /** Omitted for question-only requests; the server uses QUESTION_ONLY_FILE_NAME. */
  fileName?: string
  format?: DocumentFormat
  /** Exact sanitized artifact. Omitted for question-only requests and in demo mode. */
  content?: string
  sha256?: string
  originalSha256?: string
  originalBytes?: number
  formatVersion?: string
  policy?: PayloadPolicyInput
  decisionsSummary?: Record<string, FindingDecision>
  allowlistHashes?: string[]
  audit?: AuditSummary
  approval: ApprovalInput
}

export type AiStreamEvent =
  | { type: 'session'; appSessionId: string; opencodeSessionId: string | null; artifactSha256: string; demo: boolean }
  | { type: 'delta'; text: string }
  | { type: 'done'; appSessionId: string; answer: string; images?: ChatImage[]; audit: AuditSummary; demo: boolean }
  | { type: 'error'; code: string; message: string }

export interface AiAnswerResponse {
  appSessionId: string
  opencodeSessionId: string | null
  answer: string
  images?: ChatImage[]
  model: string
  audit: AuditSummary | null
  demo: boolean
  simulated?: boolean
}
