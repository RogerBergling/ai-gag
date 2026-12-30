export interface DemoModel {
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
  cost: { input: number | null; output: number | null; cacheRead: number | null; cacheWrite: number | null }
  go: {
    monthlyUsage: { go: number | null; goPlus: number | null; goTeams: number | null } | null
    training: boolean | null
    zdr: boolean | null
    limitedRegions: boolean | null
    featured: boolean
  }
  default: boolean
}

export interface DemoUsage {
  demo: boolean
  configured: boolean
  plan?: string
  usage: {
    rolling: { status: string; percent: number; resetsAt: string }
    weekly: { status: string; percent: number; resetsAt: string }
    monthly: { status: string; percent: number; resetsAt: string }
  } | null
}

export interface DemoHistoryMessage {
  role: 'user' | 'assistant'
  content: string
}

export interface DemoHistoryEntry {
  id: string
  title: string
  createdAt: string
  updatedAt: string
  model: string
  fileName: string
  artifactSha256: string
  audit: {
    total: number
    redacted: number
    kept: number
    falsePositive: number
    unreviewedHighConfidence: number
    profile: string
    rules: string[]
  }
  messages: DemoHistoryMessage[]
  demo: boolean
}
