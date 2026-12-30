import path from 'node:path'

export interface OpenCodeConfig {
  serverUrl: string
  password: string
  apiKey: string
  modelsUrl: string
  usageUrl: string
  defaultModel: string
  timeoutMs: number
  modelsCacheMs: number
}

export interface AppConfig {
  host: string
  port: number
  staticDir: string
  dataDir: string
  dbPath: string
  workspaceDir: string
  demoMode: boolean
  demoAutoloadFixture: boolean
  aiEnabled: boolean
  maxUploadMb: number
  maxUploadBytes: number
  maxAttachmentBytes: number
  retentionMinutes: number
  rateLimitPerMinute: number
  publicOrigin: string
  trustProxy: boolean
  appVersion: string
  openCode: OpenCodeConfig
  problems: string[]
}

const DEFAULT_MODELS_URL = 'https://opencode.ai/inference/go/v1/models'
const DEFAULT_USAGE_URL = 'https://opencode.ai/inference/go/v1/usage'
const DEFAULT_MODEL = 'deepseek-v4.1-flash'
export const OPENCODE_ATTACHMENT_LIMIT_BYTES = 20 * 1024 * 1024

function boolean(value: string | undefined, fallback: boolean): boolean {
  if (value === undefined || value === '') return fallback
  return value === 'true' || value === '1' || value === 'yes'
}

function numberValue(value: string | undefined, fallback: number, min: number, max: number): number {
  const parsed = Number(value)
  if (!Number.isFinite(parsed)) return fallback
  return Math.min(max, Math.max(min, Math.round(parsed)))
}

function text(value: string | undefined, fallback = ''): string {
  const trimmed = typeof value === 'string' ? value.trim() : ''
  return trimmed || fallback
}

export function loadConfig(env: NodeJS.ProcessEnv = process.env): AppConfig {
  const demoMode = boolean(env.DEMO_MODE, false)
  const aiEnabled = boolean(env.AI_ENABLED, false)
  const maxUploadMb = numberValue(env.MAX_UPLOAD_MB, 20, 1, 200)
  const maxUploadBytes = maxUploadMb * 1024 * 1024
  const maxAttachmentBytes = Math.min(maxUploadBytes, OPENCODE_ATTACHMENT_LIMIT_BYTES)
  const staticDir = path.resolve(text(env.STATIC_DIR, 'dist'))
  const dataDir = path.resolve(text(env.APP_DATA_DIR, 'data'))
  const workspaceDir = path.resolve(text(env.SANITIZED_WORKSPACE_DIR, 'workspace'))
  const openCode: OpenCodeConfig = {
    serverUrl: text(env.OPENCODE_SERVER_URL, 'http://127.0.0.1:4096').replace(/\/+$/, ''),
    password: text(env.OPENCODE_PASSWORD),
    apiKey: text(env.OPENCODE_API_KEY),
    modelsUrl: text(env.OPENCODE_MODELS_URL, DEFAULT_MODELS_URL),
    usageUrl: text(env.OPENCODE_USAGE_URL, DEFAULT_USAGE_URL),
    defaultModel: text(env.OPENCODE_DEFAULT_MODEL, DEFAULT_MODEL),
    timeoutMs: numberValue(env.AI_TIMEOUT_MS, 120_000, 5_000, 300_000),
    modelsCacheMs: numberValue(env.AI_MODELS_CACHE_SECONDS, 300, 10, 3600) * 1000,
  }

  const config: AppConfig = {
    host: text(env.HOST, '0.0.0.0'),
    port: numberValue(env.PORT, 8080, 1, 65_535),
    staticDir,
    dataDir,
    dbPath: path.resolve(text(env.APP_DB_PATH, path.join(dataDir, 'ai-gag.sqlite'))),
    workspaceDir,
    demoMode,
    demoAutoloadFixture: boolean(env.DEMO_AUTOLOAD_FIXTURE, true),
    aiEnabled,
    maxUploadMb,
    maxUploadBytes,
    maxAttachmentBytes,
    retentionMinutes: numberValue(env.SANITIZED_RETENTION_MINUTES, 60, 1, 7 * 24 * 60),
    rateLimitPerMinute: numberValue(env.AI_RATE_LIMIT_PER_MINUTE, 20, 1, 1000),
    publicOrigin: text(env.APP_PUBLIC_ORIGIN),
    trustProxy: boolean(env.APP_TRUST_PROXY, false),
    appVersion: text(env.APP_VERSION, '0.1.0'),
    openCode,
    problems: [],
  }

  if (!demoMode && aiEnabled) {
    if (!openCode.password) config.problems.push('OPENCODE_PASSWORD is required for live AI.')
    if (!openCode.apiKey) config.problems.push('OPENCODE_API_KEY is required for live AI.')
    if (!openCode.serverUrl) config.problems.push('OPENCODE_SERVER_URL is required for live AI.')
  }
  return config
}

export function liveAiReady(config: AppConfig): boolean {
  return !config.demoMode && config.aiEnabled && config.problems.length === 0
}

export { DEFAULT_MODEL, DEFAULT_MODELS_URL, DEFAULT_USAGE_URL }
