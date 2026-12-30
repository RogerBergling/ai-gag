import type { AppConfig } from './config.ts'
import { HttpError } from './errors.ts'
import type { PublicModel, UsageResponse } from '../src/lib/ai/types.ts'

interface ModelsCache {
  key: string
  expiresAt: number
  models: PublicModel[]
}

let modelsCache: ModelsCache | null = null

export type FetchLike = typeof fetch

function timeoutSignal(ms: number): AbortSignal {
  return AbortSignal.timeout(ms)
}

function asRecord(value: unknown): Record<string, unknown> | null {
  return value && typeof value === 'object' && !Array.isArray(value) ? (value as Record<string, unknown>) : null
}

function numberOrNull(value: unknown): number | null {
  return typeof value === 'number' && Number.isFinite(value) ? value : null
}

function booleanOrNull(value: unknown): boolean | null {
  return typeof value === 'boolean' ? value : null
}

function mapGoMonthly(value: unknown): { go: number | null; goPlus: number | null; goTeams: number | null } | null {
  const record = asRecord(value)
  if (!record) return null
  return {
    go: numberOrNull(record.go),
    goPlus: numberOrNull(record['go-plus']),
    goTeams: numberOrNull(record['go-teams']),
  }
}

function mapModel(item: Record<string, unknown>, defaultModel: string): PublicModel | null {
  const id = typeof item.id === 'string' ? item.id : ''
  if (!id) return null
  if (item.type !== undefined && item.type !== 'chat') return null
  const api = asRecord(item.api)
  const supportedApis = ['chat-completions', 'responses', 'messages', 'generate-content']
  const hasSupportedApi = api ? supportedApis.some((key) => asRecord(api[key]) !== null) : true
  if (!hasSupportedApi) return null

  const capabilities = asRecord(item.capabilities) ?? {}
  const tools = asRecord(capabilities.tools)
  const reasoning = asRecord(capabilities.reasoning)
  const modalities = asRecord(item.modalities) ?? {}
  const inputModalities = Array.isArray(modalities.input)
    ? modalities.input.filter((value): value is string => typeof value === 'string')
    : ['text']
  const outputModalities = Array.isArray(modalities.output)
    ? modalities.output.filter((value): value is string => typeof value === 'string')
    : ['text']
  const limit = asRecord(item.limit) ?? {}
  const cost = asRecord(item.cost) ?? {}
  const textCost = asRecord(cost.text) ?? {}
  const inputCost = asRecord(textCost.input) ?? {}
  const outputCost = asRecord(textCost.output) ?? {}
  const cacheCost = asRecord(inputCost.cache) ?? {}
  const go = asRecord(item.go) ?? {}
  const reasoningEffort = Array.isArray(reasoning?.effort)
    ? reasoning.effort.filter((value): value is string => typeof value === 'string')
    : []

  return {
    id,
    openCodeModel: `opencode-go/${id}`,
    name: typeof item.name === 'string' && item.name ? item.name : id,
    provider: 'OpenCode Go',
    description: typeof item.description === 'string' ? item.description : '',
    family: typeof item.family === 'string' ? item.family : '',
    openWeights: item.open_weights === true,
    capabilities: {
      tools: tools?.supported === true,
      reasoning: reasoning?.supported === true,
      reasoningEffort,
      structuredOutput: capabilities.structured_output === true,
    },
    modalities: { input: inputModalities, output: outputModalities },
    limit: { context: numberOrNull(limit.context), output: numberOrNull(limit.output) },
    cost: {
      input: numberOrNull(inputCost.price),
      output: numberOrNull(outputCost.price),
      cacheRead: numberOrNull(cacheCost.read),
      cacheWrite: numberOrNull(cacheCost.write),
    },
    go: {
      monthlyUsage: mapGoMonthly(go.monthly_usage),
      training: booleanOrNull(go.training),
      zdr: booleanOrNull(go.zdr),
      limitedRegions: booleanOrNull(go.limited_regions),
      featured: go.featured === true,
    },
    default: id === defaultModel,
  }
}

export function flattenGoModels(payload: unknown, defaultModel: string): PublicModel[] {
  const record = asRecord(payload)
  const data = Array.isArray(payload) ? payload : Array.isArray(record?.data) ? record.data : []
  const models: PublicModel[] = []
  for (const item of data) {
    const entry = asRecord(item)
    if (!entry) continue
    const mapped = mapModel(entry, defaultModel)
    if (mapped) models.push(mapped)
  }
  const seen = new Set<string>()
  const unique = models.filter((model) => {
    if (seen.has(model.id)) return false
    seen.add(model.id)
    return true
  })
  unique.sort((left, right) => {
    if (left.default !== right.default) return left.default ? -1 : 1
    if (left.go.featured !== right.go.featured) return left.go.featured ? -1 : 1
    return left.name.localeCompare(right.name)
  })
  return unique
}

export async function fetchGoModels(
  config: AppConfig,
  fetchImpl: FetchLike = fetch,
  force = false,
): Promise<PublicModel[]> {
  const now = Date.now()
  const cacheKey = `${config.openCode.modelsUrl}|${config.openCode.apiKey}|${config.openCode.defaultModel}`
  if (!force && modelsCache && modelsCache.key === cacheKey && modelsCache.expiresAt > now) {
    return modelsCache.models
  }
  const headers: Record<string, string> = {
    Accept: 'application/json',
    'Cache-Control': 'no-store',
  }
  if (config.openCode.apiKey) headers.Authorization = `Bearer ${config.openCode.apiKey}`
  let response: Response
  try {
    response = await fetchImpl(config.openCode.modelsUrl, {
      method: 'GET',
      headers,
      signal: timeoutSignal(Math.min(config.openCode.timeoutMs, 30_000)),
    })
  } catch {
    throw new HttpError(502, 'models_unreachable', 'The OpenCode model catalog could not be reached.')
  }
  if (!response.ok) {
    throw new HttpError(502, 'models_error', `The OpenCode model catalog returned HTTP ${response.status}.`)
  }
  let payload: unknown
  try {
    payload = await response.json()
  } catch {
    throw new HttpError(502, 'models_invalid', 'The OpenCode model catalog returned invalid JSON.')
  }
  const models = flattenGoModels(payload, config.openCode.defaultModel)
  if (models.length === 0) {
    throw new HttpError(502, 'no_models', 'The OpenCode Go catalog did not return any supported chat models.')
  }
  modelsCache = { key: cacheKey, expiresAt: now + config.openCode.modelsCacheMs, models }
  return models
}

export function clearModelsCache(): void {
  modelsCache = null
}

export async function fetchGoUsage(
  config: AppConfig,
  fetchImpl: FetchLike = fetch,
): Promise<UsageResponse> {
  if (!config.openCode.apiKey) {
    return { demo: false, configured: false, usage: null }
  }
  let response: Response
  try {
    response = await fetchImpl(config.openCode.usageUrl, {
      method: 'GET',
      headers: {
        Authorization: `Bearer ${config.openCode.apiKey}`,
        Accept: 'application/json',
        'Cache-Control': 'no-store',
      },
      signal: timeoutSignal(Math.min(config.openCode.timeoutMs, 15_000)),
    })
  } catch {
    return { demo: false, configured: true, usage: null, error: 'Usage endpoint unreachable.' }
  }
  if (!response.ok) {
    return {
      demo: false,
      configured: true,
      usage: null,
      error: response.status === 401 || response.status === 403 ? 'Go key rejected by the usage endpoint.' : `Usage endpoint returned HTTP ${response.status}.`,
    }
  }
  try {
    const payload = asRecord(await response.json())
    const usage = asRecord(payload?.usage)
    if (!usage) return { demo: false, configured: true, usage: null, error: 'Usage response was empty.' }
    const mapMeter = (value: unknown): { status: string; percent: number; resetsAt: string } => {
      const meter = asRecord(value) ?? {}
      const percent = typeof meter.percent === 'number' ? Math.max(0, Math.min(100, Math.round(meter.percent))) : 0
      return {
        status: typeof meter.status === 'string' ? meter.status.slice(0, 40) : 'unknown',
        percent,
        resetsAt: typeof meter.resetsAt === 'string' ? meter.resetsAt : '',
      }
    }
    return {
      demo: false,
      configured: true,
      usage: {
        rolling: mapMeter(usage.rolling),
        weekly: mapMeter(usage.weekly),
        monthly: mapMeter(usage.monthly),
      },
    }
  } catch {
    return { demo: false, configured: true, usage: null, error: 'Usage response was invalid JSON.' }
  }
}
