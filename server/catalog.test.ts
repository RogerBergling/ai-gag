import { afterEach, describe, expect, it, vi } from 'vitest'
import { clearModelsCache, fetchGoModels, fetchGoUsage, flattenGoModels } from './catalog.ts'
import { loadConfig } from './config.ts'

function configWith(overrides: Record<string, string> = {}) {
  return loadConfig({
    AI_ENABLED: 'true',
    DEMO_MODE: 'false',
    OPENCODE_PASSWORD: 'pass',
    OPENCODE_API_KEY: 'oc_sk_test_secret_key',
    OPENCODE_MODELS_URL: 'https://opencode.test/inference/go/v1/models',
    OPENCODE_USAGE_URL: 'https://opencode.test/inference/go/v1/usage',
    OPENCODE_DEFAULT_MODEL: 'deepseek-v4.1-flash',
    ...overrides,
  } as NodeJS.ProcessEnv)
}

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } })
}

afterEach(() => {
  clearModelsCache()
  vi.restoreAllMocks()
})

describe('Go model catalog mapping', () => {
  it('maps descriptions, capabilities, limits, cost, Go privacy flags and filters unsupported types', () => {
    const models = flattenGoModels(
      {
        object: 'list',
        data: [
          {
            id: 'deepseek-v4.1-flash',
            object: 'model',
            owned_by: 'opencode',
            name: 'DeepSeek V4.1 Flash 1214',
            type: 'chat',
            description: 'Fast model for log triage',
            family: 'deepseek-flash',
            open_weights: true,
            capabilities: {
              tools: { supported: true },
              reasoning: { supported: true, effort: ['low', 'high'] },
              structured_output: true,
            },
            modalities: { input: ['text'], output: ['text'] },
            limit: { context: 1000000, output: 384000 },
            cost: {
              text: {
                input: { price: 0.15, cache: { read: 0.003, write: 0.02 } },
                output: { price: 0.6 },
              },
            },
            api: { 'chat-completions': { base_url: 'https://opencode.test/inference/go/openai/v1' } },
            go: {
              monthly_usage: { go: 100, 'go-plus': 200, 'go-teams': 105 },
              training: false,
              zdr: true,
              limited_regions: false,
              featured: true,
            },
          },
          {
            id: 'embed-only',
            type: 'embedding',
            api: { embeddings: { base_url: 'https://opencode.test' } },
          },
          {
            id: 'system-one',
            type: 'chat',
            api: { systemone: { base_url: 'https://opencode.test' } },
          },
          {
            id: 'gpt-6-luna',
            type: 'chat',
            name: 'GPT-6 Luna',
            capabilities: { tools: { supported: true }, reasoning: { supported: true, effort: ['high'] } },
            api: { responses: { base_url: 'https://opencode.test' } },
            go: {
              monthly_usage: { go: 15, 'go-plus': 60, 'go-teams': 20 },
              training: false,
              zdr: false,
              limited_regions: true,
              featured: false,
            },
          },
        ],
      },
      'deepseek-v4.1-flash',
    )
    expect(models.map((model) => model.id)).toEqual(['deepseek-v4.1-flash', 'gpt-6-luna'])
    const first = models[0]!
    expect(first.openCodeModel).toBe('opencode-go/deepseek-v4.1-flash')
    expect(first.description).toBe('Fast model for log triage')
    expect(first.capabilities).toEqual({
      tools: true,
      reasoning: true,
      reasoningEffort: ['low', 'high'],
      structuredOutput: true,
    })
    expect(first.limit).toEqual({ context: 1000000, output: 384000 })
    expect(first.cost).toEqual({ input: 0.15, output: 0.6, cacheRead: 0.003, cacheWrite: 0.02 })
    expect(first.go).toEqual({
      monthlyUsage: { go: 100, goPlus: 200, goTeams: 105 },
      training: false,
      zdr: true,
      limitedRegions: false,
      featured: true,
    })
    expect(first.default).toBe(true)
    expect(models[1]!.go.zdr).toBe(false)
    expect(models[1]!.go.limitedRegions).toBe(true)
  })
})

describe('live catalog and usage fetches', () => {
  it('fetches models server-side with the API key, caches them, and maps errors without leaking the key', async () => {
    const config = configWith()
    const calls: Array<{ url: string; headers: Headers }> = []
    const fetchImpl = vi.fn(async (url: RequestInfo | URL, init?: RequestInit) => {
      calls.push({ url: String(url), headers: new Headers(init?.headers) })
      return jsonResponse({
        object: 'list',
        data: [
          {
            id: 'deepseek-v4.1-flash',
            type: 'chat',
            name: 'DeepSeek V4.1 Flash 1214',
            description: 'Test',
            api: { 'chat-completions': { base_url: 'https://opencode.test' } },
            go: { monthly_usage: { go: 100 }, training: false, zdr: true },
          },
        ],
      })
    }) as unknown as typeof fetch

    const first = await fetchGoModels(config, fetchImpl)
    const second = await fetchGoModels(config, fetchImpl)
    expect(first).toHaveLength(1)
    expect(second).toBe(first)
    expect(calls).toHaveLength(1)
    expect(calls[0]!.url).toBe('https://opencode.test/inference/go/v1/models')
    expect(calls[0]!.headers.get('authorization')).toBe('Bearer oc_sk_test_secret_key')
    expect(JSON.stringify(first)).not.toContain('oc_sk_test_secret_key')

    const failingFetch = vi.fn(async () => jsonResponse({ error: { message: 'upstream exploded' } }, 500)) as unknown as typeof fetch
    clearModelsCache()
    await expect(fetchGoModels(config, failingFetch)).rejects.toMatchObject({ status: 502, code: 'models_error' })
  })

  it('fetches Go usage server-side with the same key and handles 401 without exposing details', async () => {
    const config = configWith()
    const captures: Array<Headers> = []
    const okFetch = vi.fn(async (_url: RequestInfo | URL, init?: RequestInit) => {
      captures.push(new Headers(init?.headers))
      return jsonResponse({
        usage: {
          rolling: { status: 'ok', percent: 30, resetsAt: '2026-12-30T15:00:00.000Z' },
          weekly: { status: 'rate-limited', percent: 100, resetsAt: '2027-01-04T00:00:00.000Z' },
          monthly: { status: 'ok', percent: 50, resetsAt: '2027-01-01T00:00:00.000Z' },
        },
      })
    }) as unknown as typeof fetch
    const usage = await fetchGoUsage(config, okFetch)
    expect(usage).toMatchObject({ configured: true, demo: false })
    expect(usage.usage?.weekly.status).toBe('rate-limited')
    expect(captures[0]?.get('authorization')).toBe('Bearer oc_sk_test_secret_key')

    const denyFetch = vi.fn(async () => jsonResponse({ error: { message: 'bad key' } }, 401)) as unknown as typeof fetch
    const denied = await fetchGoUsage(config, denyFetch)
    expect(denied).toMatchObject({ configured: true, usage: null })
    expect(denied.error).toContain('rejected')
    expect(JSON.stringify(denied)).not.toContain('oc_sk_test_secret_key')

    const noKey = await fetchGoUsage(configWith({ OPENCODE_API_KEY: '' }), denyFetch)
    expect(noKey).toEqual({ demo: false, configured: false, usage: null })
  })
})
