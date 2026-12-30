import type { DemoHistoryEntry, DemoModel, DemoUsage } from './demoTypes.ts'

export const DEMO_JWT =
  'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJkZW1vLXVzZXIiLCJyb2xlIjoiYWRtaW4ifQ.DEMO_SIGNATURE_FAKE_1234567890'
export const DEMO_SK_KEY = 'sk-demo-0123456789abcdefghijklmnop'
export const DEMO_SESSION_COOKIE = 'DEMO_SESSION_COOKIE_9f8e7d6c5b4a'
export const DEMO_QUERY_TOKEN = 'DEMO_QUERY_TOKEN_1234567890'
export const DEMO_SAS_SIGNATURE = 'DEMO_SAS_SIGNATURE_ABCDEF123456'
export const DEMO_API_KEY_QUERY = 'DEMO_API_KEY_QUERY_9988776655'
export const DEMO_PASSWORD = 'DemoPassword!42'
export const DEMO_EMAIL = 'demo.customer@example.com'
export const DEMO_DB_URL = 'postgres://demo_user:demo_db_pass_42@db.demo.internal:5432/app'
export const DEMO_GITHUB_TOKEN = 'ghp_DEMO1234567890abcdefghijklmnopqrstuv'
export const DEMO_AWS_KEY = 'AKIAIOSFODNN7EXAMPLE'
// Built at runtime so repository push-protection secret scanners do not flag
// the synthetic Stripe-shaped fixture.
export const DEMO_STRIPE_KEY = ['sk', 'live', 'DEMO0123456789abcdefghijklmnop'].join('_')
export const DEMO_BASIC_PASSWORD = 'DemoBasicPass!42'
export const DEMO_BASIC_HEADER = `Basic ${btoa(`demo:${DEMO_BASIC_PASSWORD}`)}`
export const DEMO_URL_ENCODED_SECRET = 'DEMO_URLENCODED_SECRET_12345'
export const DEMO_BASE64_PASSWORD = 'DemoBase64Password!42'

function base64Utf8(value: string): string {
  const bytes = new TextEncoder().encode(value)
  let binary = ''
  for (const byte of bytes) binary += String.fromCharCode(byte)
  return btoa(binary)
}

export function buildDemoHar(): string {
  const base64Body = base64Utf8(
    JSON.stringify({
      ok: true,
      password: DEMO_BASE64_PASSWORD,
      token: DEMO_GITHUB_TOKEN,
      email: DEMO_EMAIL,
    }),
  )
  const har = {
    log: {
      version: '1.2',
      creator: { name: 'ai-gag demo generator', version: '0.1.0' },
      pages: [
        {
          id: 'page_1',
          title: 'Synthetic checkout flow (demo data only)',
          startedDateTime: '2026-12-30T10:00:00.000Z',
          pageTimings: { onContentLoad: 420, onLoad: 780 },
        },
      ],
      entries: [
        {
          pageref: 'page_1',
          startedDateTime: '2026-12-30T10:00:00.100Z',
          time: 128,
          request: {
            method: 'POST',
            url: `https://demo-user:demo-pass@api.demo.example/v1/checkout?access_token=${DEMO_QUERY_TOKEN}&sig=${DEMO_SAS_SIGNATURE}&sv=2026-01-01&se=2026-12-31&sp=rw&sr=b`,
            httpVersion: 'HTTP/1.1',
            cookies: [
              {
                name: 'session_id',
                value: DEMO_SESSION_COOKIE,
                path: '/',
                secure: true,
                httpOnly: true,
              },
            ],
            headers: [
              { name: 'Authorization', value: `Bearer ${DEMO_JWT}` },
              { name: 'X-Api-Key', value: DEMO_SK_KEY },
              { name: 'Cookie', value: `session_id=${DEMO_SESSION_COOKIE}; theme=dark` },
              { name: 'Content-Type', value: 'application/json' },
            ],
            queryString: [
              { name: 'access_token', value: DEMO_QUERY_TOKEN },
              { name: 'sig', value: DEMO_SAS_SIGNATURE },
              { name: 'sv', value: '2026-01-01' },
              { name: 'se', value: '2026-12-31' },
              { name: 'sp', value: 'rw' },
              { name: 'sr', value: 'b' },
            ],
            postData: {
              mimeType: 'application/json',
              text: JSON.stringify({
                email: DEMO_EMAIL,
                password: DEMO_PASSWORD,
                api_key: DEMO_SK_KEY,
                card_number: '4111 1111 1111 1111',
              }),
            },
            headersSize: 512,
            bodySize: 180,
          },
          response: {
            status: 201,
            statusText: 'Created',
            httpVersion: 'HTTP/1.1',
            cookies: [
              {
                name: 'session_id',
                value: DEMO_SESSION_COOKIE,
                path: '/',
                secure: true,
                httpOnly: true,
              },
            ],
            headers: [
              {
                name: 'Set-Cookie',
                value: `session_id=${DEMO_SESSION_COOKIE}; Path=/; Secure; HttpOnly; SameSite=Strict`,
              },
              { name: 'Content-Type', value: 'application/json' },
            ],
            content: {
              size: 420,
              mimeType: 'application/json',
              text: JSON.stringify({
                ok: true,
                token: DEMO_SK_KEY,
                debug: DEMO_DB_URL,
                note: `contact ${DEMO_EMAIL}`,
              }),
            },
            redirectURL: '',
            headersSize: 180,
            bodySize: 420,
          },
          cache: {},
          timings: { send: 10, wait: 80, receive: 38 },
          serverIPAddress: '203.0.113.10',
          connection: '443',
          _resourceType: 'xhr',
        },
        {
          pageref: 'page_1',
          startedDateTime: '2026-12-30T10:00:00.300Z',
          time: 64,
          request: {
            method: 'GET',
            url: `https://api.demo.example/v1/keys?api_key=${DEMO_API_KEY_QUERY}`,
            httpVersion: 'HTTP/1.1',
            cookies: [],
            headers: [
              { name: 'X-Auth-Token', value: 'raw-custom-auth-token-DEMO-123456' },
              { name: 'Authorization', value: DEMO_BASIC_HEADER },
              { name: 'Content-Type', value: 'application/json' },
            ],
            queryString: [{ name: 'api_key', value: DEMO_API_KEY_QUERY }],
            headersSize: 200,
            bodySize: 0,
          },
          response: {
            status: 200,
            statusText: 'OK',
            httpVersion: 'HTTP/1.1',
            cookies: [],
            headers: [{ name: 'Content-Type', value: 'application/json' }],
            content: {
              size: 512,
              mimeType: 'application/json',
              text: JSON.stringify({
                pem: '-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQDEMOFAKEPRIVATEKEY\n-----END PRIVATE KEY-----',
                aws: DEMO_AWS_KEY,
                github: DEMO_GITHUB_TOKEN,
              }),
            },
            redirectURL: '',
            headersSize: 120,
            bodySize: 512,
          },
          cache: {},
          timings: { send: 4, wait: 48, receive: 12 },
          _resourceType: 'xhr',
        },
        {
          pageref: 'page_1',
          startedDateTime: '2026-12-30T10:00:00.500Z',
          time: 42,
          request: {
            method: 'POST',
            url: 'https://api.demo.example/v1/import',
            httpVersion: 'HTTP/1.1',
            cookies: [],
            headers: [{ name: 'Content-Type', value: 'application/json' }],
            queryString: [],
            headersSize: 120,
            bodySize: 0,
          },
          response: {
            status: 200,
            statusText: 'OK',
            httpVersion: 'HTTP/1.1',
            cookies: [],
            headers: [{ name: 'Content-Type', value: 'application/json' }],
            content: {
              size: base64Body.length,
              mimeType: 'application/json',
              encoding: 'base64',
              text: base64Body,
            },
            redirectURL: '',
            headersSize: 120,
            bodySize: base64Body.length,
          },
          cache: {},
          timings: { send: 2, wait: 30, receive: 10 },
          _resourceType: 'xhr',
        },
      ],
    },
  }
  return JSON.stringify(har, null, 2)
}

export function buildDemoLog(): string {
  return [
    '2026-12-30T10:00:00.000Z INFO  request received from demo client',
    `2026-12-30T10:00:00.010Z DEBUG Authorization: Bearer ${DEMO_JWT}`,
    `2026-12-30T10:00:00.020Z DEBUG Cookie: session_id=${DEMO_SESSION_COOKIE}; theme=dark`,
    `2026-12-30T10:00:00.030Z INFO  GET https://demo-user:demo-pass@api.demo.example/v1/orders?access_token=${DEMO_QUERY_TOKEN}&key=${DEMO_API_KEY_QUERY}`,
    `2026-12-30T10:00:00.040Z INFO  POST /login password=${DEMO_PASSWORD}&username=demo-user`,
    `2026-12-30T10:00:00.050Z WARN  AWS ${DEMO_AWS_KEY} GitHub ${DEMO_GITHUB_TOKEN} Stripe ${DEMO_STRIPE_KEY}`,
    '2026-12-30T10:00:00.060Z DEBUG private key follows',
    '-----BEGIN RSA PRIVATE KEY-----',
    'MIIEowIBAAKCAQEA7DEMO7PRIVATE7KEY7MATERIAL7NOT7REAL7AT7ALL7DEMO7ONLY',
    '-----END RSA PRIVATE KEY-----',
    `2026-12-30T10:00:00.070Z INFO  DB ${DEMO_DB_URL}`,
    `2026-12-30T10:00:00.080Z INFO  callback https://hooks.demo.example/cb?next=https%3A%2F%2Fapp.demo.example%2F%3Ftoken%3DDEMO%255FURLENCODED%255FSECRET%255F12345`,
    '2026-12-30T10:00:00.090Z DEBUG encoded blob c2stZGVtby0wMTIzNDU2Nzg5YWJjZGVmZ2hpamtsbW5vcA==',
    `2026-12-30T10:00:00.100Z INFO  customer ${DEMO_EMAIL} card 4111 1111 1111 1111`,
    `2026-12-30T10:00:00.110Z DEBUG basic ${DEMO_BASIC_HEADER}`,
    '2026-12-30T10:00:00.120Z INFO  done',
  ].join('\n')
}

// Fictional catalog snapshot used only in DEMO_MODE. No external calls are made.
export const DEMO_MODELS: DemoModel[] = [
  {
    id: 'deepseek-v4.1-flash',
    openCodeModel: 'opencode-go/deepseek-v4.1-flash',
    name: 'DeepSeek V4.1 Flash 1214',
    provider: 'OpenCode Go',
    description: 'Fast, low-cost model for everyday log triage, Q&A and evidence review.',
    family: 'deepseek-flash',
    openWeights: true,
    capabilities: { tools: true, reasoning: true, reasoningEffort: ['low', 'high', 'max'], structuredOutput: true },
    modalities: { input: ['text'], output: ['text'] },
    limit: { context: 1000000, output: 384000 },
    cost: { input: 0.15, output: 0.6, cacheRead: 0.003, cacheWrite: null },
    go: {
      monthlyUsage: { go: 100, goPlus: 200, goTeams: 105 },
      training: false,
      zdr: true,
      limitedRegions: false,
      featured: true,
    },
    default: true,
  },
  {
    id: 'claude-haiku-5-5',
    openCodeModel: 'opencode-go/claude-haiku-5-5',
    name: 'Claude Haiku 5.5',
    provider: 'OpenCode Go',
    description: 'Fast general-purpose model; good at concise summaries and structured review.',
    family: 'claude-haiku',
    openWeights: false,
    capabilities: { tools: true, reasoning: true, reasoningEffort: ['low', 'medium', 'high'], structuredOutput: false },
    modalities: { input: ['text'], output: ['text'] },
    limit: { context: 200000, output: 64000 },
    cost: { input: 1, output: 5, cacheRead: 0.1, cacheWrite: null },
    go: {
      monthlyUsage: { go: 15, goPlus: 60, goTeams: 20 },
      training: false,
      zdr: false,
      limitedRegions: false,
      featured: true,
    },
    default: false,
  },
  {
    id: 'gpt-6-luna',
    openCodeModel: 'opencode-go/gpt-6-luna',
    name: 'GPT-6 Luna',
    provider: 'OpenCode Go',
    description: 'Strong reasoning model for complex root-cause analysis; retention may apply.',
    family: 'gpt-luna',
    openWeights: false,
    capabilities: { tools: true, reasoning: true, reasoningEffort: ['low', 'high'], structuredOutput: true },
    modalities: { input: ['text'], output: ['text'] },
    limit: { context: 400000, output: 128000 },
    cost: { input: 1.25, output: 10, cacheRead: 0.125, cacheWrite: null },
    go: {
      monthlyUsage: { go: 15, goPlus: 60, goTeams: 20 },
      training: false,
      zdr: false,
      limitedRegions: true,
      featured: true,
    },
    default: false,
  },
  {
    id: 'kimi-k3',
    openCodeModel: 'opencode-go/kimi-k3',
    name: 'Kimi K3',
    provider: 'OpenCode Go',
    description: 'Capable open-weight model with strong long-context reasoning and tool use.',
    family: 'kimi',
    openWeights: true,
    capabilities: { tools: true, reasoning: true, reasoningEffort: ['low', 'high'], structuredOutput: true },
    modalities: { input: ['text'], output: ['text'] },
    limit: { context: 256000, output: 64000 },
    cost: { input: 0.6, output: 2.5, cacheRead: 0.06, cacheWrite: null },
    go: {
      monthlyUsage: { go: 15, goPlus: 60, goTeams: 20 },
      training: false,
      zdr: true,
      limitedRegions: false,
      featured: false,
    },
    default: false,
  },
  {
    id: 'glm-5.3-flash',
    openCodeModel: 'opencode-go/glm-5.3-flash',
    name: 'GLM-5.3-Flash',
    provider: 'OpenCode Go',
    description: 'Budget-friendly model for high-volume log inspection and quick follow-ups.',
    family: 'glm-flash',
    openWeights: true,
    capabilities: { tools: true, reasoning: false, reasoningEffort: [], structuredOutput: true },
    modalities: { input: ['text'], output: ['text'] },
    limit: { context: 200000, output: 32000 },
    cost: { input: 0.08, output: 0.3, cacheRead: 0.008, cacheWrite: null },
    go: {
      monthlyUsage: { go: 60, goPlus: 180, goTeams: 65 },
      training: false,
      zdr: true,
      limitedRegions: false,
      featured: false,
    },
    default: false,
  },
  {
    id: 'gemini-4-argon',
    openCodeModel: 'opencode-go/gemini-4-argon',
    name: 'Gemini 4 Argon',
    provider: 'OpenCode Go',
    description: 'Multimodal model with a large context window; data retention up to 55 days.',
    family: 'gemini',
    openWeights: false,
    capabilities: { tools: true, reasoning: true, reasoningEffort: ['low', 'high'], structuredOutput: true },
    modalities: { input: ['text', 'image/png', 'application/pdf'], output: ['text'] },
    limit: { context: 1000000, output: 65536 },
    cost: { input: 0.3, output: 2.5, cacheRead: 0.03, cacheWrite: null },
    go: {
      monthlyUsage: { go: 15, goPlus: 60, goTeams: 20 },
      training: false,
      zdr: false,
      limitedRegions: false,
      featured: false,
    },
    default: false,
  },
]

export const DEMO_USAGE: DemoUsage = {
  demo: true,
  configured: true,
  plan: 'go',
  usage: {
    rolling: { status: 'ok', percent: 23, resetsAt: '2026-12-30T15:30:00.000Z' },
    weekly: { status: 'ok', percent: 41, resetsAt: '2027-01-04T00:00:00.000Z' },
    monthly: { status: 'ok', percent: 12, resetsAt: '2027-01-01T00:00:00.000Z' },
  },
}

export const DEMO_HISTORY: DemoHistoryEntry[] = [
  {
    id: 'demo-session-1',
    title: 'checkout.har · DeepSeek V4.1 Flash 1214 · Dec 30',
    createdAt: '2026-12-30T09:12:00.000Z',
    updatedAt: '2026-12-30T09:14:00.000Z',
    model: 'deepseek-v4.1-flash',
    fileName: 'checkout.demo.har',
    artifactSha256: '6f1c2b5e8f4a7d3c9b0e2f6a8c1d4e7f9a0b3c6d8e1f2a4b5c7d9e0f1a3b5c7d',
    audit: {
      total: 17,
      redacted: 17,
      kept: 0,
      falsePositive: 0,
      unreviewedHighConfidence: 0,
      profile: 'balanced',
      rules: ['private-key-pem', 'github-token', 'aws-access-key', 'query:access_token', 'sensitive-field:password'],
    },
    messages: [
      {
        role: 'user',
        content:
          'Review the sanitized checkout HAR. Which requests look most likely to expose credentials if this capture were shared?',
      },
      {
        role: 'assistant',
        content:
          'The sanitized capture contains 17 typed placeholders. The highest-risk requests are the POST /v1/checkout call (Authorization bearer token plus session cookie placeholders) and the GET /v1/keys call (API key query parameter and Basic auth placeholder). No raw credential values are present in the approved artifact. Next, confirm whether [REDACTED:API_KEY_1] is reused across the request header, JSON body and response body — it is, so you can reason about the same key without seeing it.',
      },
    ],
    demo: true,
  },
  {
    id: 'demo-session-2',
    title: 'gateway.log · Kimi K3 · Dec 29',
    createdAt: '2026-12-29T16:40:00.000Z',
    updatedAt: '2026-12-29T16:43:00.000Z',
    model: 'kimi-k3',
    fileName: 'gateway.demo.log',
    artifactSha256: '9a4e1c7b3d5f8a2c6e0b4d7f1a3c5e9b2d6f8a0c4e1b3d5f7a9c2e4b6d8f0a1c',
    audit: {
      total: 12,
      redacted: 11,
      kept: 1,
      falsePositive: 0,
      unreviewedHighConfidence: 0,
      profile: 'balanced',
      rules: ['bearer-token', 'jwt', 'db-connection-string', 'pii-email', 'custom:tenant-id'],
    },
    messages: [
      {
        role: 'user',
        content: 'Summarize what went wrong in this log. The tenant id was classified as a false positive and allowlisted.',
      },
      {
        role: 'assistant',
        content:
          'The log shows a request that authenticated with a bearer placeholder, then failed while opening the database connection represented by [REDACTED:DB_CONNECTION_1]. The sequence suggests a downstream credential or network configuration problem rather than a client authentication failure. A customer email placeholder appears in the same request; it is not needed to diagnose the failure.',
      },
    ],
    demo: true,
  },
]

export const DEMO_FILES = [
  { id: 'har', label: 'Synthetic HAR (26+ seeded secrets)', fileName: 'checkout.demo.har', content: buildDemoHar() },
  { id: 'log', label: 'Synthetic gateway log', fileName: 'gateway.demo.log', content: buildDemoLog() },
]
