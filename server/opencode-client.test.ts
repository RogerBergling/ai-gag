import { describe, expect, it, vi } from 'vitest'
import { OpenCodeClient, upstreamErrorDetail } from './opencode-client.ts'

const BASE_CONFIG = {
  serverUrl: 'http://opencode.test:4096',
  password: 'opencode-secret',
  apiKey: 'go-key',
  modelsUrl: 'https://opencode.test/models',
  usageUrl: 'https://opencode.test/usage',
  defaultModel: 'deepseek-v4.1-flash',
  timeoutMs: 5000,
  modelsCacheMs: 60000,
} as const

function json(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } })
}

describe('OpenCode HTTP client', () => {
  it('uses Basic auth with username opencode, creates sessions with opencode-go model refs and attaches file:// URIs', async () => {
    const calls: Array<{ url: string; init: RequestInit; body: any }> = []
    const fetchImpl = vi.fn(async (url: RequestInfo | URL, init?: RequestInit) => {
      const body = init?.body ? JSON.parse(String(init.body)) : null
      calls.push({ url: String(url), init: init ?? {}, body })
      const path = new URL(String(url)).pathname
      if (path === '/api/session' && init?.method === 'POST') {
        return json({ data: { id: 'ses_123' } })
      }
      if (path === '/api/session/ses_123/model') return json({})
      if (path === '/api/session/ses_123/prompt') {
        return json({ data: { id: 'msg_user', sessionID: 'ses_123', time: { created: 1234 }, type: 'user', payload: {}, delivery: 'queue' } })
      }
      if (path === '/api/session/ses_123/message') {
        return json({
          data: [
            {
              id: 'msg_assistant',
              type: 'assistant',
              time: { created: 1235, completed: 1300 },
              content: [
                { type: 'reasoning', text: 'hidden reasoning' },
                { type: 'text', text: 'Safe answer from OpenCode.' },
                { type: 'image', mimeType: 'image/png', data: 'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAFgwJ/l0l6WQAAAABJRU5ErkJggg==' },
              ],
              cost: 0.001,
              tokens: { input: 100, output: 20 },
            },
          ],
          cursor: { previous: null, next: null },
        })
      }
      if (path === '/api/session/ses_123' && init?.method === 'DELETE') return json({})
      return json({ data: [] })
    }) as unknown as typeof fetch

    const client = new OpenCodeClient({ ...BASE_CONFIG }, fetchImpl)
    const created = await client.createSession({ title: 'Gate session', model: 'deepseek-v4.1-flash' })
    expect(created.id).toBe('ses_123')
    await client.switchModel('ses_123', 'kimi-k3')
    const prompted = await client.prompt({
      sessionId: 'ses_123',
      text: 'System\n\n<question>What happened?</question>',
      fileUri: 'file:///workspace/artifacts/abc/evidence.har',
      fileName: 'evidence.har',
      description: 'Approved sanitized evidence artifact',
    })
    expect(prompted).toEqual({ id: 'msg_user', created: 1234 })

    const authHeader = new Headers(calls[0]!.init.headers).get('authorization')
    expect(authHeader).toBe(`Basic ${Buffer.from('opencode:opencode-secret').toString('base64')}`)
    expect(calls[0]!.body).toMatchObject({
      model: { providerID: 'opencode-go', id: 'deepseek-v4.1-flash' },
    })
    expect(calls[1]!.body).toEqual({ model: { providerID: 'opencode-go', id: 'kimi-k3' } })
    expect(calls[2]!.body.files).toEqual([
      {
        uri: 'file:///workspace/artifacts/abc/evidence.har',
        name: 'evidence.har',
        description: 'Approved sanitized evidence artifact',
      },
    ])

    const updates: string[] = []
    const result = await client.waitForAnswer({
      sessionId: 'ses_123',
      since: 1234,
      onUpdate: (text) => updates.push(text),
    })
    expect(result.answer).toBe('Safe answer from OpenCode.')
    expect(result.answer).not.toContain('hidden reasoning')
    expect(result.images).toEqual([
      {
        mimeType: 'image/png',
        dataBase64: 'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAFgwJ/l0l6WQAAAABJRU5ErkJggg==',
      },
    ])
    expect(updates).toContain('Safe answer from OpenCode.')
    expect(result.cost).toBe(0.001)
  })

  it('extracts safe inline markdown images in history and ignores remote or SVG parts', async () => {
    const png =
      'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAFgwJ/l0l6WQAAAABJRU5ErkJggg=='
    const fetchImpl = vi.fn(async () =>
      json({
        data: [
          {
            id: 'a1',
            type: 'assistant',
            time: { created: 1, completed: 2 },
            content: [
              { type: 'text', text: `Diagram: ![flow](data:image/png;base64,${png})` },
              { type: 'image', url: 'https://evil.example/remote.png' },
              { type: 'image', data: png, mimeType: 'image/svg+xml' },
            ],
          },
        ],
        cursor: { previous: null, next: null },
      }),
    ) as unknown as typeof fetch
    const client = new OpenCodeClient({ ...BASE_CONFIG }, fetchImpl)
    const messages = await client.getMessages('ses_img')
    expect(messages).toEqual([
      {
        role: 'assistant',
        content: 'Diagram: [Image: flow]',
        images: [{ mimeType: 'image/png', dataBase64: png, alt: 'flow' }],
      },
    ])
  })

  it('extracts only user questions and assistant text for history, ignoring file payloads', async () => {
    const fetchImpl = vi.fn(async () =>
      json({
        data: [
          {
            id: 'u1',
            type: 'user',
            text: 'You are ai-gag preamble.\n\n<question>Why did checkout fail?</question>',
            files: [{ data: 'BASE64_SECRET_CONTENT', mime: 'application/json', source: { type: 'file' } }],
          },
          {
            id: 'a1',
            type: 'assistant',
            time: { created: 1, completed: 2 },
            content: [{ type: 'text', text: 'Because the token placeholder [REDACTED:TOKEN_1] was rejected.' }],
          },
          { id: 'model-switch', type: 'model-switched' },
        ],
        cursor: { previous: null, next: null },
      }),
    ) as unknown as typeof fetch
    const client = new OpenCodeClient({ ...BASE_CONFIG }, fetchImpl)
    const messages = await client.getMessages('ses_1')
    expect(messages).toEqual([
      { role: 'user', content: 'Why did checkout fail?' },
      { role: 'assistant', content: 'Because the token placeholder [REDACTED:TOKEN_1] was rejected.' },
    ])
    expect(JSON.stringify(messages)).not.toContain('BASE64_SECRET_CONTENT')
  })

  it('surfaces structured provider errors safely and never includes request content', async () => {
    const fetchImpl = vi.fn(async () =>
      json({
        data: [
          {
            id: 'a1',
            type: 'assistant',
            time: { created: 1234, completed: 1300 },
            error: { type: 'ProviderError', message: 'Model unavailable in this workspace.' },
            content: [],
          },
        ],
        cursor: { previous: null, next: null },
      }),
    ) as unknown as typeof fetch
    const client = new OpenCodeClient({ ...BASE_CONFIG }, fetchImpl)
    await expect(client.waitForAnswer({ sessionId: 'ses_1', since: 1234 })).rejects.toMatchObject({
      code: 'opencode_failed',
      message: expect.stringContaining('Model unavailable'),
    })
    expect(upstreamErrorDetail({ error: { type: 'AuthError', message: 'Unauthorized' } }, 401)).toBe('AuthError: Unauthorized')
    expect(upstreamErrorDetail({ error: { message: 'x'.repeat(500) } }, 500).length).toBeLessThanOrEqual(240)
  })

  it('does not return the previous assistant answer during a rapid follow-up polling race', async () => {
    let messageCalls = 0
    const fetchImpl = vi.fn(async (url: RequestInfo | URL) => {
      const path = new URL(String(url)).pathname
      if (path === '/api/session/ses_race/message') {
        messageCalls += 1
        const oldMessage = {
          id: 'msg_old',
          type: 'assistant',
          time: { created: 999, completed: 1000 },
          content: [{ type: 'text', text: 'OLD ANSWER' }],
        }
        if (messageCalls === 1) {
          return json({ data: [oldMessage], cursor: { previous: null, next: null } })
        }
        return json({
          data: [
            {
              id: 'msg_new',
              type: 'assistant',
              time: { created: 1235, completed: 1300 },
              content: [{ type: 'text', text: 'NEW ANSWER' }],
            },
            oldMessage,
          ],
          cursor: { previous: null, next: null },
        })
      }
      return json({ data: [] })
    }) as unknown as typeof fetch
    const client = new OpenCodeClient({ ...BASE_CONFIG }, fetchImpl)
    const result = await client.waitForAnswer({
      sessionId: 'ses_race',
      since: 1234,
      excludeMessageIds: ['msg_old'],
    })
    expect(result.answer).toBe('NEW ANSWER')
    expect(messageCalls).toBeGreaterThanOrEqual(2)
  })

  it('tracks the latest assistant baseline, interrupts sessions and paginates history with cursors', async () => {
    const calls: string[] = []
    const fetchImpl = vi.fn(async (url: RequestInfo | URL) => {
      const parsed = new URL(String(url))
      calls.push(`${parsed.pathname}${parsed.search}`)
      if (
        parsed.pathname === '/api/session/ses_page/message' &&
        parsed.searchParams.get('cursor') === null &&
        parsed.searchParams.get('order') === 'asc'
      ) {
        return json({
          data: [
            { id: 'u1', type: 'user', text: '<question>First question</question>' },
            { id: 'a1', type: 'assistant', time: { created: 10, completed: 11 }, content: [{ type: 'text', text: 'First answer' }] },
          ],
          cursor: { previous: null, next: 'cur-1' },
        })
      }
      if (parsed.pathname === '/api/session/ses_page/message' && parsed.searchParams.get('cursor') === 'cur-1') {
        return json({
          data: [
            { id: 'u2', type: 'user', text: '<question>Second question</question>' },
            { id: 'a2', type: 'assistant', time: { created: 20, completed: 21 }, content: [{ type: 'text', text: 'Second answer' }] },
          ],
          cursor: { previous: null, next: null },
        })
      }
      if (parsed.pathname === '/api/session/ses_page/message' && parsed.searchParams.get('order') === 'desc') {
        return json({
          data: [
            { id: 'm2', type: 'assistant' },
            { id: 'a2', type: 'assistant' },
          ],
          cursor: { previous: null, next: null },
        })
      }
      if (parsed.pathname === '/api/session/ses_page/interrupt') {
        return json({ ok: true })
      }
      return json({ data: [] })
    }) as unknown as typeof fetch
    const client = new OpenCodeClient({ ...BASE_CONFIG }, fetchImpl)
    const messages = await client.getMessages('ses_page')
    expect(messages.map((message) => message.content)).toEqual([
      'First question',
      'First answer',
      'Second question',
      'Second answer',
    ])
    expect(calls.some((call) => call.includes('cursor=cur-1'))).toBe(true)

    const baseline = await client.latestAssistantMessageId('ses_page')
    expect(baseline).toBe('m2')
    await client.interruptSession('ses_page')
    expect(calls.some((call) => call.endsWith('/api/session/ses_page/interrupt'))).toBe(true)
  })

  it('reports a 502 error when OpenCode is unreachable', async () => {
    const fetchImpl = vi.fn(async () => {
      throw new TypeError('fetch failed')
    }) as unknown as typeof fetch
    const client = new OpenCodeClient({ ...BASE_CONFIG }, fetchImpl)
    await expect(client.createSession({ title: 'x', model: 'deepseek-v4.1-flash' })).rejects.toMatchObject({
      status: 502,
      code: 'opencode_unreachable',
    })
  })
})
