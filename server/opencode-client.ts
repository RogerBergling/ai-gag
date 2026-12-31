import type { ChatImage, ChatMessage } from '../src/lib/ai/types.ts'
import {
  MAX_RESPONSE_IMAGES,
  extractImagesFromMessageParts,
  extractInlineDataImages,
} from '../src/lib/responseImages.ts'
import type { OpenCodeConfig } from './config.ts'
import { OpenCodeError } from './errors.ts'

export interface OpenCodeSessionInfo {
  id: string
}

export interface OpenCodeAssistantResult {
  answer: string
  images?: ChatImage[]
  messageId: string | null
  cost: number | null
  usage: Record<string, unknown> | null
}

export interface OpenCodeClientLike {
  createSession(input: { title: string; model: string }): Promise<OpenCodeSessionInfo>
  switchModel(sessionId: string, model: string): Promise<void>
  prompt(input: {
    sessionId: string
    text: string
    fileUri?: string
    fileName?: string
    description?: string
  }): Promise<{ id: string | null; created: number }>
  latestAssistantMessageId(sessionId: string): Promise<string | null>
  waitForAnswer(input: {
    sessionId: string
    since: number
    excludeMessageIds?: string[]
    onUpdate?: (text: string) => void
    signal?: AbortSignal
  }): Promise<OpenCodeAssistantResult>
  interruptSession(sessionId: string): Promise<void>
  getMessages(sessionId: string): Promise<ChatMessage[]>
  deleteSession(sessionId: string): Promise<void>
  health(): Promise<{ ok: boolean; version?: string }>
}

interface AssistantMessage {
  id?: string
  type?: string
  time?: { created?: number; completed?: number; streamed?: number }
  content?: Array<Record<string, unknown> & { type?: string; text?: string }>
  error?: { message?: string; type?: string; status?: number } | null
  cost?: number | null
  tokens?: Record<string, unknown> | null
}

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms))
}

function messageText(message: AssistantMessage): string {
  if (!Array.isArray(message.content)) return ''
  return message.content
    .filter((part) => part?.type === 'text' && typeof part.text === 'string')
    .map((part) => part.text as string)
    .join('')
}

function assistantTextAndImages(message: AssistantMessage): { text: string; images: ChatImage[] } {
  const inline = extractInlineDataImages(messageText(message))
  const combined = [...extractImagesFromMessageParts(message.content), ...inline.images]
  const seen = new Set<string>()
  const images: ChatImage[] = []
  for (const image of combined) {
    const key = `${image.mimeType}:${image.dataBase64}`
    if (seen.has(key)) continue
    seen.add(key)
    images.push(image)
    if (images.length >= MAX_RESPONSE_IMAGES) break
  }
  return { text: inline.text, images }
}

function extractQuestion(text: string): string {
  const match = /<question>([\s\S]*?)<\/question>/i.exec(text)
  if (match && typeof match[1] === 'string') return match[1].trim()
  return text.slice(0, 4000)
}

function lastAssistantFromPage(payload: unknown, excludedIds: Set<string> = new Set()): AssistantMessage | null {
  if (!payload || typeof payload !== 'object') return null
  const record = payload as Record<string, unknown>
  const data = Array.isArray(record.data) ? record.data : []
  let latest: AssistantMessage | null = null
  for (const item of data) {
    if (!item || typeof item !== 'object') continue
    const message = item as AssistantMessage
    if (message.type !== 'assistant') continue
    if (message.id && excludedIds.has(message.id)) continue
    if (!latest) latest = message
    else if ((message.time?.created ?? 0) > (latest.time?.created ?? 0)) latest = message
  }
  return latest
}

export class OpenCodeClient implements OpenCodeClientLike {
  private readonly config: OpenCodeConfig
  private readonly fetchImpl: typeof fetch

  constructor(config: OpenCodeConfig, fetchImpl: typeof fetch = fetch) {
    this.config = config
    this.fetchImpl = fetchImpl
  }

  private headers(includeJson = false): Record<string, string> {
    const token = Buffer.from(`opencode:${this.config.password}`, 'utf8').toString('base64')
    return {
      Authorization: `Basic ${token}`,
      Accept: 'application/json',
      ...(includeJson ? { 'Content-Type': 'application/json' } : {}),
    }
  }

  private async request(pathname: string, init: RequestInit = {}, timeoutMs?: number): Promise<Response> {
    const url = `${this.config.serverUrl}${pathname}`
    let response: Response
    try {
      response = await this.fetchImpl(url, {
        ...init,
        headers: { ...this.headers(init.body !== undefined), ...(init.headers ?? {}) },
        signal: init.signal ?? AbortSignal.timeout(timeoutMs ?? this.config.timeoutMs),
      })
    } catch (error) {
      const message = error instanceof Error ? error.message : 'network failure'
      const timedOut = error instanceof Error && (error.name === 'TimeoutError' || error.name === 'AbortError' || /timeout|aborted/i.test(message))
      throw new OpenCodeError(
        timedOut ? 504 : 502,
        timedOut ? 'opencode_timeout' : 'opencode_unreachable',
        timedOut
          ? `OpenCode did not answer within ${Math.round((timeoutMs ?? this.config.timeoutMs) / 1000)}s.`
          : 'OpenCode server could not be reached.',
      )
    }
    return response
  }

  private async requestJson(pathname: string, init: RequestInit = {}, timeoutMs?: number): Promise<unknown> {
    const response = await this.request(pathname, init, timeoutMs)
    const text = await response.text()
    let payload: unknown = null
    if (text) {
      try {
        payload = JSON.parse(text)
      } catch {
        payload = null
      }
    }
    if (!response.ok) {
      const detail = upstreamErrorDetail(payload, response.status)
      throw new OpenCodeError(502, 'opencode_error', detail)
    }
    return payload
  }

  async health(): Promise<{ ok: boolean; version?: string }> {
    try {
      const payload = await this.requestJson('/api/info', { method: 'GET' }, 5000)
      const record = payload && typeof payload === 'object' ? (payload as Record<string, unknown>) : {}
      return { ok: true, ...(typeof record.version === 'string' ? { version: record.version } : {}) }
    } catch {
      return { ok: false }
    }
  }

  async createSession(input: { title: string; model: string }): Promise<OpenCodeSessionInfo> {
    const payload = await this.requestJson('/api/session', {
      method: 'POST',
      body: JSON.stringify({
        title: input.title.slice(0, 140),
        model: { providerID: 'opencode-go', id: input.model },
      }),
    })
    const record = payload && typeof payload === 'object' ? (payload as Record<string, unknown>) : {}
    const data = record.data && typeof record.data === 'object' ? (record.data as Record<string, unknown>) : {}
    const id = typeof data.id === 'string' ? data.id : ''
    if (!id) throw new OpenCodeError(502, 'opencode_session_failed', 'OpenCode did not return a session ID.')
    return { id }
  }

  async switchModel(sessionId: string, model: string): Promise<void> {
    await this.requestJson(`/api/session/${encodeURIComponent(sessionId)}/model`, {
      method: 'POST',
      body: JSON.stringify({ model: { providerID: 'opencode-go', id: model } }),
    })
  }

  async prompt(input: {
    sessionId: string
    text: string
    fileUri?: string
    fileName?: string
    description?: string
  }): Promise<{ id: string | null; created: number }> {
    const body: Record<string, unknown> = { text: input.text }
    if (input.fileUri) {
      body.files = [
        {
          uri: input.fileUri,
          name: input.fileName ?? 'sanitized-evidence.txt',
          description: input.description ?? 'Approved sanitized evidence artifact',
        },
      ]
    }
    const payload = await this.requestJson(`/api/session/${encodeURIComponent(input.sessionId)}/prompt`, {
      method: 'POST',
      body: JSON.stringify(body),
    })
    const record = payload && typeof payload === 'object' ? (payload as Record<string, unknown>) : {}
    const data = record.data && typeof record.data === 'object' ? (record.data as Record<string, unknown>) : {}
    const id = typeof data.id === 'string' ? data.id : null
    const time = data.time && typeof data.time === 'object' ? (data.time as Record<string, unknown>) : {}
    const created = typeof time.created === 'number' ? time.created : Date.now()
    return { id, created }
  }

  async latestAssistantMessageId(sessionId: string): Promise<string | null> {
    const payload = await this.requestJson(
      `/api/session/${encodeURIComponent(sessionId)}/message?order=desc&limit=5`,
      { method: 'GET' },
      10_000,
    )
    if (!payload || typeof payload !== 'object') return null
    const data = (payload as Record<string, unknown>).data
    if (!Array.isArray(data)) return null
    for (const item of data) {
      if (!item || typeof item !== 'object') continue
      const message = item as AssistantMessage
      if (message.type === 'assistant' && typeof message.id === 'string') return message.id
    }
    return null
  }

  async interruptSession(sessionId: string): Promise<void> {
    try {
      await this.request(
        `/api/session/${encodeURIComponent(sessionId)}/interrupt`,
        { method: 'POST', body: '{}' },
        10_000,
      )
    } catch {
      // Best effort: cancellation must not mask the original error or hang.
    }
  }

  async waitForAnswer(input: {
    sessionId: string
    since: number
    excludeMessageIds?: string[]
    onUpdate?: (text: string) => void
    signal?: AbortSignal
  }): Promise<OpenCodeAssistantResult> {
    const started = Date.now()
    let lastText = ''
    let lastMessage: AssistantMessage | null = null
    const excludedIds = new Set(input.excludeMessageIds ?? [])
    const deadline = started + this.config.timeoutMs
    while (Date.now() < deadline) {
      if (input.signal?.aborted) {
        throw new OpenCodeError(499, 'cancelled', 'The request was cancelled.')
      }
      let payload: unknown
      try {
        payload = await this.requestJson(
          `/api/session/${encodeURIComponent(input.sessionId)}/message?order=desc&limit=10`,
          { method: 'GET', ...(input.signal ? { signal: input.signal } : {}) },
          15_000,
        )
      } catch (error) {
        if (error instanceof OpenCodeError && error.code === 'cancelled') throw error
        if (input.signal?.aborted) {
          throw new OpenCodeError(499, 'cancelled', 'The request was cancelled.')
        }
        await sleep(400)
        continue
      }
      const assistant = lastAssistantFromPage(payload, excludedIds)
      // A new assistant message must be created at or after the prompt was
      // accepted. Excluding the previous assistant ID prevents rapid follow-ups
      // from returning the previous answer during the polling race.
      if (assistant && (assistant.time?.created ?? 0) >= input.since) {
        lastMessage = assistant
        const { text, images } = assistantTextAndImages(assistant)
        if (text && text !== lastText) {
          lastText = text
          input.onUpdate?.(text)
        }
        if (assistant.error) {
          const errorMessage = assistant.error.message || assistant.error.type || 'The model returned an error.'
          throw new OpenCodeError(
            502,
            'opencode_failed',
            sanitizeUpstreamMessage(`${assistant.error.type ? `${assistant.error.type}: ` : ''}${errorMessage}`),
          )
        }
        if (typeof assistant.time?.completed === 'number') {
          if (!text.trim() && images.length === 0) {
            throw new OpenCodeError(502, 'opencode_empty', 'OpenCode returned an empty answer.')
          }
          return {
            answer: text,
            ...(images.length > 0 ? { images } : {}),
            messageId: assistant.id ?? null,
            cost: typeof assistant.cost === 'number' ? assistant.cost : null,
            usage: assistant.tokens ?? null,
          }
        }
      }
      await sleep(450)
    }
    if (lastMessage) {
      const { text, images } = assistantTextAndImages(lastMessage)
      if (text.trim() || images.length > 0) {
        return {
          answer: text,
          ...(images.length > 0 ? { images } : {}),
          messageId: lastMessage.id ?? null,
          cost: typeof lastMessage.cost === 'number' ? lastMessage.cost : null,
          usage: lastMessage.tokens ?? null,
        }
      }
    }
    throw new OpenCodeError(
      504,
      'opencode_timeout',
      `OpenCode did not finish within ${Math.round(this.config.timeoutMs / 1000)}s.`,
    )
  }

  async getMessages(sessionId: string): Promise<ChatMessage[]> {
    const messages: ChatMessage[] = []
    let cursor: string | null = null
    for (let page = 0; page < 10; page += 1) {
      const query = cursor
        ? `?limit=200&cursor=${encodeURIComponent(cursor)}`
        : '?order=asc&limit=200'
      const payload = await this.requestJson(
        `/api/session/${encodeURIComponent(sessionId)}/message${query}`,
        { method: 'GET' },
        20_000,
      )
      const record = payload && typeof payload === 'object' ? (payload as Record<string, unknown>) : {}
      const data = Array.isArray(record.data) ? record.data : []
      for (const item of data) {
        if (!item || typeof item !== 'object') continue
        const message = item as Record<string, unknown>
        if (message.type === 'user' && typeof message.text === 'string') {
          messages.push({ role: 'user', content: extractQuestion(message.text) })
        } else if (message.type === 'assistant') {
          const { text, images } = assistantTextAndImages(message as unknown as AssistantMessage)
          if (text.trim() || images.length > 0) {
            messages.push({ role: 'assistant', content: text, ...(images.length > 0 ? { images } : {}) })
          }
        }
      }
      const cursorRecord =
        record.cursor && typeof record.cursor === 'object' ? (record.cursor as Record<string, unknown>) : null
      const next = typeof cursorRecord?.next === 'string' && cursorRecord.next.length > 0 ? cursorRecord.next : null
      if (!next || next === cursor) break
      cursor = next
    }
    return messages.slice(-80)
  }

  async deleteSession(sessionId: string): Promise<void> {
    try {
      await this.request(`/api/session/${encodeURIComponent(sessionId)}`, { method: 'DELETE' }, 15_000)
    } catch {
      // Best-effort: deleting local metadata must still work if OpenCode is down.
    }
  }
}

export function upstreamErrorDetail(payload: unknown, status: number): string {
  const record = payload && typeof payload === 'object' ? (payload as Record<string, unknown>) : null
  const error = record?.error
  let detail = `OpenCode request failed (HTTP ${status}).`
  if (typeof error === 'string') detail = error
  else if (error && typeof error === 'object') {
    const nested = error as Record<string, unknown>
    const type = typeof nested.type === 'string' ? nested.type : ''
    const message = typeof nested.message === 'string' ? nested.message : ''
    if (message) detail = `${type ? `${type}: ` : ''}${message}`
    else if (type) detail = type
  } else if (record && typeof record.message === 'string') {
    detail = record.message
  }
  return sanitizeUpstreamMessage(detail)
}

function sanitizeUpstreamMessage(value: string): string {
  return value.replace(/\s+/g, ' ').trim().slice(0, 240) || 'OpenCode request failed.'
}
