import type {
  AiAnswerResponse,
  AiRequestPayload,
  AiStreamEvent,
  ModelsResponse,
  PublicConfig,
  SessionDetail,
  SessionSummary,
  UsageResponse,
} from './types.ts'

async function parseError(response: Response): Promise<Error> {
  try {
    const payload = (await response.json()) as { error?: unknown; code?: unknown }
    if (typeof payload.error === 'string' && payload.error.trim()) return new Error(payload.error)
  } catch {
    // ignore invalid error body
  }
  return new Error(`Request failed with HTTP ${response.status}.`)
}

async function getJson<T>(path: string): Promise<T> {
  const response = await fetch(path, {
    method: 'GET',
    headers: { Accept: 'application/json' },
    cache: 'no-store',
  })
  if (!response.ok) throw await parseError(response)
  return (await response.json()) as T
}

export function getConfig(): Promise<PublicConfig> {
  return getJson<PublicConfig>('/api/config')
}

export function getModels(): Promise<ModelsResponse> {
  return getJson<ModelsResponse>('/api/models')
}

export function getUsage(): Promise<UsageResponse> {
  return getJson<UsageResponse>('/api/usage')
}

export async function getSessions(): Promise<SessionSummary[]> {
  const result = await getJson<{ sessions: SessionSummary[] }>('/api/sessions')
  return result.sessions
}

export function getSessionDetail(id: string): Promise<SessionDetail> {
  return getJson<SessionDetail>(`/api/sessions/${encodeURIComponent(id)}`)
}

export async function deleteSession(id: string): Promise<void> {
  const response = await fetch(`/api/sessions/${encodeURIComponent(id)}`, {
    method: 'DELETE',
    headers: { Accept: 'application/json' },
  })
  if (!response.ok) throw await parseError(response)
}

export async function askAi(payload: AiRequestPayload): Promise<AiAnswerResponse> {
  const response = await fetch('/api/ai/ask', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
    body: JSON.stringify(payload),
  })
  if (!response.ok) throw await parseError(response)
  return (await response.json()) as AiAnswerResponse
}

export async function streamAi(
  payload: AiRequestPayload,
  onEvent: (event: Exclude<AiStreamEvent, { type: 'error' }>) => void,
  signal?: AbortSignal,
): Promise<void> {
  const response = await fetch('/api/ai/stream', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Accept: 'text/event-stream' },
    body: JSON.stringify(payload),
    ...(signal ? { signal } : {}),
  })
  if (!response.ok) throw await parseError(response)
  if (!response.body) throw new Error('Streaming response body is not available.')
  const reader = response.body.getReader()
  const decoder = new TextDecoder()
  let buffer = ''
  try {
    for (;;) {
      const { value, done } = await reader.read()
      if (done) break
      buffer += decoder.decode(value, { stream: true }).replace(/\r\n/g, '\n')
      let boundary = buffer.indexOf('\n\n')
      while (boundary >= 0) {
        const chunk = buffer.slice(0, boundary)
        buffer = buffer.slice(boundary + 2)
        for (const line of chunk.split('\n')) {
          if (!line.startsWith('data:')) continue
          const raw = line.slice(5).trim()
          if (!raw) continue
          let event: AiStreamEvent | { type: 'ping'; at?: string }
          try {
            event = JSON.parse(raw) as AiStreamEvent | { type: 'ping'; at?: string }
          } catch {
            continue
          }
          if (event.type === 'ping') continue
          if (event.type === 'error') throw new Error(event.message)
          onEvent(event)
        }
        boundary = buffer.indexOf('\n\n')
      }
    }
  } finally {
    reader.releaseLock()
  }
}
