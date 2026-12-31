import { createHash } from 'node:crypto'
import { DEMO_HISTORY, DEMO_MODELS, DEMO_USAGE } from '../src/lib/demo/demoData.ts'
import {
  QUESTION_ONLY_FILE_NAME,
  type AiRequestPayload,
  type AiStreamEvent,
  type ChatImage,
  type ChatMessage,
  type SessionSummary,
  type UsageResponse,
} from '../src/lib/ai/types.ts'
import type { AuditSummary, AuditTypeCount, Severity } from '../src/lib/security/types.ts'
import { stripControlChars } from '../src/lib/security/text.ts'
import { HttpError } from './errors.ts'

const DEMO_USAGE_RESPONSE: UsageResponse = DEMO_USAGE as UsageResponse

const DEMO_RESPONSE_IMAGE: ChatImage = {
  mimeType: 'image/png',
  alt: 'Synthetic demo chart (locally simulated)',
  dataBase64: [
    'iVBORw0KGgoAAAANSUhEUgAAAeAAAADwCAYAAADYdbe6AAAGa0lEQVR42u3VrQ2AMBgGYcZAIDEkTMUWrECYD88IGIIrCo9p',
    '05/nklugb/Nd1w9jIEmSae08AkmSAkySpACTJEkBJklSgEmSpACTJCnAJElSgEmSFGCSJCnAJEkKMEmSAkySJAWYJEkBJkmS',
    'AkySpACTJEkBJklSgEmSpACTJCnAJEkKMEmSFGCSJAWYJEkKMEmSAkySJAWYJEkBJkmSAkySpACTJCnAJElSgEmSFGCSJCnA',
    'JEkWGuBzmwNJkkyrAJMkKcAkSQowSZKMFeDnvgJJkkyrAJMkKcAkSQowSZIUYJIkBZgkSQowSZICTJIkBZgkSQEmSZICTJKk',
    'AJMkKcAkSVKASZIUYJIkKcAkSQowSZIUYJIkBZgkSQowSZIC/AkAQAwEWIABAAIswAAAARZgAQYACLAAAwAEWIABABBgAQYA',
    'CLAAAwAgwAIMABBgAQYAQIAFGAAgwAIMABBgARZgAIAACzAAQIAFGAAAARZgAIAACzAAAAIswAAAARZgAAAEWIABAAIswAAA',
    'ARZgAQYACLAAAwAEWIABABBgAQYACLAAAwAgwAIMABBgAQYAQIAFGAAgwAIMABBgARZgAIAACzAAQIAFGAAAARZgAIAACzAA',
    'AAIswAAAARZgAAAEWIABAAIswAAQg2nZsxACLMAABFiABViAAUCABViABRiAAAuwAAswAAiwAAswAAiwAAuwAAOAAAuwAAOA',
    'AAuwAAswAAiwAAswAAiwAAuwAAMQYAEWYAEGAAEWYAEWYAACLMACLMAAIMACLMCAA+6A289+AizAgAMO+wmwAAMOuANuP/sJ',
    'sAADDjjsJ8ACDDjgDrj97CfAAgw44PaznwALMOCAO+D2gwALMOCA289+AizAgAPugNvvH8c6Z6EACzDggEOABViAAQdcgO0n',
    'wAIswIADbj8BFmABBhxwAbafAAuwAAMCbD8BFmABdgAccPvZz34CLMAC7ADYz372E2ABFmAHwAG3H+wnwAIMB8B+9rOfAAuw',
    'ADsADrj9IMACLMBwwO1nP/sJsAALsAPggNuvzgNuPwEWYAiw/RxwAbafAAuwAy7A9hNg+wmwADvgAmw/B1yA7SfAAuyAw34C',
    'bD8BFmAHXIDt54ALsAALsAA7AHDABdh+AizADrgA288Bt58ACzAcAPs54AJsPwEWYAdcgO3ngNtPgAUYDoADbj/72U+ABViA',
    'HQD72c9+AizAcAAccPvZz34CLMAC7ADYz372E2ABFmAHwAG3n/0EWIAF2AFwwO1nP/sJsAALsAPggNvPfgIswHAAHHD72c9+',
    'AizAAuwAOOD2s58ACzAcAAfcfvaznwCXGGAHwAGwn/3sJ8ACLMAOgP3sZz/7CbAAOwAOgP3sZz8BFmAfyAGwn/3sZz8BFmAH',
    'wAGwn/3sJ8AC7AA4APazn/3sJ8AC7AA4APazn/0EWIAdAAfAfvazn/0EWIAdAPvZz372E2ABdgAcAPvZz34CLMAC7ADYz372',
    's58AC7AD4ADYz372E2ABFmAHwH72s5/9BFiAHQAHwH72s58AC7AD4ADYz372s58AC7AD4ADYz372E2ABdgAcAPvZz372E2AB',
    'dgDsZz/72U+ABdgBcADsZz/7CbAAC7ADYD/72c9+AizADoADYD/72U+ABViAHQD72c9+9hNgAXYAHAD72c9+AizADoADYD/7',
    '2c9+AizADoADYD/72U+ABdgBcADsZz/72U+ABdgBsJ/97Gc/ARZgB8ABsJ/97CfAAizADoD97Gc/+wmwADsADoD97Gc/ARZg',
    'AXYA7Gc/+9lPgAXYAXAA7Gc/+wmwAPtADoD97Gc/+wmwADsADoD97Gc/ARZgB8ABsJ/97Gc/ARZgB8B+9rOf/QRYgB0AB8B+',
    '9rOf/QRYgB0A+9nPfvYT4PYCDABoEwEWYACAAAswAECABViAAQACLMAAAAEWYAAABFiAAQACLMAAAAiwAAMABFiAAQAQYAEG',
    'AAhwlgEmSbIFBZgkSQEmSVKASZKkAJMkKcAkSVKASZIUYJIkKcAkSQowSZIUYJIkBZgkSQEmSZICTJKkAJMkSQEmSVKASZKk',
    'AJMkKcAkSVKASZIUYJIkBZgkSQowSZICTJIkBZgkSQEmSZICTJKkAJMkSQEmSVKASZIUYJIkKcAkSQowSZIUYJIkBZgkSQow',
    'SZICTJIkBZgkSQEmSVKASZKkAJMkWacvEcFUC4pP2UMAAAAASUVORK5CYII=',
  ].join(''),
}

const DEMO_IMAGE_REQUEST = /\b(picture|image|photo|diagram|chart|graph|draw|illustrate|visuali[sz]e)\b/i

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms))
}

function demoHash(seed: string): string {
  return createHash('sha256').update(seed).digest('hex')
}

function mapHistoryAudit(entry: (typeof DEMO_HISTORY)[number]): AuditSummary {
  const profile =
    entry.audit.profile === 'strict' || entry.audit.profile === 'internal' || entry.audit.profile === 'custom'
      ? entry.audit.profile
      : 'balanced'
  const byType: AuditTypeCount[] = entry.audit.rules.slice(0, 12).map((rule) => ({
    type: rule,
    label: rule,
    category: 'credential',
    severity: 'high' as Severity,
    total: 1,
    redacted: entry.audit.redacted > 0 ? 1 : 0,
    kept: entry.audit.kept > 0 ? 1 : 0,
    falsePositive: 0,
    unreviewed: 0,
  }))
  return {
    version: 1,
    generatedAt: entry.updatedAt,
    fileName: entry.fileName,
    format: entry.fileName.endsWith('.har') ? 'har' : 'text',
    originalBytes: 0,
    sanitizedBytes: 0,
    originalSha256: demoHash(`${entry.id}:original`),
    sanitizedSha256: entry.artifactSha256,
    policy: {
      profile,
      pii: { emails: true, usernames: false, ips: false, hostnames: false },
      entropy: { enabled: true, threshold: 4.5, minLength: 24 },
      customRules: [],
      allowlistCount: entry.audit.falsePositive,
    },
    counts: {
      total: entry.audit.total,
      redacted: entry.audit.redacted,
      kept: entry.audit.kept,
      falsePositive: entry.audit.falsePositive,
      unreviewed: 0,
      unreviewedHighConfidence: entry.audit.unreviewedHighConfidence,
    },
    byType,
    placeholders: entry.audit.redacted,
    duplicateValues: 0,
    manualEditsRescanned: true,
    serverVerification: {
      verifiedAt: entry.updatedAt,
      passed: true,
      remainingFindings: entry.audit.kept,
      allowlistedFindings: entry.audit.falsePositive,
      remainingByType: {},
    },
  }
}

interface DemoRecord {
  summary: SessionSummary
  messages: ChatMessage[]
}

export class DemoStore {
  private readonly sessions = new Map<string, DemoRecord>()

  constructor() {
    for (const entry of DEMO_HISTORY) {
      const summary: SessionSummary = {
        id: entry.id,
        title: entry.title,
        project: 'demo',
        model: entry.model,
        fileName: entry.fileName,
        artifactSha256: entry.artifactSha256,
        createdAt: entry.createdAt,
        updatedAt: entry.updatedAt,
        demo: true,
        audit: mapHistoryAudit(entry),
      }
      this.sessions.set(entry.id, {
        summary,
        messages: entry.messages.map((message) => ({ ...message })),
      })
    }
  }

  list(): SessionSummary[] {
    return [...this.sessions.values()]
      .map((record) => record.summary)
      .sort((left, right) => right.createdAt.localeCompare(left.createdAt))
  }

  get(id: string): DemoRecord | null {
    return this.sessions.get(id) ?? null
  }

  delete(id: string): boolean {
    return this.sessions.delete(id)
  }

  create(summary: SessionSummary): void {
    this.sessions.set(summary.id, { summary, messages: [] })
  }

  appendMessage(id: string, message: ChatMessage): void {
    const record = this.sessions.get(id)
    if (!record) return
    record.messages.push(message)
    record.summary.updatedAt = new Date().toISOString()
  }
}

export function demoModelsResponse(): { demo: true; models: typeof DEMO_MODELS; defaultModel: string } {
  return {
    demo: true,
    models: DEMO_MODELS,
    defaultModel: DEMO_MODELS.find((model) => model.default)?.id ?? DEMO_MODELS[0]?.id ?? 'deepseek-v4.1-flash',
  }
}

export function demoUsageResponse(): UsageResponse {
  return { ...DEMO_USAGE_RESPONSE, usage: DEMO_USAGE_RESPONSE.usage ? { ...DEMO_USAGE_RESPONSE.usage } : null }
}

function cleanText(value: unknown, max: number): string {
  return typeof value === 'string' ? stripControlChars(value, ' ').trim().slice(0, max) : ''
}

function buildDemoAudit(payload: AiRequestPayload, fileName: string, sha256: string): AuditSummary {
  const questionOnly = fileName === QUESTION_ONLY_FILE_NAME
  const incoming = payload.audit
  const countsIn = incoming?.counts
  const counts = {
    total: !questionOnly && Number.isFinite(countsIn?.total) ? Math.max(0, Math.floor(Number(countsIn?.total))) : 0,
    redacted:
      !questionOnly && Number.isFinite(countsIn?.redacted) ? Math.max(0, Math.floor(Number(countsIn?.redacted))) : 0,
    kept: !questionOnly && Number.isFinite(countsIn?.kept) ? Math.max(0, Math.floor(Number(countsIn?.kept))) : 0,
    falsePositive:
      !questionOnly && Number.isFinite(countsIn?.falsePositive)
        ? Math.max(0, Math.floor(Number(countsIn?.falsePositive)))
        : 0,
    unreviewed: 0,
    unreviewedHighConfidence: 0,
  }
  const byType: AuditTypeCount[] =
    !questionOnly && Array.isArray(incoming?.byType)
      ? incoming.byType.slice(0, 100).map((item) => ({
          type: cleanText(item.type, 80) || 'secret',
          label: cleanText(item.label, 100) || 'Secret',
          category: item.category ?? 'credential',
          severity: item.severity ?? 'high',
          total: Math.max(0, Math.floor(Number(item.total) || 0)),
          redacted: Math.max(0, Math.floor(Number(item.redacted) || 0)),
          kept: Math.max(0, Math.floor(Number(item.kept) || 0)),
          falsePositive: Math.max(0, Math.floor(Number(item.falsePositive) || 0)),
          unreviewed: 0,
        }))
      : []
  const profile =
    payload.policy?.profile === 'strict' ||
    payload.policy?.profile === 'internal' ||
    payload.policy?.profile === 'custom'
      ? payload.policy.profile
      : 'balanced'
  const now = new Date().toISOString()
  return {
    version: 1,
    generatedAt: now,
    fileName,
    format: questionOnly ? 'text' : (payload.format ?? 'text'),
    originalBytes: questionOnly ? 0 : Math.max(0, Math.floor(Number(payload.originalBytes) || 0)),
    sanitizedBytes: questionOnly ? 0 : Math.max(0, Math.floor(Number(payload.audit?.sanitizedBytes) || 0)),
    originalSha256: questionOnly
      ? ''
      : typeof payload.originalSha256 === 'string' && /^[a-f0-9]{64}$/i.test(payload.originalSha256)
        ? payload.originalSha256.toLowerCase()
        : demoHash(`${fileName}:original`),
    sanitizedSha256: questionOnly ? '' : sha256,
    policy: {
      profile,
      pii: payload.policy?.pii ?? { emails: true, usernames: false, ips: false, hostnames: false },
      entropy: payload.policy?.entropy ?? { enabled: true, threshold: 4.5, minLength: 24 },
      customRules: (payload.policy?.customRules ?? []).slice(0, 20).map((rule) => ({
        id: cleanText(rule.id, 80),
        name: cleanText(rule.name, 80),
        severity: rule.severity,
        placeholderType: cleanText(rule.placeholderType, 40),
      })),
      allowlistCount: Array.isArray(payload.allowlistHashes) ? payload.allowlistHashes.length : 0,
    },
    counts,
    byType,
    placeholders: !questionOnly && incoming?.placeholders ? Math.max(0, Math.floor(Number(incoming.placeholders))) : 0,
    duplicateValues:
      !questionOnly && incoming?.duplicateValues ? Math.max(0, Math.floor(Number(incoming.duplicateValues))) : 0,
    manualEditsRescanned: !questionOnly,
    serverVerification: {
      verifiedAt: now,
      passed: true,
      remainingFindings: counts.kept,
      allowlistedFindings: counts.falsePositive,
      remainingByType: {},
    },
  }
}

function buildDemoAnswer(
  payload: AiRequestPayload,
  modelName: string,
  fileName: string,
  audit: AuditSummary,
): string {
  const question = cleanText(payload.question, 600)
  if (fileName === QUESTION_ONLY_FILE_NAME) {
    return [
      `Demo response (simulated locally — no OpenCode request was made and no uploaded content left this container).`,
      '',
      `Model: ${modelName}`,
      'Evidence: none (question only)',
      `Question: ${question}`,
      '',
      'No evidence file was attached. In live mode, only your question text would be sent to the selected model, with no file attachment and no workspace artifact.',
      '',
      'Add one or more evidence files if you want an analysis grounded in sanitized logs, HAR captures, binary static reports or a multi-file bundle.',
    ].join('\n')
  }
  const counts = audit.counts
  const topTypes = audit.byType
    .slice()
    .sort((left, right) => right.total - left.total)
    .slice(0, 4)
    .map((item) => `${item.total} × ${item.label}`)
    .join(', ')
  return [
    `Demo response (simulated locally — no OpenCode request was made and no uploaded content left this container).`,
    '',
    `Model: ${modelName}`,
    `Evidence: ${fileName}`,
    `Question: ${question}`,
    '',
    `The approval summary reports ${counts.total} findings: ${counts.redacted} redacted with typed placeholders, ${counts.kept} kept, and ${counts.falsePositive} marked false positive.${topTypes ? ` Leading categories: ${topTypes}.` : ''}`,
    '',
    'In this demo, the sanitized artifact would be written to the isolated OpenCode workspace and attached by file:// URI. The model would receive only the question, the approved sanitized text, and typed placeholders such as [REDACTED:API_KEY_1]. Raw originals, secret values and placeholder mapping tables are never sent.',
    '',
    'Ask about a specific placeholder or finding in the full (non-demo) mode to get an analysis grounded in the approved evidence.',
  ].join('\n')
}

export async function simulateDemoRequest(
  payload: AiRequestPayload,
  store: DemoStore,
  emit: (event: AiStreamEvent) => void,
  streaming: boolean,
): Promise<{
  appSessionId: string
  opencodeSessionId: string | null
  answer: string
  images?: ChatImage[]
  audit: AuditSummary
  demo: true
}> {
  const question = cleanText(payload.question, 4000)
  if (!question) throw new HttpError(400, 'question_required', 'A question is required.')
  const model = DEMO_MODELS.find((candidate) => candidate.id === payload.model)
  if (!model) throw new HttpError(400, 'model_not_found', 'The requested model is not available in the demo catalog.')
  const fileName = cleanText(payload.fileName, 160) || QUESTION_ONLY_FILE_NAME
  const questionOnly = fileName === QUESTION_ONLY_FILE_NAME
  const sha256 = questionOnly
    ? ''
    : typeof payload.sha256 === 'string' && /^[a-f0-9]{64}$/i.test(payload.sha256)
      ? payload.sha256.toLowerCase()
      : demoHash(`${fileName}:${Date.now()}`)
  const audit = buildDemoAudit(payload, fileName, sha256)

  const existing = typeof payload.sessionId === 'string' ? store.get(payload.sessionId) : null
  const now = new Date().toISOString()
  let record = existing
  if (!record) {
    const id = `demo-${crypto.randomUUID()}`
    const summary: SessionSummary = {
      id,
      title: `${fileName} · ${model.name} · ${now.slice(0, 10)}`,
      project: cleanText(payload.project, 80) || 'demo',
      model: model.id,
      fileName,
      artifactSha256: sha256,
      createdAt: now,
      updatedAt: now,
      demo: true,
      audit,
    }
    store.create(summary)
    record = store.get(id) as DemoRecord
  }
  const baseAnswer = buildDemoAnswer(payload, model.name, fileName, audit)
  const images = DEMO_IMAGE_REQUEST.test(question) ? [DEMO_RESPONSE_IMAGE] : []
  const answer = images.length
    ? `${baseAnswer}\n\nA synthetic demo image is included below to show inline response image rendering (no external request).`
    : baseAnswer
  store.appendMessage(record.summary.id, { role: 'user', content: question })
  store.appendMessage(record.summary.id, {
    role: 'assistant',
    content: answer,
    ...(images.length > 0 ? { images } : {}),
  })

  emit({
    type: 'session',
    appSessionId: record.summary.id,
    opencodeSessionId: null,
    artifactSha256: sha256,
    demo: true,
  })

  if (streaming) {
    const lines = answer.split('\n')
    let accumulated = ''
    for (const line of lines) {
      accumulated += (accumulated ? '\n' : '') + line
      emit({ type: 'delta', text: accumulated })
      await sleep(25)
    }
  } else {
    emit({ type: 'delta', text: answer })
  }
  emit({
    type: 'done',
    appSessionId: record.summary.id,
    answer,
    ...(images.length > 0 ? { images } : {}),
    audit,
    demo: true,
  })
  return {
    appSessionId: record.summary.id,
    opencodeSessionId: null,
    answer,
    ...(images.length > 0 ? { images } : {}),
    audit,
    demo: true,
  }
}

export function demoSessionDetail(store: DemoStore, id: string): { session: SessionSummary; messages: ChatMessage[] } | null {
  const record = store.get(id)
  if (!record) return null
  return { session: record.summary, messages: record.messages }
}
