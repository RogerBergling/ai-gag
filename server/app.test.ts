import { afterEach, describe, expect, it } from 'vitest'
import fs from 'node:fs/promises'
import os from 'node:os'
import path from 'node:path'
import type { AddressInfo } from 'node:net'
import { createApp, type AppDeps, type AppLogger } from './app.ts'
import { loadConfig } from './config.ts'
import { DemoStore } from './demo.ts'
import type { OpenCodeClientLike } from './opencode-client.ts'
import { MetadataStore } from './store.ts'
import { WorkspaceManager } from './workspace.ts'
import { analyzeBinaryDocument } from '../src/lib/binary/analyze.ts'
import { buildEvidenceBundle } from '../src/lib/bundle.ts'
import { analyzeDocument, redactDocument } from '../src/lib/security/engine.ts'
import { defaultPolicy } from '../src/lib/security/policy.ts'
import type { PublicModel } from '../src/lib/ai/types.ts'
import {
  DEMO_EMAIL,
  DEMO_JWT,
  DEMO_PASSWORD,
  DEMO_SESSION_COOKIE,
  DEMO_SK_KEY,
  buildDemoHar,
  buildDemoLog,
} from '../src/lib/demo/demoData.ts'

const MODEL: PublicModel = {
  id: 'deepseek-v4.1-flash',
  openCodeModel: 'opencode-go/deepseek-v4.1-flash',
  name: 'DeepSeek V4.1 Flash 1214',
  provider: 'OpenCode Go',
  description: 'Test model',
  family: 'deepseek-flash',
  openWeights: true,
  capabilities: { tools: true, reasoning: true, reasoningEffort: ['low'], structuredOutput: true },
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
}

const tempDirs: string[] = []
const stores: MetadataStore[] = []
const servers: Array<{ close: (callback?: () => void) => void }> = []

async function makeHarness(options: { demo?: boolean; env?: Record<string, string>; opencode?: Partial<OpenCodeClientLike> } = {}) {
  const tempDir = await fs.mkdtemp(path.join(os.tmpdir(), 'ai-gag-test-'))
  tempDirs.push(tempDir)
  const env: NodeJS.ProcessEnv = {
    AI_ENABLED: options.demo ? 'false' : 'true',
    DEMO_MODE: options.demo ? 'true' : 'false',
    OPENCODE_PASSWORD: 'test-opencode-password',
    OPENCODE_API_KEY: 'test-api-key',
    OPENCODE_SERVER_URL: 'http://opencode.test:4096',
    STATIC_DIR: path.join(tempDir, 'dist'),
    APP_DATA_DIR: path.join(tempDir, 'data'),
    SANITIZED_WORKSPACE_DIR: path.join(tempDir, 'workspace'),
    MAX_UPLOAD_MB: '20',
    AI_RATE_LIMIT_PER_MINUTE: '100',
    ...(options.env ?? {}),
  }
  const config = loadConfig(env)
  const store = new MetadataStore(':memory:')
  stores.push(store)
  const workspace = new WorkspaceManager(config.workspaceDir, config.retentionMinutes)
  await workspace.initialize()
  const promptCalls: Array<Record<string, unknown>> = []
  const sessionCalls: Array<Record<string, unknown>> = []
  const deletedSessions: string[] = []
  const opencode: OpenCodeClientLike = {
    createSession: async (input) => {
      sessionCalls.push({ ...input })
      return { id: 'ses_test_123' }
    },
    switchModel: async (sessionId, model) => {
      sessionCalls.push({ switchModel: true, sessionId, model })
    },
    latestAssistantMessageId: async () => null,
    prompt: async (input) => {
      promptCalls.push({ ...input })
      return { id: 'msg_test', created: 1000 }
    },
    interruptSession: async () => undefined,
    waitForAnswer: async ({ onUpdate }) => {
      onUpdate?.('The sanitized artifact contains typed placeholders only.')
      onUpdate?.('The sanitized artifact contains typed placeholders only. Final.')
      return {
        answer: 'The sanitized artifact contains typed placeholders only. Final.',
        messageId: 'msg_test',
        cost: null,
        usage: null,
      }
    },
    getMessages: async () => [
      { role: 'user', content: 'What happened?' },
      { role: 'assistant', content: 'The sanitized artifact contains typed placeholders only. Final.' },
    ],
    deleteSession: async (id) => {
      deletedSessions.push(id)
    },
    health: async () => ({ ok: true }),
    ...(options.opencode ?? {}),
  }
  const logs: string[] = []
  const logger: AppLogger = {
    info: (message) => logs.push(message),
    error: (message) => logs.push(message),
  }
  let externalModelCalls = 0
  let externalUsageCalls = 0
  const deps: AppDeps = {
    config,
    store,
    workspace,
    opencode,
    demo: new DemoStore(),
    modelsProvider: async () => {
      externalModelCalls += 1
      return [MODEL]
    },
    usageProvider: async () => {
      externalUsageCalls += 1
      return {
        demo: false,
        configured: true,
        usage: {
          rolling: { status: 'ok', percent: 10, resetsAt: '2026-12-30T15:00:00.000Z' },
          weekly: { status: 'ok', percent: 20, resetsAt: '2027-01-04T00:00:00.000Z' },
          monthly: { status: 'ok', percent: 5, resetsAt: '2027-01-01T00:00:00.000Z' },
        },
      }
    },
    logger,
    now: () => new Date('2026-12-30T12:00:00.000Z'),
  }
  const server = createApp(deps)
  servers.push(server)
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve))
  const port = (server.address() as AddressInfo).port
  const base = `http://127.0.0.1:${port}`
  return {
    base,
    tempDir,
    config,
    store,
    workspace,
    promptCalls,
    sessionCalls,
    deletedSessions,
    logs,
    externalCalls: () => ({ models: externalModelCalls, usage: externalUsageCalls }),
  }
}

async function jsonRequest(base: string, pathname: string, init: RequestInit = {}) {
  const response = await fetch(`${base}${pathname}`, init)
  const text = await response.text()
  let body: any = null
  try {
    body = JSON.parse(text)
  } catch {
    body = text
  }
  return { response, body, text }
}

async function buildApprovedBody(
  text: string,
  fileName: string,
  options: { decisions?: Record<string, string>; policy?: ReturnType<typeof defaultPolicy> } = {},
) {
  const policy = options.policy ?? defaultPolicy()
  const analysis = await analyzeDocument(text, { fileName, policy })
  const decisions: Record<string, string> = options.decisions
    ? options.decisions
    : Object.fromEntries(analysis.result.findings.map((finding) => [finding.id, 'redact']))
  const redaction = await redactDocument(analysis, decisions as any)
  return {
    body: {
      question: 'What are the most important findings?',
      model: 'deepseek-v4.1-flash',
      project: 'unit-test',
      fileName,
      format: analysis.format,
      content: redaction.sanitized,
      sha256: redaction.sanitizedSha256,
      originalSha256: redaction.audit.originalSha256,
      originalBytes: redaction.audit.originalBytes,
      policy: {
        profile: policy.profile,
        pii: policy.pii,
        entropy: policy.entropy,
        customRules: policy.customRules,
        allowlistCount: 0,
      },
      allowlistHashes: redaction.allowlistHashes,
      audit: redaction.audit,
      approval: {
        approved: true,
        approvedAt: '2026-12-30T12:00:00.000Z',
        unreviewedHighConfidence: 0,
      },
    },
    analysis,
    redaction,
    decisions,
  }
}

function postJson(body: unknown, headers: Record<string, string> = {}): RequestInit {
  return {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', ...headers },
    body: JSON.stringify(body),
  }
}

afterEach(async () => {
  for (const server of servers.splice(0)) {
    await new Promise<void>((resolve) => server.close(() => resolve()))
  }
  for (const store of stores.splice(0)) store.close()
  for (const dir of tempDirs.splice(0)) await fs.rm(dir, { recursive: true, force: true })
})

describe('API configuration, models and usage', () => {
  it('exposes public config without secrets and reports live mode', async () => {
    const harness = await makeHarness()
    const { response, body } = await jsonRequest(harness.base, '/api/config')
    expect(response.status).toBe(200)
    expect(body.aiMode).toBe('live')
    expect(body.aiEnabled).toBe(true)
    expect(body.maxUploadMb).toBe(20)
    expect(body.maxAttachmentMb).toBe(20)
    expect(JSON.stringify(body)).not.toContain('test-opencode-password')
    expect(JSON.stringify(body)).not.toContain('test-api-key')

    const models = await jsonRequest(harness.base, '/api/models')
    expect(models.response.status).toBe(200)
    expect(models.body.models).toHaveLength(1)
    expect(models.body.models[0].description).toBe('Test model')
    expect(models.body.models[0].cost.input).toBe(0.15)
    expect(models.body.models[0].go.zdr).toBe(true)
    expect(models.text).not.toContain('test-api-key')
    expect(harness.externalCalls().models).toBe(1)

    const usage = await jsonRequest(harness.base, '/api/usage')
    expect(usage.response.status).toBe(200)
    expect(usage.body.usage.rolling.percent).toBe(10)
    expect(harness.externalCalls().usage).toBe(1)
  })

  it('disables AI cleanly when configured off or incomplete', async () => {
    const harness = await makeHarness({ env: { AI_ENABLED: 'false', DEMO_MODE: 'false' } })
    const config = await jsonRequest(harness.base, '/api/config')
    expect(config.body.aiMode).toBe('disabled')
    expect(config.body.aiEnabled).toBe(false)
    expect(config.body.reason).toContain('AI_ENABLED=false')
    const models = await jsonRequest(harness.base, '/api/models')
    expect(models.response.status).toBe(503)
    expect(models.body.code).toBe('ai_disabled')
    const ask = await jsonRequest(harness.base, '/api/ai/ask', postJson({ question: 'hi' }))
    expect(ask.response.status).toBe(503)
    expect(harness.externalCalls()).toEqual({ models: 0, usage: 0 })
  })
})

describe('server-side send gate and live OpenCode flow', () => {
  it('accepts an approved sanitized HAR, writes only the sanitized artifact, and streams safe prompts', async () => {
    const harness = await makeHarness()
    const approved = await buildApprovedBody(buildDemoHar(), 'checkout.demo.har')
    const result = await jsonRequest(harness.base, '/api/ai/ask', postJson(approved.body))
    expect(result.response.status).toBe(200)
    expect(result.body.answer).toContain('typed placeholders only')
    expect(result.body.demo).toBe(false)
    expect(result.body.appSessionId).toBeTruthy()

    expect(harness.promptCalls).toHaveLength(1)
    const prompt = harness.promptCalls[0] as Record<string, any>
    expect(prompt.fileUri.startsWith('file://')).toBe(true)
    expect(prompt.fileUri).toContain('/workspace/artifacts/')
    expect(prompt.text).toContain('<question>What are the most important findings?</question>')
    expect(prompt.text).not.toContain(DEMO_JWT)
    expect(prompt.text).not.toContain(DEMO_SK_KEY)
    expect(prompt.text).not.toContain(DEMO_PASSWORD)
    expect(prompt.text).not.toContain(DEMO_SESSION_COOKIE)
    const filePath = decodeURIComponent(new URL(prompt.fileUri).pathname)
    expect(filePath.startsWith(path.join(harness.tempDir, 'workspace', 'artifacts'))).toBe(true)
    const written = await fs.readFile(filePath, 'utf8')
    expect(() => JSON.parse(written)).not.toThrow()
    for (const secret of [DEMO_JWT, DEMO_SK_KEY, DEMO_PASSWORD, DEMO_SESSION_COOKIE]) {
      expect(written).not.toContain(secret)
    }
    expect(written).toContain('[REDACTED:')
    // The original raw file is never written to the workspace.
    const files = await fs.readdir(path.join(harness.tempDir, 'workspace', 'artifacts'))
    expect(files).toHaveLength(1)
    const inside = await fs.readdir(path.join(harness.tempDir, 'workspace', 'artifacts', files[0] as string))
    expect(inside).toEqual(['checkout_demo.har'])

    // App database holds metadata and audit summary only, never secrets.
    const sessions = await jsonRequest(harness.base, '/api/sessions')
    expect(sessions.response.status).toBe(200)
    expect(sessions.body.sessions).toHaveLength(1)
    const session = sessions.body.sessions[0]
    expect(session.fileName).toBe('checkout_demo.har')
    expect(session.audit.sanitizedSha256).toBe(approved.body.sha256)
    expect(session.audit.serverVerification.passed).toBe(true)
    expect(JSON.stringify(sessions.body)).not.toContain(DEMO_JWT)
    expect(JSON.stringify(sessions.body)).not.toContain(DEMO_PASSWORD)

    const detail = await jsonRequest(harness.base, `/api/sessions/${session.id}`)
    expect(detail.response.status).toBe(200)
    expect(detail.body.messages[0].content).toBe('What happened?')
    expect(detail.body.messages[1].content).toContain('typed placeholders only')

    // Server logs contain request lines only, never secret values.
    const logText = harness.logs.join('\n')
    expect(logText).toContain('POST /api/ai/ask 200')
    expect(logText).not.toContain(DEMO_JWT)
    expect(logText).not.toContain(DEMO_PASSWORD)
    expect(logText).not.toContain(DEMO_SK_KEY)
  })

  it('accepts an approved DOS COM static report, stores it as .txt and whitelists binary audit metadata', async () => {
    const harness = await makeHarness()
    const payload =
      'DOS COM demo password=server-com-secret-123 https://demo:demo-pass@downloads.example.test/p?token=COM_SERVER_TOKEN_999 PowerShell -enc AAAA'
    const bytes = new Uint8Array(payload.length + 16)
    for (let index = 0; index < payload.length; index += 1) bytes[index] = payload.charCodeAt(index)
    const policy = defaultPolicy()
    const analysis = await analyzeBinaryDocument(bytes, 'sample.com', policy)
    const decisions = Object.fromEntries(
      analysis.result.findings.map((finding) => [finding.id, 'redact' as const]),
    )
    const redaction = await redactDocument(analysis, decisions)
    const body = {
      question: 'What does this binary report show?',
      model: 'deepseek-v4.1-flash',
      project: 'unit-test',
      fileName: 'sample.com',
      format: analysis.format,
      content: redaction.sanitized,
      sha256: redaction.sanitizedSha256,
      originalSha256: redaction.audit.originalSha256,
      originalBytes: redaction.audit.originalBytes,
      policy: {
        profile: policy.profile,
        pii: policy.pii,
        entropy: policy.entropy,
        customRules: policy.customRules,
        allowlistCount: 0,
      },
      allowlistHashes: redaction.allowlistHashes,
      audit: {
        ...redaction.audit,
        binary: {
          ...redaction.audit.binary,
          rawBinaryBase64: 'U0VDUkVUX09SSUdJTkFMX0JJTkFSWV9CQVNFNjQ=',
          unexpectedField: 'must-not-persist',
        },
      },
      approval: {
        approved: true,
        approvedAt: '2026-12-30T12:00:00.000Z',
        unreviewedHighConfidence: 0,
      },
    }

    const result = await jsonRequest(harness.base, '/api/ai/ask', postJson(body))
    expect(result.response.status).toBe(200)
    const prompt = harness.promptCalls[0] as Record<string, any>
    expect(prompt.fileUri).toContain('/sample.txt')
    expect(prompt.text).not.toContain('server-com-secret-123')
    expect(prompt.text).not.toContain('COM_SERVER_TOKEN_999')
    const filePath = decodeURIComponent(new URL(prompt.fileUri).pathname)
    const written = await fs.readFile(filePath, 'utf8')
    expect(written).toContain('ai-gag binary static analysis report')
    expect(written).toContain('[REDACTED:')
    expect(written).not.toContain('server-com-secret-123')
    expect(written).not.toContain('COM_SERVER_TOKEN_999')

    const sessions = await jsonRequest(harness.base, '/api/sessions')
    expect(sessions.response.status).toBe(200)
    const session = sessions.body.sessions[0]
    expect(session.fileName).toBe('sample.txt')
    expect(session.audit.sourceKind).toBe('binary')
    expect(session.audit.binary.kind).toBe('com')
    expect(session.audit.binary.architecture).toBe('16-bit DOS COM')
    expect(session.audit.binary.sha256).toBe(analysis.result.meta.binary?.sha256)
    expect(session.audit.binary.indicators.some((item: string) => item.startsWith('Command/script indicators'))).toBe(true)
    expect(session.audit.binary.rawBinaryBase64).toBeUndefined()
    expect(session.audit.binary.unexpectedField).toBeUndefined()
    expect(JSON.stringify(sessions.body)).not.toContain('server-com-secret-123')
    expect(JSON.stringify(sessions.body)).not.toContain('U0VDUkVUX09SSUdJTkFMX0JJTkFSWV9CQVNFNjQ=')
  })

  it('accepts a multi-file sanitized bundle and whitelists bundle audit summaries', async () => {
    const harness = await makeHarness()
    const policy = defaultPolicy()
    const firstAnalysis = await analyzeDocument('request password=multi-alpha-secret-123', {
      fileName: 'app.log',
      policy,
    })
    const firstDecisions = Object.fromEntries(firstAnalysis.result.findings.map((finding) => [finding.id, 'redact' as const]))
    const firstRedaction = await redactDocument(firstAnalysis, firstDecisions)
    const secondAnalysis = await analyzeDocument('worker password=multi-beta-secret-456', {
      fileName: 'debug.log',
      policy,
      placeholderPrefix: 'FILE2',
    })
    const secondDecisions = Object.fromEntries(secondAnalysis.result.findings.map((finding) => [finding.id, 'redact' as const]))
    const secondRedaction = await redactDocument(secondAnalysis, secondDecisions)
    const toEffective = (redaction: typeof firstRedaction) => ({
      sanitized: redaction.sanitized,
      sha256: redaction.sanitizedSha256,
      audit: redaction.audit,
      allowlistHashes: redaction.allowlistHashes,
      remainingHighConfidence: redaction.remainingHighConfidence,
      unresolvedReview: redaction.unresolvedReview,
      preview: redaction.preview,
      manualEditsRescanned: redaction.audit.manualEditsRescanned,
    })
    const bundle = await buildEvidenceBundle([
      { fileName: 'app.log', format: 'text', sourceKind: 'text', binaryLabel: null, effective: toEffective(firstRedaction) },
      { fileName: 'debug.log', format: 'text', sourceKind: 'text', binaryLabel: null, effective: toEffective(secondRedaction) },
    ])
    const auditWithExtras = JSON.parse(JSON.stringify(bundle.audit)) as Record<string, any>
    auditWithExtras.bundle.extra = 'must-drop-bundle-extra'
    auditWithExtras.bundle.files[0].rawValue = 'must-drop-file-extra'
    const body = {
      question: 'Compare both sanitized files and explain what happened.',
      model: 'deepseek-v4.1-flash',
      project: 'unit-test',
      fileName: bundle.audit.fileName,
      format: 'text',
      content: bundle.sanitized,
      sha256: bundle.sha256,
      originalSha256: bundle.audit.originalSha256,
      originalBytes: bundle.audit.originalBytes,
      policy: {
        profile: policy.profile,
        pii: policy.pii,
        entropy: policy.entropy,
        customRules: policy.customRules,
        allowlistCount: 0,
      },
      allowlistHashes: bundle.allowlistHashes,
      audit: auditWithExtras,
      approval: {
        approved: true,
        approvedAt: '2026-12-30T12:00:00.000Z',
        unreviewedHighConfidence: 0,
      },
    }

    const result = await jsonRequest(harness.base, '/api/ai/ask', postJson(body))
    expect(result.response.status).toBe(200)
    const prompt = harness.promptCalls[0] as Record<string, any>
    expect(prompt.fileUri).toContain('/evidence-bundle-2-files.txt')
    expect(prompt.text).toContain('multi-file evidence bundle')
    expect(prompt.text).not.toContain('multi-alpha-secret-123')
    expect(prompt.text).not.toContain('multi-beta-secret-456')
    const filePath = decodeURIComponent(new URL(prompt.fileUri).pathname)
    const written = await fs.readFile(filePath, 'utf8')
    expect(written).toContain('===== FILE 1/2: app.log =====')
    expect(written).toContain('===== FILE 2/2: debug.log =====')
    expect(written).toContain('[REDACTED:PASSWORD_1]')
    expect(written).toContain('[REDACTED:FILE2_PASSWORD_1]')
    expect(written).not.toContain('multi-alpha-secret-123')
    expect(written).not.toContain('multi-beta-secret-456')

    const sessions = await jsonRequest(harness.base, '/api/sessions')
    expect(sessions.response.status).toBe(200)
    const session = sessions.body.sessions[0]
    expect(session.fileName).toBe('evidence-bundle-2-files.txt')
    expect(session.audit.bundle.fileCount).toBe(2)
    expect(session.audit.bundle.files.map((file: { fileName: string }) => file.fileName)).toEqual(['app.log', 'debug.log'])
    expect(session.audit.serverVerification.passed).toBe(true)
    const sessionsJson = JSON.stringify(sessions.body)
    expect(sessionsJson).not.toContain('must-drop-bundle-extra')
    expect(sessionsJson).not.toContain('must-drop-file-extra')
    expect(sessionsJson).not.toContain('multi-alpha-secret-123')
    expect(sessionsJson).not.toContain('multi-beta-secret-456')
  })

  it('accepts a question-only turn with no artifact and writes no workspace file', async () => {
    const harness = await makeHarness()
    const result = await jsonRequest(
      harness.base,
      '/api/ai/ask',
      postJson({
        question: 'How should I rotate an API key safely?',
        model: 'deepseek-v4.1-flash',
        project: 'unit-test',
        approval: { approved: true, approvedAt: '2026-12-30T12:00:00.000Z', unreviewedHighConfidence: 0 },
      }),
    )
    expect(result.response.status).toBe(200)
    expect(harness.promptCalls).toHaveLength(1)
    const prompt = harness.promptCalls[0] as Record<string, any>
    expect(prompt.fileUri).toBeUndefined()
    expect(prompt.fileName).toBeUndefined()
    expect(prompt.text).toContain('<question>How should I rotate an API key safely?</question>')
    expect(prompt.text).toContain('No evidence file is attached')
    expect(prompt.text).not.toContain('The attached file')
    await expect(fs.readdir(path.join(harness.tempDir, 'workspace', 'artifacts'))).resolves.toEqual([])

    const sessions = await jsonRequest(harness.base, '/api/sessions')
    expect(sessions.response.status).toBe(200)
    const session = sessions.body.sessions[0]
    expect(session.fileName).toBe('question-only')
    expect(session.artifactSha256).toBe('')
    expect(session.audit.sanitizedSha256).toBe('')
    expect(session.audit.counts.total).toBe(0)
    expect(session.audit.serverVerification.passed).toBe(true)
    expect(JSON.stringify(sessions.body)).not.toContain('How should I rotate an API key safely?')
  })

  it('rejects raw secrets in the question field and accepts locally sanitized placeholders', async () => {
    const harness = await makeHarness()
    const rawQuestion = 'I leaked sk-demo-0123456789abcdefghijklmnop in a log — what should I do?'
    const rejected = await jsonRequest(
      harness.base,
      '/api/ai/ask',
      postJson({
        question: rawQuestion,
        model: 'deepseek-v4.1-flash',
        approval: { approved: true, approvedAt: '2026-12-30T12:00:00.000Z', unreviewedHighConfidence: 0 },
      }),
    )
    expect(rejected.response.status).toBe(422)
    expect(rejected.body.code).toBe('unsanitized_question')
    expect(rejected.body.counts['api-key']).toBeGreaterThan(0)
    expect(JSON.stringify(rejected.body)).not.toContain('sk-demo-0123456789abcdefghijklmnop')
    expect(harness.promptCalls).toHaveLength(0)

    const approved = await buildApprovedBody(buildDemoLog(), 'gateway.demo.log')
    const rejectedWithFile = await jsonRequest(
      harness.base,
      '/api/ai/ask',
      postJson({ ...approved.body, question: rawQuestion }),
    )
    expect(rejectedWithFile.response.status).toBe(422)
    expect(rejectedWithFile.body.code).toBe('unsanitized_question')
    expect(harness.promptCalls).toHaveLength(0)

    const sanitizedQuestion = 'I leaked [REDACTED:API_KEY_1] in a log — what should I do?'
    const accepted = await jsonRequest(
      harness.base,
      '/api/ai/ask',
      postJson({
        question: sanitizedQuestion,
        model: 'deepseek-v4.1-flash',
        approval: { approved: true, approvedAt: '2026-12-30T12:00:00.000Z', unreviewedHighConfidence: 0 },
      }),
    )
    expect(accepted.response.status).toBe(200)
    expect(harness.promptCalls).toHaveLength(1)
    const prompt = harness.promptCalls[0] as Record<string, any>
    expect(prompt.text).toContain(`<question>${sanitizedQuestion}</question>`)
    expect(prompt.text).not.toContain('sk-demo-0123456789abcdefghijklmnop')
    expect(prompt.fileUri).toBeUndefined()
  })

  it('passes safe inline model response images through JSON and SSE responses', async () => {
    const png =
      'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAFgwJ/l0l6WQAAAABJRU5ErkJggg=='
    const harness = await makeHarness({
      opencode: {
        waitForAnswer: async ({ onUpdate }) => {
          onUpdate?.('Diagram ready.')
          return {
            answer: 'Diagram ready.',
            images: [{ mimeType: 'image/png', dataBase64: png, alt: 'pipeline' }],
            messageId: 'msg_img',
            cost: null,
            usage: null,
          }
        },
      },
    })
    const approved = await buildApprovedBody(buildDemoLog(), 'gateway.demo.log')
    const asked = await jsonRequest(harness.base, '/api/ai/ask', postJson(approved.body))
    expect(asked.response.status).toBe(200)
    expect(asked.body.images).toEqual([{ mimeType: 'image/png', dataBase64: png, alt: 'pipeline' }])

    const stream = await fetch(`${harness.base}/api/ai/stream`, postJson(approved.body))
    const streamText = await stream.text()
    expect(streamText).toContain('"type":"done"')
    expect(streamText).toContain('"images":[{"mimeType":"image/png"')
    expect(streamText).toContain('"alt":"pipeline"')
  })

  it('streams session, delta and done SSE events and never leaks hidden event fields', async () => {
    const harness = await makeHarness()
    const approved = await buildApprovedBody(buildDemoLog(), 'gateway.demo.log')
    const response = await fetch(`${harness.base}/api/ai/stream`, postJson(approved.body))
    expect(response.status).toBe(200)
    expect(response.headers.get('content-type')).toContain('text/event-stream')
    const text = await response.text()
    const events = text
      .split('\n\n')
      .map((chunk) => chunk.trim())
      .filter((chunk) => chunk.startsWith('data:'))
      .map((chunk) => JSON.parse(chunk.slice(5).trim()) as { type: string; [key: string]: unknown })
    expect(events.map((event) => event.type)).toContain('session')
    expect(events.some((event) => event.type === 'delta' && String(event.text).includes('typed placeholders'))).toBe(true)
    const done = events.find((event) => event.type === 'done')
    expect(done?.answer).toContain('typed placeholders only. Final.')
    expect(text).not.toContain(DEMO_JWT)
  })

  it('rejects unsanitized content even with approved=true, and reports only counts', async () => {
    const harness = await makeHarness()
    const raw = buildDemoLog()
    const analysis = await analyzeDocument(raw, { fileName: 'gateway.demo.log', policy: defaultPolicy() })
    const redaction = await redactDocument(analysis, {})
    const rawHash = redaction.audit.originalSha256
    const { createHash } = await import('node:crypto')
    const sha = createHash('sha256').update(raw).digest('hex')
    const body = {
      ...(await buildApprovedBody(raw, 'gateway.demo.log')).body,
      content: raw,
      sha256: sha,
      originalSha256: rawHash,
      audit: {
        ...redaction.audit,
        sanitizedSha256: sha,
        counts: { ...redaction.audit.counts, unreviewedHighConfidence: 0 },
      },
      allowlistHashes: [],
    }
    const result = await jsonRequest(harness.base, '/api/ai/ask', postJson(body))
    expect(result.response.status).toBe(422)
    expect(result.body.code).toBe('unsanitized_artifact')
    expect(result.body.counts).toBeTruthy()
    expect(result.text).not.toContain(DEMO_JWT)
    expect(result.text).not.toContain(DEMO_PASSWORD)
    expect(harness.promptCalls).toHaveLength(0)
    const artifactsRoot = path.join(harness.tempDir, 'workspace', 'artifacts')
    expect(await fs.readdir(artifactsRoot)).toHaveLength(0)
  })

  it('rejects a client-computed allowlist hash for a core secret rule (server gate bypass regression)', async () => {
    const harness = await makeHarness()
    const rawLog = buildDemoLog()
    const rawAnalysis = await analyzeDocument(rawLog, { fileName: 'gateway.demo.log', policy: defaultPolicy() })
    const jwt = rawAnalysis.result.findings.find((finding) => finding.type === 'jwt')!
    const redaction = await redactDocument(rawAnalysis, {})
    const sha = (await import('node:crypto')).createHash('sha256').update(rawLog).digest('hex')
    const body = {
      ...(await buildApprovedBody(rawLog, 'gateway.demo.log')).body,
      content: rawLog,
      sha256: sha,
      originalSha256: redaction.audit.originalSha256,
      audit: {
        ...redaction.audit,
        sanitizedSha256: sha,
        counts: { ...redaction.audit.counts, unreviewedHighConfidence: 0 },
      },
      // A modified client knows the raw value and can compute the salted hash.
      allowlistHashes: [jwt.valueHash],
    }
    const result = await jsonRequest(harness.base, '/api/ai/ask', postJson(body))
    expect(result.response.status).toBe(422)
    expect(result.body.code).toBe('unsanitized_artifact')
    expect(result.text).not.toContain(DEMO_JWT)
    expect(harness.promptCalls).toHaveLength(0)
  })

  it('blocks high-confidence kept secrets, but allows explicitly allowlisted false positives', async () => {
    const harness = await makeHarness()
    const log = buildDemoLog()
    const analysis = await analyzeDocument(log, { fileName: 'gateway.demo.log', policy: defaultPolicy() })
    const jwtFinding = analysis.result.findings.find((finding) => finding.type === 'jwt')!
    const kept = await redactDocument(
      analysis,
      Object.fromEntries(
        analysis.result.findings.map((finding) => [finding.id, finding.id === jwtFinding.id ? 'keep' : 'redact']),
      ) as any,
    )
    const keepBody = {
      ...(await buildApprovedBody(log, 'gateway.demo.log')).body,
      content: kept.sanitized,
      sha256: kept.sanitizedSha256,
      audit: kept.audit,
      allowlistHashes: kept.allowlistHashes,
    }
    const rejected = await jsonRequest(harness.base, '/api/ai/ask', postJson(keepBody))
    expect(rejected.response.status).toBe(422)
    expect(rejected.body.code).toBe('unsanitized_artifact')
    expect(rejected.text).not.toContain(DEMO_JWT)

    const emailFinding = analysis.result.findings.find((finding) => finding.type === 'pii-email')!
    const asFalsePositive = await redactDocument(
      analysis,
      Object.fromEntries(
        analysis.result.findings.map((finding) => [
          finding.id,
          finding.id === emailFinding.id ? 'false-positive' : 'redact',
        ]),
      ) as any,
    )
    expect(asFalsePositive.sanitized).toContain(DEMO_EMAIL)
    expect(asFalsePositive.allowlistHashes).toContain(emailFinding.valueHash)
    const falsePositiveBody = {
      ...(await buildApprovedBody(log, 'gateway.demo.log')).body,
      content: asFalsePositive.sanitized,
      sha256: asFalsePositive.sanitizedSha256,
      audit: asFalsePositive.audit,
      allowlistHashes: asFalsePositive.allowlistHashes,
    }
    const accepted = await jsonRequest(harness.base, '/api/ai/ask', postJson(falsePositiveBody))
    expect(accepted.response.status).toBe(200)
    expect(harness.promptCalls).toHaveLength(1)
  })

  it('rejects missing approval, unreviewed findings, bad hashes, invalid JSON, invalid model and oversized bodies', async () => {
    const harness = await makeHarness()
    const approved = await buildApprovedBody(buildDemoHar(), 'checkout.demo.har')
    const post = (body: unknown) => jsonRequest(harness.base, '/api/ai/ask', postJson(body))

    const noApproval = await post({
      ...approved.body,
      approval: { ...approved.body.approval, approved: false },
    })
    expect(noApproval.response.status).toBe(400)
    expect(noApproval.body.code).toBe('approval_required')

    const unreviewed = await post({
      ...approved.body,
      approval: { ...approved.body.approval, unreviewedHighConfidence: 1 },
    })
    expect(unreviewed.response.status).toBe(409)
    expect(unreviewed.body.code).toBe('unreviewed_findings')

    const badHash = await post({ ...approved.body, sha256: '0'.repeat(64) })
    expect(badHash.response.status).toBe(409)
    expect(badHash.body.code).toBe('hash_mismatch')

    const invalidJson = await post({
      ...approved.body,
      format: 'har',
      content: '{"log": {',
      sha256: (await import('node:crypto')).createHash('sha256').update('{"log": {').digest('hex'),
      audit: { ...approved.body.audit, sanitizedSha256: undefined },
    })
    expect(invalidJson.response.status).toBe(400)
    expect(invalidJson.body.code).toBe('invalid_artifact')

    const badModel = await post({ ...approved.body, model: 'not-in-catalog' })
    expect(badModel.response.status).toBe(400)
    expect(badModel.body.code).toBe('model_not_found')

    const badOrigin = await jsonRequest(
      harness.base,
      '/api/ai/ask',
      postJson(approved.body, { Origin: 'https://evil.example' }),
    )
    expect(badOrigin.response.status).toBe(403)
    expect(badOrigin.body.code).toBe('origin')

    const tooLarge = await post({
      ...approved.body,
      policy: {
        ...approved.body.policy,
        customRules: [{ id: 'x', name: 'bad', pattern: '(a+)+', flags: 'i', severity: 'high', placeholderType: 'X', confidence: 0.9, enabled: true }],
      },
    })
    expect(tooLarge.response.status).toBe(400)
    expect(tooLarge.body.code).toBe('invalid_custom_rule')

    expect(harness.promptCalls).toHaveLength(0)
  })

  it('sanitizes traversal filenames and enforces overlarge attachment rejection', async () => {
    const harness = await makeHarness()
    const text = 'Authorization: Bearer abcdefghijklmnopqrstuvwxyz0123456789\n'
    const approved = await buildApprovedBody(text, '../../etc/passwd.txt')
    const result = await jsonRequest(harness.base, '/api/ai/ask', postJson(approved.body))
    expect(result.response.status).toBe(200)
    const prompt = harness.promptCalls[0] as Record<string, any>
    const filePath = decodeURIComponent(new URL(prompt.fileUri).pathname)
    expect(filePath.includes('..')).toBe(false)
    expect(filePath).toContain(path.join(harness.tempDir, 'workspace', 'artifacts'))
    expect(path.basename(filePath)).toBe('passwd.txt')

    const bigHarness = await makeHarness({ env: { MAX_UPLOAD_MB: '25' } })
    const bigApproved = await buildApprovedBody(text, 'notes.txt')
    const bigContent = bigApproved.body.content + 'x'.repeat(21 * 1024 * 1024)
    const { createHash } = await import('node:crypto')
    const bigBody = {
      ...bigApproved.body,
      content: bigContent,
      sha256: createHash('sha256').update(bigContent).digest('hex'),
    }
    const tooBig = await jsonRequest(bigHarness.base, '/api/ai/ask', postJson(bigBody))
    expect(tooBig.response.status).toBe(413)
    expect(tooBig.body.code).toBe('attachment_too_large')
  })
})

describe('history and deletion', () => {
  it('lists metadata only, keeps one row on follow-ups and deletes both app metadata and the OpenCode session', async () => {
    const harness = await makeHarness()
    const approved = await buildApprovedBody('password=supersecretvalue\n', 'notes.log')
    const sent = await jsonRequest(harness.base, '/api/ai/ask', postJson(approved.body))
    expect(sent.response.status).toBe(200)
    const sessionId = sent.body.appSessionId as string

    const followupApproved = await buildApprovedBody('token=followup-secret-value\n', 'followup.log')
    const followup = await jsonRequest(
      harness.base,
      '/api/ai/ask',
      postJson({ ...followupApproved.body, sessionId }),
    )
    expect(followup.response.status).toBe(200)
    expect(followup.body.appSessionId).toBe(sessionId)
    expect(harness.promptCalls).toHaveLength(2)

    const sessions = await jsonRequest(harness.base, '/api/sessions')
    expect(sessions.body.sessions).toHaveLength(1)
    expect(sessions.body.sessions[0].id).toBe(sessionId)
    expect(sessions.body.sessions[0].fileName).toBe('followup.log')
    expect(sessions.body.sessions[0].audit.sanitizedSha256).toBe(followupApproved.body.sha256)
    expect(JSON.stringify(sessions.body)).not.toContain('supersecretvalue')
    expect(JSON.stringify(sessions.body)).not.toContain('followup-secret-value')

    const deleted = await jsonRequest(harness.base, `/api/sessions/${sessionId}`, { method: 'DELETE' })
    expect(deleted.response.status).toBe(200)
    expect(harness.deletedSessions).toContain('ses_test_123')
    const after = await jsonRequest(harness.base, '/api/sessions')
    expect(after.body.sessions).toHaveLength(0)
  })
})

describe('demo mode isolation', () => {
  it('serves synthetic models, fake usage, seeded history and simulated AI with zero live backends', async () => {
    const failOpencode: Partial<OpenCodeClientLike> = {
      createSession: async () => {
        throw new Error('live OpenCode must not be called in demo mode')
      },
      prompt: async () => {
        throw new Error('live OpenCode must not be called in demo mode')
      },
      waitForAnswer: async () => {
        throw new Error('live OpenCode must not be called in demo mode')
      },
    }
    const harness = await makeHarness({ demo: true, opencode: failOpencode })
    const config = await jsonRequest(harness.base, '/api/config')
    expect(config.body.demoMode).toBe(true)
    expect(config.body.aiMode).toBe('demo')
    expect(config.body.aiEnabled).toBe(true)

    const models = await jsonRequest(harness.base, '/api/models')
    expect(models.body.demo).toBe(true)
    expect(models.body.models.length).toBeGreaterThanOrEqual(6)
    expect(models.body.models.find((model: PublicModel) => model.default)?.id).toBe('deepseek-v4.1-flash')
    const usage = await jsonRequest(harness.base, '/api/usage')
    expect(usage.body.demo).toBe(true)
    expect(usage.body.usage.monthly.percent).toBe(12)

    const sessions = await jsonRequest(harness.base, '/api/sessions')
    expect(sessions.body.sessions.length).toBeGreaterThanOrEqual(2)
    expect(sessions.body.sessions[0].demo).toBe(true)
    const detail = await jsonRequest(harness.base, `/api/sessions/${sessions.body.sessions[0].id}`)
    expect(detail.body.messages.length).toBeGreaterThanOrEqual(2)
    expect(detail.text).not.toContain('test-api-key')

    // Demo request deliberately has no content: uploaded data never leaves the browser.
    const simulated = await jsonRequest(
      harness.base,
      '/api/ai/ask',
      postJson({
        question: 'What does the sanitized checkout show?',
        model: 'deepseek-v4.1-flash',
        fileName: 'checkout.demo.har',
        format: 'har',
        approval: { approved: true, approvedAt: new Date().toISOString(), unreviewedHighConfidence: 0 },
        audit: {
          counts: { total: 12, redacted: 12, kept: 0, falsePositive: 0, unreviewed: 0, unreviewedHighConfidence: 0 },
          byType: [{ type: 'jwt', label: 'JSON Web Token', category: 'token', severity: 'critical', total: 3, redacted: 3, kept: 0, falsePositive: 0, unreviewed: 0 }],
          placeholders: 8,
        },
      }),
    )
    expect(simulated.response.status).toBe(200)
    expect(simulated.body.demo).toBe(true)
    expect(simulated.body.simulated).toBe(true)
    expect(simulated.body.answer).toContain('simulated locally')
    expect(simulated.body.answer).toContain('12 findings')
    expect(harness.externalCalls()).toEqual({ models: 0, usage: 0 })

    const stream = await fetch(
      `${harness.base}/api/ai/stream`,
      postJson({
        question: 'Demo stream question',
        model: 'kimi-k3',
        fileName: 'gateway.demo.log',
        format: 'text',
        approval: { approved: true, approvedAt: new Date().toISOString(), unreviewedHighConfidence: 0 },
      }),
    )
    expect(stream.status).toBe(200)
    const streamText = await stream.text()
    expect(streamText).toContain('"type":"session"')
    expect(streamText).toContain('"type":"done"')
    expect(streamText).toContain('Demo response')

    // Demo question-only request works without any file metadata or audit.
    const questionOnly = await jsonRequest(
      harness.base,
      '/api/ai/ask',
      postJson({
        question: 'What is a redaction gate?',
        model: 'deepseek-v4.1-flash',
        approval: { approved: true, approvedAt: new Date().toISOString(), unreviewedHighConfidence: 0 },
      }),
    )
    expect(questionOnly.response.status).toBe(200)
    expect(questionOnly.body.answer).toContain('Evidence: none (question only)')
    const sessionList = await jsonRequest(harness.base, '/api/sessions')
    const latest = sessionList.body.sessions.find((session: { id: string }) => session.id === questionOnly.body.appSessionId)
    expect(latest.fileName).toBe('question-only')
    expect(latest.artifactSha256).toBe('')
    expect(latest.audit.counts.total).toBe(0)

    const picture = await jsonRequest(
      harness.base,
      '/api/ai/ask',
      postJson({
        question: 'Show me a diagram of the redaction pipeline',
        model: 'deepseek-v4.1-flash',
        approval: { approved: true, approvedAt: new Date().toISOString(), unreviewedHighConfidence: 0 },
      }),
    )
    expect(picture.response.status).toBe(200)
    expect(picture.body.answer).toContain('synthetic demo image')
    expect(picture.body.images?.[0]?.mimeType).toBe('image/png')
    expect(picture.body.images?.[0]?.dataBase64.length).toBeGreaterThan(100)
    const pictureDetail = await jsonRequest(harness.base, `/api/sessions/${picture.body.appSessionId}`)
    const lastMessage = pictureDetail.body.messages[pictureDetail.body.messages.length - 1]
    expect(lastMessage.images?.[0]?.mimeType).toBe('image/png')
  })
})
