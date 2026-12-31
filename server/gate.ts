import { analyzeDocument, ScanFailure } from '../src/lib/security/engine.ts'
import { safeEvidenceFileName } from '../src/lib/security/filenames.ts'
import { defaultPolicy, isAllowlistableFinding, isBlockingFinding, validateCustomPattern } from '../src/lib/security/policy.ts'
import { sha256Hex } from '../src/lib/security/sha256.ts'
import type {
  AuditSummary,
  AuditTypeCount,
  DocumentFormat,
  PiiPolicy,
  ScanPolicy,
  Severity,
} from '../src/lib/security/types.ts'
import { parseCustomRules } from '../src/lib/security/patterns.ts'
import { stripControlChars } from '../src/lib/security/text.ts'
import { QUESTION_ONLY_FILE_NAME, type PublicModel } from '../src/lib/ai/types.ts'
import type { AppConfig } from './config.ts'
import { HttpError } from './errors.ts'

export interface VerifiedPayload {
  approvalId: string
  requestedSessionId: string | null
  question: string
  model: string
  project: string
  hasArtifact: boolean
  fileName: string
  format: DocumentFormat
  content: string
  sha256: string
  originalSha256: string
  originalBytes: number
  sanitizedBytes: number
  policy: ScanPolicy
  audit: AuditSummary
  serverVerification: NonNullable<AuditSummary['serverVerification']>
  allowlistHashes: string[]
}

function asRecord(value: unknown): Record<string, unknown> | null {
  return value && typeof value === 'object' && !Array.isArray(value) ? (value as Record<string, unknown>) : null
}

function cleanString(value: unknown, max: number): string {
  return typeof value === 'string' ? stripControlChars(value, ' ').trim().slice(0, max) : ''
}

function nonNegativeInt(value: unknown, fallback = 0): number {
  return typeof value === 'number' && Number.isFinite(value) && value >= 0 ? Math.floor(value) : fallback
}

const SEVERITIES = new Set<Severity>(['critical', 'high', 'medium', 'low'])
const CATEGORIES = new Set([
  'credential',
  'token',
  'key',
  'cloud',
  'database',
  'cookie',
  'pii',
  'entropy',
  'custom',
])

function parsePolicy(raw: unknown): ScanPolicy {
  const record = asRecord(raw)
  if (!record) throw new HttpError(400, 'invalid_policy', 'A redaction policy summary is required.')
  const profile = record.profile
  if (profile !== 'strict' && profile !== 'balanced' && profile !== 'internal' && profile !== 'custom') {
    throw new HttpError(400, 'invalid_policy', 'Unknown policy profile.')
  }
  const piiRecord = asRecord(record.pii)
  const pii: PiiPolicy = {
    emails: piiRecord?.emails === true,
    usernames: piiRecord?.usernames === true,
    ips: piiRecord?.ips === true,
    hostnames: piiRecord?.hostnames === true,
  }
  const entropyRecord = asRecord(record.entropy)
  const thresholdRaw = entropyRecord?.threshold
  const threshold =
    typeof thresholdRaw === 'number' && Number.isFinite(thresholdRaw)
      ? Math.max(2.5, Math.min(6, thresholdRaw))
      : 4.5
  const minLengthRaw = entropyRecord?.minLength
  const minLength =
    typeof minLengthRaw === 'number' && Number.isFinite(minLengthRaw)
      ? Math.max(16, Math.min(256, Math.round(minLengthRaw)))
      : 24
  const customRules = parseCustomRules(record.customRules).slice(0, 20)
  for (const rule of customRules) {
    const problem = validateCustomPattern(rule.pattern)
    if (problem) throw new HttpError(400, 'invalid_custom_rule', `Custom rule "${cleanString(rule.name, 60) || 'rule'}" is invalid: ${problem}`)
  }
  return {
    profile,
    pii,
    entropy: {
      enabled: entropyRecord?.enabled !== false,
      threshold,
      minLength,
    },
    customRules,
    allowlist: [],
  }
}

function sanitizeAudit(
  rawAudit: unknown,
  verified: {
    fileName: string
    format: DocumentFormat
    sha256: string
    sanitizedBytes: number
    originalBytes: number
    originalSha256: string
    policy: ScanPolicy
    serverVerification: NonNullable<AuditSummary['serverVerification']>
    allowlistCount: number
  },
): AuditSummary {
  const record = asRecord(rawAudit)
  if (!record) throw new HttpError(400, 'audit_required', 'An audit summary is required with the approval.')
  const sanitizedSha256 = cleanString(record.sanitizedSha256, 64).toLowerCase()
  if (sanitizedSha256 && sanitizedSha256 !== verified.sha256) {
    throw new HttpError(409, 'audit_mismatch', 'The audit summary does not match the sanitized artifact hash.')
  }
  const rawCounts = asRecord(record.counts) ?? {}
  const rawPolicy = asRecord(record.policy) ?? {}
  const byTypeRaw = Array.isArray(record.byType) ? record.byType.slice(0, 200) : []
  const byType: AuditTypeCount[] = []
  for (const item of byTypeRaw) {
    const entry = asRecord(item)
    if (!entry) continue
    const type = cleanString(entry.type, 80)
    if (!type) continue
    const severity: Severity = SEVERITIES.has(entry.severity as Severity) ? (entry.severity as Severity) : 'medium'
    const category = CATEGORIES.has(String(entry.category)) ? (entry.category as AuditTypeCount['category']) : 'credential'
    byType.push({
      type,
      label: cleanString(entry.label, 100) || type,
      category,
      severity,
      total: nonNegativeInt(entry.total),
      redacted: nonNegativeInt(entry.redacted),
      kept: nonNegativeInt(entry.kept),
      falsePositive: nonNegativeInt(entry.falsePositive),
      unreviewed: nonNegativeInt(entry.unreviewed),
    })
  }
  const originalSha256Raw = cleanString(record.originalSha256, 64).toLowerCase()
  const originalSha256 = /^[a-f0-9]{64}$/.test(originalSha256Raw) ? originalSha256Raw : verified.originalSha256
  const generatedAtRaw = cleanString(record.generatedAt, 40)
  const generatedAt = Number.isFinite(Date.parse(generatedAtRaw)) ? generatedAtRaw : new Date().toISOString()
  const binaryRaw = asRecord(record.binary)
  const binaryKind = binaryRaw?.kind
  const binarySummary: AuditSummary['binary'] | null =
    record.sourceKind === 'binary' &&
    binaryRaw &&
    (binaryKind === 'pe' || binaryKind === 'mz' || binaryKind === 'com' || binaryKind === 'binary')
      ? {
          kind: binaryKind,
          label: cleanString(binaryRaw.label, 100) || 'Binary report',
          sha256: /^[a-f0-9]{64}$/i.test(String(binaryRaw.sha256 ?? ''))
            ? String(binaryRaw.sha256).toLowerCase()
            : verified.originalSha256,
          architecture:
            typeof binaryRaw.architecture === 'string' ? cleanString(binaryRaw.architecture, 80) : null,
          indicators: Array.isArray(binaryRaw.indicators)
            ? binaryRaw.indicators
                .filter((item): item is string => typeof item === 'string')
                .slice(0, 30)
                .map((item) => cleanString(item, 160))
            : [],
          stringCount: nonNegativeInt(binaryRaw.stringCount),
        }
      : null
  const bundleRaw = asRecord(record.bundle)
  const bundleFilesRaw = Array.isArray(bundleRaw?.files) ? bundleRaw.files.slice(0, 16) : []
  const bundleFiles: NonNullable<AuditSummary['bundle']>['files'] = []
  for (const item of bundleFilesRaw) {
    const entry = asRecord(item)
    if (!entry) continue
    const fileName = cleanString(entry.fileName, 160)
    if (!fileName) continue
    const formatRaw = entry.format
    const format: DocumentFormat =
      formatRaw === 'har' || formatRaw === 'json' || formatRaw === 'log' || formatRaw === 'text' ? formatRaw : 'text'
    const fileCounts = asRecord(entry.counts) ?? {}
    const originalSha = cleanString(entry.originalSha256, 64).toLowerCase()
    const sanitizedSha = cleanString(entry.sanitizedSha256, 64).toLowerCase()
    bundleFiles.push({
      fileName,
      format,
      ...(entry.sourceKind === 'binary' ? { sourceKind: 'binary' as const } : {}),
      ...(typeof entry.binaryLabel === 'string' && entry.binaryLabel.trim()
        ? { binaryLabel: cleanString(entry.binaryLabel, 100) }
        : {}),
      originalSha256: /^[a-f0-9]{64}$/.test(originalSha) ? originalSha : verified.originalSha256,
      sanitizedSha256: /^[a-f0-9]{64}$/.test(sanitizedSha) ? sanitizedSha : verified.sha256,
      originalBytes: nonNegativeInt(entry.originalBytes),
      sanitizedBytes: nonNegativeInt(entry.sanitizedBytes),
      counts: {
        total: nonNegativeInt(fileCounts.total),
        redacted: nonNegativeInt(fileCounts.redacted),
        kept: nonNegativeInt(fileCounts.kept),
        falsePositive: nonNegativeInt(fileCounts.falsePositive),
        unreviewed: nonNegativeInt(fileCounts.unreviewed),
      },
    })
  }
  const bundleSummary: AuditSummary['bundle'] | null =
    verified.format === 'text' && bundleFiles.length > 0
      ? { fileCount: bundleFiles.length, files: bundleFiles }
      : null

  return {
    version: 1,
    generatedAt,
    fileName: verified.fileName,
    format: verified.format,
    ...(binarySummary ? { sourceKind: 'binary' as const, binary: binarySummary } : {}),
    ...(bundleSummary ? { bundle: bundleSummary } : {}),
    originalBytes: nonNegativeInt(record.originalBytes, verified.originalBytes),
    sanitizedBytes: verified.sanitizedBytes,
    originalSha256,
    sanitizedSha256: verified.sha256,
    policy: {
      profile: verified.policy.profile,
      pii: verified.policy.pii,
      entropy: verified.policy.entropy,
      customRules: verified.policy.customRules.map((rule) => ({
        id: rule.id,
        name: rule.name,
        severity: rule.severity,
        placeholderType: rule.placeholderType,
      })),
      allowlistCount: nonNegativeInt(rawPolicy.allowlistCount, verified.allowlistCount),
    },
    counts: {
      total: nonNegativeInt(rawCounts.total),
      redacted: nonNegativeInt(rawCounts.redacted),
      kept: nonNegativeInt(rawCounts.kept),
      falsePositive: nonNegativeInt(rawCounts.falsePositive),
      unreviewed: nonNegativeInt(rawCounts.unreviewed),
      unreviewedHighConfidence: nonNegativeInt(rawCounts.unreviewedHighConfidence),
    },
    byType,
    placeholders: nonNegativeInt(record.placeholders),
    duplicateValues: nonNegativeInt(record.duplicateValues),
    manualEditsRescanned: record.manualEditsRescanned === true,
    serverVerification: verified.serverVerification,
  }
}

export async function verifyApprovedPayload(
  raw: unknown,
  config: AppConfig,
  models: PublicModel[],
): Promise<VerifiedPayload> {
  const body = asRecord(raw)
  if (!body) throw new HttpError(400, 'invalid_body', 'A JSON object body is required.')

  const approval = asRecord(body.approval)
  if (!approval || approval.approved !== true) {
    throw new HttpError(400, 'approval_required', 'Explicit approval is required before sending anything to a model.')
  }
  const approvedAt = cleanString(approval.approvedAt, 40)
  if (!approvedAt || !Number.isFinite(Date.parse(approvedAt))) {
    throw new HttpError(400, 'approval_required', 'Approval must include a valid approvedAt timestamp.')
  }
  if (typeof approval.unreviewedHighConfidence !== 'number' || approval.unreviewedHighConfidence !== 0) {
    throw new HttpError(409, 'unreviewed_findings', 'High-confidence findings must be reviewed before sending.')
  }

  const question = typeof body.question === 'string' ? body.question.trim() : ''
  if (!question) throw new HttpError(400, 'question_required', 'A question is required.')
  if (question.length > 4000) throw new HttpError(413, 'question_too_large', 'The question must be 4000 characters or fewer.')

  const modelId = typeof body.model === 'string' ? body.model : ''
  if (!/^[a-z0-9][a-z0-9._-]{0,100}$/.test(modelId)) {
    throw new HttpError(400, 'model_invalid', 'The requested model is not valid.')
  }
  if (!models.some((model) => model.id === modelId)) {
    throw new HttpError(400, 'model_not_found', 'The requested model is not available in the Go catalog.')
  }

  const projectRaw = cleanString(body.project, 80)
  const project = projectRaw || 'default'
  const requestedSessionId =
    typeof body.sessionId === 'string' && /^[A-Za-z0-9_-]{4,80}$/.test(body.sessionId) ? body.sessionId : null

  if (body.content !== undefined && typeof body.content !== 'string') {
    throw new HttpError(400, 'artifact_required', 'The sanitized artifact must be a string when provided.')
  }

  // Parse the policy for both artifact and question-only turns. Artifact
  // requests require a policy summary; question-only requests may omit it and
  // fall back to the default policy for scanning the question text.
  const rawPolicy = asRecord(body.policy)
  const policy = typeof body.content === 'string' || rawPolicy ? parsePolicy(rawPolicy) : defaultPolicy()
  const allowlistHashes = Array.isArray(body.allowlistHashes)
    ? body.allowlistHashes
        .filter((value): value is string => typeof value === 'string' && /^[a-f0-9]{64}$/i.test(value))
        .map((value) => value.toLowerCase())
        .slice(0, 5000)
    : []
  const allowSet = new Set(allowlistHashes)

  // Independently scan the question text field for secrets. The browser
  // sanitizes it locally; the server gate still rejects raw secrets if a
  // client bypasses the UI.
  let questionAnalysis
  try {
    questionAnalysis = await analyzeDocument(question, {
      fileName: 'question.txt',
      policy,
      formatHint: 'text',
    })
  } catch (error) {
    if (error instanceof ScanFailure) {
      throw new HttpError(400, 'invalid_question', error.message)
    }
    throw error
  }
  const questionViolating: Array<{ type: string; severity: Severity }> = []
  for (const finding of questionAnalysis.result.findings) {
    const allowlisted = allowSet.has(finding.valueHash) && isAllowlistableFinding(finding)
    if (allowlisted) continue
    if (isBlockingFinding(finding)) questionViolating.push({ type: finding.type, severity: finding.severity })
  }
  if (questionViolating.length > 0) {
    const typeCounts: Record<string, number> = {}
    for (const finding of questionViolating) {
      typeCounts[finding.type] = (typeCounts[finding.type] ?? 0) + 1
    }
    throw new HttpError(
      422,
      'unsanitized_question',
      `The question still contains ${questionViolating.length} blocking high-confidence finding${questionViolating.length === 1 ? '' : 's'} that cannot be allowlisted. Redact the question before sending.`,
      { counts: typeCounts },
    )
  }

  // Files are optional: a request without `content` is a question-only turn.
  if (typeof body.content !== 'string') {
    const now = new Date().toISOString()
    const serverVerification: NonNullable<AuditSummary['serverVerification']> = {
      verifiedAt: now,
      passed: true,
      remainingFindings: 0,
      allowlistedFindings: 0,
      remainingByType: {},
    }
    const audit: AuditSummary = {
      version: 1,
      generatedAt: now,
      fileName: QUESTION_ONLY_FILE_NAME,
      format: 'text',
      originalBytes: 0,
      sanitizedBytes: 0,
      originalSha256: '',
      sanitizedSha256: '',
      policy: {
        profile: policy.profile,
        pii: policy.pii,
        entropy: policy.entropy,
        customRules: policy.customRules.map((rule) => ({
          id: rule.id,
          name: rule.name,
          severity: rule.severity,
          placeholderType: rule.placeholderType,
        })),
        allowlistCount: allowlistHashes.length,
      },
      counts: {
        total: 0,
        redacted: 0,
        kept: 0,
        falsePositive: 0,
        unreviewed: 0,
        unreviewedHighConfidence: 0,
      },
      byType: [],
      placeholders: 0,
      duplicateValues: 0,
      manualEditsRescanned: false,
      serverVerification,
    }
    return {
      approvalId: crypto.randomUUID(),
      requestedSessionId,
      question,
      model: modelId,
      project,
      hasArtifact: false,
      fileName: QUESTION_ONLY_FILE_NAME,
      format: 'text',
      content: '',
      sha256: '',
      originalSha256: '',
      originalBytes: 0,
      sanitizedBytes: 0,
      policy,
      audit,
      serverVerification,
      allowlistHashes,
    }
  }

  const content = body.content
  const sanitizedBytes = Buffer.byteLength(content, 'utf8')
  if (sanitizedBytes === 0) throw new HttpError(400, 'artifact_empty', 'The approved sanitized artifact is empty.')
  if (sanitizedBytes > config.maxUploadBytes) {
    throw new HttpError(413, 'artifact_too_large', `The sanitized artifact exceeds MAX_UPLOAD_MB (${config.maxUploadMb} MiB).`)
  }
  if (sanitizedBytes > config.maxAttachmentBytes) {
    throw new HttpError(
      413,
      'attachment_too_large',
      'The sanitized artifact exceeds the 20 MiB OpenCode attachment limit. Split or trim the artifact before sending.',
    )
  }

  const formatInput = typeof body.format === 'string' ? body.format : ''
  if (formatInput !== 'har' && formatInput !== 'json' && formatInput !== 'log' && formatInput !== 'text') {
    throw new HttpError(400, 'format_invalid', 'The artifact format is not supported.')
  }
  const format: DocumentFormat = formatInput
  const { name: fileName } = safeEvidenceFileName(cleanString(body.fileName, 200) || 'evidence.txt')
  const requestedSha = cleanString(body.sha256, 64).toLowerCase()
  if (!/^[a-f0-9]{64}$/.test(requestedSha)) {
    throw new HttpError(400, 'hash_required', 'The SHA-256 hash of the sanitized artifact is required.')
  }
  const actualSha = await sha256Hex(content)
  if (actualSha !== requestedSha) {
    throw new HttpError(409, 'hash_mismatch', 'The sanitized artifact does not match its declared SHA-256 hash.')
  }

  if (format === 'json' || format === 'har') {
    try {
      const parsed: unknown = JSON.parse(content)
      if (format === 'har') {
        const root = asRecord(parsed)
        const log = asRecord(root?.log)
        if (!log || !Array.isArray(log.entries)) {
          throw new Error('HAR shape')
        }
      }
    } catch {
      throw new HttpError(400, 'invalid_artifact', 'A HAR/JSON artifact must remain valid JSON after redaction.')
    }
  }

  let analysis
  try {
    analysis = await analyzeDocument(content, {
      fileName,
      policy,
      formatHint: format === 'har' || format === 'json' ? format : 'text',
    })
  } catch (error) {
    if (error instanceof ScanFailure) {
      throw new HttpError(400, 'invalid_artifact', error.message)
    }
    throw error
  }

  const remainingByType: Record<string, number> = {}
  let allowlistedFindings = 0
  const violating: Array<{ type: string; severity: Severity }> = []
  for (const finding of analysis.result.findings) {
    // Client-supplied allowlist hashes are honored only for optional-PII,
    // entropy and custom findings. Core secret rules always require redaction.
    const allowlisted = allowSet.has(finding.valueHash) && isAllowlistableFinding(finding)
    if (allowlisted) {
      allowlistedFindings += 1
      continue
    }
    remainingByType[finding.type] = (remainingByType[finding.type] ?? 0) + 1
    if (isBlockingFinding(finding)) violating.push({ type: finding.type, severity: finding.severity })
  }
  if (violating.length > 0) {
    const typeCounts: Record<string, number> = {}
    for (const finding of violating) typeCounts[finding.type] = (typeCounts[finding.type] ?? 0) + 1
    throw new HttpError(
      422,
      'unsanitized_artifact',
      `The sanitized artifact still contains ${violating.length} blocking high-confidence finding${violating.length === 1 ? '' : 's'} that cannot be allowlisted. Redact them before sending.`,
      { counts: typeCounts },
    )
  }

  const serverVerification: NonNullable<AuditSummary['serverVerification']> = {
    verifiedAt: new Date().toISOString(),
    passed: true,
    remainingFindings: analysis.result.findings.length - allowlistedFindings,
    allowlistedFindings,
    remainingByType,
  }

  const originalTokens = cleanString(body.originalSha256, 64).toLowerCase()
  const originalSha256 = /^[a-f0-9]{64}$/.test(originalTokens) ? originalTokens : ''
  const originalBytes = nonNegativeInt(body.originalBytes, sanitizedBytes)
  const rawAuditPolicy = asRecord(asRecord(body.audit)?.policy) ?? {}
  const audit = sanitizeAudit(body.audit, {
    fileName,
    format,
    sha256: actualSha,
    sanitizedBytes,
    originalBytes,
    originalSha256,
    policy,
    serverVerification,
    allowlistCount: nonNegativeInt(rawAuditPolicy.allowlistCount, 0),
  })

  return {
    approvalId: crypto.randomUUID(),
    requestedSessionId,
    question,
    model: modelId,
    project,
    hasArtifact: true,
    fileName,
    format,
    content,
    sha256: actualSha,
    originalSha256: audit.originalSha256,
    originalBytes: audit.originalBytes,
    sanitizedBytes,
    policy,
    audit,
    serverVerification,
    allowlistHashes,
  }
}
