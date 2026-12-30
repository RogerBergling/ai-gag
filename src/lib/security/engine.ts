import type {
  AuditSummary,
  AuditTypeCount,
  DocumentAnalysis,
  DocumentFormat,
  FindingDecision,
  FindingTarget,
  InternalFinding,
  PathSegment,
  PublicFinding,
  RedactionResult,
  ScanCounts,
  ScanMeta,
  ScanPolicy,
  ScanResult,
  SecretCategory,
  Severity,
} from './types.ts'
import type { MaskKind, RawFinding } from './patterns.ts'
import {
  decodeBase64Text,
  isPlaceholder,
  isSensitiveCookieName,
  isSensitiveHeaderName,
  isSensitiveKeyName,
  isSensitiveQueryName,
  queryNameKind,
  scanStringContent,
  sensitiveKeyKind,
  maskValue,
} from './patterns.ts'
import { isAllowlistableFinding, isBlockingFinding, isResolvedForSend, severityRank } from './policy.ts'
import { hashFindingValue, sha256Hex } from './sha256.ts'
import { randomUUID } from './random.ts'
import { buildSideBySideDiff } from './diff.ts'

const MAX_FINDINGS = 5000
const MAX_NESTED_JSON_DEPTH = 32
const PREVIEW_MAX_CHARS = 160_000
const PREVIEW_MAX_LINES = 2500

interface Candidate {
  raw: RawFinding
  target: FindingTarget
  path: string
  field: string
  location: string
  line: number | null
  column: number | null
  order: number
}

interface ScanContext {
  root: unknown | null
  policy: ScanPolicy
  candidates: Candidate[]
  warnings: string[]
  nextOrder: number
  lineStarts: number[] | null
}

class ScanFailure extends Error {}

function computeLineStarts(text: string): number[] {
  const starts = [0]
  for (let index = 0; index < text.length; index += 1) {
    if (text.charCodeAt(index) === 10) starts.push(index + 1)
  }
  return starts
}

function lineColumnAt(lineStarts: number[], offset: number): { line: number; column: number } {
  let low = 0
  let high = lineStarts.length - 1
  while (low <= high) {
    const mid = (low + high) >> 1
    const start = lineStarts[mid] ?? 0
    if (start <= offset) low = mid + 1
    else high = mid - 1
  }
  const lineIndex = Math.max(0, high)
  const start = lineStarts[lineIndex] ?? 0
  return { line: lineIndex + 1, column: offset - start + 1 }
}

export function formatJsonPath(path: PathSegment[]): string {
  let output = '$'
  for (const segment of path) {
    if (typeof segment === 'number') {
      output += `[${segment}]`
    } else if (typeof segment === 'string') {
      if (/^[A-Za-z_$][A-Za-z0-9_$]*$/.test(segment)) output += `.${segment}`
      else output += `[${JSON.stringify(segment)}]`
    } else if ('json' in segment) {
      output += '→json'
    } else {
      output += '→base64'
    }
  }
  return output
}

function resolvePlainJsonPath(root: unknown, path: PathSegment[]): unknown {
  let current: unknown = root
  for (const segment of path) {
    if (typeof segment === 'object') return undefined
    if (Array.isArray(current) && typeof segment === 'number') {
      current = current[segment]
    } else if (current && typeof current === 'object' && typeof segment === 'string') {
      current = (current as Record<string, unknown>)[segment]
    } else {
      return undefined
    }
  }
  return current
}

function describeJsonTarget(root: unknown, path: PathSegment[]): { path: string; field: string; location: string } {
  const display = formatJsonPath(path)
  const lastString = [...path].reverse().find((segment): segment is string => typeof segment === 'string')
  let field = lastString ?? 'value'
  let location = display
  const last = path[path.length - 1]
  if (last === 'value') {
    const parent = resolvePlainJsonPath(root, path.slice(0, -1))
    if (parent && typeof parent === 'object' && !Array.isArray(parent)) {
      const name = (parent as Record<string, unknown>).name
      if (typeof name === 'string' && name.length > 0 && name.length <= 80) {
        field = name
        location = `${display} (${name})`
      }
    }
  }
  return { path: display, field, location }
}

function isHarRoot(value: unknown): boolean {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return false
  const record = value as Record<string, unknown>
  if (!record.log || typeof record.log !== 'object' || record.log === null || Array.isArray(record.log)) return false
  const log = record.log as Record<string, unknown>
  return Array.isArray(log.entries)
}

export function detectFormat(
  text: string,
  fileName: string,
  formatHint?: DocumentFormat,
): { format: DocumentFormat; root: unknown | null; warning: string | null } {
  const trimmed = text.trimStart()
  const strict = formatHint === 'har' || formatHint === 'json'
  if (formatHint === 'text' || formatHint === 'log') {
    return { format: formatHint, root: null, warning: null }
  }
  if (trimmed.startsWith('{') || trimmed.startsWith('[')) {
    try {
      const root: unknown = JSON.parse(text)
      if (isHarRoot(root)) return { format: 'har', root, warning: null }
      return { format: 'json', root, warning: null }
    } catch {
      if (strict) {
        throw new ScanFailure('The edited content is not valid JSON. Fix the syntax before sending.')
      }
      const looksJsonName = /\.(?:har|json)$/i.test(fileName)
      return {
        format: 'text',
        root: null,
        warning: looksJsonName
          ? 'The file has a JSON/HAR extension but is not valid JSON; it was scanned as plain text.'
          : 'Content looked like JSON but was invalid; it was scanned as plain text.',
      }
    }
  }
  if (strict) {
    throw new ScanFailure('Expected a JSON or HAR document.')
  }
  return { format: 'text', root: null, warning: null }
}

function addCandidate(
  ctx: ScanContext,
  raw: RawFinding,
  target: FindingTarget,
  meta: { path?: string; field?: string; location?: string; line?: number | null; column?: number | null },
): void {
  const order = ctx.nextOrder
  ctx.nextOrder += 1
  let path = meta.path ?? 'text'
  let field = meta.field ?? 'text'
  let location = meta.location ?? path
  let line = meta.line ?? null
  let column = meta.column ?? null
  if (target.kind === 'json') {
    const described = describeJsonTarget(ctx.root, target.path)
    path = described.path
    field = described.field
    location = described.location
  } else if (ctx.lineStarts) {
    const position = lineColumnAt(ctx.lineStarts, target.start)
    line = position.line
    column = position.column
    path = `line ${position.line}, column ${position.column}`
    field = 'text'
    location = `Line ${position.line}, column ${position.column}`
  }
  ctx.candidates.push({ raw, target, path, field, location, line, column, order })
}

function scanTextLeaf(
  ctx: ScanContext,
  text: string,
  target: { kind: 'json'; path: PathSegment[] } | { kind: 'text' },
  meta: { path?: string; field?: string; location?: string; line?: number | null; column?: number | null },
): void {
  const { findings, warnings } = scanStringContent(text, { policy: ctx.policy })
  for (const warning of warnings) {
    if (!ctx.warnings.includes(warning)) ctx.warnings.push(warning)
  }
  for (const raw of findings) {
    if (raw.end > text.length) continue
    const findingTarget: FindingTarget =
      target.kind === 'json'
        ? { kind: 'json', path: target.path, start: raw.start, end: raw.end }
        : { kind: 'text', start: raw.start, end: raw.end }
    addCandidate(ctx, raw, findingTarget, meta)
  }
}

function structuredObjectKind(path: PathSegment[]): 'request-header' | 'response-header' | 'request-cookie' | 'response-cookie' | 'query' | 'form-param' | null {
  const keys = path.filter((segment): segment is string => typeof segment === 'string')
  const joined = keys.join('.')
  if (/(?:^|\.)request\.headers$/.test(joined)) return 'request-header'
  if (/(?:^|\.)response\.headers$/.test(joined)) return 'response-header'
  if (/(?:^|\.)request\.cookies$/.test(joined)) return 'request-cookie'
  if (/(?:^|\.)response\.cookies$/.test(joined)) return 'response-cookie'
  if (/(?:^|\.)queryString$/.test(joined)) return 'query'
  if (/(?:^|\.)postData\.params$/.test(joined)) return 'form-param'
  return null
}

interface StructuredMeta {
  ruleId: string
  type: string
  label: string
  category: SecretCategory
  severity: Severity
  confidence: number
  priority: number
  placeholderType: string
  hint: string
  maskKind: MaskKind
}

function structuredFinding(
  kind: 'request-header' | 'response-header' | 'request-cookie' | 'response-cookie' | 'query' | 'form-param',
  name: string,
  value: string,
  policy: ScanPolicy,
): StructuredMeta | null {
  if (!name || !value || isPlaceholder(value)) return null
  if (kind === 'request-header' || kind === 'response-header') {
    if (!isSensitiveHeaderName(name)) return null
    const lower = name.toLowerCase()
    if (lower === 'cookie' || lower === 'set-cookie') {
      return {
        ruleId: `har-header:${lower}`,
        type: lower === 'set-cookie' ? 'set-cookie-header' : 'cookie-header',
        label: `Cookie header "${name}"`,
        category: 'cookie',
        severity: 'high',
        confidence: 0.94,
        priority: 95,
        placeholderType: 'COOKIE',
        hint: 'Cookie headers carry session and authentication state.',
        maskKind: 'cookie',
      }
    }
    if (lower === 'authorization' || lower === 'proxy-authorization') {
      return {
        ruleId: 'har-header:authorization',
        type: 'authorization-header',
        label: `Authorization header "${name}"`,
        category: 'credential',
        severity: 'high',
        confidence: 0.95,
        priority: 90,
        placeholderType: 'CREDENTIAL',
        hint: 'Authorization headers commonly leak bearer tokens and credentials.',
        maskKind: 'token',
      }
    }
    if (/api[-_]?key|subscription-key/i.test(name)) {
      return {
        ruleId: 'har-header:api-key',
        type: 'api-key-header',
        label: `API key header "${name}"`,
        category: 'key',
        severity: 'high',
        confidence: 0.95,
        priority: 92,
        placeholderType: 'API_KEY',
        hint: 'API key headers are live credentials.',
        maskKind: 'token',
      }
    }
    return {
      ruleId: 'har-header:sensitive',
      type: 'sensitive-header',
      label: `Sensitive header "${name}"`,
      category: 'credential',
      severity: 'high',
      confidence: 0.92,
      priority: 90,
      placeholderType: /token/i.test(name) ? 'TOKEN' : 'CREDENTIAL',
      hint: 'Custom authentication headers often carry tokens.',
      maskKind: 'token',
    }
  }
  if (kind === 'request-cookie' || kind === 'response-cookie') {
    const sensitive = isSensitiveCookieName(name)
    return {
      ruleId: sensitive ? 'har-cookie:sensitive' : 'har-cookie',
      type: 'cookie',
      label: sensitive ? `Session cookie "${name}"` : `Cookie "${name}"`,
      category: 'cookie',
      severity: 'high',
      confidence: sensitive ? 0.95 : 0.9,
      priority: 88,
      placeholderType: 'COOKIE',
      hint: 'Cookie values are authentication material. Remove them before sharing.',
      maskKind: 'cookie',
    }
  }
  if (kind === 'query') {
    if (!isSensitiveQueryName(name, true)) return null
    const queryKind = queryNameKind(name.toLowerCase())
    return {
      ruleId: `har-query:${name.toLowerCase()}`,
      type: queryKind.type,
      label: `Sensitive query parameter "${name}"`,
      category: queryKind.category,
      severity: 'high',
      confidence: 0.93,
      priority: 94,
      placeholderType: queryKind.placeholderType,
      hint: 'Query parameters leak through logs, browser history and referrers.',
      maskKind: 'token',
    }
  }
  if (!isSensitiveKeyName(name)) return null
  const fieldKind = sensitiveKeyKind(name)
  void policy
  return {
    ruleId: `har-form:${name.toLowerCase()}`,
    type: fieldKind.type,
    label: `Sensitive form field "${name}"`,
    category: fieldKind.category,
    severity: fieldKind.severity,
    confidence: 0.9,
    priority: 89,
    placeholderType: fieldKind.placeholderType,
    hint: 'Form fields with sensitive names usually hold credentials.',
    maskKind: fieldKind.maskKind,
  }
}

function addStructuredCandidate(
  ctx: ScanContext,
  meta: StructuredMeta,
  value: unknown,
  targetPath: PathSegment[],
): void {
  if (typeof value !== 'string' && typeof value !== 'number') return
  const rawValue = String(value)
  if (!rawValue || isPlaceholder(rawValue)) return
  if (/^(?:true|false|null|undefined)$/i.test(rawValue)) return
  const raw: RawFinding = {
    ...meta,
    rawValue,
    start: 0,
    end: rawValue.length,
    source: 'builtin',
    seq: 0,
  }
  addCandidate(ctx, raw, { kind: 'json', path: targetPath, start: 0, end: rawValue.length }, {})
}

function addSensitiveJsonField(
  ctx: ScanContext,
  parentPath: PathSegment[],
  key: string,
  value: string | number,
): void {
  if (!isSensitiveKeyName(key)) return
  const rawValue = String(value)
  if (!rawValue || isPlaceholder(rawValue)) return
  if (/^(?:true|false|null|undefined)$/i.test(rawValue)) return
  if (/^\d{1,2}$/.test(rawValue) && !/password|passwd|pwd|ssn|pin/i.test(key)) return
  const kind = sensitiveKeyKind(key)
  const raw: RawFinding = {
    ruleId: `sensitive-field:${key.toLowerCase()}`,
    type: kind.type,
    label: kind.label,
    category: kind.category,
    severity: kind.severity,
    confidence: 0.88,
    priority: 82,
    placeholderType: kind.placeholderType,
    hint: 'Field names like password, token and api_key usually contain live credentials.',
    rawValue,
    start: 0,
    end: rawValue.length,
    maskKind: kind.maskKind,
    source: 'builtin',
    seq: 0,
  }
  addCandidate(ctx, raw, { kind: 'json', path: [...parentPath, key], start: 0, end: rawValue.length }, {})
}

function scanDecodedLeaf(
  ctx: ScanContext,
  decoded: string,
  basePath: PathSegment[],
  depth: number,
): void {
  const trimmed = decoded.trim()
  if (depth < MAX_NESTED_JSON_DEPTH && trimmed.length >= 2 && (trimmed.startsWith('{') || trimmed.startsWith('['))) {
    try {
      const nested: unknown = JSON.parse(trimmed)
      if (nested && typeof nested === 'object') {
        walkJson(ctx, nested, [...basePath, { json: true }], depth + 1)
        return
      }
    } catch {
      // Fall through to text scanning.
    }
  }
  scanTextLeaf(ctx, decoded, { kind: 'json', path: basePath }, {})
}

function walkJson(ctx: ScanContext, value: unknown, path: PathSegment[], depth: number): void {
  if (depth > MAX_NESTED_JSON_DEPTH) {
    if (!ctx.warnings.includes('Nested JSON exceeded the scan depth limit; deep content was skipped.')) {
      ctx.warnings.push('Nested JSON exceeded the scan depth limit; deep content was skipped.')
    }
    return
  }
  if (typeof value === 'string') {
    const trimmed = value.trim()
    if (depth < MAX_NESTED_JSON_DEPTH && trimmed.length >= 2 && (trimmed.startsWith('{') || trimmed.startsWith('['))) {
      try {
        const nested: unknown = JSON.parse(trimmed)
        if (nested && typeof nested === 'object') {
          walkJson(ctx, nested, [...path, { json: true }], depth + 1)
          return
        }
      } catch {
        // Treat as a normal string.
      }
    }
    scanTextLeaf(ctx, value, { kind: 'json', path }, {})
    return
  }
  if (Array.isArray(value)) {
    for (let index = 0; index < value.length; index += 1) {
      walkJson(ctx, value[index], [...path, index], depth + 1)
    }
    return
  }
  if (!value || typeof value !== 'object') return

  const record = value as Record<string, unknown>
  const structuredKind = structuredObjectKind(path)
  if (structuredKind && typeof record.name === 'string' && 'value' in record) {
    const candidate = structuredFinding(structuredKind, record.name, String(record.value ?? ''), ctx.policy)
    if (candidate) addStructuredCandidate(ctx, candidate, record.value, [...path, 'value'])
  }

  for (const [key, child] of Object.entries(record)) {
    if (key === '__proto__' || key === 'constructor' || key === 'prototype') continue
    const childPath: PathSegment[] = [...path, key]
    if ((typeof child === 'string' || typeof child === 'number') && isSensitiveKeyName(key)) {
      addSensitiveJsonField(ctx, path, key, child)
    }
    if (key === 'text' && typeof child === 'string') {
      const encoding = typeof record.encoding === 'string' ? record.encoding.toLowerCase() : ''
      if (encoding === 'base64') {
        const decoded = decodeBase64Text(child)
        if (decoded !== null) {
          scanDecodedLeaf(ctx, decoded, [...childPath, { base64: true }], depth + 1)
          continue
        }
      }
    }
    if (child && typeof child === 'object') {
      walkJson(ctx, child, childPath, depth + 1)
    } else if (typeof child === 'string') {
      walkJson(ctx, child, childPath, depth + 1)
    }
  }
}

function targetsOverlap(left: Candidate, right: Candidate): boolean {
  if (left.target.kind !== right.target.kind) return false
  if (left.target.kind === 'text' && right.target.kind === 'text') {
    return left.target.start < right.target.end && right.target.start < left.target.end
  }
  if (left.target.kind !== 'json' || right.target.kind !== 'json') return false
  const a = left.target.path
  const b = right.target.path
  const length = Math.min(a.length, b.length)
  for (let index = 0; index < length; index += 1) {
    const leftSegment = a[index]
    const rightSegment = b[index]
    if (typeof leftSegment === 'object' && typeof rightSegment === 'object') {
      if (('json' in leftSegment) !== ('json' in rightSegment)) return false
      if (('base64' in leftSegment) !== ('base64' in rightSegment)) return false
    } else if (leftSegment !== rightSegment) {
      return false
    }
  }
  if (a.length !== b.length) return true
  return left.target.start < right.target.end && right.target.start < left.target.end
}

function fnv1a(value: string): string {
  let hash = 0x811c9dc5
  for (let index = 0; index < value.length; index += 1) {
    hash ^= value.charCodeAt(index)
    hash = Math.imul(hash, 0x01000193)
  }
  return (hash >>> 0).toString(16).padStart(8, '0')
}

function targetKey(target: FindingTarget): string {
  if (target.kind === 'text') return `text:${target.start}:${target.end}`
  return `json:${target.path
    .map((segment) => {
      if (typeof segment === 'object') return 'json' in segment ? '<json>' : '<base64>'
      return String(segment)
    })
    .join('\u0001')}:${target.start}:${target.end}`
}

function normalizePlaceholderPrefix(prefix: string | undefined): string {
  const normalized = (prefix ?? '')
    .toUpperCase()
    .replace(/[^A-Z0-9]+/g, '_')
    .replace(/^_+|_+$/g, '')
    .slice(0, 24)
  return normalized ? `${normalized}_` : ''
}

function finalizeFindings(
  candidates: Candidate[],
  policy: ScanPolicy,
  warnings: string[],
  placeholderPrefix?: string,
): Promise<{ findings: InternalFinding[]; placeholders: number; duplicateValues: number }> {
  const sorted = [...candidates].sort((left, right) => {
    return (
      right.raw.priority - left.raw.priority ||
      right.raw.confidence - left.raw.confidence ||
      severityRank(left.raw.severity) - severityRank(right.raw.severity) ||
      left.order - right.order ||
      left.raw.start - right.raw.start
    )
  })
  const selected: Candidate[] = []
  for (const candidate of sorted) {
    if (selected.some((existing) => targetsOverlap(existing, candidate))) continue
    selected.push(candidate)
  }
  selected.sort((left, right) => left.order - right.order || left.raw.start - right.raw.start)
  const limited = selected.slice(0, MAX_FINDINGS)
  if (selected.length > MAX_FINDINGS) {
    warnings.push(`More than ${MAX_FINDINGS} findings were detected; only the first ${MAX_FINDINGS} are shown.`)
  }

  return Promise.all(
    limited.map(async (candidate) => ({
      candidate,
      valueHash: await hashFindingValue(candidate.raw.ruleId, candidate.raw.rawValue),
    })),
  ).then((hashed) => {
    const allow = new Set(policy.allowlist.map((entry) => `${entry.ruleId}\u0000${entry.valueHash}`))
    const allowed = hashed.filter(({ candidate, valueHash }) => {
      const key = `${candidate.raw.ruleId}\u0000${valueHash}`
      if (!allow.has(key)) return true
      // Core secret rules can never be allowlisted away; keep them visible so
      // the user redacts them before egress. Allowlists only suppress optional
      // PII / heuristic / custom findings.
      return !isAllowlistableFinding({ type: candidate.raw.type, category: candidate.raw.category })
    })
    const placeholderByValue = new Map<string, string>()
    const typeCounters = new Map<string, number>()
    const usedIds = new Set<string>()
    const findings: InternalFinding[] = []
    const prefix = normalizePlaceholderPrefix(placeholderPrefix)
    let duplicateValues = 0
    let placeholderCount = 0

    for (const { candidate, valueHash } of allowed) {
      const raw = candidate.raw
      const placeholderType = raw.placeholderType.toUpperCase().replace(/[^A-Z0-9_]+/g, '_') || 'SECRET'
      let placeholder = placeholderByValue.get(raw.rawValue)
      if (placeholder) {
        duplicateValues += 1
      } else {
        const next = (typeCounters.get(placeholderType) ?? 0) + 1
        typeCounters.set(placeholderType, next)
        placeholder = `[REDACTED:${prefix}${placeholderType}_${next}]`
        placeholderByValue.set(raw.rawValue, placeholder)
        placeholderCount += 1
      }
      let id = `f-${fnv1a(`${raw.ruleId}|${targetKey(candidate.target)}|${raw.start}|${raw.end}`)}`
      if (usedIds.has(id)) {
        let suffix = 2
        while (usedIds.has(`${id}-${suffix}`)) suffix += 1
        id = `${id}-${suffix}`
      }
      usedIds.add(id)
      const finding: InternalFinding = {
        id,
        type: raw.type,
        category: raw.category,
        label: raw.label,
        severity: raw.severity,
        confidence: Math.round(raw.confidence * 100) / 100,
        source: raw.source,
        ruleId: raw.ruleId,
        location: candidate.location,
        path: candidate.path,
        field: candidate.field,
        line: candidate.line,
        column: candidate.column,
        maskedPreview: maskValue(raw.rawValue, raw.maskKind),
        placeholder,
        placeholderType,
        hint: raw.hint,
        valueHash,
        rawValue: raw.rawValue,
        target: candidate.target,
        order: candidate.order,
      }
      findings.push(finding)
    }
    return { findings, placeholders: placeholderCount, duplicateValues }
  })
}

function toPublicFinding(finding: InternalFinding): PublicFinding {
  return {
    id: finding.id,
    type: finding.type,
    category: finding.category,
    label: finding.label,
    severity: finding.severity,
    confidence: finding.confidence,
    source: finding.source,
    ruleId: finding.ruleId,
    location: finding.location,
    path: finding.path,
    field: finding.field,
    line: finding.line,
    column: finding.column,
    maskedPreview: finding.maskedPreview,
    placeholder: finding.placeholder,
    placeholderType: finding.placeholderType,
    hint: finding.hint,
    valueHash: finding.valueHash,
  }
}

function buildCounts(findings: InternalFinding[]): ScanCounts {
  const counts: ScanCounts = {
    total: findings.length,
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
    byType: {},
  }
  for (const finding of findings) {
    counts[finding.severity] += 1
    const existing = counts.byType[finding.type]
    if (existing) {
      existing.count += 1
    } else {
      counts.byType[finding.type] = {
        label: finding.label,
        category: finding.category,
        severity: finding.severity,
        count: 1,
      }
    }
  }
  return counts
}

export interface AnalyzeOptions {
  fileName: string
  policy: ScanPolicy
  formatHint?: DocumentFormat
  placeholderPrefix?: string
}

export async function analyzeDocument(rawText: string, options: AnalyzeOptions): Promise<DocumentAnalysis> {
  const startedAt = Date.now()
  const warnings: string[] = []
  const detected = detectFormat(rawText, options.fileName, options.formatHint)
  if (detected.warning) warnings.push(detected.warning)
  const format = detected.format
  const scanId = randomUUID()
  const lineStarts = format === 'text' ? computeLineStarts(rawText) : null
  const ctx: ScanContext = {
    root: detected.root,
    policy: options.policy,
    candidates: [],
    warnings,
    nextOrder: 0,
    lineStarts,
  }

  if (format === 'har' || format === 'json') {
    walkJson(ctx, detected.root, [], 0)
  } else {
    scanTextLeaf(ctx, rawText, { kind: 'text' }, {})
  }

  const { findings, duplicateValues } = await finalizeFindings(
    ctx.candidates,
    options.policy,
    warnings,
    options.placeholderPrefix,
  )
  const originalSha256 = await sha256Hex(rawText)
  const counts = buildCounts(findings)
  const meta: ScanMeta = {
    fileName: options.fileName,
    format,
    sizeBytes: new TextEncoder().encode(rawText).byteLength,
    lines: rawText.split(/\r?\n/).length,
    originalSha256,
    scannedAt: new Date().toISOString(),
    durationMs: Date.now() - startedAt,
    truncated: ctx.candidates.length > MAX_FINDINGS,
  }
  const result: ScanResult = {
    scanId,
    meta,
    format,
    findings: findings.map(toPublicFinding),
    counts,
    warnings,
    duplicateValues,
  }
  return {
    scanId,
    rawText,
    format,
    root: detected.root,
    policy: options.policy,
    findings,
    result,
    warnings,
  }
}

interface Edit {
  start: number
  end: number
  placeholder: string
}

interface EditTree {
  edits: Edit[]
  children: Map<string, EditTree>
  jsonChild: EditTree | null
  base64Child: EditTree | null
}

function newEditTree(): EditTree {
  return { edits: [], children: new Map(), jsonChild: null, base64Child: null }
}

function addEdit(tree: EditTree, path: PathSegment[], edit: Edit): void {
  let node = tree
  for (const segment of path) {
    if (typeof segment === 'object') {
      if ('json' in segment) {
        node.jsonChild ??= newEditTree()
        node = node.jsonChild
      } else {
        node.base64Child ??= newEditTree()
        node = node.base64Child
      }
    } else {
      const key = typeof segment === 'number' ? `#${segment}` : `s:${segment}`
      let child = node.children.get(key)
      if (!child) {
        child = newEditTree()
        node.children.set(key, child)
      }
      node = child
    }
  }
  node.edits.push(edit)
}

function applyStringEdits(value: string, edits: Edit[], preserveNewlines: boolean): string {
  if (edits.length === 0) return value
  const sorted = [...edits].sort((left, right) => right.start - left.start)
  let output = value
  for (const edit of sorted) {
    if (edit.start < 0 || edit.end > output.length || edit.start > edit.end) continue
    let replacement = edit.placeholder
    if (preserveNewlines) {
      const newlines = output.slice(edit.start, edit.end).match(/\r?\n/g)
      if (newlines && newlines.length > 0) replacement += newlines.join('')
    }
    output = output.slice(0, edit.start) + replacement + output.slice(edit.end)
  }
  return output
}

function encodeBase64Text(text: string): string {
  const bytes = new TextEncoder().encode(text)
  let binary = ''
  for (const byte of bytes) binary += String.fromCharCode(byte)
  return btoa(binary)
}

function applyEditTree(node: unknown, tree: EditTree, preserveNewlines: boolean): unknown {
  if (tree.jsonChild) {
    if (typeof node !== 'string') return node
    try {
      const parsed: unknown = JSON.parse(node)
      const updated = applyEditTree(parsed, tree.jsonChild, preserveNewlines)
      return JSON.stringify(updated)
    } catch {
      return node
    }
  }
  if (tree.base64Child) {
    if (typeof node !== 'string') return node
    const decoded = decodeBase64Text(node)
    if (decoded === null) return node
    const updated = applyEditTree(decoded, tree.base64Child, preserveNewlines)
    return typeof updated === 'string' ? encodeBase64Text(updated) : node
  }
  if (tree.edits.length > 0 && (tree.children.size === 0 || typeof node === 'string')) {
    if (typeof node === 'string') return applyStringEdits(node, tree.edits, preserveNewlines)
    if (typeof node === 'number') return tree.edits[0]?.placeholder ?? node
    return node
  }
  if (tree.edits.length > 0 && typeof node === 'string') {
    return applyStringEdits(node, tree.edits, preserveNewlines)
  }
  if (Array.isArray(node)) {
    for (const [key, childTree] of tree.children) {
      if (!key.startsWith('#')) continue
      const index = Number(key.slice(1))
      if (Number.isInteger(index) && index >= 0 && index < node.length) {
        node[index] = applyEditTree(node[index], childTree, preserveNewlines)
      }
    }
    return node
  }
  if (node && typeof node === 'object') {
    const record = node as Record<string, unknown>
    for (const [key, childTree] of tree.children) {
      if (!key.startsWith('s:')) continue
      const property = key.slice(2)
      if (!(property in record)) continue
      record[property] = applyEditTree(record[property], childTree, preserveNewlines)
    }
    return node
  }
  return node
}

function buildEditsForFindings(
  findings: InternalFinding[],
  placeholderFor: (finding: InternalFinding) => string | null,
): EditTree {
  const tree = newEditTree()
  for (const finding of findings) {
    const placeholder = placeholderFor(finding)
    if (!placeholder) continue
    if (finding.target.kind === 'text') {
      addEdit(tree, [], { start: finding.target.start, end: finding.target.end, placeholder })
    } else {
      addEdit(tree, finding.target.path, {
        start: finding.target.start,
        end: finding.target.end,
        placeholder,
      })
    }
  }
  return tree
}

function serializeJson(root: unknown, _format: DocumentFormat, rawText: string): string {
  const pretty = rawText.includes('\n') && /(?:^|\n)[ \t]{2,}\S/.test(rawText.slice(0, 4000))
  const trailingNewline = rawText.endsWith('\n')
  const json = JSON.stringify(root, null, pretty ? 2 : undefined)
  return trailingNewline ? `${json}\n` : json
}

function truncateForPreview(text: string): { text: string; truncated: boolean } {
  if (text.length <= PREVIEW_MAX_CHARS) {
    const lines = text.split(/\r?\n/)
    if (lines.length <= PREVIEW_MAX_LINES) return { text, truncated: false }
    return { text: lines.slice(0, PREVIEW_MAX_LINES).join('\n'), truncated: true }
  }
  const slice = text.slice(0, PREVIEW_MAX_CHARS)
  const lastNewline = slice.lastIndexOf('\n')
  const bounded = lastNewline > PREVIEW_MAX_CHARS * 0.6 ? slice.slice(0, lastNewline) : slice
  const lines = bounded.split(/\r?\n/).slice(0, PREVIEW_MAX_LINES).join('\n')
  return { text: lines, truncated: true }
}

export interface RedactOptions {
  manualEditsRescanned?: boolean
}

export async function redactDocument(
  analysis: DocumentAnalysis,
  decisions: Record<string, FindingDecision>,
  options: RedactOptions = {},
): Promise<RedactionResult> {
  const decisionFor = (finding: InternalFinding): FindingDecision => decisions[finding.id] ?? 'unreviewed'

  const redactTree = buildEditsForFindings(analysis.findings, (finding) =>
    decisionFor(finding) === 'redact' ? finding.placeholder : null,
  )
  const maskTree = buildEditsForFindings(analysis.findings, (finding) => `[MASKED:${finding.placeholderType}]`)

  let sanitized: string
  let originalMasked: string
  if (analysis.format === 'har' || analysis.format === 'json') {
    const sanitizedRoot = structuredClone(analysis.root)
    const maskedRoot = structuredClone(analysis.root)
    const updatedRoot = applyEditTree(sanitizedRoot, redactTree, false)
    const updatedMasked = applyEditTree(maskedRoot, maskTree, false)
    sanitized = serializeJson(updatedRoot, analysis.format, analysis.rawText)
    originalMasked = serializeJson(updatedMasked, analysis.format, analysis.rawText)
  } else {
    sanitized = applyEditTree(analysis.rawText, redactTree, true) as string
    originalMasked = applyEditTree(analysis.rawText, maskTree, true) as string
  }

  const sanitizedSha256 = await sha256Hex(sanitized)
  const sanitizedBytes = new TextEncoder().encode(sanitized).byteLength
  const sanitizedLines = sanitized.split(/\r?\n/).length

  const byTypeMap = new Map<string, AuditTypeCount>()
  const counts = {
    total: analysis.findings.length,
    redacted: 0,
    kept: 0,
    falsePositive: 0,
    unreviewed: 0,
    unreviewedHighConfidence: 0,
  }
  const allowlistHashes = new Set<string>()
  const redactedPlaceholders = new Set<string>()
  let remainingHighConfidence = 0

  for (const finding of analysis.findings) {
    const decision = decisionFor(finding)
    const existing = byTypeMap.get(finding.type) ?? {
      type: finding.type,
      label: finding.label,
      category: finding.category,
      severity: finding.severity,
      total: 0,
      redacted: 0,
      kept: 0,
      falsePositive: 0,
      unreviewed: 0,
    }
    existing.total += 1
    if (decision === 'redact') {
      counts.redacted += 1
      existing.redacted += 1
      redactedPlaceholders.add(finding.placeholder)
    } else if (decision === 'keep') {
      counts.kept += 1
      existing.kept += 1
    } else if (decision === 'false-positive') {
      counts.falsePositive += 1
      existing.falsePositive += 1
      if (isAllowlistableFinding(finding)) allowlistHashes.add(finding.valueHash)
    } else {
      counts.unreviewed += 1
      existing.unreviewed += 1
      if (isBlockingFinding(finding)) {
        counts.unreviewedHighConfidence += 1
      }
    }
    if (!isResolvedForSend(finding, decision)) {
      remainingHighConfidence += 1
    }
    byTypeMap.set(finding.type, existing)
  }

  const byType = [...byTypeMap.values()].sort(
    (left, right) => severityRank(left.severity) - severityRank(right.severity) || right.total - left.total,
  )

  const audit: AuditSummary = {
    version: 1,
    generatedAt: new Date().toISOString(),
    fileName: analysis.result.meta.fileName,
    format: analysis.format,
    ...(analysis.result.meta.binary
      ? {
          sourceKind: 'binary' as const,
          binary: {
            kind: analysis.result.meta.binary.kind,
            label: analysis.result.meta.binary.label,
            sha256: analysis.result.meta.binary.sha256,
            architecture: analysis.result.meta.binary.architecture,
            indicators: analysis.result.meta.binary.indicators,
            stringCount: analysis.result.meta.binary.stringCount,
          },
        }
      : {}),
    originalBytes: analysis.result.meta.sizeBytes,
    sanitizedBytes,
    originalSha256: analysis.result.meta.originalSha256,
    sanitizedSha256,
    policy: {
      profile: analysis.policy.profile,
      pii: analysis.policy.pii,
      entropy: analysis.policy.entropy,
      customRules: analysis.policy.customRules.map((rule) => ({
        id: rule.id,
        name: rule.name,
        severity: rule.severity,
        placeholderType: rule.placeholderType,
      })),
      allowlistCount: analysis.policy.allowlist.length,
    },
    counts,
    byType,
    placeholders: redactedPlaceholders.size,
    duplicateValues: analysis.result.duplicateValues,
    manualEditsRescanned: options.manualEditsRescanned === true,
  }

  const previewSanitized = truncateForPreview(sanitized)
  const previewMasked = truncateForPreview(originalMasked)
  const diff = buildSideBySideDiff(previewMasked.text, previewSanitized.text)

  return {
    scanId: analysis.scanId,
    sanitized,
    sanitizedSha256,
    sanitizedBytes,
    sanitizedLines,
    changed: sanitized !== analysis.rawText,
    audit,
    preview: {
      originalMasked: previewMasked.text,
      sanitized: previewSanitized.text,
      truncated: previewSanitized.truncated || previewMasked.truncated,
      diff: diff.rows,
      totalLines: sanitizedLines,
    },
    allowlistHashes: [...allowlistHashes],
    remainingHighConfidence,
    unresolvedReview: counts.unreviewedHighConfidence,
  }
}

export { ScanFailure, MAX_FINDINGS }
