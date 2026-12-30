export type Severity = 'critical' | 'high' | 'medium' | 'low'

export type FindingDecision = 'unreviewed' | 'redact' | 'keep' | 'false-positive'

export type DocumentFormat = 'har' | 'json' | 'log' | 'text'

export type UploadSourceKind = 'text' | 'binary'

export interface BinaryInfo {
  kind: 'pe' | 'mz' | 'com' | 'binary'
  label: string
  sizeBytes: number
  sha256: string
  architecture: string | null
  machine: string | null
  isDll: boolean
  timestamp: string | null
  subsystem: string | null
  signed: boolean | null
  entryPoint: string | null
  sectionCount: number
  importCount: number
  exportCount: number
  stringCount: number
  indicators: string[]
  reportTruncated: boolean
}

export type ScanSource = 'builtin' | 'custom' | 'entropy'

export type SecretCategory =
  | 'credential'
  | 'token'
  | 'key'
  | 'cloud'
  | 'database'
  | 'cookie'
  | 'pii'
  | 'entropy'
  | 'custom'

export interface PiiPolicy {
  emails: boolean
  usernames: boolean
  ips: boolean
  hostnames: boolean
}

export interface EntropyPolicy {
  enabled: boolean
  threshold: number
  minLength: number
}

export interface CustomRule {
  id: string
  name: string
  pattern: string
  flags: string
  severity: Severity
  placeholderType: string
  confidence: number
  enabled: boolean
}

export interface AllowlistEntry {
  ruleId: string
  valueHash: string
  label: string
  createdAt: string
}

export interface ScanPolicy {
  profile: 'strict' | 'balanced' | 'internal' | 'custom'
  pii: PiiPolicy
  entropy: EntropyPolicy
  customRules: CustomRule[]
  allowlist: AllowlistEntry[]
}

export type PathSegment = string | number | { readonly json: true } | { readonly base64: true }

export type FindingTarget =
  | { kind: 'text'; start: number; end: number }
  | { kind: 'json'; path: PathSegment[]; start: number; end: number }

export interface PublicFinding {
  id: string
  type: string
  category: SecretCategory
  label: string
  severity: Severity
  confidence: number
  source: ScanSource
  ruleId: string
  location: string
  path: string
  field: string
  line: number | null
  column: number | null
  maskedPreview: string
  placeholder: string
  placeholderType: string
  hint: string | null
  /** Salted hash of ruleId + raw value. Non-reversible; used only for allowlisting. */
  valueHash: string
}

export interface InternalFinding extends PublicFinding {
  rawValue: string
  target: FindingTarget
  order: number
}

export interface TypeCount {
  label: string
  category: SecretCategory
  severity: Severity
  count: number
}

export interface ScanCounts {
  total: number
  critical: number
  high: number
  medium: number
  low: number
  byType: Record<string, TypeCount>
}

export interface ScanMeta {
  fileName: string
  format: DocumentFormat
  sourceKind?: UploadSourceKind
  binary?: BinaryInfo
  sizeBytes: number
  lines: number
  originalSha256: string
  scannedAt: string
  durationMs: number
  truncated: boolean
}

export interface ScanResult {
  scanId: string
  meta: ScanMeta
  format: DocumentFormat
  findings: PublicFinding[]
  counts: ScanCounts
  warnings: string[]
  duplicateValues: number
}

export interface AuditTypeCount {
  type: string
  label: string
  category: SecretCategory
  severity: Severity
  total: number
  redacted: number
  kept: number
  falsePositive: number
  unreviewed: number
}

export interface BundleAuditFile {
  fileName: string
  format: DocumentFormat
  sourceKind?: UploadSourceKind
  binaryLabel?: string
  originalSha256: string
  sanitizedSha256: string
  originalBytes: number
  sanitizedBytes: number
  counts: {
    total: number
    redacted: number
    kept: number
    falsePositive: number
    unreviewed: number
  }
}

export interface AuditSummary {
  version: 1
  generatedAt: string
  fileName: string
  format: DocumentFormat
  sourceKind?: UploadSourceKind
  binary?: Pick<BinaryInfo, 'kind' | 'label' | 'sha256' | 'architecture' | 'indicators' | 'stringCount'>
  bundle?: {
    fileCount: number
    files: BundleAuditFile[]
  }
  originalBytes: number
  sanitizedBytes: number
  originalSha256: string
  sanitizedSha256: string
  policy: {
    profile: ScanPolicy['profile']
    pii: PiiPolicy
    entropy: EntropyPolicy
    customRules: Array<{ id: string; name: string; severity: Severity; placeholderType: string }>
    allowlistCount: number
  }
  counts: {
    total: number
    redacted: number
    kept: number
    falsePositive: number
    unreviewed: number
    unreviewedHighConfidence: number
  }
  byType: AuditTypeCount[]
  placeholders: number
  duplicateValues: number
  manualEditsRescanned: boolean
  serverVerification?: {
    verifiedAt: string
    passed: boolean
    remainingFindings: number
    allowlistedFindings: number
    remainingByType: Record<string, number>
  }
}

export interface DiffRow {
  leftNo: number | null
  left: string | null
  rightNo: number | null
  right: string | null
  changed: boolean
}

export interface RedactionPreview {
  originalMasked: string
  sanitized: string
  truncated: boolean
  diff: DiffRow[]
  totalLines: number
}

export interface RedactionResult {
  scanId: string
  sanitized: string
  sanitizedSha256: string
  sanitizedBytes: number
  sanitizedLines: number
  changed: boolean
  audit: AuditSummary
  preview: RedactionPreview
  /** Hashes for false-positive findings only; sent to the server gate for allowlisting. */
  allowlistHashes: string[]
  remainingHighConfidence: number
  unresolvedReview: number
}

export interface ScanOptions {
  fileName: string
  policy: ScanPolicy
  formatHint?: DocumentFormat
  placeholderPrefix?: string
}

export interface DocumentAnalysis {
  scanId: string
  rawText: string
  format: DocumentFormat
  root: unknown | null
  policy: ScanPolicy
  findings: InternalFinding[]
  result: ScanResult
  warnings: string[]
}
