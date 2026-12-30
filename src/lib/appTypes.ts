import type { AuditSummary, DiffRow, RedactionPreview, RedactionResult, ScanPolicy } from './security/types.ts'

export type UploadSource = 'upload' | 'paste' | 'demo'

export interface LoadedFile {
  uploadId: string
  fileName: string
  text: string
  binary: ArrayBuffer | null
  sourceKind: 'text' | 'binary'
  sizeBytes: number
  source: UploadSource
  mimeType: string | null
  lastModified: number | null
}

export interface PolicyUi {
  profile: ScanPolicy['profile']
  pii: ScanPolicy['pii']
  entropy: ScanPolicy['entropy']
}

export interface ManualRescanState {
  scanId: string
  result: import('./security/types.ts').ScanResult
  decisions: Record<string, import('./security/types.ts').FindingDecision>
  redaction: RedactionResult | null
  error: string | null
}

export interface ManualEditState {
  draft: string
  dirty: boolean
  validating: boolean
  error: string | null
  rescan: ManualRescanState | null
}

export interface EffectiveOutput {
  sanitized: string
  sha256: string
  audit: AuditSummary
  allowlistHashes: string[]
  remainingHighConfidence: number
  unresolvedReview: number
  preview: RedactionPreview
  manualEditsRescanned: boolean
}

export type { DiffRow }
