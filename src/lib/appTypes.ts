import type {
  AuditSummary,
  DiffRow,
  DocumentFormat,
  RedactionPreview,
  RedactionResult,
  ScanPolicy,
  ScanResult,
  UploadSourceKind,
} from './security/types.ts'

export type UploadSource = 'upload' | 'paste' | 'demo'

export interface LoadedFile {
  uploadId: string
  fileName: string
  text: string
  binary: ArrayBuffer | null
  sourceKind: UploadSourceKind
  /** Additive placeholder namespace for multi-file bundles (empty for the first file). */
  placeholderPrefix: string
  sizeBytes: number
  source: UploadSource
  mimeType: string | null
  lastModified: number | null
}

export type EvidenceUploadInput =
  | {
      kind: 'text'
      fileName: string
      text: string
      sizeBytes: number
      source: UploadSource
      mimeType: string | null
      lastModified: number | null
    }
  | {
      kind: 'binary'
      fileName: string
      buffer: ArrayBuffer
      sizeBytes: number
      source: UploadSource
      mimeType: string | null
      lastModified: number | null
    }

export interface EvidenceListItem {
  file: LoadedFile
  scanResult: ScanResult | null
  scanning: boolean
  scanProgress: { percent: number; label: string }
  scanError: string | null
  redactionLoading: boolean
  manualDirty: boolean
  unreviewedHigh: number
  highPending: number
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

export interface BundleFileInput {
  fileName: string
  format: DocumentFormat
  sourceKind: UploadSourceKind
  binaryLabel: string | null
  effective: EffectiveOutput
}

export interface EffectiveBundle extends EffectiveOutput {
  fileCount: number
}

export type { DiffRow }
