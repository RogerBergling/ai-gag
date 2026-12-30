import type { DocumentFormat, FindingDecision, RedactionResult, ScanPolicy, ScanResult } from '../lib/security/types.ts'

export type WorkerRequest =
  | {
      id: number
      type: 'scan'
      text?: string
      binary?: ArrayBuffer
      fileName: string
      policy: ScanPolicy
      formatHint?: DocumentFormat
    }
  | {
      id: number
      type: 'redact'
      scanId: string
      decisions: Record<string, FindingDecision>
      manualEditsRescanned?: boolean
    }
  | {
      id: number
      type: 'rescan'
      text: string
      fileName: string
      policy: ScanPolicy
      formatHint: DocumentFormat
    }

export type WorkerResponse =
  | { type: 'progress'; id: number; percent: number; label: string }
  | { type: 'scan-result'; id: number; result: ScanResult }
  | { type: 'redact-result'; id: number; result: RedactionResult }
  | { type: 'rescan-result'; id: number; result: ScanResult }
  | { type: 'error'; id: number; message: string }
