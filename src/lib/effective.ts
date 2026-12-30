import type { EffectiveOutput, ManualEditState } from './appTypes.ts'
import { buildSideBySideDiff } from './security/diff.ts'
import { isBlockingFinding, isResolvedForSend } from './security/policy.ts'
import type { AuditSummary, FindingDecision, RedactionResult, ScanResult } from './security/types.ts'

export interface RedactionScanState {
  result: ScanResult
  decisions: Record<string, FindingDecision>
  redaction: RedactionResult | null
}

export function mergeRescanAudit(base: AuditSummary, rescan: AuditSummary): AuditSummary {
  const { serverVerification: _serverVerification, ...rest } = base
  return {
    ...rest,
    generatedAt: new Date().toISOString(),
    sanitizedBytes: rescan.sanitizedBytes,
    sanitizedSha256: rescan.sanitizedSha256,
    manualEditsRescanned: true,
    counts: {
      total: base.counts.total + rescan.counts.total,
      redacted: base.counts.redacted + rescan.counts.redacted,
      kept: base.counts.kept + rescan.counts.kept,
      falsePositive: base.counts.falsePositive + rescan.counts.falsePositive,
      unreviewed: rescan.counts.unreviewed,
      unreviewedHighConfidence: rescan.counts.unreviewedHighConfidence,
    },
    byType: [...base.byType, ...rescan.byType],
    placeholders: base.placeholders + rescan.placeholders,
    duplicateValues: base.duplicateValues + rescan.duplicateValues,
  }
}

export function computeEffectiveOutput(
  scanState: RedactionScanState | null,
  manual: ManualEditState | null,
): EffectiveOutput | null {
  const baseRedaction = scanState?.redaction ?? null
  if (!baseRedaction) return null
  if (manual) {
    if (!manual.dirty && !manual.rescan) {
      if (baseRedaction.remainingHighConfidence > 0 || baseRedaction.unresolvedReview > 0) return null
      return {
        sanitized: baseRedaction.sanitized,
        sha256: baseRedaction.sanitizedSha256,
        audit: baseRedaction.audit,
        allowlistHashes: baseRedaction.allowlistHashes,
        remainingHighConfidence: baseRedaction.remainingHighConfidence,
        unresolvedReview: baseRedaction.unresolvedReview,
        preview: baseRedaction.preview,
        manualEditsRescanned: baseRedaction.audit.manualEditsRescanned,
      }
    }
    if (manual.dirty || manual.validating || manual.error || !manual.rescan?.redaction) return null
    const rescanRedaction = manual.rescan.redaction
    if (rescanRedaction.remainingHighConfidence > 0 || rescanRedaction.unresolvedReview > 0) return null
    const audit = mergeRescanAudit(baseRedaction.audit, rescanRedaction.audit)
    const previewBase = baseRedaction.preview
    const sanitizedPreview = rescanRedaction.preview.sanitized
    const diff = buildSideBySideDiff(previewBase.originalMasked, sanitizedPreview)
    return {
      sanitized: rescanRedaction.sanitized,
      sha256: rescanRedaction.sanitizedSha256,
      audit,
      allowlistHashes: [...new Set([...baseRedaction.allowlistHashes, ...rescanRedaction.allowlistHashes])],
      remainingHighConfidence: 0,
      unresolvedReview: 0,
      preview: {
        originalMasked: previewBase.originalMasked,
        sanitized: sanitizedPreview,
        truncated: previewBase.truncated || rescanRedaction.preview.truncated,
        diff: diff.rows,
        totalLines: rescanRedaction.sanitizedLines,
      },
      manualEditsRescanned: true,
    }
  }
  if (baseRedaction.remainingHighConfidence > 0 || baseRedaction.unresolvedReview > 0) return null
  return {
    sanitized: baseRedaction.sanitized,
    sha256: baseRedaction.sanitizedSha256,
    audit: baseRedaction.audit,
    allowlistHashes: baseRedaction.allowlistHashes,
    remainingHighConfidence: baseRedaction.remainingHighConfidence,
    unresolvedReview: baseRedaction.unresolvedReview,
    preview: baseRedaction.preview,
    manualEditsRescanned: baseRedaction.audit.manualEditsRescanned,
  }
}

export function countFindingsState(scanState: RedactionScanState | null): {
  unreviewedHigh: number
  highPending: number
} {
  if (!scanState) return { unreviewedHigh: 0, highPending: 0 }
  let unreviewedHigh = 0
  let highPending = 0
  for (const finding of scanState.result.findings) {
    const decision = scanState.decisions[finding.id] ?? 'unreviewed'
    if (decision === 'unreviewed' && isBlockingFinding(finding)) unreviewedHigh += 1
    if (!isResolvedForSend(finding, decision)) highPending += 1
  }
  return { unreviewedHigh, highPending }
}
