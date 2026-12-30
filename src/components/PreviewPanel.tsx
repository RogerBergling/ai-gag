import type { EffectiveOutput, ManualEditState } from '../lib/appTypes.ts'
import type { BinaryInfo, FindingDecision, PublicFinding } from '../lib/security/types.ts'
import { isAllowlistableFinding, isBlockingFinding } from '../lib/security/policy.ts'
import { formatBytes, formatNumber, formatTimestamp, severityLabel, shortHash } from '../lib/format.ts'
import { Badge, Panel, Spinner } from './ui.tsx'
import { Icon } from './Icon.tsx'

export function AuditSummaryView({ output }: { output: EffectiveOutput }) {
  const { audit } = output
  return (
    <div className="audit-box">
      <div className="audit-grid">
        <div className="audit-item">
          <span className="audit-label">Findings</span>
          <span className="audit-value">{formatNumber(audit.counts.total)}</span>
          <span className="audit-sub">
            {formatNumber(audit.counts.redacted)} redacted · {formatNumber(audit.counts.kept)} kept · {formatNumber(audit.counts.falsePositive)} FP
          </span>
        </div>
        <div className="audit-item">
          <span className="audit-label">Policy</span>
          <span className="audit-value">{audit.policy.profile}</span>
          <span className="audit-sub">
            PII: {Object.entries(audit.policy.pii).filter(([, enabled]) => enabled).map(([key]) => key).join(', ') || 'none'} · entropy{' '}
            {audit.policy.entropy.enabled ? audit.policy.entropy.threshold : 'off'}
          </span>
        </div>
        <div className="audit-item">
          <span className="audit-label">Rules used</span>
          <span className="audit-value audit-value-small">
            {audit.byType.length} type{audit.byType.length === 1 ? '' : 's'}
          </span>
          <span className="audit-sub" title={audit.byType.map((item) => `${item.label} ×${item.total}`).join(', ')}>
            {audit.byType.slice(0, 3).map((item) => `${item.label} ×${item.total}`).join(' · ') || 'no findings'}
            {audit.byType.length > 3 ? ` · +${audit.byType.length - 3}` : ''}
          </span>
        </div>
        <div className="audit-item">
          <span className="audit-label">Placeholders / duplicates</span>
          <span className="audit-value">
            {formatNumber(audit.placeholders)} / {formatNumber(audit.duplicateValues)}
          </span>
          <span className="audit-sub">{audit.manualEditsRescanned ? 'Manual edits were re-scanned' : 'No manual edits'}</span>
        </div>
        <div className="audit-item wide">
          <span className="audit-label">Sanitized artifact SHA-256</span>
          <code className="audit-hash mono">{audit.sanitizedSha256}</code>
          <span className="audit-sub">
            Original fingerprint <span className="mono">{shortHash(audit.originalSha256, 16)}</span> · {formatBytes(audit.originalBytes)} →{' '}
            {formatBytes(audit.sanitizedBytes)} · {formatTimestamp(audit.generatedAt)}
          </span>
        </div>
        {audit.serverVerification ? (
          <div className="audit-item wide">
            <span className="audit-label">Server gate verification</span>
            <span className="audit-value audit-value-small">
              {audit.serverVerification.passed ? 'passed' : 'failed'} · {formatTimestamp(audit.serverVerification.verifiedAt)}
            </span>
            <span className="audit-sub">
              {audit.serverVerification.remainingFindings} non-blocking pattern match{audit.serverVerification.remainingFindings === 1 ? '' : 'es'} ·{' '}
              {audit.serverVerification.allowlistedFindings} allowlisted false positive{audit.serverVerification.allowlistedFindings === 1 ? '' : 's'}
            </span>
          </div>
        ) : null}
      </div>
      <p className="fine-print">
        Audit metadata contains counts, rule/type names and SHA-256 fingerprints — never raw secret values or masked excerpts. Custom rule IDs:{' '}
        {audit.policy.customRules.length > 0 ? audit.policy.customRules.map((rule) => `${rule.name} (${rule.severity})`).join(', ') : 'none'} · allowlist
        entries: {audit.policy.allowlistCount}.
      </p>
      {audit.bundle ? (
        <p className="fine-print">
          Bundle: {audit.bundle.fileCount} file{audit.bundle.fileCount === 1 ? '' : 's'} ·{' '}
          {audit.bundle.files.map((file) => `${file.fileName} (${file.format}${file.sourceKind === 'binary' ? ', binary report' : ''})`).join(' · ')}
        </p>
      ) : null}
    </div>
  )
}

function RescanFindings({
  findings,
  decisions,
  onDecide,
  onRedactHigh,
}: {
  findings: PublicFinding[]
  decisions: Record<string, FindingDecision>
  onDecide: (id: string, decision: FindingDecision) => void
  onRedactHigh: () => void
}) {
  if (findings.length === 0) {
    return (
      <div className="notice notice-good compact">
        <Icon name="check" size={14} /> Re-scan found no remaining findings in the edited output.
      </div>
    )
  }
  const decisionOf = (id: string) => decisions[id] ?? 'unreviewed'
  const unreviewedHigh = findings.filter(
    (finding) => isBlockingFinding(finding) && decisionOf(finding.id) === 'unreviewed',
  ).length
  return (
    <div className="rescan-findings">
      <div className="row gap-8 wrap">
        <strong>Post-edit findings ({findings.length})</strong>
        <Badge tone={unreviewedHigh > 0 ? 'danger' : 'neutral'}>{unreviewedHigh} high unreviewed</Badge>
        {unreviewedHigh > 0 ? (
          <button type="button" className="btn btn-sm btn-primary" onClick={onRedactHigh}>
            <Icon name="check" size={13} /> Redact all high-confidence
          </button>
        ) : null}
      </div>
      <ul className="rescan-list">
        {findings.slice(0, 100).map((finding) => {
          const decision = decisionOf(finding.id)
          const high = isBlockingFinding(finding)
          const allowlistable = isAllowlistableFinding(finding)
          return (
            <li key={finding.id}>
              <div className="rescan-main">
                <span className="rescan-label">
                  {finding.label} <span className="muted small">· {severityLabel(finding.severity)} · {Math.round(finding.confidence * 100)}%</span>
                </span>
                <span className="mono small muted">
                  {finding.location} · <code className="placeholder">{finding.placeholder}</code>
                </span>
              </div>
              <div className="row-actions">
                <button type="button" className={`btn btn-xs ${decision === 'redact' ? 'btn-good' : ''}`} onClick={() => onDecide(finding.id, 'redact')}>
                  Redact
                </button>
                <button
                  type="button"
                  className={`btn btn-xs ${decision === 'keep' ? 'btn-warn' : ''}`}
                  disabled={high}
                  title={high ? 'High-confidence findings cannot be kept raw.' : undefined}
                  onClick={() => onDecide(finding.id, 'keep')}
                >
                  Keep
                </button>
                <button
                  type="button"
                  className={`btn btn-xs ${decision === 'false-positive' ? 'btn-info' : ''}`}
                  disabled={!allowlistable}
                  title={allowlistable ? 'Allowlist this false positive' : 'Core secret rules cannot be allowlisted; redact this finding.'}
                  onClick={() => onDecide(finding.id, 'false-positive')}
                >
                  False positive
                </button>
              </div>
            </li>
          )
        })}
      </ul>
      {findings.length > 100 ? <p className="fine-print">Showing the first 100 post-edit findings.</p> : null}
    </div>
  )
}

export function PreviewPanel({
  fileName,
  binaryInfo,
  locked,
  unreviewedHigh,
  redactionLoading,
  effective,
  fallbackPreview,
  manual,
  manualValidateDisabled,
  downloadDisabledReason,
  onOpenReview,
  onOpenManual,
  onDraftChange,
  onValidateManual,
  onManualFindingDecide,
  onManualRedactHigh,
  onCancelManual,
  onDownloadSanitized,
  onCopySanitized,
  onDownloadAudit,
}: {
  fileName: string
  binaryInfo: BinaryInfo | null
  locked: boolean
  unreviewedHigh: number
  redactionLoading: boolean
  effective: EffectiveOutput | null
  fallbackPreview: EffectiveOutput['preview'] | null
  manual: ManualEditState | null
  manualValidateDisabled: boolean
  downloadDisabledReason: string | null
  onOpenReview: () => void
  onOpenManual: () => void
  onDraftChange: (draft: string) => void
  onValidateManual: () => void
  onManualFindingDecide: (id: string, decision: FindingDecision) => void
  onManualRedactHigh: () => void
  onCancelManual: () => void
  onDownloadSanitized: () => void
  onCopySanitized: () => void
  onDownloadAudit: () => void
}) {
  const preview = effective?.preview ?? fallbackPreview
  const manualDirty = manual?.dirty === true
  const auditForDownload = effective?.audit ?? null

  return (
    <Panel
      title="Preview & audit"
      subtitle="Side-by-side original (secrets masked) vs exact sanitized payload, diff, SHA-256 and audit summary."
      icon="eye"
      actions={
        <div className="row gap-6 wrap">
          {effective && !manual ? (
            <button type="button" className="btn btn-ghost btn-sm" onClick={onOpenManual}>
              <Icon name="edit" size={14} /> Edit output
            </button>
          ) : null}
          <button
            type="button"
            className="btn btn-sm"
            disabled={!effective || manualDirty || manual?.validating === true}
            title={downloadDisabledReason ?? 'Copy the exact sanitized payload'}
            onClick={onCopySanitized}
          >
            <Icon name="copy" size={14} /> Copy
          </button>
          <button
            type="button"
            className="btn btn-sm btn-primary"
            disabled={!effective || manualDirty || manual?.validating === true}
            title={downloadDisabledReason ?? 'Download the sanitized file'}
            onClick={onDownloadSanitized}
          >
            <Icon name="download" size={14} /> Download sanitized
          </button>
          <button
            type="button"
            className="btn btn-sm btn-ghost"
            disabled={!auditForDownload}
            title="Download the audit summary JSON (counts, rules and hashes only)"
            onClick={onDownloadAudit}
          >
            Audit JSON
          </button>
        </div>
      }
    >
      {binaryInfo ? (
        <div className="notice notice-info compact">
          <Icon name="shield" size={15} />
          <span>
            <strong>Binary static analysis report:</strong> {binaryInfo.label} · {formatNumber(binaryInfo.stringCount)} strings ·{' '}
            {formatNumber(binaryInfo.indicators.length)} indicator{binaryInfo.indicators.length === 1 ? '' : 's'}. The original binary stays in this
            browser and is never sent to the server or model; only this sanitized text report can be downloaded (as{' '}
            <span className="mono">.binary-analysis.txt</span>) or approved for egress.
          </span>
        </div>
      ) : null}
      {manual ? (
        <div className="manual-editor">
          <div className="manual-head">
            <div>
              <strong>Manual edit of sanitized output</strong>
              <p className="muted small">
                Any manual edit must be re-scanned in the Web Worker (and is verified again by the server gate) before sending. Line structure and JSON
                validity are checked by the scanner.
              </p>
            </div>
            <div className="row gap-6">
              <button
                type="button"
                className="btn btn-sm btn-primary"
                disabled={manual.validating || manualValidateDisabled || manual.draft === (effective?.sanitized ?? '')}
                onClick={onValidateManual}
              >
                {manual.validating ? <Spinner label="Re-scanning…" /> : <><Icon name="refresh" size={14} /> Validate & re-scan</>}
              </button>
              <button type="button" className="btn btn-sm btn-ghost" onClick={onCancelManual}>
                Cancel edit
              </button>
            </div>
          </div>
          <textarea
            className="textarea mono manual-textarea"
            value={manual.draft}
            onChange={(event) => onDraftChange(event.target.value)}
            spellCheck={false}
            aria-label="Edit sanitized output"
            rows={12}
          />
          {manual.error ? (
            <div className="notice notice-danger compact" role="alert">
              <Icon name="alert" size={14} /> {manual.error}
            </div>
          ) : null}
          {manual.dirty ? (
            <div className="notice notice-warn compact">
              <Icon name="alert" size={14} /> Manual edit is not validated yet. Sending and downloading are blocked until you re-scan it.
            </div>
          ) : null}
          {manual.rescan ? (
            <RescanFindings
              findings={manual.rescan.result.findings}
              decisions={manual.rescan.decisions}
              onDecide={onManualFindingDecide}
              onRedactHigh={onManualRedactHigh}
            />
          ) : null}
          {manual.rescan?.error ? (
            <div className="notice notice-danger compact" role="alert">
              {manual.rescan.error}
            </div>
          ) : null}
          {!manual.dirty && manual.rescan && manual.rescan.redaction?.remainingHighConfidence === 0 && manual.rescan.redaction.unresolvedReview === 0 ? (
            <div className="notice notice-good compact">
              <Icon name="check" size={14} /> Edited output re-scanned clean · sha256:{shortHash(manual.rescan.redaction.sanitizedSha256, 16)}
            </div>
          ) : null}
        </div>
      ) : null}

      {redactionLoading && !effective ? <Spinner label="Building redacted preview and audit…" /> : null}

      {locked && !manual ? (
        <div className="locked-preview">
          <div className="locked-icon">
            <Icon name="lock" size={26} />
          </div>
          <h3>Sanitized preview locked</h3>
          <p className="muted">
            {formatNumber(unreviewedHigh)} blocking high-confidence finding{unreviewedHigh === 1 ? '' : 's'} remain unresolved. Redact them in the
            review popup (optional-PII/heuristic findings can be marked false positive); the exact sanitized payload, download and send controls unlock
            when no blocking findings remain raw. The original (masked) view is safe to inspect below.
          </p>
          <button type="button" className="btn btn-primary" onClick={onOpenReview}>
            <Icon name="shield" size={15} /> Review high-confidence findings
          </button>
        </div>
      ) : null}

      {!locked && effective && manualDirty && manual ? (
        <div className="notice notice-warn">
          <Icon name="alert" size={15} /> You have unvalidated manual edits. Re-scan the edited output to restore the exact preview, download and send
          controls.
        </div>
      ) : null}

      {effective && !manualDirty ? <AuditSummaryView output={effective} /> : null}

      {(!locked || manual) && preview ? (
        <div className="diff-head">
          <div className="diff-labels">
            <span>
              <strong>Original</strong> <span className="muted small">(all detected values masked)</span>
            </span>
            <span>
              <strong>Sanitized payload</strong> <span className="muted small">(exact, {effective?.sha256 ? `sha256:${shortHash(effective.sha256, 12)}` : 'pending'})</span>
            </span>
          </div>
          {effective?.preview.truncated || preview.truncated ? (
            <span className="badge badge-warn">Preview truncated · download has full file</span>
          ) : null}
        </div>
      ) : null}

      {(!locked || manual) && preview ? (
        <div className="diff-table-wrap" role="region" aria-label="Original vs sanitized diff preview" tabIndex={0}>
          <table className="diff-table">
            <tbody>
              {preview.diff.map((row, index) => (
                <tr key={`${index}-${row.leftNo ?? 'l'}-${row.rightNo ?? 'r'}`} className={row.changed ? 'diff-changed' : ''}>
                  <td className="diff-no">{row.leftNo ?? ''}</td>
                  <td className="diff-cell diff-left">
                    <pre>{row.left ?? ''}</pre>
                  </td>
                  <td className="diff-no">{row.rightNo ?? ''}</td>
                  <td className="diff-cell diff-right">
                    <pre>{row.right ?? ''}</pre>
                  </td>
                </tr>
              ))}
              {preview.diff.length === 0 ? (
                <tr>
                  <td colSpan={4} className="empty-cell">
                    Nothing to preview.
                  </td>
                </tr>
              ) : null}
            </tbody>
          </table>
        </div>
      ) : null}

      {fallbackPreview && locked && !manual ? (
        <details className="collapsible collapsed-preview">
          <summary>Show original (all detected values masked)</summary>
          <div className="collapsible-body">
            <pre className="masked-original mono">{fallbackPreview.originalMasked}</pre>
          </div>
        </details>
      ) : null}

      <p className="fine-print">
        File: <span className="mono">{fileName}</span> · Placeholder mapping stays in the local Worker memory and is never serialized, logged or sent. The
        final artifact is re-scanned by the server before any model call.
      </p>
    </Panel>
  )
}
