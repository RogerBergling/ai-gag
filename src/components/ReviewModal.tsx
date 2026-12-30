import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import type { FindingDecision, PublicFinding, ScanResult } from '../lib/security/types.ts'
import { isAllowlistableFinding, isBlockingFinding, severityRank } from '../lib/security/policy.ts'
import { categoryLabel, formatNumber, severityLabel } from '../lib/format.ts'
import { Badge } from './ui.tsx'
import { Icon } from './Icon.tsx'

function sortForReview(findings: PublicFinding[]): PublicFinding[] {
  return [...findings].sort(
    (left, right) =>
      severityRank(left.severity) - severityRank(right.severity) ||
      right.confidence - left.confidence ||
      left.location.localeCompare(right.location),
  )
}

export function ReviewModal({
  open,
  fileName,
  result,
  decisions,
  onDecide,
  onClose,
}: {
  open: boolean
  fileName?: string | null
  result: ScanResult | null
  decisions: Record<string, FindingDecision>
  onDecide: (ids: string[], decision: FindingDecision) => void
  onClose: () => void
}) {
  const [skipped, setSkipped] = useState<Set<string>>(() => new Set())
  const dialogRef = useRef<HTMLDivElement>(null)
  const handleClose = useCallback(() => {
    setSkipped(new Set())
    onClose()
  }, [onClose])

  const findings = useMemo(() => result?.findings ?? [], [result])
  const decisionOf = useCallback((id: string): FindingDecision => decisions[id] ?? 'unreviewed', [decisions])

  const unreviewed = useMemo(
    () => sortForReview(findings.filter((finding) => decisionOf(finding.id) === 'unreviewed')),
    [findings, decisionOf],
  )
  const queue = useMemo(() => unreviewed.filter((finding) => !skipped.has(finding.id)), [unreviewed, skipped])
  const current = queue[0] ?? null
  const currentHigh = current ? isBlockingFinding(current) : false
  const currentAllowlistable = current ? isAllowlistableFinding(current) : false
  const unreviewedHigh = unreviewed.filter((finding) => isBlockingFinding(finding))
  const total = findings.length
  const reviewed = total - unreviewed.length

  useEffect(() => {
    if (!open) return
    const onKeyDown = (event: KeyboardEvent) => {
      const target = event.target as HTMLElement | null
      if (target && ['INPUT', 'TEXTAREA', 'SELECT'].includes(target.tagName)) return
      if (event.key === 'Escape') {
        event.preventDefault()
        handleClose()
        return
      }
      if (!current) return
      if (event.key.toLowerCase() === 'r') {
        event.preventDefault()
        onDecide([current.id], 'redact')
      } else if (event.key.toLowerCase() === 'f' && currentAllowlistable) {
        event.preventDefault()
        onDecide([current.id], 'false-positive')
      } else if (event.key.toLowerCase() === 'k' && !currentHigh) {
        event.preventDefault()
        onDecide([current.id], 'keep')
      } else if (event.key.toLowerCase() === 's') {
        event.preventDefault()
        setSkipped((previous) => new Set(previous).add(current.id))
      }
    }
    window.addEventListener('keydown', onKeyDown)
    return () => window.removeEventListener('keydown', onKeyDown)
  }, [open, current, currentHigh, currentAllowlistable, handleClose, onDecide])

  useEffect(() => {
    if (open) dialogRef.current?.focus()
  }, [open])

  if (!open) return null

  const skip = () => {
    if (!current) return
    setSkipped((previous) => new Set(previous).add(current.id))
  }

  const resetSkipped = () => setSkipped(new Set())

  return (
    <div className="modal-backdrop" role="presentation" onMouseDown={(event) => { if (event.target === event.currentTarget) handleClose() }}>
      <div className="modal review-modal" role="dialog" aria-modal="true" aria-labelledby="review-title" tabIndex={-1} ref={dialogRef}>
        <header className="modal-head">
          <div>
            <h2 id="review-title" className="modal-title">
              <Icon name="shield" size={18} /> Review findings
            </h2>
            <p className="muted small">
              {fileName ? `${fileName} · ` : ''}
              {reviewed} of {total} reviewed · {unreviewedHigh.length} blocking high-confidence unreviewed
              {unreviewedHigh.length > 0 ? ' · sending is blocked until these are redacted' : ''}
            </p>
          </div>
          <button type="button" className="icon-btn" onClick={handleClose} aria-label="Close review" title="Close (Esc)">
            <Icon name="x" size={18} />
          </button>
        </header>

        <div className="modal-body">
          {current ? (
            <>
              <div className="review-progress-row">
                <div className="review-progress-meta">
                  <span className="mono small">
                    Queue {queue.length} · Skipped {skipped.size}
                  </span>
                  <Badge tone={currentHigh ? 'danger' : 'warn'}>{currentHigh ? 'HIGH CONFIDENCE' : 'REVIEW'}</Badge>
                </div>
                <div className="review-progress-track" aria-hidden="true">
                  <div className="review-progress-fill" style={{ width: `${total > 0 ? ((total - unreviewed.length) / total) * 100 : 0}%` }} />
                </div>
              </div>

              <div className="review-card">
                <div className="review-card-top">
                  <div>
                    <h3 className="review-label">{current.label}</h3>
                    <div className="review-sub mono">
                      {current.type} · {categoryLabel(current.category)} · {severityLabel(current.severity)} ·{' '}
                      {Math.round(current.confidence * 100)}% confidence
                    </div>
                  </div>
                  <code className="placeholder">{current.placeholder}</code>
                </div>

                <div className="review-preview-box">
                  <span className="review-preview-label">Masked preview</span>
                  <code className="review-preview mono">{current.maskedPreview}</code>
                </div>

                <dl className="review-details">
                  <div>
                    <dt>Location</dt>
                    <dd className="mono">{current.location}</dd>
                  </div>
                  <div>
                    <dt>JSON path / source</dt>
                    <dd className="mono">{current.path}</dd>
                  </div>
                  <div>
                    <dt>Field</dt>
                    <dd className="mono">{current.field}</dd>
                  </div>
                  <div>
                    <dt>Line / column</dt>
                    <dd>{current.line !== null ? `${current.line}${current.column !== null ? `:${current.column}` : ''}` : 'structured path'}</dd>
                  </div>
                </dl>

                {current.hint ? <p className="review-hint">{current.hint}</p> : null}
              </div>

              <div className="review-actions">
                <button type="button" className="btn btn-primary btn-lg" onClick={() => onDecide([current.id], 'redact')}>
                  <Icon name="check" size={16} /> Redact <kbd>R</kbd>
                </button>
                <button
                  type="button"
                  className="btn btn-warn btn-lg"
                  disabled={currentHigh}
                  title={currentHigh ? 'Blocking high-confidence findings cannot be kept raw. Redact or mark false positive when allowlistable.' : 'Keep this value in the sanitized payload'}
                  onClick={() => onDecide([current.id], 'keep')}
                >
                  Keep <kbd>K</kbd>
                </button>
                <button
                  type="button"
                  className="btn btn-info btn-lg"
                  disabled={!currentAllowlistable}
                  title={
                    currentAllowlistable
                      ? 'Keep the value, add a salted hash to the project allowlist and allow it past the server gate'
                      : 'Core secret rules cannot be allowlisted for model egress; redact this finding.'
                  }
                  onClick={() => onDecide([current.id], 'false-positive')}
                >
                  False positive <kbd>F</kbd>
                </button>
                <button type="button" className="btn btn-ghost" onClick={skip}>
                  Skip <kbd>S</kbd>
                </button>
              </div>
            </>
          ) : (
            <div className="review-done">
              <Icon name="check" size={28} />
              <h3>{unreviewed.length === 0 ? 'All findings reviewed' : 'No more findings in this pass'}</h3>
              <p className="muted">
                {unreviewed.length === 0
                  ? 'You can close this dialog and preview or download the sanitized output.'
                  : `${unreviewed.length} skipped finding${unreviewed.length === 1 ? '' : 's'} remain unreviewed.`}
              </p>
              <div className="row gap-8 center">
                {skipped.size > 0 ? (
                  <button type="button" className="btn" onClick={resetSkipped}>
                    Review skipped ({skipped.size})
                  </button>
                ) : null}
                <button type="button" className="btn btn-primary" onClick={handleClose}>
                  Close review
                </button>
              </div>
            </div>
          )}
        </div>

        <footer className="modal-foot">
          <div className="row gap-8 wrap">
            <button
              type="button"
              className="btn btn-sm btn-primary"
              disabled={unreviewedHigh.length === 0}
              onClick={() => {
                onDecide(unreviewedHigh.map((finding) => finding.id), 'redact')
                setSkipped(new Set())
              }}
            >
              <Icon name="check" size={14} /> Redact all unreviewed high-confidence ({unreviewedHigh.length})
            </button>
            <span className="muted small">
              {formatNumber(total)} total findings · shortcuts: R redact · K keep · F false positive · S skip · Esc close
            </span>
          </div>
          <button type="button" className="btn btn-ghost btn-sm" onClick={handleClose}>
            Continue to full list
          </button>
        </footer>
      </div>
    </div>
  )
}
