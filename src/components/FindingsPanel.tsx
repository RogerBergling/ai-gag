import { useCallback, useMemo, useState } from 'react'
import type { FindingDecision, PublicFinding, ScanResult, Severity } from '../lib/security/types.ts'
import {
  HIGH_CONFIDENCE_THRESHOLD,
  isAllowlistableFinding,
  isBlockingFinding,
  isResolvedForSend,
} from '../lib/security/policy.ts'
import { categoryLabel, formatNumber, severityLabel } from '../lib/format.ts'
import { Badge, Panel } from './ui.tsx'
import { Icon } from './Icon.tsx'

const PAGE_SIZE = 25

const STATUS_LABEL: Record<FindingDecision, string> = {
  unreviewed: 'Unreviewed',
  redact: 'Redact',
  keep: 'Keep',
  'false-positive': 'False positive',
}

function statusTone(status: FindingDecision): 'neutral' | 'good' | 'warn' | 'info' {
  if (status === 'redact') return 'good'
  if (status === 'keep') return 'warn'
  if (status === 'false-positive') return 'info'
  return 'neutral'
}

export function FindingsPanel({
  fileName,
  result,
  decisions,
  onDecide,
  onOpenReview,
}: {
  fileName?: string | null
  result: ScanResult
  decisions: Record<string, FindingDecision>
  onDecide: (ids: string[], decision: FindingDecision) => void
  onOpenReview: () => void
}) {
  const [search, setSearch] = useState('')
  const [category, setCategory] = useState<string>('all')
  const [severity, setSeverity] = useState<string>('all')
  const [status, setStatus] = useState<string>('all')
  const [page, setPage] = useState(0)

  const decisionOf = useCallback((id: string): FindingDecision => decisions[id] ?? 'unreviewed', [decisions])

  const categories = useMemo(() => {
    const map = new Map<string, number>()
    for (const finding of result.findings) map.set(finding.category, (map.get(finding.category) ?? 0) + 1)
    return [...map.entries()].sort((left, right) => right[1] - left[1])
  }, [result.findings])

  const stats = useMemo(() => {
    let reviewed = 0
    let unreviewedHigh = 0
    let redacted = 0
    let kept = 0
    let falsePositive = 0
    for (const finding of result.findings) {
      const decision = decisionOf(finding.id)
      if (decision !== 'unreviewed') reviewed += 1
      if (decision === 'redact') redacted += 1
      if (decision === 'keep') kept += 1
      if (decision === 'false-positive') falsePositive += 1
      if (isBlockingFinding(finding) && decision === 'unreviewed') unreviewedHigh += 1
    }
    return { reviewed, unreviewedHigh, redacted, kept, falsePositive, total: result.findings.length }
  }, [result.findings, decisionOf])

  const filtered = useMemo(() => {
    const needle = search.trim().toLowerCase()
    return result.findings.filter((finding) => {
      if (category !== 'all' && finding.category !== category) return false
      if (severity !== 'all' && finding.severity !== severity) return false
      if (status !== 'all' && decisionOf(finding.id) !== status) return false
      if (!needle) return true
      return (
        finding.label.toLowerCase().includes(needle) ||
        finding.type.toLowerCase().includes(needle) ||
        finding.location.toLowerCase().includes(needle) ||
        finding.path.toLowerCase().includes(needle) ||
        finding.field.toLowerCase().includes(needle) ||
        finding.placeholder.toLowerCase().includes(needle) ||
        finding.maskedPreview.toLowerCase().includes(needle)
      )
    })
  }, [result.findings, search, category, severity, status, decisionOf])

  const pageCount = Math.max(1, Math.ceil(filtered.length / PAGE_SIZE))
  const safePage = Math.min(page, pageCount - 1)
  const pageRows = filtered.slice(safePage * PAGE_SIZE, safePage * PAGE_SIZE + PAGE_SIZE)

  const highConfidenceIds = result.findings
    .filter((finding) => !isResolvedForSend(finding, decisionOf(finding.id)))
    .map((finding) => finding.id)

  const keepableFilteredIds = filtered
    .filter((finding) => !isBlockingFinding(finding))
    .map((finding) => finding.id)

  return (
    <Panel
      title="Findings review"
      subtitle={`${fileName ? `Active file: ${fileName} · ` : ''}Every finding has a stable ID, exact location, masked preview and typed placeholder. Review every loaded file before anything can be sent.`}
      icon="filter"
      actions={
        <div className="row gap-8 wrap">
          <button type="button" className="btn btn-primary btn-sm" onClick={onOpenReview}>
            <Icon name="shield" size={14} /> Review one by one
            {stats.unreviewedHigh > 0 ? <Badge tone="danger">{stats.unreviewedHigh} high</Badge> : null}
          </button>
        </div>
      }
    >
      <div className="summary-strip">
        <div className="summary-item">
          <span className="summary-value">{formatNumber(stats.total)}</span>
          <span className="summary-label">Findings</span>
        </div>
        <div className={`summary-item ${stats.unreviewedHigh > 0 ? 'summary-alert' : ''}`}>
          <span className="summary-value">{formatNumber(stats.unreviewedHigh)}</span>
          <span className="summary-label">Unreviewed high</span>
        </div>
        <div className="summary-item">
          <span className="summary-value">{formatNumber(stats.redacted)}</span>
          <span className="summary-label">Redacted</span>
        </div>
        <div className="summary-item">
          <span className="summary-value">{formatNumber(stats.kept)}</span>
          <span className="summary-label">Kept</span>
        </div>
        <div className="summary-item">
          <span className="summary-value">{formatNumber(stats.falsePositive)}</span>
          <span className="summary-label">False positive</span>
        </div>
        <div className="summary-item">
          <span className="summary-value">{formatNumber(result.duplicateValues)}</span>
          <span className="summary-label">Duplicate occurrences</span>
        </div>
      </div>

      {result.findings.length === 0 ? (
        <div className="notice notice-good">
          <Icon name="check" size={15} /> No secrets or sensitive patterns were detected with the current policy. The file can be exported or sent after
          your approval.
        </div>
      ) : (
        <>
          <div className="category-chips" aria-label="Filter by category">
            <button type="button" className={`chip chip-button ${category === 'all' ? 'chip-active' : ''}`} onClick={() => { setCategory('all'); setPage(0) }}>
              All <span className="chip-count">{result.findings.length}</span>
            </button>
            {categories.map(([key, count]) => (
              <button
                key={key}
                type="button"
                className={`chip chip-button ${category === key ? 'chip-active' : ''}`}
                onClick={() => { setCategory(category === key ? 'all' : key); setPage(0) }}
                title={`Filter ${categoryLabel(key)} findings`}
              >
                {categoryLabel(key)} <span className="chip-count">{count}</span>
              </button>
            ))}
          </div>

          <div className="toolbar">
            <label className="field-inline grow">
              <span className="sr-only">Search findings</span>
              <input
                className="input input-sm"
                type="search"
                value={search}
                onChange={(event) => { setSearch(event.target.value); setPage(0) }}
                placeholder="Search type, field, location, placeholder or masked preview…"
              />
            </label>
            <label className="field-inline">
              <span className="field-label">Severity</span>
              <select className="select select-sm" value={severity} onChange={(event) => { setSeverity(event.target.value); setPage(0) }}>
                <option value="all">All</option>
                <option value="critical">Critical</option>
                <option value="high">High</option>
                <option value="medium">Medium</option>
                <option value="low">Low</option>
              </select>
            </label>
            <label className="field-inline">
              <span className="field-label">Status</span>
              <select className="select select-sm" value={status} onChange={(event) => { setStatus(event.target.value); setPage(0) }}>
                <option value="all">All</option>
                <option value="unreviewed">Unreviewed</option>
                <option value="redact">Redact</option>
                <option value="keep">Keep</option>
                <option value="false-positive">False positive</option>
              </select>
            </label>
          </div>

          <div className="bulk-bar">
            <button
              type="button"
              className="btn btn-sm btn-primary"
              disabled={highConfidenceIds.length === 0}
              onClick={() => onDecide(highConfidenceIds, 'redact')}
            >
              <Icon name="check" size={14} /> Redact all high-confidence ({highConfidenceIds.length})
            </button>
            <button type="button" className="btn btn-sm" disabled={filtered.length === 0} onClick={() => onDecide(filtered.map((finding) => finding.id), 'redact')}>
              Redact filtered ({filtered.length})
            </button>
            <button
              type="button"
              className="btn btn-sm"
              disabled={keepableFilteredIds.length === 0}
              title="High-confidence findings cannot be kept raw. Mark them as false positives instead."
              onClick={() => onDecide(keepableFilteredIds, 'keep')}
            >
              Keep filtered non-high ({keepableFilteredIds.length})
            </button>
            {(search || category !== 'all' || severity !== 'all' || status !== 'all') ? (
              <button
                type="button"
                className="btn btn-sm btn-ghost"
                onClick={() => {
                  setSearch('')
                  setCategory('all')
                  setSeverity('all')
                  setStatus('all')
                  setPage(0)
                }}
              >
                Clear filters
              </button>
            ) : null}
          </div>

          <div className="table-wrap">
            <table className="findings-table">
              <thead>
                <tr>
                  <th scope="col">Severity</th>
                  <th scope="col">Type & masked preview</th>
                  <th scope="col">Placeholder</th>
                  <th scope="col">Location / field</th>
                  <th scope="col">Status</th>
                  <th scope="col">Actions</th>
                </tr>
              </thead>
              <tbody>
                {pageRows.map((finding) => (
                  <FindingRow
                    key={finding.id}
                    finding={finding}
                    decision={decisionOf(finding.id)}
                    onDecide={(decision) => onDecide([finding.id], decision)}
                  />
                ))}
                {pageRows.length === 0 ? (
                  <tr>
                    <td colSpan={6} className="empty-cell">
                      No findings match these filters.
                    </td>
                  </tr>
                ) : null}
              </tbody>
            </table>
          </div>

          <div className="pagination">
            <span className="muted small">
              Showing {filtered.length === 0 ? 0 : safePage * PAGE_SIZE + 1}–{Math.min(filtered.length, (safePage + 1) * PAGE_SIZE)} of {formatNumber(filtered.length)} ·{' '}
              {stats.reviewed}/{stats.total} reviewed
            </span>
            <div className="row gap-6">
              <button type="button" className="btn btn-sm btn-ghost" disabled={safePage === 0} onClick={() => setPage(Math.max(0, safePage - 1))}>
                Previous
              </button>
              <span className="mono small">
                {safePage + 1} / {pageCount}
              </span>
              <button
                type="button"
                className="btn btn-sm btn-ghost"
                disabled={safePage >= pageCount - 1}
                onClick={() => setPage(Math.min(pageCount - 1, safePage + 1))}
              >
                Next
              </button>
            </div>
          </div>
          <p className="fine-print">
            Blocking high-confidence findings (core secrets, cookies, encoded credentials, OAuth codes and other ≥ {Math.round(HIGH_CONFIDENCE_THRESHOLD * 100)}%
            matches) must be redacted; false-positive allowlists cannot bypass core secret rules in the server gate. False positives are available for
            optional PII (emails/usernames/IPs/hostnames), entropy and custom rules, and store only salted value hashes.
          </p>
        </>
      )}
    </Panel>
  )
}

function FindingRow({
  finding,
  decision,
  onDecide,
}: {
  finding: PublicFinding
  decision: FindingDecision
  onDecide: (decision: FindingDecision) => void
}) {
  const high = isBlockingFinding(finding)
  const allowlistable = isAllowlistableFinding(finding)
  const severity = finding.severity as Severity
  return (
    <tr className={`finding-row finding-${decision}`}>
      <td>
        <Badge tone={severity === 'critical' ? 'danger' : severity === 'high' ? 'warn' : severity === 'medium' ? 'info' : 'neutral'}>
          {severityLabel(severity)}
        </Badge>
        <div className="confidence">{Math.round(finding.confidence * 100)}% conf.</div>
      </td>
      <td>
        <div className="finding-label">{finding.label}</div>
        <div className="finding-preview mono" title="Masked preview only; the raw value stays in the local worker">
          {finding.maskedPreview}
        </div>
        <div className="finding-type mono">
          {finding.type} · {categoryLabel(finding.category)}
          {finding.source !== 'builtin' ? ` · ${finding.source}` : ''}
        </div>
      </td>
      <td>
        <code className="placeholder">{finding.placeholder}</code>
        {finding.hint ? (
          <div className="finding-hint" title={finding.hint}>
            {finding.hint}
          </div>
        ) : null}
      </td>
      <td>
        <div className="finding-location mono">{finding.location}</div>
        <div className="finding-field">
          field: <span className="mono">{finding.field}</span>
          {finding.line !== null ? ` · line ${finding.line}${finding.column !== null ? `:${finding.column}` : ''}` : ''}
        </div>
      </td>
      <td>
        <Badge tone={statusTone(decision)}>{STATUS_LABEL[decision]}</Badge>
      </td>
      <td>
        <div className="row-actions">
          <button type="button" className={`btn btn-xs ${decision === 'redact' ? 'btn-good' : ''}`} onClick={() => onDecide('redact')} title="Replace with typed placeholder">
            Redact
          </button>
          <button
            type="button"
            className={`btn btn-xs ${decision === 'keep' ? 'btn-warn' : ''}`}
            disabled={high}
            title={high ? 'High-confidence findings cannot be kept raw; mark false positive instead.' : 'Keep this value in the sanitized output'}
            onClick={() => onDecide('keep')}
          >
            Keep
          </button>
          <button
            type="button"
            className={`btn btn-xs ${decision === 'false-positive' ? 'btn-info' : ''}`}
            disabled={!allowlistable}
            onClick={() => onDecide('false-positive')}
            title={
              allowlistable
                ? 'Keep the value, add its salted hash to the project allowlist, and allow it past the server gate'
                : 'Core secret rules cannot be allowlisted for model egress; redact this finding.'
            }
          >
            False positive
          </button>
        </div>
      </td>
    </tr>
  )
}
