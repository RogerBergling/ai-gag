import type { EffectiveBundle } from '../lib/appTypes.ts'
import { formatBytes, formatNumber } from '../lib/format.ts'
import { Badge, Panel, Spinner } from './ui.tsx'
import { Icon } from './Icon.tsx'
import { AuditSummaryView } from './PreviewPanel.tsx'

export function BundlePanel({
  bundle,
  building,
  error,
  fileCount,
  onCopy,
  onDownload,
  onDownloadAudit,
}: {
  bundle: EffectiveBundle | null
  building: boolean
  error: string | null
  fileCount: number
  onCopy: () => void
  onDownload: () => void
  onDownloadAudit: () => void
}) {
  const files = bundle?.audit.bundle?.files ?? []
  const preview = bundle?.preview ?? null

  return (
    <Panel
      title="Combined evidence bundle"
      subtitle={`${fileCount} loaded files are combined into one sanitized text attachment with clearly labeled file sections after every file passes review.`}
      icon="list"
      actions={
        <div className="row gap-6 wrap">
          <button
            type="button"
            className="btn btn-sm"
            disabled={!bundle}
            title="Copy the exact combined sanitized bundle"
            onClick={onCopy}
          >
            <Icon name="copy" size={14} /> Copy bundle
          </button>
          <button
            type="button"
            className="btn btn-sm btn-primary"
            disabled={!bundle}
            title="Download the exact combined sanitized bundle"
            onClick={onDownload}
          >
            <Icon name="download" size={14} /> Download bundle
          </button>
          <button
            type="button"
            className="btn btn-sm btn-ghost"
            disabled={!bundle}
            title="Download the combined bundle audit JSON (counts, rules and hashes only)"
            onClick={onDownloadAudit}
          >
            Audit JSON
          </button>
        </div>
      }
    >
      <div className="notice notice-info compact">
        <Icon name="shield" size={15} />
        <span>
          The model receives one file (<span className="mono">{bundle?.audit.fileName ?? 'evidence-bundle.txt'}</span>) containing every file's
          approved sanitized content. Originals never leave this browser, and placeholders are scoped per file (later files use prefixes such as{' '}
          <span className="mono">FILE2_</span>) so different values cannot be conflated.
        </span>
      </div>

      {building ? <Spinner label="Building combined sanitized evidence bundle…" /> : null}
      {error ? (
        <div className="notice notice-danger" role="alert">
          <Icon name="alert" size={15} /> {error}
        </div>
      ) : null}

      {bundle ? (
        <>
          <div className="bundle-files">
            {files.map((file, index) => (
              <div key={`${file.fileName}-${index}`} className="bundle-file-chip">
                <Badge tone="info">{file.format.toUpperCase()}</Badge>
                <span className="mono small">{file.fileName}</span>
                <span className="muted small">
                  {formatNumber(file.counts.total)} findings · {formatNumber(file.counts.redacted)} redacted · {formatBytes(file.originalBytes)} raw →{' '}
                  {formatBytes(file.sanitizedBytes)} sanitized
                </span>
              </div>
            ))}
          </div>
          <AuditSummaryView output={bundle} />
          <details className="collapsible outbound-preview" open>
            <summary>
              <span>Combined sanitized bundle preview</span>
              <span className="muted small">exact attachment content sent to the model</span>
            </summary>
            <div className="collapsible-body">
              <pre className="outbound-artifact mono bundle-artifact" aria-label="Combined sanitized bundle preview">
                {preview?.sanitized}
                {preview?.truncated ? '\n… preview truncated; the full sanitized bundle is attached as a file.' : ''}
              </pre>
            </div>
          </details>
        </>
      ) : !building && !error ? (
        <p className="muted small">
          The combined bundle unlocks when every loaded file has a resolved sanitized output. Select a file above to review its findings and redactions.
        </p>
      ) : null}
    </Panel>
  )
}
