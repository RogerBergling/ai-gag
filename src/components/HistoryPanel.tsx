import { QUESTION_ONLY_FILE_NAME, type SessionSummary } from '../lib/ai/types.ts'
import { formatNumber, relativeTime, shortHash } from '../lib/format.ts'
import { Badge, Panel, Spinner } from './ui.tsx'
import { Icon } from './Icon.tsx'

export function HistoryPanel({
  sessions,
  loading,
  error,
  activeSessionId,
  onRefresh,
  onSelect,
  onDelete,
  onNew,
}: {
  sessions: SessionSummary[]
  loading: boolean
  error: string | null
  activeSessionId: string | null
  onRefresh: () => void
  onSelect: (id: string) => void
  onDelete: (id: string) => void
  onNew: () => void
}) {
  return (
    <Panel
      title="History"
      subtitle="Metadata stays in the app DB; conversation history stays in OpenCode."
      icon="history"
      actions={
        <div className="row gap-6">
          <button type="button" className="btn btn-ghost btn-sm" onClick={onNew} title="Start a new conversation">
            <Icon name="plus" size={14} /> New
          </button>
          <button type="button" className="btn btn-ghost btn-sm" onClick={onRefresh} disabled={loading} title="Refresh history">
            <Icon name="refresh" size={14} />
          </button>
        </div>
      }
    >
      {error ? <div className="notice notice-warn compact">{error}</div> : null}
      {loading && sessions.length === 0 ? <Spinner label="Loading history…" /> : null}
      {sessions.length === 0 && !loading ? (
        <p className="muted small">No sessions yet. Ask a question or approve and send a sanitized artifact to start history.</p>
      ) : (
        <ul className="history-list">
          {sessions.map((session) => {
            const active = session.id === activeSessionId
            return (
              <li key={session.id}>
                <div className={`history-item ${active ? 'history-active' : ''}`}>
                  <button
                    type="button"
                    className="history-main"
                    onClick={() => onSelect(session.id)}
                    aria-current={active ? 'true' : undefined}
                  >
                    <span className="history-title">{session.title}</span>
                    <span className="history-meta">
                      {session.fileName === QUESTION_ONLY_FILE_NAME ? 'question only' : session.fileName} · {relativeTime(session.updatedAt)}
                      {session.demo ? ' · demo' : ''}
                    </span>
                    {session.artifactSha256 ? (
                      <span className="history-meta history-hash mono" title={`Approved artifact SHA-256: ${session.artifactSha256}`}>
                        sha256:{shortHash(session.artifactSha256, 10)}
                      </span>
                    ) : (
                      <span className="history-meta">no file attachment</span>
                    )}
                    {session.audit ? (
                      <span className="history-stats">
                        <Badge tone="neutral">{formatNumber(session.audit.counts.redacted)} redacted</Badge>
                        {session.audit.counts.falsePositive > 0 ? (
                          <Badge tone="info">{formatNumber(session.audit.counts.falsePositive)} FP</Badge>
                        ) : null}
                        {session.audit.counts.kept > 0 ? (
                          <Badge tone="warn">{formatNumber(session.audit.counts.kept)} kept</Badge>
                        ) : null}
                      </span>
                    ) : null}
                  </button>
                  <button
                    type="button"
                    className="icon-btn history-delete"
                    onClick={() => onDelete(session.id)}
                    title="Delete session metadata and OpenCode history"
                    aria-label={`Delete session ${session.title}`}
                  >
                    <Icon name="trash" size={14} />
                  </button>
                </div>
              </li>
            )
          })}
        </ul>
      )}
      <p className="fine-print">
        Questions and answers are kept in the OpenCode session store, not in the app database. Deleting a session removes its metadata, audit rows
        and OpenCode session.
      </p>
    </Panel>
  )
}
