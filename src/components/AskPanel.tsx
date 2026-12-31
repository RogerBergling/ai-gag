import type { ChatImage, ChatMessage, PublicConfig, PublicModel } from '../lib/ai/types.ts'
import type { EffectiveOutput } from '../lib/appTypes.ts'
import type { PublicFinding } from '../lib/security/types.ts'
import { formatBytes, formatNumber, formatTimestamp } from '../lib/format.ts'
import { extractInlineDataImages, responseImageSrc } from '../lib/responseImages.ts'
import { Badge, Panel, Spinner } from './ui.tsx'
import { Icon } from './Icon.tsx'

function ResponseImages({ images, fallbackAlt }: { images: ChatImage[]; fallbackAlt: string }) {
  const safe = images
    .map((image, index) => {
      const src = responseImageSrc(image)
      if (!src) return null
      return { src, alt: image.alt ?? `${fallbackAlt} ${index + 1}` }
    })
    .filter((item): item is { src: string; alt: string } => item !== null)
  if (safe.length === 0) return null
  return (
    <div className="chat-images">
      {safe.map((image, index) => (
        <figure key={`${image.alt}-${index}`} className="chat-image">
          <img src={image.src} alt={image.alt} loading="lazy" />
          <figcaption>{image.alt}</figcaption>
        </figure>
      ))}
    </div>
  )
}

export function AskPanel({
  config,
  selectedModelInfo,
  question,
  sanitizedQuestion,
  questionFindings,
  questionChecking,
  questionCheckError,
  onQuestionChange,
  approval,
  onApprovalChange,
  onSend,
  onStop,
  asking,
  elapsedSeconds,
  messages,
  answerError,
  blockers,
  canSend,
  effective,
  activeSessionId,
  fileCount,
  onCopyAnswer,
}: {
  config: PublicConfig | null
  selectedModelInfo: PublicModel | null
  question: string
  sanitizedQuestion: string
  questionFindings: PublicFinding[]
  questionChecking: boolean
  questionCheckError: string | null
  onQuestionChange: (value: string) => void
  approval: boolean
  onApprovalChange: (checked: boolean) => void
  onSend: () => void
  onStop: () => void
  asking: boolean
  elapsedSeconds: number
  messages: ChatMessage[]
  answerError: string | null
  blockers: string[]
  canSend: boolean
  effective: EffectiveOutput | null
  activeSessionId: string | null
  fileCount?: number
  onCopyAnswer: () => void
}) {
  const demo = config?.demoMode === true
  const hasFiles = (fileCount ?? 0) > 0
  const multiFile = (fileCount ?? 0) > 1
  const lastAssistant = [...messages].reverse().find((message) => message.role === 'assistant' && message.content.trim())
  const aiDisabled = config?.aiMode === 'disabled'
  const valid = !hasFiles || Boolean(effective && effective.remainingHighConfidence === 0 && effective.unresolvedReview === 0)
  const findingCounts = new Map<string, number>()
  for (const finding of questionFindings) {
    findingCounts.set(finding.label, (findingCounts.get(finding.label) ?? 0) + 1)
  }
  const questionFindingSummary = [...findingCounts.entries()]
    .slice(0, 5)
    .map(([label, count]) => `${label} ×${count}`)
    .join(', ')

  return (
    <Panel
      title={demo ? 'Ask the demo model' : 'Ask the model'}
      subtitle={
        hasFiles
          ? demo
            ? 'Demo answers are simulated locally. No OpenCode request is made and no uploaded content leaves this container.'
            : 'The model receives only the approved sanitized payload. Nothing is sent on upload, scan or page load.'
          : 'Ask any question — an evidence file is optional. Nothing is sent until you approve; load one or more files above to include sanitized evidence.'
      }
      icon="send"
      actions={
        <div className="row gap-6">
          {activeSessionId ? <Badge tone="neutral">continuing session</Badge> : <Badge tone="neutral">new session</Badge>}
          {asking ? <Badge tone="accent"><Spinner label={`${elapsedSeconds}s`} /></Badge> : null}
        </div>
      }
    >
      <div className={`notice ${demo ? 'notice-accent' : 'notice-info'} compact`}>
        <Icon name={demo ? 'sparkles' : 'alert'} size={15} />
        <span>
          {demo ? (
            hasFiles ? (
              <>
                <strong>Demo mode:</strong> the response is a canned simulation generated server-side from metadata. Only your question, model id,
                filename and audit summary are sent to the demo endpoint — <strong>no file content</strong> is transmitted.
              </>
            ) : (
              <>
                <strong>Demo mode:</strong> no file is attached; the simulated response uses only your question and model metadata —{' '}
                <strong>no file content</strong> is transmitted.
              </>
            )
          ) : aiDisabled ? (
            <>
              <strong>AI sending is disabled.</strong> {config?.reason ?? 'Configure AI_ENABLED, OPENCODE_PASSWORD and OPENCODE_API_KEY on the server.'}
            </>
          ) : hasFiles ? (
            <>
              <strong>Egress warning:</strong> the selected model{' '}
              {selectedModelInfo ? <>({selectedModelInfo.name} via OpenCode Go)</> : ''} will receive the approved sanitized{' '}
              {multiFile ? `evidence bundle (${fileCount} files)` : 'payload'} as one file attachment plus your question. Raw originals, secret values and
              the placeholder mapping table never reach the model.
              {selectedModelInfo?.go.training ? ' This model is flagged as training on request data.' : ''}
              {selectedModelInfo?.go.zdr === false ? ' This model is flagged as not ZDR in the live catalog.' : ''}
            </>
          ) : (
            <>
              <strong>Egress warning:</strong> no file attachment will be sent. The selected model{' '}
              {selectedModelInfo ? <>({selectedModelInfo.name} via OpenCode Go)</> : ''} will receive your question after the local secret check;
              detected secrets or PII are replaced with typed placeholders before sending. Raw evidence originals and placeholder mappings never reach the
              model.
              {selectedModelInfo?.go.training ? ' This model is flagged as training on request data.' : ''}
              {selectedModelInfo?.go.zdr === false ? ' This model is flagged as not ZDR in the live catalog.' : ''}
            </>
          )}
        </span>
      </div>

      <label className="field">
        <span className="field-label">Question for the model</span>
        <textarea
          className="textarea question-input"
          rows={4}
          value={question}
          onChange={(event) => onQuestionChange(event.target.value)}
          placeholder="Ask a question — files are optional. Add evidence files above to include sanitized logs, HAR, binaries or a multi-file bundle…"
          maxLength={4000}
          disabled={asking || aiDisabled}
        />
        <span className="field-hint">
          {question.length}/4000 characters. Question text is checked locally for secrets and redacted before sending. Treat any answer as analysis of
          sanitized evidence, not as a verified root cause.
        </span>
      </label>

      <div className="question-check" aria-live="polite">
        {questionChecking ? (
          <span className="muted small">
            <Spinner label="Checking question text locally for secrets…" />
          </span>
        ) : questionCheckError ? (
          <div className="notice notice-danger compact" role="alert">
            <Icon name="alert" size={14} /> Could not check the question text locally: {questionCheckError}
          </div>
        ) : questionFindings.length > 0 ? (
          <div className="notice notice-warn compact" role="status">
            <Icon name="shield" size={14} />
            <span>
              <strong>Secret check:</strong> {questionFindings.length} potential finding{questionFindings.length === 1 ? '' : 's'} in the question
              {questionFindingSummary ? ` (${questionFindingSummary})` : ''} will be redacted before sending. Outbound question:{' '}
              <span className="mono">{sanitizedQuestion}</span>
            </span>
          </div>
        ) : question.trim() ? (
          <span className="field-hint">Checked locally for secrets — no secret patterns detected in the question.</span>
        ) : null}
      </div>

      <details className="collapsible outbound-preview">
        <summary>
          <span>Outbound payload preview</span>
          <span className="muted small">
            {hasFiles ? 'exact sanitized content + metadata sent to the model' : 'exact question + metadata sent to the model (no file attachment)'}
          </span>
        </summary>
        <div className="collapsible-body">
          {!hasFiles ? (
            <div className="outbound-grid">
              <div className="outbound-meta">
                <div>
                  <span className="field-label">Model</span>
                  <div className="mono">{selectedModelInfo?.openCodeModel ?? '—'}</div>
                </div>
                <div>
                  <span className="field-label">Attachment</span>
                  <div className="mono">none — question only</div>
                </div>
                <div>
                  <span className="field-label">Question (sanitized)</span>
                  <div className="outbound-question">{sanitizedQuestion || '—'}</div>
                </div>
              </div>
              <pre className="outbound-artifact mono" aria-label="Question-only outbound preview">
                {sanitizedQuestion || '—'}
              </pre>
            </div>
          ) : effective && valid ? (
            <div className="outbound-grid">
              <div className="outbound-meta">
                <div>
                  <span className="field-label">Model</span>
                  <div className="mono">{selectedModelInfo?.openCodeModel ?? '—'}</div>
                </div>
                <div>
                  <span className="field-label">Attachment</span>
                  <div className="mono">
                    {effective.audit.fileName} · {formatBytes(effective.audit.sanitizedBytes)}
                  </div>
                </div>
                <div>
                  <span className="field-label">Sanitized SHA-256</span>
                  <div className="mono break-all">{effective.sha256}</div>
                </div>
                <div>
                  <span className="field-label">Policy</span>
                  <div>
                    {effective.audit.policy.profile} · {formatNumber(effective.audit.counts.redacted)} redacted ·{' '}
                    {formatNumber(effective.audit.counts.falsePositive)} false positive
                    {demo || !effective.audit.policy.pii.emails ? '' : ' · emails redacted'}
                  </div>
                </div>
                <div>
                  <span className="field-label">Question (sanitized)</span>
                  <div className="outbound-question">{sanitizedQuestion || '—'}</div>
                </div>
                <div>
                  <span className="field-label">Generated</span>
                  <div>{formatTimestamp(effective.audit.generatedAt)}</div>
                </div>
              </div>
              <pre className="outbound-artifact mono" aria-label="Sanitized payload preview">
                {effective.preview.sanitized}
                {effective.preview.truncated ? '\n… preview truncated; the full sanitized artifact is attached as a file.' : ''}
              </pre>
            </div>
          ) : (
            <p className="muted small">
              The outbound preview unlocks after every loaded file has its high-confidence findings reviewed and any manual edit is re-scanned. The model
              receives the sanitized content as a file attachment, never the raw originals.
            </p>
          )}
        </div>
      </details>

      <div className="approval-row">
        <label className={`checkbox approval-check ${!valid || aiDisabled ? 'approval-disabled' : ''}`}>
          <input
            type="checkbox"
            checked={approval}
            disabled={!valid || aiDisabled || asking}
            onChange={(event) => onApprovalChange(event.target.checked)}
          />
          <span>
            I approve sending sanitized {hasFiles ? (multiFile ? 'evidence bundles and questions' : 'payloads and questions') : 'questions'} to the{' '}
            {demo ? 'demo simulator' : 'selected model'} for this browser session — kept until I uncheck it or switch models.
            {hasFiles && effective ? (
              <span className="mono approval-hash" title={effective.sha256}>
                {' '}sha256:{effective.sha256.slice(0, 16)}…
              </span>
            ) : null}
          </span>
        </label>
        <button
          type="button"
          className="btn btn-primary btn-lg send-btn"
          disabled={!canSend || asking}
          onClick={onSend}
          title={blockers[0] ?? (hasFiles ? 'Approve and send the sanitized payload' : 'Approve and send the question')}
        >
          {asking ? <Spinner label={demo ? 'Simulating…' : 'Waiting for model…'} /> : <><Icon name="send" size={16} /> Approve and send to AI</>}
        </button>
      </div>

      {blockers.length > 0 && !asking ? (
        <ul className="blockers">
          {blockers.map((blocker) => (
            <li key={blocker}>
              <Icon name="alert" size={13} /> {blocker}
            </li>
          ))}
        </ul>
      ) : null}

      <div className="answer-window" aria-live="polite">
        <div className="answer-head">
          <div className="row gap-8 wrap">
            <strong>Response</strong>
            {asking ? <span className="muted small">elapsed {elapsedSeconds}s — streaming from the OpenCode gate…</span> : null}
            {asking ? (
              <button type="button" className="btn btn-warn btn-sm" onClick={onStop} title="Cancel the request and interrupt the OpenCode session">
                <Icon name="x" size={13} /> Stop
              </button>
            ) : null}
          </div>
          {lastAssistant ? (
            <button type="button" className="btn btn-ghost btn-sm" onClick={onCopyAnswer}>
              <Icon name="copy" size={13} /> Copy answer
            </button>
          ) : null}
        </div>

        {answerError ? (
          <div className="notice notice-danger" role="alert">
            <Icon name="alert" size={15} /> {answerError}
          </div>
        ) : null}

        {messages.length === 0 && !asking ? (
          <div className="answer-empty">
            <Icon name="sparkles" size={22} />
            <p className="muted">
              No messages yet. Ask a question directly (files are optional), or load evidence and review the sanitized output, then approve and press{' '}
              <strong>Approve and send to AI</strong>.
            </p>
          </div>
        ) : (
          <div className="chat">
            {messages.map((message, index) => {
              const inline = extractInlineDataImages(message.content)
              const imageKeys = new Set<string>()
              const messageImages: ChatImage[] = []
              for (const image of [...(message.images ?? []), ...inline.images]) {
                const key = `${image.mimeType}:${image.dataBase64}`
                if (imageKeys.has(key)) continue
                imageKeys.add(key)
                messageImages.push(image)
              }
              return (
                <div key={`${message.role}-${index}`} className={`chat-message chat-${message.role}`}>
                  <div className="chat-role">
                    {message.role === 'user' ? 'You' : demo ? 'ai-gag demo (simulated)' : `ai-gag · ${selectedModelInfo?.name ?? 'model'}`}
                  </div>
                  <div className="chat-content">
                    {inline.text ? (
                      inline.text
                    ) : message.role === 'assistant' && asking && messageImages.length === 0 ? (
                      <Spinner label="Thinking…" />
                    ) : messageImages.length === 0 ? (
                      <span className="muted">No content.</span>
                    ) : null}
                    {messageImages.length > 0 ? (
                      <ResponseImages images={messageImages} fallbackAlt={message.role === 'assistant' ? 'AI response image' : 'Attached image'} />
                    ) : null}
                  </div>
                </div>
              )
            })}
          </div>
        )}
      </div>
    </Panel>
  )
}
