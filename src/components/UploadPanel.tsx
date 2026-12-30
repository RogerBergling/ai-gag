import { useRef, useState } from 'react'
import type { PublicConfig } from '../lib/ai/types.ts'
import type { EvidenceListItem, EvidenceUploadInput, UploadSource } from '../lib/appTypes.ts'
import { DEMO_FILES } from '../lib/demo/demoData.ts'
import { isBinaryUpload } from '../lib/binary/detect.ts'
import { formatBytes, formatNumber, shortHash } from '../lib/format.ts'
import { Badge, Panel, ProgressBar } from './ui.tsx'
import { Icon } from './Icon.tsx'

export function UploadPanel({
  config,
  items,
  activeFileId,
  maxFiles,
  uploadError,
  onLoadInputs,
  onSelectFile,
  onRemoveFile,
  onClearAll,
  onRedactAllHigh,
}: {
  config: PublicConfig | null
  items: EvidenceListItem[]
  activeFileId: string | null
  maxFiles: number
  uploadError: string | null
  onLoadInputs: (inputs: EvidenceUploadInput[]) => void
  onSelectFile: (id: string) => void
  onRemoveFile: (id: string) => void
  onClearAll: () => void
  onRedactAllHigh: () => void
}) {
  const inputRef = useRef<HTMLInputElement>(null)
  const [dragging, setDragging] = useState(false)
  const [pasteOpen, setPasteOpen] = useState(false)
  const [pasteName, setPasteName] = useState('pasted-evidence.log')
  const [pasteText, setPasteText] = useState('')
  const [localError, setLocalError] = useState<string | null>(null)

  const maxBytes = (config?.maxUploadMb ?? 20) * 1024 * 1024
  const active = items.find((item) => item.file.uploadId === activeFileId) ?? items[0] ?? null
  const remainingSlots = Math.max(0, maxFiles - items.length)
  const totalPending = items.reduce((total, item) => total + item.highPending, 0)

  const acceptFiles = async (pickedFiles: File[]) => {
    if (pickedFiles.length === 0) return
    if (remainingSlots <= 0) {
      setLocalError(`At most ${maxFiles} evidence files can be combined in one analysis. Remove a file or clear all first.`)
      return
    }
    const selected = pickedFiles.slice(0, remainingSlots)
    const errors: string[] = []
    if (selected.length < pickedFiles.length) {
      errors.push(`Only the first ${selected.length} of ${pickedFiles.length} files were added (limit ${maxFiles} files per bundle).`)
    }
    const inputs: EvidenceUploadInput[] = []
    for (const picked of selected) {
      const fileName = picked.name || 'evidence.txt'
      if (picked.size > maxBytes) {
        errors.push(
          `${fileName} is ${formatNumber(Math.ceil(picked.size / (1024 * 1024)))} MiB, above MAX_UPLOAD_MB (${config?.maxUploadMb ?? 20} MiB).`,
        )
        continue
      }
      try {
        const buffer = await picked.arrayBuffer()
        const bytes = new Uint8Array(buffer)
        if (isBinaryUpload(fileName, bytes)) {
          inputs.push({
            kind: 'binary',
            fileName,
            buffer,
            sizeBytes: picked.size,
            source: 'upload',
            mimeType: picked.type || null,
            lastModified: picked.lastModified,
          })
        } else {
          const text = new TextDecoder('utf-8', { fatal: false }).decode(buffer).replace(/^\uFEFF/, '')
          inputs.push({
            kind: 'text',
            fileName,
            text,
            sizeBytes: picked.size,
            source: 'upload',
            mimeType: picked.type || null,
            lastModified: picked.lastModified,
          })
        }
      } catch {
        errors.push(`Could not read ${fileName}.`)
      }
    }
    setLocalError(errors.length > 0 ? errors.join(' ') : null)
    if (inputs.length > 0) onLoadInputs(inputs)
  }

  const submitPaste = () => {
    if (!pasteText.trim()) return
    setLocalError(null)
    const bytes = new TextEncoder().encode(pasteText).byteLength
    onLoadInputs([
      {
        kind: 'text',
        fileName: pasteName.trim() || 'pasted-evidence.txt',
        text: pasteText,
        sizeBytes: bytes,
        source: 'paste',
        mimeType: 'text/plain',
        lastModified: null,
      },
    ])
    setPasteOpen(false)
  }

  const loadDemoFixture = (fixture: (typeof DEMO_FILES)[number]) => {
    setLocalError(null)
    onLoadInputs([
      {
        kind: 'text',
        fileName: fixture.fileName,
        text: fixture.content,
        sizeBytes: new TextEncoder().encode(fixture.content).byteLength,
        source: 'demo' satisfies UploadSource,
        mimeType: fixture.id === 'har' ? 'application/json' : 'text/plain',
        lastModified: null,
      },
    ])
  }

  return (
    <Panel
      title="Evidence"
      subtitle="Upload, drop or paste one or more files — HAR, JSON, log, text, Windows binaries (EXE/COM/DLL), or a mix. Each file is parsed and scanned locally in a Web Worker."
      icon="upload"
      actions={
        items.length > 0 ? (
          <button
            type="button"
            className="btn btn-ghost btn-sm"
            onClick={() => {
              setLocalError(null)
              onClearAll()
            }}
          >
            <Icon name="x" size={14} /> Clear all
          </button>
        ) : null
      }
    >
      <div
        className={`dropzone ${dragging ? 'dropzone-active' : ''}`}
        onDragOver={(event) => {
          event.preventDefault()
          setDragging(true)
        }}
        onDragLeave={() => setDragging(false)}
        onDrop={(event) => {
          event.preventDefault()
          setDragging(false)
          const picked = Array.from(event.dataTransfer.files ?? [])
          if (picked.length > 0) void acceptFiles(picked)
        }}
      >
        <input
          ref={inputRef}
          type="file"
          className="sr-only"
          aria-label="Choose evidence files"
          multiple
          onChange={(event) => {
            const picked = Array.from(event.target.files ?? [])
            if (picked.length > 0) void acceptFiles(picked)
            event.target.value = ''
          }}
        />
        <div className="dropzone-icon" aria-hidden="true">
          <Icon name="upload" size={24} />
        </div>
        <div className="dropzone-copy">
          <strong>Drop one or more files here</strong>
          <span className="muted small">
            or choose from your device · up to {maxFiles} files · max {config?.maxUploadMb ?? 20} MiB each (editable with MAX_UPLOAD_MB)
          </span>
        </div>
        <div className="dropzone-actions">
          <button type="button" className="btn btn-primary" onClick={() => inputRef.current?.click()}>
            Choose files
          </button>
          <button type="button" className="btn" onClick={() => setPasteOpen((open) => !open)}>
            Paste text
          </button>
        </div>
      </div>

      {pasteOpen ? (
        <div className="paste-box">
          <label className="field">
            <span className="field-label">File name</span>
            <input className="input" value={pasteName} onChange={(event) => setPasteName(event.target.value)} maxLength={160} />
          </label>
          <label className="field grow">
            <span className="field-label">Paste log, JSON or HAR text</span>
            <textarea
              className="textarea mono"
              rows={6}
              value={pasteText}
              onChange={(event) => setPasteText(event.target.value)}
              placeholder="Paste evidence here. Nothing leaves this browser during scanning."
              spellCheck={false}
            />
          </label>
          <div className="row gap-8">
            <button type="button" className="btn btn-primary" onClick={submitPaste} disabled={!pasteText.trim()}>
              Add pasted text
            </button>
            <span className="muted small">{formatBytes(new TextEncoder().encode(pasteText).byteLength)}</span>
          </div>
        </div>
      ) : null}

      {config?.demoMode ? (
        <div className="demo-strip">
          <div>
            <strong>Demo evidence</strong>
            <span className="muted small"> Synthetic HAR and log with fake secrets. Add one or both to try multi-file analysis.</span>
          </div>
          <div className="row gap-8 wrap">
            {DEMO_FILES.map((fixture) => (
              <button
                key={fixture.id}
                type="button"
                className="btn btn-sm"
                disabled={remainingSlots <= 0}
                onClick={() => loadDemoFixture(fixture)}
              >
                {fixture.id === 'har' ? 'Load synthetic HAR' : 'Load synthetic log'}
              </button>
            ))}
          </div>
        </div>
      ) : null}

      {uploadError || localError ? (
        <div className="notice notice-danger" role="alert">
          <Icon name="alert" size={15} /> {uploadError ?? localError}
        </div>
      ) : null}

      {items.length > 0 ? (
        <div className="evidence-menu">
          <div className="evidence-menu-head">
            <span>
              <strong>Loaded files</strong>{' '}
              <span className="muted small">
                {items.length}/{maxFiles} · click a file to review its findings, redactions and preview
              </span>
            </span>
            {totalPending > 0 ? (
              <button
                type="button"
                className="btn btn-sm"
                onClick={onRedactAllHigh}
                title="Redact every unresolved blocking finding in every loaded file"
              >
                <Icon name="check" size={13} /> Redact pending in all files ({totalPending})
              </button>
            ) : null}
          </div>
          <div className="file-list" role="list" aria-label="Loaded evidence files">
            {items.map((item) => {
              const { file, scanResult } = item
              const isActive = item.file.uploadId === active?.file.uploadId
              const pendingTone = item.unreviewedHigh > 0 ? 'danger' : item.highPending > 0 ? 'warn' : item.scanError ? 'danger' : 'neutral'
              return (
                <div key={file.uploadId} className={`file-row ${isActive ? 'file-row-active' : ''}`} role="listitem">
                  <button
                    type="button"
                    className="file-row-main"
                    aria-pressed={isActive}
                    onClick={() => onSelectFile(file.uploadId)}
                  >
                    <span className="file-row-name mono">{file.fileName}</span>
                    <span className="file-row-badges">
                      <Badge tone="neutral">{file.source}</Badge>
                      {scanResult ? (
                        <Badge tone="info" {...(scanResult.meta.binary ? { title: scanResult.meta.binary.label } : {})}>
                          {scanResult.meta.binary
                            ? `${scanResult.meta.binary.kind.toUpperCase()} · ${scanResult.meta.binary.architecture ?? 'binary'}`
                            : scanResult.format.toUpperCase()}
                        </Badge>
                      ) : null}
                      {item.scanning ? <Badge tone="accent">scanning {item.scanProgress.percent}%</Badge> : null}
                      {item.scanError ? <Badge tone="danger">error</Badge> : null}
                      {item.manualDirty ? <Badge tone="warn">edit pending</Badge> : null}
                      {scanResult && item.highPending > 0 ? (
                        <Badge tone={pendingTone}>{formatNumber(item.highPending)} pending</Badge>
                      ) : scanResult ? (
                        <Badge tone="good">ready</Badge>
                      ) : null}
                    </span>
                    <span className="file-row-meta">
                      {formatBytes(file.sizeBytes)}
                      {scanResult ? ` · ${formatNumber(scanResult.counts.total)} findings` : ''}
                      {scanResult ? ` · ${formatNumber(item.unreviewedHigh)} unreviewed high` : ''}
                    </span>
                  </button>
                  <button
                    type="button"
                    className="icon-btn file-row-remove"
                    aria-label={`Remove ${file.fileName}`}
                    title={`Remove ${file.fileName}`}
                    onClick={() => onRemoveFile(file.uploadId)}
                  >
                    <Icon name="x" size={14} />
                  </button>
                </div>
              )
            })}
          </div>
        </div>
      ) : null}

      {active ? (
        <div className="file-card">
          <div className="file-icon">
            <Icon name="file" size={20} />
          </div>
          <div className="file-main">
            <div className="file-name-row">
              <strong className="file-name">{active.file.fileName}</strong>
              <Badge tone="neutral">{active.file.source}</Badge>
              {active.scanResult ? (
                <Badge tone="info" {...(active.scanResult.meta.binary ? { title: active.scanResult.meta.binary.label } : {})}>
                  {active.scanResult.meta.binary
                    ? `${active.scanResult.meta.binary.kind.toUpperCase()} · ${active.scanResult.meta.binary.architecture ?? 'binary'}`
                    : active.scanResult.format.toUpperCase()}
                </Badge>
              ) : null}
              {active.scanning ? <Badge tone="accent">scanning</Badge> : null}
            </div>
            <div className="file-meta">
              <span>{formatBytes(active.file.sizeBytes)}</span>
              <span>{active.file.mimeType || 'unknown MIME'}</span>
              {active.scanResult ? (
                <span>
                  {formatNumber(active.scanResult.meta.lines)} {active.scanResult.meta.binary ? 'report lines' : 'lines'}
                </span>
              ) : null}
              {active.scanResult ? <span>sha256:{shortHash(active.scanResult.meta.originalSha256, 12)}</span> : null}
              {active.scanResult?.meta.binary ? <span>{formatNumber(active.scanResult.meta.binary.stringCount)} strings</span> : null}
              {active.scanResult?.meta.binary ? <span>{formatNumber(active.scanResult.meta.binary.indicators.length)} indicators</span> : null}
            </div>
            {active.scanResult ? (
              <div className="file-meta fine-print">
                Scanned locally in {active.scanResult.meta.durationMs} ms · {formatNumber(active.scanResult.counts.total)} findings ·{' '}
                {formatNumber(active.scanResult.duplicateValues)} duplicate occurrence{active.scanResult.duplicateValues === 1 ? '' : 's'} reused placeholders ·{' '}
                {active.scanning ? '' : 'original not uploaded'}
              </div>
            ) : null}
            {active.scanResult?.meta.binary ? (
              <div className="file-meta fine-print">
                Static binary analysis only: {active.scanResult.meta.binary.label}. Original binary stays in the browser and is never sent to the model; only this
                sanitized text report can be downloaded or approved for egress.
              </div>
            ) : null}
          </div>
          <div className="file-stats">
            {active.scanResult ? (
              <>
                <span className="stat stat-critical" title="Critical findings">{active.scanResult.counts.critical}</span>
                <span className="stat stat-high" title="High findings">{active.scanResult.counts.high}</span>
                <span className="stat stat-medium" title="Medium findings">{active.scanResult.counts.medium}</span>
                <span className="stat stat-low" title="Low findings">{active.scanResult.counts.low}</span>
              </>
            ) : null}
          </div>
        </div>
      ) : (
        <p className="fine-print">
          No file loaded yet. Files are optional — you can ask a question below without one, or load one or several files to analyze them together.
          Originals are never sent to the backend; only the approved sanitized payload or bundle can cross the gate.
        </p>
      )}

      {active?.scanError ? (
        <div className="notice notice-danger compact" role="alert">
          <Icon name="alert" size={14} /> {active.file.fileName}: {active.scanError}
        </div>
      ) : null}

      {active?.scanning ? (
        <div className="scan-progress" role="status" aria-live="polite">
          <div className="scan-progress-head">
            <strong>{active.scanProgress.label || 'Scanning locally in Web Worker…'}</strong>
            <span className="mono">{active.scanProgress.percent}%</span>
          </div>
          <ProgressBar percent={active.scanProgress.percent} label="Local scan progress" />
        </div>
      ) : null}

      {active?.scanResult && active.scanResult.warnings.length > 0 ? (
        <ul className="warnings">
          {active.scanResult.warnings.map((warning) => (
            <li key={warning}>
              <Icon name="alert" size={14} /> {warning}
            </li>
          ))}
        </ul>
      ) : null}
    </Panel>
  )
}
