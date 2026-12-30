import { useRef, useState } from 'react'
import type { PublicConfig } from '../lib/ai/types.ts'
import type { LoadedFile, UploadSource } from '../lib/appTypes.ts'
import { DEMO_FILES } from '../lib/demo/demoData.ts'
import type { ScanResult } from '../lib/security/types.ts'
import { isBinaryUpload } from '../lib/binary/detect.ts'
import { formatBytes, formatNumber, shortHash } from '../lib/format.ts'
import { Badge, Panel, ProgressBar } from './ui.tsx'
import { Icon } from './Icon.tsx'

export function UploadPanel({
  config,
  file,
  scanResult,
  scanning,
  progress,
  scanError,
  onLoadText,
  onLoadBinary,
  onClear,
}: {
  config: PublicConfig | null
  file: LoadedFile | null
  scanResult: ScanResult | null
  scanning: boolean
  progress: { percent: number; label: string }
  scanError: string | null
  onLoadText: (input: {
    fileName: string
    text: string
    sizeBytes: number
    source: UploadSource
    mimeType: string | null
    lastModified: number | null
  }) => void
  onLoadBinary: (input: {
    fileName: string
    buffer: ArrayBuffer
    sizeBytes: number
    source: UploadSource
    mimeType: string | null
    lastModified: number | null
  }) => void
  onClear: () => void
}) {
  const inputRef = useRef<HTMLInputElement>(null)
  const [dragging, setDragging] = useState(false)
  const [pasteOpen, setPasteOpen] = useState(false)
  const [pasteName, setPasteName] = useState('pasted-evidence.log')
  const [pasteText, setPasteText] = useState('')

  const maxBytes = (config?.maxUploadMb ?? 20) * 1024 * 1024

  const acceptFile = async (picked: File) => {
    if (picked.size > maxBytes) {
      onLoadText({
        fileName: picked.name,
        text: '',
        sizeBytes: picked.size,
        source: 'upload',
        mimeType: picked.type || null,
        lastModified: picked.lastModified,
      })
      return
    }
    const buffer = await picked.arrayBuffer()
    const bytes = new Uint8Array(buffer)
    const fileName = picked.name || 'evidence.txt'
    if (isBinaryUpload(fileName, bytes)) {
      onLoadBinary({
        fileName,
        buffer,
        sizeBytes: picked.size,
        source: 'upload',
        mimeType: picked.type || null,
        lastModified: picked.lastModified,
      })
      return
    }
    const text = new TextDecoder('utf-8', { fatal: false }).decode(buffer).replace(/^\uFEFF/, '')
    onLoadText({
      fileName,
      text,
      sizeBytes: picked.size,
      source: 'upload',
      mimeType: picked.type || null,
      lastModified: picked.lastModified,
    })
  }

  const submitPaste = () => {
    if (!pasteText.trim()) return
    const bytes = new TextEncoder().encode(pasteText).byteLength
    onLoadText({
      fileName: pasteName.trim() || 'pasted-evidence.txt',
      text: pasteText,
      sizeBytes: bytes,
      source: 'paste',
      mimeType: 'text/plain',
      lastModified: null,
    })
    setPasteOpen(false)
  }

  return (
    <Panel
      title="Evidence"
      subtitle="Upload, drop or paste a HAR, JSON, log, text file or Windows binary (EXE/COM/DLL). Scanning and static analysis happen locally in a Web Worker."
      icon="upload"
      actions={
        file ? (
          <button type="button" className="btn btn-ghost btn-sm" onClick={onClear}>
            <Icon name="x" size={14} /> Clear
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
          const picked = event.dataTransfer.files?.[0]
          if (picked) void acceptFile(picked)
        }}
      >
        <input
          ref={inputRef}
          type="file"
          className="sr-only"
          aria-label="Choose evidence file"
          onChange={(event) => {
            const picked = event.target.files?.[0]
            if (picked) void acceptFile(picked)
            event.target.value = ''
          }}
        />
        <div className="dropzone-icon" aria-hidden="true">
          <Icon name="upload" size={24} />
        </div>
        <div className="dropzone-copy">
          <strong>Drop a file here</strong>
          <span className="muted small">
            or choose from your device · max {config?.maxUploadMb ?? 20} MiB (editable with MAX_UPLOAD_MB)
          </span>
        </div>
        <div className="dropzone-actions">
          <button type="button" className="btn btn-primary" onClick={() => inputRef.current?.click()}>
            Choose file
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
              Scan pasted text
            </button>
            <span className="muted small">{formatBytes(new TextEncoder().encode(pasteText).byteLength)}</span>
          </div>
        </div>
      ) : null}

      {config?.demoMode ? (
        <div className="demo-strip">
          <div>
            <strong>Demo evidence</strong>
            <span className="muted small"> Synthetic HAR and log with fake secrets. Nothing is sent anywhere.</span>
          </div>
          <div className="row gap-8 wrap">
            {DEMO_FILES.map((fixture) => (
              <button
                key={fixture.id}
                type="button"
                className="btn btn-sm"
                onClick={() =>
                  onLoadText({
                    fileName: fixture.fileName,
                    text: fixture.content,
                    sizeBytes: new TextEncoder().encode(fixture.content).byteLength,
                    source: 'demo',
                    mimeType: fixture.id === 'har' ? 'application/json' : 'text/plain',
                    lastModified: null,
                  })
                }
              >
                {fixture.id === 'har' ? 'Load synthetic HAR' : 'Load synthetic log'}
              </button>
            ))}
          </div>
        </div>
      ) : null}

      {scanError ? (
        <div className="notice notice-danger" role="alert">
          <Icon name="alert" size={15} /> {scanError}
        </div>
      ) : null}

      {file ? (
        <div className="file-card">
          <div className="file-icon">
            <Icon name="file" size={20} />
          </div>
          <div className="file-main">
            <div className="file-name-row">
              <strong className="file-name">{file.fileName}</strong>
              <Badge tone="neutral">{file.source}</Badge>
              {scanResult ? (
                <Badge tone="info" {...(scanResult.meta.binary ? { title: scanResult.meta.binary.label } : {})}>
                  {scanResult.meta.binary
                    ? `${scanResult.meta.binary.kind.toUpperCase()} · ${scanResult.meta.binary.architecture ?? 'binary'}`
                    : scanResult.format.toUpperCase()}
                </Badge>
              ) : null}
              {scanning ? <Badge tone="accent">scanning</Badge> : null}
            </div>
            <div className="file-meta">
              <span>{formatBytes(file.sizeBytes)}</span>
              <span>{file.mimeType || 'unknown MIME'}</span>
              {scanResult ? (
                <span>
                  {formatNumber(scanResult.meta.lines)} {scanResult.meta.binary ? 'report lines' : 'lines'}
                </span>
              ) : null}
              {scanResult ? <span>sha256:{shortHash(scanResult.meta.originalSha256, 12)}</span> : null}
              {scanResult?.meta.binary ? <span>{formatNumber(scanResult.meta.binary.stringCount)} strings</span> : null}
              {scanResult?.meta.binary ? <span>{formatNumber(scanResult.meta.binary.indicators.length)} indicators</span> : null}
            </div>
            {scanResult ? (
              <div className="file-meta fine-print">
                Scanned locally in {scanResult.meta.durationMs} ms · {formatNumber(scanResult.counts.total)} findings ·{' '}
                {formatNumber(scanResult.duplicateValues)} duplicate occurrence{scanResult.duplicateValues === 1 ? '' : 's'} reused placeholders ·{' '}
                {scanning ? '' : 'original not uploaded'}
              </div>
            ) : null}
            {scanResult?.meta.binary ? (
              <div className="file-meta fine-print">
                Static binary analysis only: {scanResult.meta.binary.label}. Original binary stays in the browser and is never sent to the model; only this
                sanitized text report can be downloaded or approved for egress.
              </div>
            ) : null}
          </div>
          <div className="file-stats">
            {scanResult ? (
              <>
                <span className="stat stat-critical" title="Critical findings">{scanResult.counts.critical}</span>
                <span className="stat stat-high" title="High findings">{scanResult.counts.high}</span>
                <span className="stat stat-medium" title="Medium findings">{scanResult.counts.medium}</span>
                <span className="stat stat-low" title="Low findings">{scanResult.counts.low}</span>
              </>
            ) : null}
          </div>
        </div>
      ) : (
        <p className="fine-print">No file loaded yet. Your original file is never sent to the backend; only the sanitized artifact can cross the gate after approval.</p>
      )}

      {scanning ? (
        <div className="scan-progress" role="status" aria-live="polite">
          <div className="scan-progress-head">
            <strong>{progress.label || 'Scanning locally in Web Worker…'}</strong>
            <span className="mono">{progress.percent}%</span>
          </div>
          <ProgressBar percent={progress.percent} label="Local scan progress" />
        </div>
      ) : null}

      {scanResult && scanResult.warnings.length > 0 ? (
        <ul className="warnings">
          {scanResult.warnings.map((warning) => (
            <li key={warning}>
              <Icon name="alert" size={14} /> {warning}
            </li>
          ))}
        </ul>
      ) : null}
    </Panel>
  )
}
