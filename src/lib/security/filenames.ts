import { stripControlChars } from './text.ts'

const ALLOWED_EXTENSIONS = new Set(['.har', '.json', '.log', '.txt', '.ndjson', '.yaml', '.yml', '.xml', '.csv', '.md'])

export function safeBaseName(input: string): string {
  const cleaned = stripControlChars(input)
    .replace(/\\/g, '/')
    .split('/')
    .pop()
    ?.replace(/[^A-Za-z0-9._-]+/g, '_')
    .replace(/^\.+/, '')
    .slice(0, 100)
  return cleaned && cleaned.length > 0 ? cleaned : 'evidence.txt'
}

export function safeEvidenceFileName(input: string): { name: string; extension: string } {
  const base = safeBaseName(input)
  const dot = base.lastIndexOf('.')
  const rawExtension = dot > 0 ? base.slice(dot).toLowerCase() : ''
  const extension = ALLOWED_EXTENSIONS.has(rawExtension) ? rawExtension : '.txt'
  const stem = (dot > 0 ? base.slice(0, dot) : base).replace(/[^A-Za-z0-9_-]+/g, '_').replace(/^_+|_+$/g, '').slice(0, 70) || 'evidence'
  return { name: `${stem}${extension}`, extension }
}

export function redactedDownloadName(input: string): string {
  const { name, extension } = safeEvidenceFileName(input)
  const stem = name.slice(0, name.length - extension.length)
  return `${stem}.redacted${extension}`
}

export function binaryReportDownloadName(input: string): string {
  const { name, extension } = safeEvidenceFileName(input)
  const stem = name.slice(0, name.length - extension.length)
  return `${stem}.binary-analysis.txt`
}
