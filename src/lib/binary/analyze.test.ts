import { describe, expect, it } from 'vitest'
import { analyzeBinary, analyzeBinaryDocument } from './analyze.ts'
import { isBinaryUpload } from './detect.ts'
import { analyzeDocument, redactDocument } from '../security/engine.ts'
import { defaultPolicy, isBlockingFinding } from '../security/policy.ts'
import type { FindingDecision } from '../security/types.ts'

function writeAscii(bytes: Uint8Array, offset: number, text: string): void {
  for (let index = 0; index < text.length; index += 1) bytes[offset + index] = text.charCodeAt(index) & 0xff
}

function buildMinimalPe(options: { wxSection?: boolean; overlay?: boolean } = {}): Uint8Array {
  const rawSize = 0x200
  const overlaySize = options.overlay ? 32 : 0
  const fileSize = 0x200 + rawSize + overlaySize
  const bytes = new Uint8Array(fileSize)
  const view = new DataView(bytes.buffer)
  // DOS header
  bytes[0] = 0x4d
  bytes[1] = 0x5a
  view.setUint32(0x3c, 0x80, true)
  // PE signature + COFF header
  writeAscii(bytes, 0x80, 'PE\0\0')
  view.setUint16(0x84, 0x8664, true) // x86-64
  view.setUint16(0x86, 1, true) // one section
  view.setUint32(0x88, 1767225600, true) // 2026-01-01T00:00:00Z
  view.setUint16(0x94, 0xf0, true) // optional header size 240
  view.setUint16(0x96, 0x0022, true) // executable image | large address aware
  // Optional header PE32+
  const optional = 0x98
  view.setUint16(optional, 0x20b, true)
  view.setUint32(optional + 16, 0x1000, true) // entry point RVA
  view.setBigUint64(optional + 24, 0x140000000n, true) // image base
  view.setUint32(optional + 32, 0x1000, true) // section alignment
  view.setUint32(optional + 36, 0x200, true) // file alignment
  view.setUint32(optional + 56, 0x2000, true) // size of image
  view.setUint32(optional + 60, 0x200, true) // size of headers
  view.setUint16(optional + 68, 3, true) // console subsystem
  view.setUint16(optional + 70, 0x8160, true) // dll characteristics
  view.setUint32(optional + 108, 16, true) // number of RVA/sizes (PE32+)
  // Section table
  const section = optional + 0xf0
  writeAscii(bytes, section, '.text')
  view.setUint32(section + 8, 0x180, true) // virtual size
  view.setUint32(section + 12, 0x1000, true) // virtual address
  view.setUint32(section + 16, rawSize, true) // raw size
  view.setUint32(section + 20, 0x200, true) // raw pointer
  view.setUint32(section + 36, options.wxSection ? 0xe0000020 : 0x60000020, true) // code/read(/write/execute)
  // Raw section content with ASCII + UTF-16LE strings
  let cursor = 0x200
  const asciiPayload =
    'password=pe-binary-secret-123 https://demo-user:demo-pass@downloads.example.test/path?token=PE_QUERY_SECRET_999 powershell.exe -enc AAAA '
  writeAscii(bytes, cursor, asciiPayload)
  cursor += asciiPayload.length + 4
  const utf16 = 'https://c2.example.test/beacon'
  for (let index = 0; index < utf16.length; index += 1) {
    bytes[cursor + index * 2] = utf16.charCodeAt(index)
    bytes[cursor + index * 2 + 1] = 0
  }
  if (options.overlay) {
    writeAscii(bytes, 0x200 + rawSize, 'APPENDED_OVERLAY_DATA_1234567890')
  }
  return bytes
}

function buildCom(): Uint8Array {
  const payload =
    'DOS COM demo payload password=com-secret-456 https://example.test/path?access_token=COM_TOKEN_1234567890 PowerShell -enc AAAA'
  const bytes = new Uint8Array(payload.length + 16)
  writeAscii(bytes, 0, payload)
  return bytes
}

function allRedact(findings: Array<{ id: string }>): Record<string, FindingDecision> {
  return Object.fromEntries(findings.map((finding) => [finding.id, 'redact' as const]))
}

describe('binary static analysis (EXE/PE, COM)', () => {
  it('detects PE metadata, sections, strings, overlay and suspicious indicators without executing code', async () => {
    const bytes = buildMinimalPe({ wxSection: true, overlay: true })
    expect(isBinaryUpload('sample.exe', bytes)).toBe(true)
    expect(isBinaryUpload('sample.com', new Uint8Array([0x90, 0xcd, 0x21]))).toBe(true)
    expect(isBinaryUpload('notes.log', new TextEncoder().encode('hello log'))).toBe(false)

    const { report, info } = await analyzeBinary(bytes, 'sample.exe')
    expect(info.kind).toBe('pe')
    expect(info.label).toContain('PE32+')
    expect(info.label).toContain('x86-64')
    expect(info.isDll).toBe(false)
    expect(info.sectionCount).toBe(1)
    expect(info.signed).toBe(false)
    expect(info.timestamp).toContain('2026-01-01')
    expect(info.indicators.join('\n')).toContain('unsigned')
    expect(info.indicators.join('\n')).toContain('Writable+executable section')
    expect(info.indicators.join('\n')).toContain('Overlay data')
    expect(info.indicators.join('\n')).toContain('Command/script')
    expect(report).toContain('[PE headers]')
    expect(report).toContain('.text')
    expect(report).toContain('password=pe-binary-secret-123')
    expect(report).toContain('UTF-16LE')
    expect(report).toContain('https://c2.example.test/beacon')
    expect(report).toContain('No execution')
  })

  it('runs the shared redaction pipeline over the binary report and marks it as binary source', async () => {
    const bytes = buildMinimalPe()
    const analysis = await analyzeBinaryDocument(bytes, 'sample.exe', defaultPolicy())
    expect(analysis.result.meta.sourceKind).toBe('binary')
    expect(analysis.result.meta.binary?.kind).toBe('pe')
    expect(analysis.result.meta.originalSha256).toBe(analysis.result.meta.binary?.sha256)
    expect(analysis.result.meta.sizeBytes).toBe(bytes.length)
    expect(analysis.result.findings.some((finding) => finding.type === 'password-field')).toBe(true)
    expect(analysis.result.findings.some((finding) => finding.type === 'url-credentials')).toBe(true)
    expect(analysis.result.findings.some((finding) => finding.type === 'query-token')).toBe(true)

    const decisions = { ...allRedact(analysis.result.findings) }
    for (const finding of analysis.result.findings) {
      if (isBlockingFinding(finding)) decisions[finding.id] = 'redact'
    }
    const result = await redactDocument(analysis, decisions)
    expect(result.sanitized).not.toContain('pe-binary-secret-123')
    expect(result.sanitized).not.toContain('demo-pass@')
    expect(result.sanitized).not.toContain('PE_QUERY_SECRET_999')
    expect(result.sanitized).toContain('[REDACTED:')
    expect(result.audit.sourceKind).toBe('binary')
    expect(result.audit.binary?.kind).toBe('pe')
    expect(result.audit.originalSha256).toBe(analysis.result.meta.binary?.sha256)
  })

  it('handles DOS COM files and malformed binaries gracefully', async () => {
    const com = buildCom()
    const analysis = await analyzeBinaryDocument(com, 'demo.com', defaultPolicy())
    expect(analysis.result.meta.binary?.kind).toBe('com')
    expect(analysis.result.meta.binary?.label).toContain('DOS COM')
    expect(analysis.result.meta.binary?.architecture).toContain('COM')
    expect(analysis.result.findings.some((finding) => finding.type === 'password-field')).toBe(true)
    const result = await redactDocument(analysis, allRedact(analysis.result.findings))
    expect(result.sanitized).not.toContain('com-secret-456')
    expect(result.sanitized).not.toContain('COM_TOKEN_1234567890')

    const malformed = new Uint8Array([0x4d, 0x5a, 0x00, 0x01, 0x02, 0x03, 0x04])
    const truncated = await analyzeDocument('', { fileName: 'x', policy: defaultPolicy() })
    expect(truncated.format).toBe('text')
    const binary = await analyzeBinary(malformed, 'broken.exe')
    expect(binary.info.kind).toBe('mz')
    expect(binary.report).toContain('DOS MZ executable')
    expect(binary.report).toContain('e_lfanew')
  })
})
