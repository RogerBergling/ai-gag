import { analyzeDocument } from '../security/engine.ts'
import { sha256Hex } from '../security/sha256.ts'
import { stripControlChars } from '../security/text.ts'
import type { BinaryInfo, DocumentAnalysis, ScanPolicy } from '../security/types.ts'
import { fileExtension } from './detect.ts'

const MAX_STRINGS = 1200
const MAX_STRING_CHARS = 300
const MAX_REPORT_CHARS = 450_000
const MAX_STRING_SCAN_BYTES = 64 * 1024 * 1024
const MAX_SECTION_ENTROPY_BYTES = 4 * 1024 * 1024
const MAX_TOTAL_SECTION_ENTROPY_BYTES = 16 * 1024 * 1024

interface ExtractedString {
  offset: number
  encoding: 'ASCII' | 'UTF-16LE'
  value: string
}

interface ParsedSection {
  name: string
  virtualSize: number
  virtualAddress: number
  rawSize: number
  rawPointer: number
  characteristics: number
  entropy: number
  readable: boolean
  writable: boolean
  executable: boolean
}

interface ParsedImport {
  dll: string
  functions: string[]
}

interface ParsedPe {
  machine: number
  characteristics: number
  timestamp: number
  magic: number
  isPe32Plus: boolean
  entryPoint: number
  imageBase: number | null
  subsystem: number
  dllCharacteristics: number
  sizeOfImage: number
  numberOfSections: number
  sections: ParsedSection[]
  imports: ParsedImport[]
  exports: string[]
  hasCertificateTable: boolean
  overlayBytes: number
  warnings: string[]
}

const MACHINE_NAMES: Record<number, string> = {
  0x014c: 'x86 (i386)',
  0x8664: 'x86-64 (AMD64)',
  0xaa64: 'ARM64',
  0x01c0: 'ARM',
  0x01c4: 'ARMNT',
  0x0200: 'IA64',
  0x0ebc: 'EFI byte code',
}

const SUBSYSTEM_NAMES: Record<number, string> = {
  1: 'Native',
  2: 'Windows GUI',
  3: 'Windows CUI',
  5: 'OS/2 CUI',
  7: 'POSIX CUI',
  9: 'Windows CE GUI',
  10: 'EFI application',
  11: 'EFI boot service driver',
  12: 'EFI runtime driver',
  13: 'EFI ROM',
  14: 'Xbox',
  16: 'Windows boot application',
}

const SUSPICIOUS_IMPORTS = new Set(
  [
    'createremotethread',
    'virtualallocex',
    'virtualprotect',
    'writeprocessmemory',
    'readprocessmemory',
    'openprocess',
    'ntunmapviewofsection',
    'queueuserapc',
    'setwindowshookexa',
    'setwindowshookexw',
    'winexec',
    'shellexecutea',
    'shellexecutew',
    'urldownloadtofilea',
    'urldownloadtofilew',
    'internetopena',
    'internetopenw',
    'internetopenurla',
    'internetopenurlw',
    'httpsendrequesta',
    'httpsendrequestw',
    'loadlibrarya',
    'loadlibraryw',
    'getprocaddress',
    'cryptencrypt',
    'cryptdecrypt',
    'createservicea',
    'createservicew',
    'regsetvalueexa',
    'regsetvalueexw',
    'isdebuggerpresent',
    'checkremotedebuggerpresent',
    'adjusttokenprivileges',
    'openprocesstoken',
    'lookupprivilegevaluea',
    'lookupprivilegevaluew',
    'setfileattributesa',
    'setfileattributesw',
    'movefileexa',
    'movefileexw',
    'deletefilea',
    'deletefilew',
  ].map((name) => name.toLowerCase()),
)

function readU16(bytes: Uint8Array, offset: number): number | null {
  if (offset < 0 || offset + 2 > bytes.length) return null
  const a = bytes[offset] ?? 0
  const b = bytes[offset + 1] ?? 0
  return (a | (b << 8)) >>> 0
}

function readU32(bytes: Uint8Array, offset: number): number | null {
  if (offset < 0 || offset + 4 > bytes.length) return null
  const a = bytes[offset] ?? 0
  const b = bytes[offset + 1] ?? 0
  const c = bytes[offset + 2] ?? 0
  const d = bytes[offset + 3] ?? 0
  return (a | (b << 8) | (c << 16) | (d << 24)) >>> 0
}

function readU64(bytes: Uint8Array, offset: number): number | null {
  const low = readU32(bytes, offset)
  const high = readU32(bytes, offset + 4)
  if (low === null || high === null) return null
  if (high > 0x1fffff) return Number.MAX_SAFE_INTEGER
  return high * 0x100000000 + low
}

function readAscii(bytes: Uint8Array, offset: number, length: number): string {
  let out = ''
  for (let index = 0; index < length; index += 1) {
    const value = bytes[offset + index]
    if (value === undefined) break
    out += String.fromCharCode(value)
  }
  return out
}

function readCString(bytes: Uint8Array, offset: number | null, maxLength = 200): string | null {
  if (offset === null || offset < 0 || offset >= bytes.length) return null
  let out = ''
  for (let index = offset; index < bytes.length && out.length < maxLength; index += 1) {
    const value = bytes[index] ?? 0
    if (value === 0) return out
    if (value < 0x20 || value > 0x7e) return out.length > 0 ? out : null
    out += String.fromCharCode(value)
  }
  return out || null
}

function isPrintableByte(value: number): boolean {
  return value >= 0x20 && value <= 0x7e
}

function computeEntropy(bytes: Uint8Array, start: number, end: number): number {
  const boundedStart = Math.max(0, start)
  const boundedEnd = Math.min(bytes.length, end, boundedStart + MAX_SECTION_ENTROPY_BYTES)
  const length = boundedEnd - boundedStart
  if (length <= 0) return 0
  const counts = new Uint32Array(256)
  for (let index = boundedStart; index < boundedEnd; index += 1) {
    const value = bytes[index] ?? 0
    counts[value] = (counts[value] ?? 0) + 1
  }
  let entropy = 0
  for (const count of counts) {
    if (count === 0) continue
    const probability = count / length
    entropy -= probability * Math.log2(probability)
  }
  return entropy
}

function extractStrings(bytes: Uint8Array): { strings: ExtractedString[]; truncated: boolean } {
  const strings: ExtractedString[] = []
  const limit = Math.min(bytes.length, MAX_STRING_SCAN_BYTES)
  let truncated = bytes.length > MAX_STRING_SCAN_BYTES

  // ASCII runs, split into bounded chunks so a long string cannot hide content.
  let index = 0
  while (index < limit && strings.length < MAX_STRINGS) {
    if (!isPrintableByte(bytes[index] ?? 0)) {
      index += 1
      continue
    }
    const start = index
    let value = ''
    while (index < limit && isPrintableByte(bytes[index] ?? 0)) {
      if (value.length < MAX_STRING_CHARS) value += String.fromCharCode(bytes[index] ?? 0)
      else truncated = true
      index += 1
    }
    if (value.length >= 4) {
      strings.push({ offset: start, encoding: 'ASCII', value })
      // Chunk long strings beyond MAX_STRING_CHARS for additional visibility.
      for (let chunk = MAX_STRING_CHARS; chunk < index - start && strings.length < MAX_STRINGS; chunk += MAX_STRING_CHARS) {
        let extra = ''
        for (let cursor = start + chunk; cursor < Math.min(index, start + chunk + MAX_STRING_CHARS); cursor += 1) {
          extra += String.fromCharCode(bytes[cursor] ?? 0)
        }
        if (extra.length >= 4) strings.push({ offset: start + chunk, encoding: 'ASCII', value: extra })
      }
    }
  }

  // UTF-16LE printable ASCII runs (common in Windows binaries).
  index = 0
  while (index + 1 < limit && strings.length < MAX_STRINGS) {
    const low = bytes[index] ?? 0
    const high = bytes[index + 1] ?? 0
    if (high !== 0 || !isPrintableByte(low)) {
      index += 1
      continue
    }
    const start = index
    let value = ''
    while (index + 1 < limit) {
      const lo = bytes[index] ?? 0
      const hi = bytes[index + 1] ?? 0
      if (hi !== 0 || !isPrintableByte(lo)) break
      if (value.length < MAX_STRING_CHARS) value += String.fromCharCode(lo)
      else truncated = true
      index += 2
    }
    if (value.length >= 4) {
      strings.push({ offset: start, encoding: 'UTF-16LE', value })
    }
  }

  strings.sort((left, right) => left.offset - right.offset || left.encoding.localeCompare(right.encoding))
  if (strings.length >= MAX_STRINGS) truncated = true
  return { strings, truncated }
}

function sectionFlags(characteristics: number): { readable: boolean; writable: boolean; executable: boolean } {
  return {
    readable: (characteristics & 0x40000000) !== 0,
    writable: (characteristics & 0x80000000) !== 0,
    executable: (characteristics & 0x20000000) !== 0,
  }
}

function decodeDllCharacteristics(value: number): string[] {
  const flags: Array<[number, string]> = [
    [0x20, 'HIGH_ENTROPY_VA'],
    [0x40, 'DYNAMIC_BASE'],
    [0x80, 'FORCE_INTEGRITY'],
    [0x100, 'NX_COMPAT'],
    [0x200, 'NO_ISOLATION'],
    [0x400, 'NO_SEH'],
    [0x800, 'NO_BIND'],
    [0x1000, 'APPCONTAINER'],
    [0x2000, 'WDM_DRIVER'],
    [0x4000, 'GUARD_CF'],
    [0x8000, 'TERMINAL_SERVER_AWARE'],
  ]
  return flags.filter(([bit]) => (value & bit) !== 0).map(([, name]) => name)
}

function parsePe(bytes: Uint8Array, peOffset: number): ParsedPe {
  const warnings: string[] = []
  const machine = readU16(bytes, peOffset + 4) ?? 0
  const numberOfSections = Math.min(readU16(bytes, peOffset + 6) ?? 0, 128)
  const timestamp = readU32(bytes, peOffset + 8) ?? 0
  const sizeOfOptionalHeader = readU16(bytes, peOffset + 20) ?? 0
  const characteristics = readU16(bytes, peOffset + 22) ?? 0
  const optional = peOffset + 24
  const magic = readU16(bytes, optional) ?? 0
  const isPe32Plus = magic === 0x20b
  const isPe32 = magic === 0x10b
  if (!isPe32 && !isPe32Plus) warnings.push(`Unexpected optional-header magic 0x${magic.toString(16)}.`)
  const entryPoint = readU32(bytes, optional + 16) ?? 0
  const imageBase = isPe32Plus ? readU64(bytes, optional + 24) : readU32(bytes, optional + 28)
  const sizeOfImage = readU32(bytes, optional + 56) ?? 0
  const subsystem = readU16(bytes, optional + 68) ?? 0
  const dllCharacteristics = readU16(bytes, optional + 70) ?? 0
  const numberRvaAndSizes = readU32(bytes, optional + (isPe32Plus ? 108 : 92)) ?? 0
  const dataDirectory = optional + (isPe32Plus ? 112 : 96)
  const directoryPresent = (index: number): boolean =>
    index < numberRvaAndSizes && dataDirectory + (index + 1) * 8 <= optional + Math.max(sizeOfOptionalHeader, 0)
  const securitySize = directoryPresent(4) ? (readU32(bytes, dataDirectory + 4 * 8 + 4) ?? 0) : 0
  const hasCertificateTable = securitySize > 0

  const sections: ParsedSection[] = []
  const sectionTable = optional + sizeOfOptionalHeader
  let sectionEntropyBudget = MAX_TOTAL_SECTION_ENTROPY_BYTES
  let sectionEntropyCapped = false
  for (let sectionIndex = 0; sectionIndex < numberOfSections; sectionIndex += 1) {
    const offset = sectionTable + sectionIndex * 40
    if (offset + 40 > bytes.length) {
      warnings.push('Section table is truncated.')
      break
    }
    const rawName = readAscii(bytes, offset, 8)
    const name =
      rawName
        .replace(/\0+$/g, '')
        .replace(/[^\x20-\x7e]/g, '?')
        .trim() || `.sec${sectionIndex}`
    const virtualSize = readU32(bytes, offset + 8) ?? 0
    const virtualAddress = readU32(bytes, offset + 12) ?? 0
    const rawSize = readU32(bytes, offset + 16) ?? 0
    let rawPointer = readU32(bytes, offset + 20) ?? 0
    const sectionCharacteristics = readU32(bytes, offset + 36) ?? 0
    if (rawPointer > bytes.length) rawPointer = bytes.length
    const rawEnd = Math.min(bytes.length, rawPointer + rawSize)
    const flags = sectionFlags(sectionCharacteristics)
    let entropy = 0
    if (rawSize > 0 && rawEnd > rawPointer) {
      const wanted = Math.min(rawEnd - rawPointer, MAX_SECTION_ENTROPY_BYTES)
      const sample = Math.min(wanted, sectionEntropyBudget)
      if (sample < wanted) sectionEntropyCapped = true
      if (sample > 0) {
        entropy = computeEntropy(bytes, rawPointer, rawPointer + sample)
        sectionEntropyBudget -= sample
      }
    }
    sections.push({
      name: name.slice(0, 16),
      virtualSize,
      virtualAddress,
      rawSize,
      rawPointer,
      characteristics: sectionCharacteristics,
      entropy,
      ...flags,
    })
  }
  if (sectionEntropyCapped) {
    warnings.push(
      `Section entropy sampling was capped at ${MAX_TOTAL_SECTION_ENTROPY_BYTES / (1024 * 1024)} MiB total; later section entropy values are partial or zero.`,
    )
  }

  const mapper = (rva: number): number | null => {
    if (rva === 0) return null
    for (const section of sections) {
      const span = Math.max(section.virtualSize, section.rawSize)
      if (rva >= section.virtualAddress && rva < section.virtualAddress + span) {
        const delta = rva - section.virtualAddress
        if (delta >= section.rawSize) return null
        const fileOffset = section.rawPointer + delta
        return fileOffset >= 0 && fileOffset < bytes.length ? fileOffset : null
      }
    }
    return null
  }

  const imports: ParsedImport[] = []
  if (directoryPresent(1)) {
    const importRva = readU32(bytes, dataDirectory + 8) ?? 0
    let descriptor = mapper(importRva)
    let totalFunctions = 0
    for (let dllIndex = 0; descriptor !== null && dllIndex < 128 && totalFunctions < 500; dllIndex += 1) {
      if (descriptor + 20 > bytes.length) break
      const originalFirstThunk = readU32(bytes, descriptor) ?? 0
      const nameRva = readU32(bytes, descriptor + 12) ?? 0
      const firstThunk = readU32(bytes, descriptor + 16) ?? 0
      if (originalFirstThunk === 0 && nameRva === 0 && firstThunk === 0) break
      const dll = readCString(bytes, mapper(nameRva), 120) ?? `dll-${dllIndex}`
      const thunkRva = originalFirstThunk || firstThunk
      const thunkOffset = mapper(thunkRva)
      const functions: string[] = []
      if (thunkOffset !== null) {
        const entrySize = isPe32Plus ? 8 : 4
        for (let functionIndex = 0; functionIndex < 300 && totalFunctions < 500; functionIndex += 1) {
          const entryOffset = thunkOffset + functionIndex * entrySize
          if (entryOffset + entrySize > bytes.length) break
          if (isPe32Plus) {
            const low = readU32(bytes, entryOffset) ?? 0
            const high = readU32(bytes, entryOffset + 4) ?? 0
            if (low === 0 && high === 0) break
            if ((high & 0x80000000) !== 0) {
              functions.push(`#${low & 0xffff}`)
            } else {
              const nameOffset = mapper(low)
              if (nameOffset !== null) {
                const name = readCString(bytes, nameOffset + 2, 120)
                if (name) functions.push(name)
              }
            }
          } else {
            const value = readU32(bytes, entryOffset) ?? 0
            if (value === 0) break
            if ((value & 0x80000000) !== 0) {
              functions.push(`#${value & 0xffff}`)
            } else {
              const nameOffset = mapper(value)
              if (nameOffset !== null) {
                const name = readCString(bytes, nameOffset + 2, 120)
                if (name) functions.push(name)
              }
            }
          }
          totalFunctions += 1
        }
      }
      imports.push({ dll, functions })
      descriptor += 20
    }
    if (importRva !== 0 && imports.length === 0) warnings.push('Import directory was present but could not be parsed.')
  }

  const exports: string[] = []
  if (directoryPresent(0)) {
    const exportRva = readU32(bytes, dataDirectory) ?? 0
    const exportOffset = mapper(exportRva)
    if (exportOffset !== null && exportOffset + 40 <= bytes.length) {
      const numberOfNames = Math.min(readU32(bytes, exportOffset + 24) ?? 0, 200)
      const namesRva = readU32(bytes, exportOffset + 32) ?? 0
      const namesOffset = mapper(namesRva)
      if (namesOffset !== null) {
        for (let index = 0; index < numberOfNames; index += 1) {
          const nameRva = readU32(bytes, namesOffset + index * 4)
          if (nameRva === null) break
          const nameOffset = mapper(nameRva)
          const name = readCString(bytes, nameOffset, 120)
          if (name) exports.push(name)
        }
      }
    }
  }

  let endOfRawData = 0
  for (const section of sections) {
    if (section.rawSize > 0) endOfRawData = Math.max(endOfRawData, section.rawPointer + section.rawSize)
  }
  const overlayBytes = bytes.length > endOfRawData ? bytes.length - endOfRawData : 0

  return {
    machine,
    characteristics,
    timestamp,
    magic,
    isPe32Plus,
    entryPoint,
    imageBase,
    subsystem,
    dllCharacteristics,
    sizeOfImage,
    numberOfSections,
    sections,
    imports,
    exports,
    hasCertificateTable,
    overlayBytes,
    warnings,
  }
}

function hex(value: number | null): string {
  if (value === null) return 'n/a'
  return `0x${Math.max(0, Math.trunc(value)).toString(16)}`
}

function detectStringIndicators(strings: ExtractedString[]): string[] {
  let urlCount = 0
  let emailCount = 0
  const commandHits = new Set<string>()
  const urlPattern = /\b(?:https?|ftp):\/\/[^\s"'<>]+/gi
  const emailPattern = /\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,24}\b/gi
  const commandPatterns: Array<[string, RegExp]> = [
    ['PowerShell', /powershell(?:\.exe)?/i],
    ['cmd.exe commands', /cmd(?:\.exe)?\s*\/c/i],
    ['WScript/CScript', /(?:wscript|cscript)(?:\.exe)?/i],
    ['Windows Script Host', /wscript\.shell/i],
    ['Registry Run key', /currentversion\\run/i],
    ['Service creation', /(?:sc(?:\.exe)?\s+create|new-service)/i],
    ['Scheduled task', /schtasks(?:\.exe)?/i],
    ['bitsadmin', /bitsadmin/i],
    ['certutil', /certutil(?:\.exe)?/i],
    ['Base64 decode command', /frombase64string|-enc(?:odedcommand)?\b/i],
    ['Download command', /(?:downloadstring|downloadfile|invoke-webrequest|curl\s+-o)/i],
  ]
  for (const item of strings) {
    const urls = item.value.match(urlPattern)
    if (urls) urlCount += urls.length
    const emails = item.value.match(emailPattern)
    if (emails) emailCount += emails.length
    for (const [label, pattern] of commandPatterns) {
      if (pattern.test(item.value)) commandHits.add(label)
    }
  }
  const indicators: string[] = []
  if (urlCount > 0) indicators.push(`Embedded URL(s) in strings: ${urlCount}`)
  if (emailCount > 0) indicators.push(`Embedded email address(es) in strings: ${emailCount}`)
  if (commandHits.size > 0) indicators.push(`Command/script indicators in strings: ${[...commandHits].join(', ')}`)
  return indicators
}

function formatTimestamp(timestamp: number): string | null {
  if (!Number.isFinite(timestamp) || timestamp <= 0) return null
  const date = new Date(timestamp * 1000)
  if (Number.isNaN(date.getTime())) return null
  return `${date.toISOString()} (${timestamp})`
}

export async function analyzeBinary(input: Uint8Array, fileName: string): Promise<{ report: string; info: BinaryInfo }> {
  const bytes = input
  const sha256 = await sha256Hex(bytes)
  const displayName = stripControlChars(fileName, ' ').replace(/\s+/g, ' ').trim().slice(0, 180) || 'binary.bin'
  const ext = fileExtension(fileName)
  const isMz = bytes.length >= 2 && bytes[0] === 0x4d && bytes[1] === 0x5a
  const peOffset = isMz && bytes.length >= 0x40 ? readU32(bytes, 0x3c) : null
  const hasPeSignature =
    peOffset !== null &&
    peOffset >= 0 &&
    peOffset + 4 <= bytes.length &&
    bytes[peOffset] === 0x50 &&
    bytes[peOffset + 1] === 0x45 &&
    bytes[peOffset + 2] === 0 &&
    bytes[peOffset + 3] === 0
  const isCom = !isMz && ext === '.com'
  const kind: BinaryInfo['kind'] = hasPeSignature ? 'pe' : isMz ? 'mz' : isCom ? 'com' : 'binary'
  const pe = hasPeSignature && peOffset !== null ? parsePe(bytes, peOffset) : null

  const overallEntropy = bytes.length > 0 ? computeEntropy(bytes, 0, Math.min(bytes.length, 8 * 1024 * 1024)) : 0
  const { strings, truncated: stringsTruncated } = extractStrings(bytes)
  const indicators: string[] = []
  const warnings: string[] = pe?.warnings ? [...pe.warnings] : []

  let label = 'Unknown binary'
  let architecture: string | null = null
  let machineName: string | null = null
  let isDll = false
  let timestamp: string | null = null
  let subsystem: string | null = null
  let signed: boolean | null = null
  let entryPoint: string | null = null
  let sectionCount = 0
  let importCount = 0
  let exportCount = 0

  if (pe) {
    const isPe32Plus = pe.magic === 0x20b
    architecture = isPe32Plus ? 'PE32+ (64-bit)' : pe.magic === 0x10b ? 'PE32 (32-bit)' : 'PE'
    machineName = MACHINE_NAMES[pe.machine] ?? `machine-0x${pe.machine.toString(16)}`
    isDll = (pe.characteristics & 0x2000) !== 0
    label = `${architecture} ${isDll ? 'DLL' : 'EXE'} · ${machineName}`
    timestamp = formatTimestamp(pe.timestamp)
    subsystem = SUBSYSTEM_NAMES[pe.subsystem] ?? `subsystem-${pe.subsystem}`
    signed = pe.hasCertificateTable
    entryPoint = hex(pe.entryPoint)
    sectionCount = pe.sections.length
    importCount = pe.imports.reduce((total, item) => total + item.functions.length, 0)
    exportCount = pe.exports.length

    if (pe.hasCertificateTable) indicators.push('Authenticode certificate table present (signature not cryptographically verified)')
    else indicators.push('No Authenticode certificate table (unsigned)')

    const suspicious = new Set<string>()
    for (const item of pe.imports) {
      for (const name of item.functions) {
        if (SUSPICIOUS_IMPORTS.has(name.toLowerCase())) suspicious.add(name)
      }
    }
    if (suspicious.size > 0) indicators.push(`Notable API imports: ${[...suspicious].slice(0, 15).join(', ')}`)

    const wxSections = pe.sections.filter((section) => section.writable && section.executable).map((section) => section.name)
    if (wxSections.length > 0) indicators.push(`Writable+executable section(s): ${wxSections.join(', ')}`)

    const highEntropy = pe.sections
      .filter((section) => section.rawSize >= 4096 && section.entropy >= 7.2)
      .map((section) => `${section.name} (${section.entropy.toFixed(2)})`)
    if (highEntropy.length > 0) indicators.push(`High-entropy section(s), possibly packed/encrypted: ${highEntropy.join(', ')}`)

    if (pe.overlayBytes > 0) indicators.push(`Overlay data after last section: ${pe.overlayBytes} bytes`)
    if (pe.sections.length === 0) warnings.push('No sections could be parsed from this PE file.')
  } else if (kind === 'mz') {
    label = 'DOS MZ executable (no PE header)'
    architecture = 'DOS MZ'
    signed = null
    if (overallEntropy >= 7.2 && bytes.length >= 512) indicators.push(`High overall entropy (${overallEntropy.toFixed(2)} bits/byte)`)
  } else if (kind === 'com') {
    label = 'DOS COM executable'
    architecture = '16-bit DOS COM'
    signed = null
    if (overallEntropy >= 7.2 && bytes.length >= 512) indicators.push(`High overall entropy (${overallEntropy.toFixed(2)} bits/byte)`)
  } else {
    indicators.push('File did not match PE/MZ/COM signatures')
  }

  indicators.push(...detectStringIndicators(strings))

  const info: BinaryInfo = {
    kind,
    label,
    sizeBytes: bytes.length,
    sha256,
    architecture,
    machine: machineName,
    isDll,
    timestamp,
    subsystem,
    signed,
    entryPoint,
    sectionCount,
    importCount,
    exportCount,
    stringCount: strings.length,
    indicators,
    reportTruncated: stringsTruncated,
  }

  const lines: string[] = []
  let chars = 0
  let reportTruncated = stringsTruncated
  const addLine = (line = ''): boolean => {
    if (chars + line.length + 1 > MAX_REPORT_CHARS) {
      reportTruncated = true
      return false
    }
    lines.push(line)
    chars += line.length + 1
    return true
  }

  addLine('ai-gag binary static analysis report')
  addLine('====================================')
  addLine('Generated locally in a browser Web Worker. The original binary was not uploaded and is not included in this report. Only this sanitized text report can be approved for model egress.')
  addLine('')
  addLine('[File]')
  addLine(`Name: ${displayName}`)
  addLine(`Size: ${bytes.length} bytes`)
  addLine(`SHA-256: ${sha256}`)
  addLine(`Detected: ${label}`)
  addLine(`Overall byte entropy: ${overallEntropy.toFixed(2)} bits/byte`)
  addLine('')

  if (pe) {
    addLine('[PE headers]')
    addLine(`Optional header: ${architecture ?? 'unknown'} (magic 0x${pe.magic.toString(16)})`)
    addLine(`Machine: ${machineName ?? 'unknown'} (0x${pe.machine.toString(16)})`)
    addLine(`Characteristics: 0x${pe.characteristics.toString(16)}${isDll ? ' (DLL)' : ''}`)
    addLine(`Compile timestamp: ${timestamp ?? 'not set / invalid'}`)
    addLine(`Entry point RVA: ${hex(pe.entryPoint)}`)
    addLine(`Image base: ${hex(pe.imageBase)}`)
    addLine(`Subsystem: ${subsystem}`)
    addLine(`Size of image: ${pe.sizeOfImage} bytes`)
    addLine(`DLL characteristics: ${decodeDllCharacteristics(pe.dllCharacteristics).join(', ') || 'none'} (0x${pe.dllCharacteristics.toString(16)})`)
    addLine(`Authenticode certificate table: ${pe.hasCertificateTable ? 'present (not verified)' : 'absent'}`)
    addLine(`Sections: ${pe.sections.length} · Imports: ${importCount} · Exports: ${pe.exports.length}`)
    addLine('')

    addLine('[Sections]')
    addLine('Name       VirtAddr   VirtSize   RawPtr     RawSize    Entropy  Flags')
    for (const section of pe.sections) {
      const flags = [section.readable ? 'R' : '-', section.writable ? 'W' : '-', section.executable ? 'X' : '-'].join('')
      addLine(
        `${section.name.padEnd(10).slice(0, 10)} ${hex(section.virtualAddress).padEnd(10)} ${String(section.virtualSize).padEnd(10)} ${hex(section.rawPointer).padEnd(10)} ${String(section.rawSize).padEnd(10)} ${section.entropy.toFixed(2).padEnd(8)} ${flags}`,
      )
    }
    addLine('')

    addLine('[Imports]')
    if (pe.imports.length === 0) addLine('(none parsed)')
    for (const item of pe.imports.slice(0, 80)) {
      addLine(`${item.dll}: ${item.functions.slice(0, 80).join(', ') || '(no named functions)'}`)
    }
    if (pe.imports.length > 80) addLine(`... ${pe.imports.length - 80} more DLL rows omitted`)
    addLine('')

    addLine('[Exports]')
    if (pe.exports.length === 0) addLine('(none parsed)')
    else {
      for (let index = 0; index < pe.exports.length; index += 8) {
        addLine(pe.exports.slice(index, index + 8).join(', '))
      }
    }
    addLine('')
  } else if (kind === 'mz') {
    addLine('[DOS MZ header]')
    addLine('MZ signature detected at offset 0, but no valid PE header was found at e_lfanew.')
    addLine('')
  } else if (kind === 'com') {
    addLine('[DOS COM image]')
    addLine('Flat DOS COM executable without headers. Analysis is limited to entropy, strings and indicators (no disassembly).')
    addLine('')
  } else {
    addLine('[Unknown binary]')
    addLine('No PE/MZ/COM signature matched. Analysis is limited to entropy, strings and indicators.')
    addLine('')
  }

  addLine('[Indicators]')
  if (indicators.length === 0) addLine('(no notable static indicators)')
  for (const indicator of indicators) addLine(`- ${indicator}`)
  addLine('')

  if (warnings.length > 0) {
    addLine('[Parser warnings]')
    for (const warning of warnings) addLine(`- ${warning}`)
    addLine('')
  }

  addLine('[Strings]')
  addLine('Offset      Encoding  String')
  let includedStrings = 0
  for (const item of strings) {
    if (!addLine(`0x${item.offset.toString(16).padStart(8, '0')}  ${item.encoding.padEnd(8)}  ${JSON.stringify(item.value)}`)) break
    includedStrings += 1
  }
  if (includedStrings === 0) addLine('(no printable strings >= 4 chars found)')
  if (reportTruncated || includedStrings < strings.length) {
    addLine(`[Report truncated: included ${includedStrings} of ${strings.length} extracted strings; limit ${MAX_REPORT_CHARS} chars]`)
  }
  addLine('')
  addLine('[Notes]')
  addLine('- Static analysis only: headers, imports/exports, section entropy, strings and heuristic indicators.')
  addLine('- No execution, disassembly, unpacking, sandboxing, signature verification or malware verdict is performed.')
  addLine('- Binary files are never sent to the model; only this sanitized text report can be approved for egress.')

  info.stringCount = includedStrings
  info.reportTruncated = reportTruncated
  return { report: lines.join('\n'), info }
}

export async function analyzeBinaryDocument(
  bytes: Uint8Array,
  fileName: string,
  policy: ScanPolicy,
  onProgress?: (percent: number, label: string) => void,
  placeholderPrefix?: string,
): Promise<DocumentAnalysis> {
  onProgress?.(8, 'Parsing binary headers and strings locally')
  const { report, info } = await analyzeBinary(bytes, fileName)
  onProgress?.(55, 'Scanning extracted binary report for secrets')
  const analysis = await analyzeDocument(report, {
    fileName,
    policy,
    ...(placeholderPrefix ? { placeholderPrefix } : {}),
  })
  analysis.result.meta.sourceKind = 'binary'
  analysis.result.meta.binary = info
  analysis.result.meta.sizeBytes = info.sizeBytes
  analysis.result.meta.originalSha256 = info.sha256
  analysis.result.meta.truncated = analysis.result.meta.truncated || info.reportTruncated
  if (info.reportTruncated) {
    analysis.result.warnings.push('The binary analysis report was truncated; some strings or metadata may be omitted.')
  }
  return analysis
}
