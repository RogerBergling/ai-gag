export const BINARY_EXTENSIONS = new Set([
  '.exe',
  '.com',
  '.dll',
  '.sys',
  '.scr',
  '.ocx',
  '.cpl',
  '.drv',
  '.efi',
])

export function fileExtension(fileName: string): string {
  const clean = fileName.trim().toLowerCase()
  const dot = clean.lastIndexOf('.')
  return dot > 0 ? clean.slice(dot) : ''
}

export function isBinaryUpload(fileName: string, bytes: Uint8Array): boolean {
  const ext = fileExtension(fileName)
  if (ext === '.com') return true
  if (bytes.length >= 2 && bytes[0] === 0x4d && bytes[1] === 0x5a) return true
  return BINARY_EXTENSIONS.has(ext)
}
