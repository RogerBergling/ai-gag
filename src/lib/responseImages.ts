import type { ChatImage, ResponseImageMime } from './ai/types.ts'
import { stripControlChars } from './security/text.ts'

const MIME_MAP = new Map<string, ResponseImageMime>([
  ['image/png', 'image/png'],
  ['image/jpeg', 'image/jpeg'],
  ['image/jpg', 'image/jpeg'],
  ['image/gif', 'image/gif'],
  ['image/webp', 'image/webp'],
])

// Base64 chars; ~6 MiB binary ceiling per image.
const MAX_IMAGE_BASE64_CHARS = 8_000_000
export const MAX_RESPONSE_IMAGES = 4

function asRecord(value: unknown): Record<string, unknown> | null {
  return value && typeof value === 'object' && !Array.isArray(value) ? (value as Record<string, unknown>) : null
}

function cleanAlt(value: unknown): string | undefined {
  if (typeof value !== 'string') return undefined
  const cleaned = stripControlChars(value, ' ').replace(/\s+/g, ' ').trim().slice(0, 120)
  return cleaned || undefined
}

export function normalizeResponseImage(data: unknown, mimeType: unknown, alt?: unknown): ChatImage | null {
  if (typeof data !== 'string') return null
  const mimeRaw = typeof mimeType === 'string' ? mimeType.trim().toLowerCase() : ''
  const mime = MIME_MAP.get(mimeRaw)
  if (!mime) return null
  const trimmed = data.trim()
  if (trimmed.toLowerCase().startsWith('data:')) return parseDataImageUrl(trimmed, alt)
  const cleaned = trimmed.replace(/\s+/g, '')
  if (!cleaned || cleaned.length > MAX_IMAGE_BASE64_CHARS || cleaned.length % 4 === 1) return null
  if (!/^[A-Za-z0-9+/]+={0,2}$/.test(cleaned)) return null
  const image: ChatImage = { mimeType: mime, dataBase64: cleaned }
  const cleanedAlt = cleanAlt(alt)
  if (cleanedAlt) image.alt = cleanedAlt
  return image
}

export function parseDataImageUrl(value: unknown, alt?: unknown): ChatImage | null {
  if (typeof value !== 'string') return null
  const match = /^data:(image\/(?:png|jpeg|jpg|gif|webp));base64,([\s\S]+)$/i.exec(value.trim())
  if (!match) return null
  const mime = MIME_MAP.get(match[1]!.toLowerCase())
  if (!mime) return null
  const cleaned = match[2]!.replace(/\s+/g, '')
  if (!cleaned || cleaned.length > MAX_IMAGE_BASE64_CHARS || cleaned.length % 4 === 1) return null
  if (!/^[A-Za-z0-9+/]+={0,2}$/.test(cleaned)) return null
  const image: ChatImage = { mimeType: mime, dataBase64: cleaned }
  const cleanedAlt = cleanAlt(alt)
  if (cleanedAlt) image.alt = cleanedAlt
  return image
}

export function responseImageSrc(image: ChatImage): string | null {
  const safe = normalizeResponseImage(image.dataBase64, image.mimeType, image.alt)
  if (!safe) return null
  return `data:${safe.mimeType};base64,${safe.dataBase64}`
}

function dedupeImages(images: ChatImage[]): ChatImage[] {
  const seen = new Set<string>()
  const result: ChatImage[] = []
  for (const image of images) {
    const key = `${image.mimeType}:${image.dataBase64}`
    if (seen.has(key)) continue
    seen.add(key)
    result.push(image)
    if (result.length >= MAX_RESPONSE_IMAGES) break
  }
  return result
}

export function extractImagesFromMessageParts(parts: unknown): ChatImage[] {
  if (!Array.isArray(parts)) return []
  const images: ChatImage[] = []
  for (const item of parts) {
    const part = asRecord(item)
    if (!part) continue
    const type = typeof part.type === 'string' ? part.type.toLowerCase() : ''
    const source = asRecord(part.source)
    const imageUrl = asRecord(part.image_url)
    const imageLike =
      type === 'image' ||
      type === 'image_url' ||
      type === 'input_image' ||
      type === 'output_image' ||
      type === 'file'
    if (!imageLike) continue
    let image: ChatImage | null = null
    const urlCandidates = [
      part.url,
      part.image,
      part.image_url,
      imageUrl?.url,
      typeof part.source === 'string' ? part.source : undefined,
      source?.url,
    ]
    for (const candidate of urlCandidates) {
      image = parseDataImageUrl(candidate, part.alt ?? part.name)
      if (image) break
    }
    if (!image) {
      const data = typeof part.data === 'string' ? part.data : typeof source?.data === 'string' ? source.data : null
      const mime =
        part.mimeType ??
        part.mime ??
        part.mediaType ??
        part.media_type ??
        source?.media_type ??
        source?.mimeType ??
        source?.mime_type ??
        source?.mime
      image = normalizeResponseImage(data, mime, part.alt ?? part.name)
    }
    if (image) images.push(image)
  }
  return dedupeImages(images)
}

export function extractInlineDataImages(text: string): { text: string; images: ChatImage[] } {
  if (!text || !text.includes('data:image/')) return { text, images: [] }
  const images: ChatImage[] = []
  const rewritten = text.replace(
    /!\[([^\]]{0,200})\]\((data:image\/[a-z0-9.+-]+;base64,[^)\s]+)\)/gi,
    (matched, alt: string, url: string) => {
      const image = parseDataImageUrl(url, alt)
      if (!image) return matched
      if (images.length >= MAX_RESPONSE_IMAGES) return matched
      images.push(image)
      const cleanedAlt = cleanAlt(alt)
      return cleanedAlt ? `[Image: ${cleanedAlt}]` : '[Image]'
    },
  )
  return { text: rewritten, images: dedupeImages(images) }
}

export function extractAssistantImages(parts: unknown): { images: ChatImage[] } {
  return { images: extractImagesFromMessageParts(parts) }
}
