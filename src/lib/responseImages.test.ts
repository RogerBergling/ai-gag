import { describe, expect, it } from 'vitest'
import {
  extractImagesFromMessageParts,
  extractInlineDataImages,
  normalizeResponseImage,
  parseDataImageUrl,
  responseImageSrc,
} from './responseImages.ts'

const PNG_ONE =
  'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAFgwJ/l0l6WQAAAABJRU5ErkJggg=='
const PNG_TWO =
  'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M/wHwAF/gL+X8mSAAAAAElFTkSuQmCC'

describe('response image safety helpers', () => {
  it('accepts raster data images, normalizes MIME aliases and builds safe data URLs', () => {
    const image = normalizeResponseImage(PNG_ONE, 'image/jpg', '  Demo\nchart  ')
    expect(image).toEqual({ mimeType: 'image/jpeg', dataBase64: PNG_ONE, alt: 'Demo chart' })
    expect(responseImageSrc(image!)).toBe(`data:image/jpeg;base64,${PNG_ONE}`)
    expect(parseDataImageUrl(`data:image/png;base64,${PNG_TWO}`, 'pipeline')).toEqual({
      mimeType: 'image/png',
      dataBase64: PNG_TWO,
      alt: 'pipeline',
    })
  })

  it('rejects remote URLs, SVG, invalid base64 and missing data', () => {
    expect(parseDataImageUrl('https://evil.example/image.png')).toBeNull()
    expect(normalizeResponseImage(PNG_ONE, 'image/svg+xml')).toBeNull()
    expect(normalizeResponseImage('not base64 !!!', 'image/png')).toBeNull()
    expect(normalizeResponseImage('', 'image/png')).toBeNull()
    expect(normalizeResponseImage(PNG_ONE, 'image/png')).not.toBeNull()
  })

  it('extracts safe inline markdown images and removes the raw data URL from answer text', () => {
    const extracted = extractInlineDataImages(`Before ![flow](data:image/png;base64,${PNG_ONE}) after`)
    expect(extracted.text).toBe('Before [Image: flow] after')
    expect(extracted.images).toEqual([{ mimeType: 'image/png', dataBase64: PNG_ONE, alt: 'flow' }])
  })

  it('extracts image content parts and ignores remote or unsupported image parts', () => {
    const images = extractImagesFromMessageParts([
      { type: 'text', text: 'ignored' },
      { type: 'image', data: PNG_ONE, mimeType: 'image/png', alt: 'part image' },
      { type: 'image_url', image_url: { url: 'https://evil.example/x.png' } },
      { type: 'image', data: PNG_TWO, mimeType: 'image/svg+xml' },
      { type: 'file', source: { type: 'base64', media_type: 'image/webp', data: PNG_TWO } },
    ])
    expect(images).toEqual([
      { mimeType: 'image/png', dataBase64: PNG_ONE, alt: 'part image' },
      { mimeType: 'image/webp', dataBase64: PNG_TWO },
    ])
  })
})
