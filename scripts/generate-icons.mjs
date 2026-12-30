import { readFile, writeFile, mkdir, copyFile } from 'node:fs/promises'
import { chromium } from '@playwright/test'

const masterSvg = await readFile('public/icon.svg', 'utf8')
await mkdir('public/icons', { recursive: true })
await mkdir('docs/screenshots', { recursive: true })

// Keep the favicon as the same master mark (crisp at any size).
await copyFile('public/icon.svg', 'public/favicon.svg')

const browser = await chromium.launch({ headless: true })
try {
  const outputs = [
    ['public/icons/icon-1024.png', 1024],
    ['public/icons/icon-512.png', 512],
    ['public/icons/icon-192.png', 192],
    ['public/icons/apple-touch-icon.png', 180],
    ['public/icons/favicon-48.png', 48],
    ['public/icons/favicon-32.png', 32],
    ['docs/icon.png', 1024],
  ]

  for (const [filePath, size] of outputs) {
    const page = await browser.newPage({ viewport: { width: size, height: size }, deviceScaleFactor: 1 })
    const html = `<!doctype html><html><head><style>
      html, body { margin: 0; padding: 0; background: transparent; width: 100%; height: 100%; overflow: hidden; }
      svg { display: block; width: 100vw; height: 100vh; }
    </style></head><body>${masterSvg}</body></html>`
    await page.setContent(html, { waitUntil: 'load' })
    await page.screenshot({ path: filePath, omitBackground: true })
    await page.close()
  }

  // Maskable PWA icon: full-bleed square background, content stays in the safe zone.
  const maskableSvg = masterSvg.replace(/rx="236"/g, 'rx="0"')
  const maskable = await browser.newPage({ viewport: { width: 512, height: 512 }, deviceScaleFactor: 1 })
  await maskable.setContent(
    `<!doctype html><html><head><style>
      html, body { margin: 0; padding: 0; background: transparent; width: 100%; height: 100%; overflow: hidden; }
      svg { display: block; width: 100vw; height: 100vh; }
    </style></head><body>${maskableSvg}</body></html>`,
    { waitUntil: 'load' },
  )
  await maskable.screenshot({ path: 'public/icons/icon-maskable-512.png', omitBackground: true })
  await maskable.close()

  // GitHub / Open Graph social preview (1280x640).
  const social = await browser.newPage({ viewport: { width: 1280, height: 640 }, deviceScaleFactor: 1 })
  await social.setContent(
    `<!doctype html><html><head><style>
      * { box-sizing: border-box; }
      html, body { margin: 0; width: 1280px; height: 640px; overflow: hidden; }
      body {
        font-family: system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Inter, Arial, sans-serif;
        background:
          radial-gradient(700px 380px at 12% 0%, #15293a 0%, transparent 68%),
          radial-gradient(600px 420px at 100% 100%, rgba(245,185,66,.16) 0%, transparent 65%),
          #080d13;
        color: #e8eff6;
        display: flex;
        align-items: center;
        gap: 58px;
        padding: 64px 78px;
        position: relative;
      }
      .icon { width: 276px; height: 276px; flex: 0 0 auto; filter: drop-shadow(0 24px 40px rgba(0,0,0,.45)); }
      .icon svg { display: block; width: 100%; height: 100%; }
      .copy { min-width: 0; }
      .eyebrow {
        font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
        font-size: 20px; letter-spacing: .18em; text-transform: uppercase;
        color: #f5b942; margin-bottom: 16px;
      }
      h1 { margin: 0; font-size: 96px; line-height: .95; letter-spacing: -.055em; font-weight: 850; }
      p.tagline { margin: 22px 0 0; font-size: 34px; line-height: 1.2; color: #c5d4e3; letter-spacing: -.015em; }
      .line {
        margin-top: 30px; height: 14px; width: 420px; border-radius: 999px;
        background: linear-gradient(90deg, #f5b942, rgba(245,185,66,.15));
      }
      .meta {
        margin-top: 26px; font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
        color: #8fa4b9; font-size: 20px;
      }
    </style></head><body>
      <div class="icon">${masterSvg}</div>
      <div class="copy">
        <div class="eyebrow">local-first egress gate</div>
        <h1>ai-gag</h1>
        <p class="tagline">A gag order for your prompts.</p>
        <div class="line"></div>
        <div class="meta">HAR + logs · deterministic redaction · OpenCode Go gateway</div>
      </div>
    </body></html>`,
    { waitUntil: 'load' },
  )
  await social.screenshot({ path: 'docs/social-preview.png' })
  await social.close()
  await copyFile('docs/social-preview.png', 'public/social-preview.png')
  console.log('Generated app icons, docs/social-preview.png and public/social-preview.png')
} finally {
  await browser.close()
}

// Also expose a small icon manifest for documentation/tools.
await writeFile(
  'public/icons/README.txt',
  [
    'ai-gag app icons',
    '',
    'icon-1024.png / icon-512.png / icon-192.png — app, PWA and package icons (amber tile)',
    'icon-maskable-512.png — full-bleed maskable PWA icon (safe-zone content)',
    'apple-touch-icon.png — 180px Apple touch icon',
    'favicon-32.png / favicon-48.png — classic favicon fallbacks',
    '../favicon.svg — vector favicon (same master mark)',
    '../../docs/icon.png — 1024px icon for repository/package publishing',
    '../../docs/social-preview.png — 1280x640 GitHub/Open Graph preview',
    '',
  ].join('\n'),
  'utf8',
)
