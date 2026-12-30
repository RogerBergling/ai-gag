import { spawn } from 'node:child_process'
import { mkdir } from 'node:fs/promises'
import { setTimeout as delay } from 'node:timers/promises'
import { chromium } from '@playwright/test'

const PORT = 4174
const BASE = `http://127.0.0.1:${PORT}`
await mkdir('docs/screenshots', { recursive: true })

const server = spawn('node', ['server/dist/app.mjs'], {
  env: {
    ...process.env,
    DEMO_MODE: 'true',
    DEMO_AUTOLOAD_FIXTURE: 'true',
    AI_ENABLED: 'false',
    PORT: String(PORT),
    HOST: '127.0.0.1',
    STATIC_DIR: 'dist',
    APP_DATA_DIR: '/tmp/ai-gag-screenshot-data',
    SANITIZED_WORKSPACE_DIR: '/tmp/ai-gag-screenshot-workspace',
  },
  stdio: 'ignore',
})

async function waitForServer() {
  for (let attempt = 0; attempt < 60; attempt += 1) {
    try {
      const response = await fetch(`${BASE}/healthz`)
      if (response.ok) return
    } catch {
      // retry
    }
    await delay(250)
  }
  throw new Error('Screenshot server did not start')
}

let browser
try {
  await waitForServer()
  browser = await chromium.launch({ headless: true })
  const page = await browser.newPage({ viewport: { width: 1440, height: 1000 }, deviceScaleFactor: 1 })
  await page.goto(BASE, { waitUntil: 'networkidle' })
  await page.locator('.findings-table tbody tr').first().waitFor()
  await page.waitForTimeout(600)
  await page.screenshot({ path: 'docs/screenshots/overview.png', fullPage: false })

  await page.getByRole('button', { name: /Review one by one/ }).click()
  await page.getByRole('dialog').waitFor()
  await page.waitForTimeout(250)
  await page.screenshot({ path: 'docs/screenshots/review-popup.png', fullPage: false })
  await page.getByRole('button', { name: /Close review|Continue to full list/ }).first().click()

  await page.getByRole('button', { name: /Redact all high-confidence/ }).click()
  await page.locator('.diff-table').waitFor()
  await page.locator('.question-input').fill('What are the highest-risk requests in this sanitized capture?')
  await page.locator('.approval-check input').check()
  await page.getByRole('button', { name: /Approve and send to AI/ }).click()
  await page.locator('.chat-assistant').filter({ hasText: 'Demo response' }).waitFor({ timeout: 15000 })
  await page.waitForTimeout(600)
  await page.locator('.answer-window').scrollIntoViewIfNeeded()
  await page.waitForTimeout(200)
  await page.screenshot({ path: 'docs/screenshots/approved-answer.png', fullPage: false })
  console.log('Captured docs/screenshots/overview.png, review-popup.png, approved-answer.png')
} finally {
  if (browser) await browser.close()
  server.kill('SIGTERM')
}
