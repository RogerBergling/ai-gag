import { expect, test } from '@playwright/test'
import fs from 'node:fs/promises'

const DEMO_SECRETS = [
  'sk-demo-0123456789abcdefghijklmnop',
  'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJkZW1vLXVzZXIiLCJyb2xlIjoiYWRtaW4ifQ.DEMO_SIGNATURE_FAKE_1234567890',
  'DemoPassword!42',
  'DEMO_SESSION_COOKIE_9f8e7d6c5b4a',
]

test('demo auto-loads synthetic evidence without external network calls or raw secret rendering', async ({ page, baseURL }) => {
  const external: string[] = []
  page.on('request', (request) => {
    const url = request.url()
    if (!url.startsWith('http://127.0.0.1:4173') && !url.startsWith('http://localhost:4173')) external.push(url)
  })
  const consoleErrors: string[] = []
  page.on('console', (message) => {
    if (message.type() === 'error') consoleErrors.push(message.text())
  })
  page.on('pageerror', (error) => consoleErrors.push(error.message))

  await page.goto('/')
  await expect(page.getByRole('heading', { name: 'ai-gag' })).toBeVisible()
  await expect(page.getByText('DEMO MODE · simulated')).toBeVisible()
  await expect(page.locator('.findings-table tbody tr').first()).toBeVisible()
  await expect(page.locator('.summary-strip')).toContainText('36')
  await expect(page.locator('.locked-preview')).toBeVisible()
  await expect(page.getByRole('button', { name: /Download sanitized/ })).toBeDisabled()
  await expect(page.locator('.diff-table')).toHaveCount(0)

  const bodyText = await page.locator('body').innerText()
  for (const secret of DEMO_SECRETS) expect(bodyText).not.toContain(secret)
  expect(external).toEqual([])
  expect(consoleErrors).toEqual([])
  expect(baseURL).toBeTruthy()
})

test('uploading a log fixture via the file picker scans locally and lists structured findings', async ({ page }) => {
  const fixturePath = '/tmp/ai-gag-e2e-upload.log'
  await fs.writeFile(
    fixturePath,
    [
      'Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1cGxvYWQtdGVzdCJ9.QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVo',
      'password=upload-secret-value',
      'aws=AKIAIOSFODNN7EXAMPLE',
      'email=upload.user@example.com',
    ].join('\n'),
    'utf8',
  )
  try {
    await page.goto('/')
    await expect(page.locator('.findings-table tbody tr').first()).toBeVisible()
    await page.locator('input[type="file"]').setInputFiles(fixturePath)
    await expect(page.locator('.file-name')).toContainText('ai-gag-e2e-upload.log')
    await expect(page.locator('.findings-table')).toContainText('JSON Web Token')
    await expect(page.locator('.findings-table')).toContainText('AWS access key ID')
    await expect(page.locator('.locked-preview')).toBeVisible()
    const bodyText = await page.locator('body').innerText()
    expect(bodyText).not.toContain('upload-secret-value')
    expect(bodyText).not.toContain('AKIAIOSFODNN7EXAMPLE')
  } finally {
    await fs.rm(fixturePath, { force: true })
  }
})

test('uploading a DOS COM binary builds a local static report whose secrets can be redacted and downloaded', async ({ page }) => {
  const payload = [
    'DOS COM demo payload',
    'password=com-upload-secret-789',
    'https://upload-user:upload-pass@downloads.example.test/path?token=COM_QUERY_TOKEN_12345',
    'powershell -enc AAAA',
  ].join(' ')
  const bytes = Buffer.alloc(payload.length + 32)
  bytes.write(payload, 0, 'latin1')
  const external: string[] = []
  page.on('request', (request) => {
    const url = request.url()
    if (!url.startsWith('http://127.0.0.1:4173') && !url.startsWith('http://localhost:4173')) external.push(url)
  })

  await page.goto('/')
  await expect(page.locator('.findings-table tbody tr').first()).toBeVisible()
  await page.locator('input[type="file"]').setInputFiles({
    name: 'e2e-binary-fixture.com',
    mimeType: 'application/octet-stream',
    buffer: bytes,
  })

  await expect(page.locator('.file-name')).toContainText('e2e-binary-fixture.com')
  const fileCard = page.locator('.file-card')
  await expect(fileCard).toContainText('COM · 16-bit DOS COM')
  await expect(fileCard).toContainText('strings')
  await expect(fileCard).toContainText('indicators')
  await expect(fileCard).toContainText('Original binary stays in the browser')
  await expect(page.locator('.findings-table')).toContainText('Password field')
  await expect(page.locator('.locked-preview')).toBeVisible()
  const rawPageText = await page.locator('body').innerText()
  expect(rawPageText).not.toContain('com-upload-secret-789')
  expect(rawPageText).not.toContain('COM_QUERY_TOKEN_12345')

  await page.getByRole('button', { name: /Redact all high-confidence/ }).click()
  await expect(page.locator('.diff-table')).toBeVisible()
  await expect(page.locator('.locked-preview')).toHaveCount(0)
  await expect(page.locator('.diff-table')).toContainText('ai-gag binary static analysis report')
  await expect(page.locator('.diff-table')).toContainText('[DOS COM image]')
  await expect(page.locator('.diff-table')).toContainText('[REDACTED:')
  const previewText = (await page.locator('.diff-right').allInnerTexts()).join('\n')
  expect(previewText).toContain('ai-gag binary static analysis report')
  expect(previewText).toContain('[DOS COM image]')
  expect(previewText).toContain('[REDACTED:')
  expect(previewText).not.toContain('com-upload-secret-789')
  expect(previewText).not.toContain('COM_QUERY_TOKEN_12345')

  const downloadPromise = page.waitForEvent('download')
  await page.getByRole('button', { name: /Download sanitized/ }).click()
  const download = await downloadPromise
  expect(download.suggestedFilename()).toBe('e2e-binary-fixture.binary-analysis.txt')
  const downloaded = await fs.readFile((await download.path()) as string, 'utf8')
  expect(downloaded).toContain('ai-gag binary static analysis report')
  expect(downloaded).toContain('Static analysis only')
  expect(downloaded).toContain('[REDACTED:')
  expect(downloaded).not.toContain('com-upload-secret-789')
  expect(downloaded).not.toContain('upload-pass@')
  expect(downloaded).not.toContain('COM_QUERY_TOKEN_12345')
  expect(external).toEqual([])
})

test('multiple uploaded files are scanned separately and analyzed together as one sanitized bundle', async ({ page }) => {
  const harSecret = 'HAR_QUERY_SECRET_1234567890'
  const logSecret = 'debug-secret-789'
  const har = JSON.stringify(
    {
      log: {
        version: '1.2',
        creator: { name: 'e2e', version: '1' },
        entries: [
          {
            startedDateTime: '2026-01-01T00:00:00.000Z',
            time: 10,
            request: {
              method: 'GET',
              url: `https://api.example.test/checkout?access_token=${harSecret}`,
              httpVersion: 'HTTP/1.1',
              headers: [{ name: 'Accept', value: 'application/json' }],
              queryString: [{ name: 'access_token', value: harSecret }],
              cookies: [],
              headersSize: -1,
              bodySize: 0,
            },
            response: {
              status: 200,
              statusText: 'OK',
              httpVersion: 'HTTP/1.1',
              headers: [],
              cookies: [],
              content: { size: 2, mimeType: 'application/json', text: '{}' },
              redirectURL: '',
              headersSize: -1,
              bodySize: 2,
            },
            cache: {},
            timings: { send: 0, wait: 10, receive: 0 },
          },
        ],
      },
    },
    null,
    2,
  )
  const log = `2026-01-01T00:00:00Z DEBUG checkout worker password=${logSecret} retrying request`

  await page.goto('/')
  await expect(page.locator('.findings-table tbody tr').first()).toBeVisible()
  await page.getByRole('button', { name: /Clear all/ }).click()
  await expect(page.locator('.file-card')).toHaveCount(0)

  await page.locator('input[type="file"]').setInputFiles([
    { name: 'checkout.har', mimeType: 'application/json', buffer: Buffer.from(har, 'utf8') },
    { name: 'debug.log', mimeType: 'text/plain', buffer: Buffer.from(log, 'utf8') },
  ])
  await expect(page.locator('.file-row')).toHaveCount(2)
  await expect(page.locator('.file-list')).toContainText('checkout.har')
  await expect(page.locator('.file-list')).toContainText('debug.log')
  await expect(page.locator('.file-name')).toContainText('checkout.har')
  await expect(page.locator('.findings-table')).toContainText('Sensitive query parameter')

  // The second file gets a FILE2_ placeholder namespace and is reviewed independently.
  await page.locator('.file-row-main').filter({ hasText: 'debug.log' }).click()
  await expect(page.locator('.file-name')).toContainText('debug.log')
  await expect(page.locator('.findings-table')).toContainText('Password field')
  await expect(page.locator('.findings-table')).toContainText('[REDACTED:FILE2_PASSWORD_')
  await expect(page.locator('.file-row-main').filter({ hasText: 'checkout.har' })).toContainText('findings')
  await expect(page.locator('.file-row-main').filter({ hasText: 'debug.log' })).toContainText('findings')

  // One action redacts pending blocking findings across every loaded file.
  const redactAllFiles = page.getByRole('button', { name: /Redact pending in all files/ })
  await expect(redactAllFiles).toBeVisible()
  await redactAllFiles.click()
  await expect(page.locator('.bundle-file-chip')).toHaveCount(2)
  await expect(page.locator('.bundle-artifact')).toContainText('===== FILE 1/2: checkout.har =====')
  await expect(page.locator('.bundle-artifact')).toContainText('===== FILE 2/2: debug.log =====')
  await expect(page.locator('.bundle-artifact')).toContainText('[REDACTED:')
  const bodyText = await page.locator('body').innerText()
  expect(bodyText).not.toContain(harSecret)
  expect(bodyText).not.toContain(logSecret)

  const downloadPromise = page.waitForEvent('download')
  await page.getByRole('button', { name: /Download bundle/ }).click()
  const download = await downloadPromise
  expect(download.suggestedFilename()).toBe('evidence-bundle-2-files.txt')
  const downloaded = await fs.readFile((await download.path()) as string, 'utf8')
  expect(downloaded).toContain('ai-gag multi-file evidence bundle')
  expect(downloaded).toContain('===== FILE 1/2: checkout.har =====')
  expect(downloaded).toContain('===== FILE 2/2: debug.log =====')
  expect(downloaded).toContain('[REDACTED:TOKEN_1]')
  expect(downloaded).toContain('[REDACTED:FILE2_PASSWORD_1]')
  expect(downloaded).not.toContain(harSecret)
  expect(downloaded).not.toContain(logSecret)

  // The demo simulator accepts the combined bundle and the UI never reveals raw values.
  await page.locator('.question-input').fill('Compare the HAR request with the debug log and check everything.')
  await page.locator('.approval-check input').check()
  const send = page.getByRole('button', { name: /Approve and send to AI/ })
  await expect(send).toBeEnabled()
  await send.click()
  await expect(page.locator('.chat-assistant')).toContainText('Demo response (simulated locally', { timeout: 15_000 })
  await expect(page.locator('.chat-assistant')).toContainText('evidence-bundle-2-files.txt')

  // Removing the active file falls back to the remaining file and removes the combined bundle panel.
  await page.getByRole('button', { name: 'Remove debug.log' }).click()
  await expect(page.locator('.file-row')).toHaveCount(1)
  await expect(page.locator('.file-name')).toContainText('checkout.har')
  await expect(page.locator('.bundle-file-chip')).toHaveCount(0)
})

test('question-only request checks the question field for secrets, redacts them and sends no attachment', async ({ page }) => {
  const rawSecret = 'sk-demo-0123456789abcdefghijklmnop'
  const requestBodies: string[] = []
  page.on('request', (request) => {
    if (request.url().includes('/api/ai/')) requestBodies.push(request.postData() ?? '')
  })
  await page.goto('/')
  await expect(page.locator('.findings-table tbody tr').first()).toBeVisible()
  await page.getByRole('button', { name: /Clear all/ }).click()
  await expect(page.locator('.file-card')).toHaveCount(0)

  await page.locator('.question-input').fill(`I leaked ${rawSecret} in a log — what should I do?`)
  await expect(page.locator('.question-check')).toContainText('Secret check:')
  await expect(page.locator('.question-check')).toContainText('[REDACTED:API_KEY_')
  await expect(page.locator('.question-check')).not.toContainText(rawSecret)

  await page.locator('details.outbound-preview summary').click()
  await expect(page.locator('.outbound-preview')).toContainText('none — question only')
  await expect(page.locator('.outbound-preview')).toContainText('[REDACTED:API_KEY_')
  await expect(page.locator('.outbound-preview')).not.toContainText(rawSecret)

  const approval = page.locator('.approval-check input')
  await expect(approval).toBeEnabled()
  await approval.check()
  const send = page.getByRole('button', { name: /Approve and send to AI/ })
  await expect(send).toBeEnabled()
  await send.click()
  await expect(page.locator('.chat-assistant')).toContainText('Demo response (simulated locally', { timeout: 15_000 })
  await expect(page.locator('.chat-assistant')).toContainText('Evidence: none (question only)')
  await expect(page.locator('.chat-user')).toContainText('[REDACTED:API_KEY_')
  await expect(page.locator('.chat-user')).not.toContainText(rawSecret)
  await expect(page.locator('.audit-footnote')).toContainText('Question-only session')
  await expect(page.getByRole('button', { name: /Download sanitized/ })).toHaveCount(0)
  expect(requestBodies.join('\n')).toContain('[REDACTED:API_KEY_')
  expect(requestBodies.join('\n')).not.toContain(rawSecret)
  expect(await page.locator('body').innerText()).not.toContain(rawSecret)

  // Session approval stays checked, so the next question needs no re-approval.
  await expect(page.locator('.approval-check input')).toBeChecked()
  await page.locator('.question-input').fill('Show me a picture diagram of the redaction pipeline')
  const secondSend = page.getByRole('button', { name: /Approve and send to AI/ })
  await expect(secondSend).toBeEnabled()
  await secondSend.click()
  await expect(page.locator('.chat-assistant').last()).toContainText('A synthetic demo image is included below', { timeout: 15_000 })
  const responseImage = page.locator('.chat-assistant').last().locator('.chat-image img')
  await expect(responseImage).toBeVisible()
  expect(await responseImage.getAttribute('src')).toMatch(/^data:image\/png;base64,/)
})

test('review popup, bulk redaction, audit summary, exact sanitized preview and download', async ({ page }) => {
  await page.goto('/')
  await expect(page.locator('.findings-table tbody tr').first()).toBeVisible()

  // Review one-by-one popup.
  await page.getByRole('button', { name: /Review one by one/ }).click()
  const dialog = page.getByRole('dialog')
  await expect(dialog).toBeVisible()
  await expect(dialog.getByText('Masked preview')).toBeVisible()
  await expect(dialog.getByRole('button', { name: /^Redact/ }).first()).toBeVisible()
  // Core secret rules cannot be kept raw or allowlisted away.
  await expect(dialog.getByRole('button', { name: /False positive/ })).toBeDisabled()
  await expect(dialog.getByRole('button', { name: /Keep/ })).toBeDisabled()
  await dialog.getByRole('button', { name: /^Redact/ }).first().click()
  await expect(page.locator('.summary-strip')).toContainText('1')
  await dialog.getByRole('button', { name: /Close review|Continue to full list/ }).first().click()
  await expect(dialog).toHaveCount(0)

  // Bulk redact all high-confidence findings and unlock the preview.
  await page.getByRole('button', { name: /Redact all high-confidence/ }).click()
  await expect(page.locator('.diff-table')).toBeVisible()
  await expect(page.locator('.locked-preview')).toHaveCount(0)
  await expect(page.locator('.audit-box')).toContainText('Sanitized artifact SHA-256')
  await expect(page.getByRole('button', { name: /Download sanitized/ })).toBeEnabled()

  const sanitizedText = await page.locator('.diff-right').allInnerTexts()
  const sanitized = sanitizedText.join('\n')
  expect(sanitized).toContain('[REDACTED:')
  for (const secret of DEMO_SECRETS) expect(sanitized).not.toContain(secret)
  const pageText = await page.locator('body').innerText()
  for (const secret of DEMO_SECRETS) expect(pageText).not.toContain(secret)

  const downloadPromise = page.waitForEvent('download')
  await page.getByRole('button', { name: /Download sanitized/ }).click()
  const download = await downloadPromise
  expect(download.suggestedFilename()).toBe('checkout_demo.redacted.har')
  const filePath = await download.path()
  const downloaded = await fs.readFile(filePath as string, 'utf8')
  expect(() => JSON.parse(downloaded)).not.toThrow()
  for (const secret of DEMO_SECRETS) expect(downloaded).not.toContain(secret)
  expect(downloaded).toContain('[REDACTED:')
})

test('custom regex rule, false-positive allowlist, model selection and demo chat history', async ({ page }) => {
  await page.goto('/')
  await expect(page.locator('.findings-table tbody tr').first()).toBeVisible()

  // Model picker updates live description/cost details.
  await page.getByLabel('Choose AI model').selectOption('kimi-k3')
  await expect(page.locator('.model-detail')).toContainText('Kimi K3')
  await expect(page.locator('.model-detail')).toContainText('opencode-go/kimi-k3')
  await expect(page.locator('.model-detail')).toContainText('Input / 1M')
  await expect(page.locator('.model-detail')).toContainText('Go monthly usage')

  // Replace the auto-loaded HAR with the synthetic log fixture.
  await page.getByRole('button', { name: /Clear all/ }).click()
  await page.getByRole('button', { name: 'Load synthetic log' }).click()
  await expect(page.locator('.file-name')).toContainText('gateway.demo.log')
  await expect(page.locator('.findings-table tbody tr').first()).toBeVisible()

  // Invalid custom regex is rejected client-side.
  await page.locator('details.collapsible', { hasText: 'Custom regex rules' }).locator('summary').click()
  await page.getByLabel('Rule name').fill('Bad rule')
  await page.getByLabel('Regex pattern').fill('(a+)+')
  await page.getByRole('button', { name: /Add & re-scan/ }).click()
  await expect(page.getByRole('alert').filter({ hasText: 'Nested quantifiers' })).toBeVisible()

  // Valid custom regex rule is added and re-scans the log.
  await page.getByLabel('Regex pattern').fill('hooks\\.demo\\.example')
  await page.getByLabel('Placeholder type').fill('HOOK_HOST')
  await page.getByRole('button', { name: /Add & re-scan/ }).click()
  await expect(page.locator('.rule-item')).toContainText('hooks\\.demo\\.example')
  await expect(page.locator('.category-chips')).toContainText('Custom')
  await expect(page.locator('.findings-table')).toContainText('[REDACTED:HOOK_HOST_')

  // Mark the custom-rule finding as a false positive; a salted hash is allowlisted locally.
  const customRow = page.locator('.findings-table tbody tr').filter({ hasText: '[REDACTED:HOOK_HOST_' })
  await expect(customRow).toBeVisible()
  await customRow.getByRole('button', { name: 'False positive' }).click()
  await expect(customRow).toContainText('False positive')
  await page.locator('details.collapsible', { hasText: 'Allowlist' }).locator('summary').click()
  await expect(page.locator('.allowlist li')).toHaveCount(1)
  const allowlistText = await page.locator('.allowlist').innerText()
  expect(allowlistText).not.toContain('demo.customer@example.com')

  // Redact all high-confidence, approve and send to the demo simulator.
  await page.getByRole('button', { name: /Redact all high-confidence/ }).click()
  await expect(page.locator('.diff-table')).toBeVisible()
  await page.locator('.question-input').fill('What happened in this synthetic gateway log?')
  await page.locator('.approval-check input').check()
  const historyBeforeSend = await page.locator('.history-item').count()
  const send = page.getByRole('button', { name: /Approve and send to AI/ })
  await expect(send).toBeEnabled()
  await send.click()
  await expect(page.locator('.chat-assistant')).toContainText('Demo response (simulated locally', { timeout: 15_000 })
  await expect(page.locator('.chat-user')).toContainText('What happened in this synthetic gateway log?')

  // History gains a new session and can load a seeded demo session.
  await expect(page.locator('.history-item')).toHaveCount(historyBeforeSend + 1)
  await page.locator('.history-main').last().click()
  await expect(page.locator('.chat-message')).toHaveCount(2)
})

test('manual edit must be re-scanned before send; invalid JSON is rejected and raw secrets are re-redacted', async ({ page }) => {
  await page.goto('/')
  await expect(page.locator('.findings-table tbody tr').first()).toBeVisible()
  await page.getByRole('button', { name: /Redact all high-confidence/ }).click()
  await expect(page.locator('.diff-table')).toBeVisible()

  await page.getByRole('button', { name: /Edit output/ }).click()
  const editor = page.getByLabel('Edit sanitized output')
  await expect(editor).toBeVisible()

  // Break JSON and try to validate: re-scan rejects invalid HAR/JSON.
  await editor.fill('{"log": {"entries": [')
  await page.getByRole('button', { name: /Validate & re-scan/ }).click()
  await expect(page.locator('.manual-editor .notice-danger')).toContainText('not valid JSON')
  await expect(page.locator('.send-btn')).toBeDisabled()
  await expect(page.getByRole('button', { name: /Download sanitized/ })).toBeDisabled()

  // A valid manual edit containing a new secret is re-scanned and redacted by the worker.
  await editor.fill('{"note":"token=sk-demo-0123456789abcdefghijklmnop"}')
  await page.getByRole('button', { name: /Validate & re-scan/ }).click()
  await expect(page.locator('.manual-editor .notice-good')).toContainText('re-scanned clean')
  await expect(page.locator('.rescan-findings')).toContainText('[REDACTED:API_KEY_')
  await expect(page.locator('.manual-editor')).not.toContainText('sk-demo-0123456789abcdefghijklmnop')
  await expect(page.getByRole('button', { name: /Download sanitized/ })).toBeEnabled()

  await page.locator('.question-input').fill('Review the manually edited payload.')
  await page.locator('.approval-check input').check()
  await page.getByRole('button', { name: /Approve and send to AI/ }).click()
  await expect(page.locator('.chat-assistant')).toContainText('Demo response (simulated locally', { timeout: 15_000 })
})
