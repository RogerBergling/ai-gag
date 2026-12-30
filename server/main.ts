import { fetchGoModels, fetchGoUsage } from './catalog.ts'
import { loadConfig, liveAiReady } from './config.ts'
import { createApp } from './app.ts'
import { DemoStore } from './demo.ts'
import { OpenCodeClient } from './opencode-client.ts'
import { MetadataStore } from './store.ts'
import { WorkspaceManager } from './workspace.ts'

async function main(): Promise<void> {
  const config = loadConfig()
  const store = new MetadataStore(config.dbPath)
  const workspace = new WorkspaceManager(config.workspaceDir, config.retentionMinutes)
  await workspace.initialize()
  const opencode = new OpenCodeClient(config.openCode)
  const demo = new DemoStore()

  const server = createApp({
    config,
    store,
    workspace,
    opencode,
    demo,
    modelsProvider: () => fetchGoModels(config),
    usageProvider: () => fetchGoUsage(config),
  })

  const cleanupTimer = setInterval(() => {
    void workspace.cleanupExpired().catch(() => 0)
  }, 5 * 60_000)
  cleanupTimer.unref()

  server.listen(config.port, config.host, () => {
    const mode = config.demoMode ? 'demo (simulated AI)' : liveAiReady(config) ? 'live AI' : 'scan/redact only'
    console.log(
      `ai-gag listening on http://${config.host}:${config.port} · mode=${mode} · maxUpload=${config.maxUploadMb}MiB · retention=${config.retentionMinutes}m`,
    )
    if (!config.demoMode && config.aiEnabled && config.problems.length > 0) {
      console.error(`AI disabled: ${config.problems.join(' ')}`)
    }
  })

  const shutdown = (): void => {
    clearInterval(cleanupTimer)
    server.close(() => {
      store.close()
      process.exit(0)
    })
    setTimeout(() => process.exit(0), 5000).unref()
  }
  process.on('SIGTERM', shutdown)
  process.on('SIGINT', shutdown)
}

main().catch((error: unknown) => {
  console.error('ai-gag failed to start:', error instanceof Error ? error.message : 'unknown error')
  process.exit(1)
})
