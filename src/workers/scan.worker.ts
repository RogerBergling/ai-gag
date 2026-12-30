/// <reference lib="webworker" />
import { analyzeDocument, redactDocument } from '../lib/security/engine.ts'
import type { DocumentAnalysis } from '../lib/security/types.ts'
import type { WorkerRequest, WorkerResponse } from './protocol.ts'

const analyses = new Map<string, DocumentAnalysis>()

function post(message: WorkerResponse): void {
  ;(self as unknown as DedicatedWorkerGlobalScope).postMessage(message)
}

function pruneAnalyses(): void {
  while (analyses.size > 3) {
    const oldest = analyses.keys().next().value as string | undefined
    if (!oldest) break
    analyses.delete(oldest)
  }
}

self.onmessage = async (event: MessageEvent<WorkerRequest>) => {
  const request = event.data
  try {
    if (request.type === 'scan' || request.type === 'rescan') {
      post({ type: 'progress', id: request.id, percent: 12, label: 'Parsing document locally' })
      const analysis = await analyzeDocument(request.text, {
        fileName: request.fileName,
        policy: request.policy,
        ...(request.type === 'rescan' ? { formatHint: request.formatHint } : request.formatHint ? { formatHint: request.formatHint } : {}),
      })
      post({ type: 'progress', id: request.id, percent: 82, label: 'Finalizing findings and hashes' })
      analyses.set(analysis.scanId, analysis)
      pruneAnalyses()
      if (request.type === 'scan') post({ type: 'scan-result', id: request.id, result: analysis.result })
      else post({ type: 'rescan-result', id: request.id, result: analysis.result })
      return
    }
    if (request.type === 'redact') {
      const analysis = analyses.get(request.scanId)
      if (!analysis) throw new Error('The scan result expired. Re-scan the file.')
      const result = await redactDocument(analysis, request.decisions, {
        manualEditsRescanned: request.manualEditsRescanned === true,
      })
      post({ type: 'redact-result', id: request.id, result })
    }
  } catch (error) {
    post({ type: 'error', id: request.id, message: error instanceof Error ? error.message : 'The local scan failed.' })
  }
}
