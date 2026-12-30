/// <reference lib="webworker" />
import { analyzeBinaryDocument } from '../lib/binary/analyze.ts'
import { analyzeDocument, redactDocument } from '../lib/security/engine.ts'
import type { DocumentAnalysis } from '../lib/security/types.ts'
import type { WorkerRequest, WorkerResponse } from './protocol.ts'

const analyses = new Map<string, DocumentAnalysis>()
const documentScans = new Map<string, string>()

function post(message: WorkerResponse): void {
  ;(self as unknown as DedicatedWorkerGlobalScope).postMessage(message)
}

function pruneAnalyses(): void {
  while (analyses.size > 32) {
    const oldest = analyses.keys().next().value as string | undefined
    if (!oldest) break
    analyses.delete(oldest)
    for (const [documentId, scanId] of documentScans) {
      if (scanId === oldest) documentScans.delete(documentId)
    }
  }
}

self.onmessage = async (event: MessageEvent<WorkerRequest>) => {
  const request = event.data
  try {
    if (request.type === 'discard') {
      const removed = new Set(request.scanIds)
      for (const scanId of removed) analyses.delete(scanId)
      for (const [documentId, scanId] of documentScans) {
        if (removed.has(scanId)) documentScans.delete(documentId)
      }
      post({ type: 'discard-result', id: request.id })
      return
    }
    if (request.type === 'scan' || request.type === 'rescan') {
      let analysis: DocumentAnalysis
      if (request.type === 'scan' && request.binary) {
        analysis = await analyzeBinaryDocument(
          new Uint8Array(request.binary),
          request.fileName,
          request.policy,
          (percent, label) => post({ type: 'progress', id: request.id, percent, label }),
          request.placeholderPrefix,
        )
      } else {
        post({ type: 'progress', id: request.id, percent: 12, label: 'Parsing document locally' })
        analysis = await analyzeDocument(request.text ?? '', {
          fileName: request.fileName,
          policy: request.policy,
          ...(request.type === 'rescan'
            ? { formatHint: request.formatHint }
            : request.formatHint
              ? { formatHint: request.formatHint }
              : {}),
          ...(request.placeholderPrefix ? { placeholderPrefix: request.placeholderPrefix } : {}),
        })
      }
      post({ type: 'progress', id: request.id, percent: 82, label: 'Finalizing findings and hashes' })
      if (request.documentId) {
        const previous = documentScans.get(request.documentId)
        if (previous && previous !== analysis.scanId) analyses.delete(previous)
        documentScans.set(request.documentId, analysis.scanId)
      }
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
