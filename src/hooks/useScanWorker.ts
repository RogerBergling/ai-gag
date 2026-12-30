import { useCallback, useEffect, useRef } from 'react'
import type {
  DocumentFormat,
  FindingDecision,
  RedactionResult,
  ScanPolicy,
  ScanResult,
} from '../lib/security/types.ts'
import type { WorkerRequest, WorkerResponse } from '../workers/protocol.ts'

interface Pending {
  resolve: (value: unknown) => void
  reject: (error: Error) => void
  timer: number
  onProgress?: (percent: number, label: string) => void
}

interface RequestBase {
  timeoutMs?: number
  onProgress?: (percent: number, label: string) => void
}

const REQUEST_TYPES = new Set<WorkerRequest['type']>(['scan', 'redact', 'rescan', 'discard'])

type WorkerRequestInput = WorkerRequest extends infer Request
  ? Request extends { id: number }
    ? Omit<Request, 'id'>
    : never
  : never

export function useScanWorker() {
  const workerRef = useRef<Worker | null>(null)
  const pendingRef = useRef(new Map<number, Pending>())
  const nextIdRef = useRef(1)

  const createWorker = useCallback(() => {
    const worker = new Worker(new URL('../workers/scan.worker.ts', import.meta.url), { type: 'module' })
    worker.onmessage = (event: MessageEvent<WorkerResponse>) => {
      const message = event.data
      if (message.type === 'progress') {
        pendingRef.current.get(message.id)?.onProgress?.(message.percent, message.label)
        return
      }
      const pending = pendingRef.current.get(message.id)
      if (!pending) return
      pendingRef.current.delete(message.id)
      window.clearTimeout(pending.timer)
      if (message.type === 'error') pending.reject(new Error(message.message))
      else if (message.type === 'discard-result') pending.resolve(undefined)
      else pending.resolve(message.result)
    }
    worker.onerror = () => {
      for (const pending of pendingRef.current.values()) {
        window.clearTimeout(pending.timer)
        pending.reject(new Error('The local scan worker crashed. Try a smaller file.'))
      }
      pendingRef.current.clear()
    }
    workerRef.current = worker
    return worker
  }, [])

  useEffect(() => {
    const worker = createWorker()
    const pendingMap = pendingRef.current
    return () => {
      worker.terminate()
      for (const pending of pendingMap.values()) window.clearTimeout(pending.timer)
      pendingMap.clear()
    }
  }, [createWorker])

  const request = useCallback(
    <T,>(payload: WorkerRequestInput, options: RequestBase = {}): Promise<T> => {
      if (!REQUEST_TYPES.has(payload.type)) return Promise.reject(new Error('Unknown worker request.'))
      const worker = workerRef.current ?? createWorker()
      const id = nextIdRef.current
      nextIdRef.current += 1
      return new Promise<T>((resolve, reject) => {
        const timer = window.setTimeout(() => {
          if (!pendingRef.current.has(id)) return
          pendingRef.current.delete(id)
          reject(new Error('The local scan timed out. Check custom rules for a slow pattern and try again.'))
        }, options.timeoutMs ?? 60_000)
        pendingRef.current.set(id, {
          resolve: resolve as (value: unknown) => void,
          reject,
          timer,
          ...(options.onProgress ? { onProgress: options.onProgress } : {}),
        })
        worker.postMessage({ ...payload, id } as WorkerRequest)
      })
    },
    [createWorker],
  )

  const scan = useCallback(
    (
      input: {
        text?: string
        binary?: ArrayBuffer
        fileName: string
        policy: ScanPolicy
        formatHint?: DocumentFormat
        placeholderPrefix?: string
        documentId?: string
      },
      options?: RequestBase,
    ): Promise<ScanResult> => request<ScanResult>({ type: 'scan', ...input }, options ?? {}),
    [request],
  )

  const rescan = useCallback(
    (input: {
      text: string
      fileName: string
      policy: ScanPolicy
      formatHint: DocumentFormat
      placeholderPrefix?: string
      documentId?: string
    }): Promise<ScanResult> => request<ScanResult>({ type: 'rescan', ...input }),
    [request],
  )

  const redact = useCallback(
    (input: {
      scanId: string
      decisions: Record<string, FindingDecision>
      manualEditsRescanned?: boolean
    }): Promise<RedactionResult> => request<RedactionResult>({ type: 'redact', ...input }),
    [request],
  )

  const discard = useCallback(
    (scanIds: string[]): Promise<void> => request<void>({ type: 'discard', scanIds }),
    [request],
  )

  return { scan, redact, rescan, discard }
}
