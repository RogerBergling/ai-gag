import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import type {
  AiRequestPayload,
  ChatMessage,
  ModelsResponse,
  PublicConfig,
  PublicModel,
  SessionSummary,
  UsageResponse,
} from './lib/ai/types.ts'
import { deleteSession, getConfig, getModels, getSessionDetail, getSessions, getUsage, streamAi } from './lib/ai/client.ts'
import { DEMO_FILES } from './lib/demo/demoData.ts'
import type { EffectiveOutput, LoadedFile, ManualEditState, PolicyUi, UploadSource } from './lib/appTypes.ts'
import { loadProjects, newProject, saveProjects, type Project } from './lib/projectStore.ts'
import {
  defaultPolicy,
  isAllowlistableFinding,
  isBlockingFinding,
  isResolvedForSend,
} from './lib/security/policy.ts'
import { buildSideBySideDiff } from './lib/security/diff.ts'
import type { AuditSummary, FindingDecision, ScanPolicy, ScanResult } from './lib/security/types.ts'
import { binaryReportDownloadName, redactedDownloadName } from './lib/security/filenames.ts'
import { randomUUID } from './lib/security/random.ts'
import { useScanWorker } from './hooks/useScanWorker.ts'
import { copyText, downloadText } from './lib/download.ts'
import { formatNumber } from './lib/format.ts'
import { Header } from './components/Header.tsx'
import { ModelPanel } from './components/ModelPanel.tsx'
import { UploadPanel } from './components/UploadPanel.tsx'
import { PolicyPanel } from './components/PolicyPanel.tsx'
import { FindingsPanel } from './components/FindingsPanel.tsx'
import { ReviewModal } from './components/ReviewModal.tsx'
import { PreviewPanel } from './components/PreviewPanel.tsx'
import { AskPanel } from './components/AskPanel.tsx'
import { UsagePanel } from './components/UsagePanel.tsx'
import { HistoryPanel } from './components/HistoryPanel.tsx'
import { Icon } from './components/Icon.tsx'

interface ScanState {
  result: ScanResult
  decisions: Record<string, FindingDecision>
  redaction: import('./lib/security/types.ts').RedactionResult | null
}

function buildScanPolicy(policy: PolicyUi, project: Project): ScanPolicy {
  return {
    profile: policy.profile,
    pii: policy.pii,
    entropy: policy.entropy,
    customRules: project.customRules,
    allowlist: project.allowlist,
  }
}

function mergeRescanAudit(base: AuditSummary, rescan: AuditSummary): AuditSummary {
  const { serverVerification: _serverVerification, ...rest } = base
  return {
    ...rest,
    generatedAt: new Date().toISOString(),
    sanitizedBytes: rescan.sanitizedBytes,
    sanitizedSha256: rescan.sanitizedSha256,
    manualEditsRescanned: true,
    counts: {
      total: base.counts.total + rescan.counts.total,
      redacted: base.counts.redacted + rescan.counts.redacted,
      kept: base.counts.kept + rescan.counts.kept,
      falsePositive: base.counts.falsePositive + rescan.counts.falsePositive,
      unreviewed: rescan.counts.unreviewed,
      unreviewedHighConfidence: rescan.counts.unreviewedHighConfidence,
    },
    byType: [...base.byType, ...rescan.byType],
    placeholders: base.placeholders + rescan.placeholders,
    duplicateValues: base.duplicateValues + rescan.duplicateValues,
  }
}

export default function App() {
  const { scan: workerScan, redact: workerRedact, rescan: workerRescan } = useScanWorker()

  const [config, setConfig] = useState<PublicConfig | null>(null)
  const [configError, setConfigError] = useState<string | null>(null)
  const [models, setModels] = useState<PublicModel[]>([])
  const [modelsDemo, setModelsDemo] = useState(false)
  const [defaultModel, setDefaultModel] = useState('deepseek-v4.1-flash')
  const [modelsLoading, setModelsLoading] = useState(false)
  const [modelsError, setModelsError] = useState<string | null>(null)
  const [selectedModel, setSelectedModel] = useState('')
  const [usage, setUsage] = useState<UsageResponse | null>(null)
  const [usageLoading, setUsageLoading] = useState(false)
  const [usageError, setUsageError] = useState<string | null>(null)

  const [projectsState, setProjectsState] = useState(() => loadProjects())
  const [policyUi, setPolicyUi] = useState<PolicyUi>(() => {
    const base = defaultPolicy('balanced')
    return { profile: base.profile, pii: base.pii, entropy: base.entropy }
  })
  const activeProject = useMemo(
    () => projectsState.projects.find((project) => project.id === projectsState.activeId) ?? projectsState.projects[0]!,
    [projectsState],
  )

  const [file, setFile] = useState<LoadedFile | null>(null)
  const [scanState, setScanState] = useState<ScanState | null>(null)
  const [scanning, setScanning] = useState(false)
  const [scanProgress, setScanProgress] = useState({ percent: 0, label: '' })
  const [scanError, setScanError] = useState<string | null>(null)
  const [redactionLoading, setRedactionLoading] = useState(false)
  const [manual, setManual] = useState<ManualEditState | null>(null)
  const [reviewOpen, setReviewOpen] = useState(false)

  const [question, setQuestion] = useState('')
  const [approval, setApproval] = useState(false)
  const [asking, setAsking] = useState(false)
  const [askingSince, setAskingSince] = useState<number | null>(null)
  const [elapsedSeconds, setElapsedSeconds] = useState(0)
  const [answerError, setAnswerError] = useState<string | null>(null)
  const [lastAudit, setLastAudit] = useState<AuditSummary | null>(null)

  const [sessions, setSessions] = useState<SessionSummary[]>([])
  const [sessionsLoading, setSessionsLoading] = useState(false)
  const [sessionsError, setSessionsError] = useState<string | null>(null)
  const [activeSessionId, setActiveSessionId] = useState<string | null>(null)
  const [chatMessages, setChatMessages] = useState<ChatMessage[]>([])
  const [chatLoading, setChatLoading] = useState(false)

  const [toast, setToast] = useState<string | null>(null)
  const toastTimerRef = useRef<number | null>(null)
  const scanTokenRef = useRef(0)
  const redactionTokenRef = useRef(0)
  const demoLoadedRef = useRef(false)
  const askAbortRef = useRef<AbortController | null>(null)

  const notify = useCallback((message: string) => {
    setToast(message)
    if (toastTimerRef.current) window.clearTimeout(toastTimerRef.current)
    toastTimerRef.current = window.setTimeout(() => setToast(null), 3200)
  }, [])

  const refreshSessions = useCallback(async () => {
    setSessionsLoading(true)
    setSessionsError(null)
    try {
      const list = await getSessions()
      setSessions(list)
    } catch (error) {
      setSessionsError(error instanceof Error ? error.message : 'Could not load session history.')
    } finally {
      setSessionsLoading(false)
    }
  }, [])

  const refreshModels = useCallback(async () => {
    setModelsLoading(true)
    setModelsError(null)
    try {
      const response: ModelsResponse = await getModels()
      setModels(response.models)
      setModelsDemo(response.demo)
      setDefaultModel(response.defaultModel)
      setSelectedModel((current) => {
        if (current && response.models.some((model) => model.id === current)) return current
        return response.models.find((model) => model.id === response.defaultModel)?.id ?? response.models[0]?.id ?? ''
      })
    } catch (error) {
      setModelsError(error instanceof Error ? error.message : 'Could not load the model catalog.')
      setModels([])
    } finally {
      setModelsLoading(false)
    }
  }, [])

  const refreshUsage = useCallback(async () => {
    setUsageLoading(true)
    setUsageError(null)
    try {
      const response = await getUsage()
      setUsage(response)
      if (response.error) setUsageError(response.error)
    } catch (error) {
      setUsageError(error instanceof Error ? error.message : 'Could not load Go usage.')
    } finally {
      setUsageLoading(false)
    }
  }, [])

  const loadBootstrap = useCallback(async () => {
    setConfigError(null)
    try {
      const nextConfig = await getConfig()
      setConfig(nextConfig)
      if (nextConfig.aiMode !== 'disabled') {
        void refreshModels()
        void refreshUsage()
      }
      void refreshSessions()
    } catch (error) {
      setConfigError(error instanceof Error ? error.message : 'Could not load app configuration.')
    }
  }, [refreshModels, refreshUsage, refreshSessions])

  useEffect(() => {
    void loadBootstrap()
    return () => {
      if (toastTimerRef.current) window.clearTimeout(toastTimerRef.current)
    }
  }, [loadBootstrap])

  const performScan = useCallback(
    async (
      targetFile: LoadedFile,
      nextPolicyUi: PolicyUi,
      nextProject: Project,
      preserveFrom?: Record<string, FindingDecision>,
    ): Promise<void> => {
      const token = scanTokenRef.current + 1
      scanTokenRef.current = token
      setScanning(true)
      setScanError(null)
      setManual(null)
      setApproval(false)
      setScanProgress({ percent: 3, label: 'Starting local Web Worker…' })
      try {
        const policy = buildScanPolicy(nextPolicyUi, nextProject)
        const scanInput =
          targetFile.sourceKind === 'binary' && targetFile.binary
            ? { fileName: targetFile.fileName, binary: targetFile.binary, policy }
            : { fileName: targetFile.fileName, text: targetFile.text, policy }
        const result = await workerScan(scanInput, {
          onProgress: (percent, label) => {
            if (scanTokenRef.current === token) setScanProgress({ percent, label })
          },
        })
        if (scanTokenRef.current !== token) return
        const decisions: Record<string, FindingDecision> = {}
        for (const finding of result.findings) {
          decisions[finding.id] = preserveFrom?.[finding.id] ?? 'unreviewed'
        }
        setScanProgress({ percent: 100, label: 'Scan complete' })
        setScanState({ result, decisions, redaction: null })
        if (result.meta.format === 'har' || result.meta.format === 'json') {
          // no-op; format noted for preview
        }
      } catch (error) {
        if (scanTokenRef.current !== token) return
        setScanError(error instanceof Error ? error.message : 'The local scan failed.')
        setScanState(null)
      } finally {
        if (scanTokenRef.current === token) setScanning(false)
      }
    },
    [workerScan],
  )

  const handleLoadText = useCallback(
    (input: {
      fileName: string
      text: string
      sizeBytes: number
      source: UploadSource
      mimeType: string | null
      lastModified: number | null
    }) => {
      const maxBytes = (config?.maxUploadMb ?? 20) * 1024 * 1024
      if (input.sizeBytes > maxBytes) {
        setScanError(
          `File is ${formatNumber(Math.ceil(input.sizeBytes / (1024 * 1024)))} MiB, above MAX_UPLOAD_MB (${config?.maxUploadMb ?? 20} MiB). Increase MAX_UPLOAD_MB in .env and restart the app, or split the evidence.`,
        )
        return
      }
      if (!input.text && input.sizeBytes === 0) {
        setScanError('The selected file is empty. Choose a HAR, log or text file with content.')
        return
      }
      if (input.text.includes('\u0000')) {
        setScanError('The selected file appears to be binary. ai-gag scans text, HAR, JSON and log evidence.')
        return
      }
      const loaded: LoadedFile = {
        uploadId: randomUUID(),
        fileName: input.fileName || 'evidence.txt',
        text: input.text,
        binary: null,
        sourceKind: 'text',
        sizeBytes: new TextEncoder().encode(input.text).byteLength,
        source: input.source,
        mimeType: input.mimeType,
        lastModified: input.lastModified,
      }
      setFile(loaded)
      setScanState(null)
      setManual(null)
      setScanError(null)
      setAnswerError(null)
      setQuestion('')
      setApproval(false)
      setLastAudit(null)
      setActiveSessionId(null)
      setChatMessages([])
      void performScan(loaded, policyUi, activeProject)
    },
    [activeProject, config?.maxUploadMb, performScan, policyUi],
  )

  const handleLoadBinary = useCallback(
    (input: {
      fileName: string
      buffer: ArrayBuffer
      sizeBytes: number
      source: UploadSource
      mimeType: string | null
      lastModified: number | null
    }) => {
      const maxBytes = (config?.maxUploadMb ?? 20) * 1024 * 1024
      if (input.sizeBytes > maxBytes) {
        setScanError(
          `File is ${formatNumber(Math.ceil(input.sizeBytes / (1024 * 1024)))} MiB, above MAX_UPLOAD_MB (${config?.maxUploadMb ?? 20} MiB). Increase MAX_UPLOAD_MB in .env and restart the app.`,
        )
        return
      }
      if (input.buffer.byteLength === 0) {
        setScanError('The selected binary file is empty.')
        return
      }
      const loaded: LoadedFile = {
        uploadId: randomUUID(),
        fileName: input.fileName || 'binary.bin',
        text: '',
        binary: input.buffer,
        sourceKind: 'binary',
        sizeBytes: input.buffer.byteLength,
        source: input.source,
        mimeType: input.mimeType,
        lastModified: input.lastModified,
      }
      setFile(loaded)
      setScanState(null)
      setManual(null)
      setScanError(null)
      setAnswerError(null)
      setQuestion('')
      setApproval(false)
      setLastAudit(null)
      setActiveSessionId(null)
      setChatMessages([])
      void performScan(loaded, policyUi, activeProject)
    },
    [activeProject, config?.maxUploadMb, performScan, policyUi],
  )

  useEffect(() => {
    if (!config?.demoMode || !config.demoAutoloadFixture || demoLoadedRef.current) return
    demoLoadedRef.current = true
    const fixture = DEMO_FILES[0]
    if (!fixture) return
    handleLoadText({
      fileName: fixture.fileName,
      text: fixture.content,
      sizeBytes: new TextEncoder().encode(fixture.content).byteLength,
      source: 'demo',
      mimeType: 'application/json',
      lastModified: null,
    })
  }, [config, handleLoadText])

  useEffect(() => {
    if (!scanState?.result.scanId) return
    const token = redactionTokenRef.current + 1
    redactionTokenRef.current = token
    setRedactionLoading(true)
    void workerRedact({ scanId: scanState.result.scanId, decisions: scanState.decisions })
      .then((result) => {
        if (redactionTokenRef.current !== token) return
        setScanState((previous) =>
          previous && previous.result.scanId === result.scanId ? { ...previous, redaction: result } : previous,
        )
      })
      .catch((error: unknown) => {
        if (redactionTokenRef.current !== token) return
        setScanError(error instanceof Error ? error.message : 'Could not build the redacted preview.')
      })
      .finally(() => {
        if (redactionTokenRef.current === token) setRedactionLoading(false)
      })
  }, [scanState?.result.scanId, scanState?.decisions, workerRedact])

  const addAllowlistForFindings = useCallback(
    (items: Array<{ ruleId: string; valueHash: string; label: string }>, project: Project): Project => {
      const existing = new Set(project.allowlist.map((entry) => `${entry.ruleId}:${entry.valueHash}`))
      const additions = []
      for (const item of items) {
        const key = `${item.ruleId}:${item.valueHash}`
        if (existing.has(key)) continue
        existing.add(key)
        additions.push({
          ruleId: item.ruleId,
          valueHash: item.valueHash,
          label: item.label.slice(0, 100),
          createdAt: new Date().toISOString(),
        })
      }
      return additions.length > 0 ? { ...project, allowlist: [...project.allowlist, ...additions] } : project
    },
    [],
  )

  const persistProjectDirect = useCallback((nextProject: Project) => {
    setProjectsState((previous) => {
      const next = {
        ...previous,
        projects: previous.projects.map((project) => (project.id === nextProject.id ? nextProject : project)),
      }
      saveProjects(next)
      return next
    })
  }, [])

  const handleDecide = useCallback(
    (ids: string[], decision: FindingDecision) => {
      if (ids.length === 0) return
      const idSet = new Set(ids)
      const selectedFindings =
        scanState?.result.findings.filter((finding) => idSet.has(finding.id)) ?? []
      let targetIds = ids
      let allowlistItems: Array<{ ruleId: string; valueHash: string; label: string }> = []
      if (decision === 'false-positive') {
        const allowlistable = selectedFindings.filter((finding) => isAllowlistableFinding(finding))
        const blocked = selectedFindings.length - allowlistable.length
        if (allowlistable.length === 0) {
          notify('Core secret rules cannot be allowlisted for model egress; redact this finding instead.')
          return
        }
        if (blocked > 0) {
          notify(`${blocked} core secret finding${blocked === 1 ? '' : 's'} cannot be allowlisted; redact ${blocked === 1 ? 'it' : 'them'} instead.`)
        }
        targetIds = allowlistable.map((finding) => finding.id)
        allowlistItems = allowlistable.map((finding) => ({
          ruleId: finding.ruleId,
          valueHash: finding.valueHash,
          label: finding.label,
        }))
      }
      setScanState((previous) => {
        if (!previous) return previous
        const nextDecisions = { ...previous.decisions }
        for (const id of targetIds) nextDecisions[id] = decision
        return { ...previous, decisions: nextDecisions }
      })
      setApproval(false)
      if (decision === 'false-positive' && allowlistItems.length > 0) {
        const nextProject = addAllowlistForFindings(allowlistItems, activeProject)
        if (nextProject !== activeProject) {
          persistProjectDirect(nextProject)
          notify(`Added ${allowlistItems.length} false positive${allowlistItems.length === 1 ? '' : 's'} to the project allowlist (hashes only).`)
        }
      }
    },
    [activeProject, addAllowlistForFindings, notify, persistProjectDirect, scanState],
  )

  const handlePolicyChange = useCallback(
    (next: PolicyUi) => {
      setPolicyUi(next)
      if (file) void performScan(file, next, activeProject, scanState?.decisions)
    },
    [activeProject, file, performScan, scanState?.decisions],
  )

  const handleProjectChange = useCallback(
    (nextProject: Project) => {
      persistProjectDirect(nextProject)
      if (file) void performScan(file, policyUi, nextProject, scanState?.decisions)
    },
    [file, performScan, persistProjectDirect, policyUi, scanState?.decisions],
  )

  const handleSelectProject = useCallback(
    (id: string) => {
      const project = projectsState.projects.find((candidate) => candidate.id === id)
      if (!project) return
      const next = { ...projectsState, activeId: id }
      setProjectsState(next)
      saveProjects(next)
      if (file) void performScan(file, policyUi, project, scanState?.decisions)
    },
    [file, performScan, policyUi, projectsState, scanState?.decisions],
  )

  const handleCreateProject = useCallback(
    (name: string) => {
      const project = newProject(name)
      const next = { ...projectsState, activeId: project.id, projects: [...projectsState.projects, project] }
      setProjectsState(next)
      saveProjects(next)
      if (file) void performScan(file, policyUi, project, scanState?.decisions)
      notify(`Created project "${project.name}".`)
    },
    [file, notify, performScan, policyUi, projectsState, scanState?.decisions],
  )

  const effective = useMemo<EffectiveOutput | null>(() => {
    const baseRedaction = scanState?.redaction ?? null
    if (!baseRedaction) return null
    if (manual) {
      if (!manual.dirty && !manual.rescan) {
        if (baseRedaction.remainingHighConfidence > 0 || baseRedaction.unresolvedReview > 0) return null
        return {
          sanitized: baseRedaction.sanitized,
          sha256: baseRedaction.sanitizedSha256,
          audit: baseRedaction.audit,
          allowlistHashes: baseRedaction.allowlistHashes,
          remainingHighConfidence: baseRedaction.remainingHighConfidence,
          unresolvedReview: baseRedaction.unresolvedReview,
          preview: baseRedaction.preview,
          manualEditsRescanned: baseRedaction.audit.manualEditsRescanned,
        }
      }
      if (manual.dirty || manual.validating || manual.error || !manual.rescan?.redaction) return null
      const rescanRedaction = manual.rescan.redaction
      if (rescanRedaction.remainingHighConfidence > 0 || rescanRedaction.unresolvedReview > 0) return null
      const audit = mergeRescanAudit(baseRedaction.audit, rescanRedaction.audit)
      const previewBase = baseRedaction.preview
      const sanitizedPreview = rescanRedaction.preview.sanitized
      const diff = buildSideBySideDiff(previewBase.originalMasked, sanitizedPreview)
      return {
        sanitized: rescanRedaction.sanitized,
        sha256: rescanRedaction.sanitizedSha256,
        audit,
        allowlistHashes: [...new Set([...baseRedaction.allowlistHashes, ...rescanRedaction.allowlistHashes])],
        remainingHighConfidence: 0,
        unresolvedReview: 0,
        preview: {
          originalMasked: previewBase.originalMasked,
          sanitized: sanitizedPreview,
          truncated: previewBase.truncated || rescanRedaction.preview.truncated,
          diff: diff.rows,
          totalLines: rescanRedaction.sanitizedLines,
        },
        manualEditsRescanned: true,
      }
    }
    if (baseRedaction.remainingHighConfidence > 0 || baseRedaction.unresolvedReview > 0) return null
    return {
      sanitized: baseRedaction.sanitized,
      sha256: baseRedaction.sanitizedSha256,
      audit: baseRedaction.audit,
      allowlistHashes: baseRedaction.allowlistHashes,
      remainingHighConfidence: baseRedaction.remainingHighConfidence,
      unresolvedReview: baseRedaction.unresolvedReview,
      preview: baseRedaction.preview,
      manualEditsRescanned: baseRedaction.audit.manualEditsRescanned,
    }
  }, [manual, scanState?.redaction])

  const unreviewedHigh = useMemo(() => {
    if (!scanState) return 0
    return scanState.result.findings.filter(
      (finding) =>
        isBlockingFinding(finding) &&
        (scanState.decisions[finding.id] ?? 'unreviewed') === 'unreviewed',
    ).length
  }, [scanState])

  const highPending = useMemo(() => {
    if (!scanState) return 0
    return scanState.result.findings.filter((finding) => {
      const decision = scanState.decisions[finding.id] ?? 'unreviewed'
      return !isResolvedForSend(finding, decision)
    }).length
  }, [scanState])

  const locked = highPending > 0

  const updateManual = useCallback((updater: (previous: ManualEditState) => ManualEditState) => {
    setManual((previous) => (previous ? updater(previous) : previous))
  }, [])

  const openManualEdit = useCallback(() => {
    if (!scanState?.redaction) return
    setManual({
      draft: effective?.sanitized ?? scanState.redaction.sanitized,
      dirty: false,
      validating: false,
      error: null,
      rescan: null,
    })
  }, [effective?.sanitized, scanState?.redaction])

  const handleManualDraftChange = useCallback(
    (draft: string) => {
      updateManual((previous) => ({
        ...previous,
        draft,
        dirty: true,
        error: null,
      }))
      setApproval(false)
    },
    [updateManual],
  )

  const validateManualEdit = useCallback(async () => {
    if (!manual || !file || !scanState) return
    const draft = manual.draft
    updateManual((previous) => ({ ...previous, validating: true, error: null }))
    setApproval(false)
    const formatHint = scanState.result.format === 'har' || scanState.result.format === 'json' ? scanState.result.format : 'text'
    try {
      const result = await workerRescan({
        text: draft,
        fileName: file.fileName,
        policy: buildScanPolicy(policyUi, activeProject),
        formatHint,
      })
      const decisions: Record<string, FindingDecision> = {}
      for (const finding of result.findings) decisions[finding.id] = 'redact'
      const redaction = await workerRedact({ scanId: result.scanId, decisions, manualEditsRescanned: true })
      setManual((previous) =>
        previous
          ? {
              ...previous,
              draft: redaction.sanitized,
              validating: false,
              dirty: false,
              error: null,
              rescan: { scanId: result.scanId, result, decisions, redaction, error: null },
            }
          : previous,
      )
      if (result.findings.length > 0) {
        notify(`Re-scan found ${result.findings.length} finding${result.findings.length === 1 ? '' : 's'} in the edited output; high-confidence matches were redacted by default.`)
      } else {
        notify('Manual edit re-scanned clean.')
      }
    } catch (error) {
      setManual((previous) =>
        previous
          ? {
              ...previous,
              validating: false,
              error: error instanceof Error ? error.message : 'Re-scan failed.',
            }
          : previous,
      )
    }
  }, [activeProject, file, manual, notify, policyUi, scanState, updateManual, workerRedact, workerRescan])

  const recomputeManualRescan = useCallback(
    async (decisions: Record<string, FindingDecision>, scanId: string) => {
      try {
        const redaction = await workerRedact({ scanId, decisions, manualEditsRescanned: true })
        setManual((previous) =>
          previous && previous.rescan
            ? {
                ...previous,
                draft: redaction.sanitized,
                dirty: false,
                rescan: { ...previous.rescan, decisions, redaction, error: null },
              }
            : previous,
        )
      } catch (error) {
        setManual((previous) =>
          previous && previous.rescan
            ? { ...previous, rescan: { ...previous.rescan, error: error instanceof Error ? error.message : 'Re-scan failed.' } }
            : previous,
        )
      }
    },
    [workerRedact],
  )

  const handleManualFindingDecide = useCallback(
    (id: string, decision: FindingDecision) => {
      if (!manual?.rescan) return
      const finding = manual.rescan.result.findings.find((item) => item.id === id)
      if (decision === 'false-positive' && finding && !isAllowlistableFinding(finding)) {
        notify('Core secret rules cannot be allowlisted for model egress; redact this finding instead.')
        return
      }
      const decisions = { ...manual.rescan.decisions, [id]: decision }
      updateManual((previous) =>
        previous && previous.rescan
          ? { ...previous, rescan: { ...previous.rescan, decisions } }
          : previous,
      )
      if (decision === 'false-positive' && finding) {
        const nextProject = addAllowlistForFindings(
          [{ ruleId: finding.ruleId, valueHash: finding.valueHash, label: finding.label }],
          activeProject,
        )
        if (nextProject !== activeProject) persistProjectDirect(nextProject)
      }
      void recomputeManualRescan(decisions, manual.rescan.scanId)
    },
    [activeProject, addAllowlistForFindings, manual?.rescan, notify, persistProjectDirect, recomputeManualRescan, updateManual],
  )

  const handleManualRedactHigh = useCallback(() => {
    if (!manual?.rescan) return
    const decisions = { ...manual.rescan.decisions }
    for (const finding of manual.rescan.result.findings) {
      if (isBlockingFinding(finding)) decisions[finding.id] = 'redact'
    }
    updateManual((previous) =>
      previous && previous.rescan
        ? { ...previous, rescan: { ...previous.rescan, decisions } }
        : previous,
    )
    void recomputeManualRescan(decisions, manual.rescan.scanId)
  }, [manual?.rescan, recomputeManualRescan, updateManual])

  useEffect(() => {
    if (askingSince === null) return
    const tick = () => setElapsedSeconds(Math.max(0, Math.floor((Date.now() - askingSince) / 1000)))
    tick()
    const timer = window.setInterval(tick, 1000)
    return () => window.clearInterval(timer)
  }, [askingSince])

  useEffect(() => {
    setApproval(false)
  }, [effective?.sha256, question, selectedModel, activeSessionId])

  const selectedModelInfo = models.find((model) => model.id === selectedModel) ?? null

  const blockers: string[] = []
  if (!config) blockers.push('Loading app configuration…')
  else if (config.aiMode === 'disabled') blockers.push(config.reason ?? 'AI sending is disabled on this deployment.')
  if (!selectedModelInfo) blockers.push('Choose a model from the catalog.')
  if (!file || !scanState) blockers.push('Load an evidence file and wait for the local scan.')
  if (scanning) blockers.push('Wait for the local scan to finish.')
  if (unreviewedHigh > 0) blockers.push(`Review ${unreviewedHigh} unreviewed blocking finding${unreviewedHigh === 1 ? '' : 's'}.`)
  else if (highPending > 0) blockers.push('Blocking high-confidence findings must be redacted; false-positive allowlists cannot bypass core secret rules.')
  if (redactionLoading && !effective) blockers.push('Building the sanitized preview and audit…')
  if (manual) {
    if (manual.dirty) blockers.push('Validate and re-scan your manual edit before sending.')
    else if (manual.validating) blockers.push('Wait for the manual edit re-scan to finish.')
    else if (manual.rescan?.redaction && (manual.rescan.redaction.remainingHighConfidence > 0 || manual.rescan.redaction.unresolvedReview > 0)) {
      blockers.push('Resolve the post-edit findings before sending.')
    } else if (!manual.rescan && manual.draft !== (scanState?.redaction?.sanitized ?? '')) {
      blockers.push('Re-scan the edited output before sending.')
    }
  }
  if (!effective) blockers.push('The sanitized payload is not ready yet.')
  if (!question.trim()) blockers.push('Enter a question for the model.')
  if (!approval) blockers.push('Tick the explicit approval checkbox.')
  if (asking) blockers.push('Waiting for the previous answer.')
  const canSend = blockers.length === 0

  const handleSend = useCallback(async () => {
    if (!canSend || !effective || !file || !config || !scanState) return
    const policy = buildScanPolicy(policyUi, activeProject)
    const allowlistHashes = [
      ...new Set([...effective.allowlistHashes, ...activeProject.allowlist.map((entry) => entry.valueHash)]),
    ]
    const userQuestion = question.trim()
    const basePayload: AiRequestPayload = {
      question: userQuestion,
      model: selectedModel,
      project: activeProject.name,
      sessionId: activeSessionId,
      fileName: file.fileName,
      format: scanState.result.format,
      approval: {
        approved: approval,
        approvedAt: new Date().toISOString(),
        unreviewedHighConfidence: 0,
      },
    }
    let payload: AiRequestPayload
    if (config.demoMode) {
      // Demo requests never carry file content, hashes, custom regex patterns or
      // allowlist hashes — only the user-authored question and summary metadata.
      const demoAudit: AuditSummary = {
        ...effective.audit,
        originalBytes: 0,
        sanitizedBytes: 0,
        originalSha256: '',
        sanitizedSha256: '',
        policy: {
          ...effective.audit.policy,
          customRules: [],
          allowlistCount: activeProject.allowlist.length,
        },
      }
      payload = {
        ...basePayload,
        policy: {
          profile: policy.profile,
          pii: policy.pii,
          entropy: policy.entropy,
          customRules: [],
          allowlistCount: activeProject.allowlist.length,
        },
        audit: demoAudit,
      }
    } else {
      payload = {
        ...basePayload,
        content: effective.sanitized,
        sha256: effective.sha256,
        originalSha256: effective.audit.originalSha256,
        originalBytes: effective.audit.originalBytes,
        policy: {
          profile: policy.profile,
          pii: policy.pii,
          entropy: policy.entropy,
          customRules: policy.customRules,
          allowlistCount: allowlistHashes.length,
        },
        allowlistHashes,
        audit: effective.audit,
      }
    }
    setAsking(true)
    setAskingSince(Date.now())
    setElapsedSeconds(0)
    setAnswerError(null)
    setApproval(false)
    setQuestion('')
    setChatMessages((previous) => [...previous, { role: 'user', content: userQuestion }, { role: 'assistant', content: '' }])
    const controller = new AbortController()
    askAbortRef.current = controller
    try {
      await streamAi(payload, (event) => {
        if (event.type === 'session') {
          setActiveSessionId(event.appSessionId)
        } else if (event.type === 'delta') {
          setChatMessages((previous) => {
            const next = [...previous]
            const last = next[next.length - 1]
            if (last && last.role === 'assistant') next[next.length - 1] = { ...last, content: event.text }
            return next
          })
        } else if (event.type === 'done') {
          setChatMessages((previous) => {
            const next = [...previous]
            const last = next[next.length - 1]
            if (last && last.role === 'assistant') next[next.length - 1] = { ...last, content: event.answer }
            return next
          })
          setLastAudit(event.audit)
          setActiveSessionId(event.appSessionId)
          void refreshSessions()
        }
      }, controller.signal)
    } catch (error) {
      const cancelled =
        controller.signal.aborted ||
        (error instanceof Error && /abort|cancel/i.test(error.name) || /cancel/i.test(error instanceof Error ? error.message : ''))
      const message = cancelled ? 'Request cancelled by user.' : error instanceof Error ? error.message : 'The AI request failed.'
      setAnswerError(message)
      setQuestion(userQuestion)
      setChatMessages((previous) => {
        const next = [...previous]
        const last = next[next.length - 1]
        if (last && last.role === 'assistant' && !last.content) next.pop()
        return next
      })
    } finally {
      if (askAbortRef.current === controller) askAbortRef.current = null
      setAsking(false)
      setAskingSince(null)
    }
  }, [
    activeProject,
    activeSessionId,
    approval,
    canSend,
    config,
    effective,
    file,
    policyUi,
    question,
    refreshSessions,
    scanState,
    selectedModel,
  ])

  const handleStop = useCallback(() => {
    askAbortRef.current?.abort()
  }, [])

  const handleDownloadSanitized = useCallback(() => {
    if (!effective || !file) return
    const binary = Boolean(scanState?.result.meta.binary)
    const name = binary ? binaryReportDownloadName(file.fileName) : redactedDownloadName(file.fileName)
    const mime =
      !binary && (scanState?.result.format === 'har' || scanState?.result.format === 'json')
        ? 'application/json;charset=utf-8'
        : 'text/plain;charset=utf-8'
    downloadText(name, effective.sanitized, mime)
    notify(`Downloaded ${name}`)
  }, [effective, file, notify, scanState?.result.format, scanState?.result.meta.binary])

  const handleCopySanitized = useCallback(async () => {
    if (!effective) return
    const ok = await copyText(effective.sanitized)
    notify(ok ? 'Sanitized payload copied to clipboard.' : 'Clipboard is unavailable in this browser context.')
  }, [effective, notify])

  const handleDownloadAudit = useCallback(() => {
    if (!effective || !file) return
    const reportName = scanState?.result.meta.binary
      ? binaryReportDownloadName(file.fileName)
      : redactedDownloadName(file.fileName)
    const base = reportName.replace(/\.[^.]+$/, '')
    downloadText(
      `${base}.audit.json`,
      JSON.stringify(
        {
          tool: 'ai-gag',
          version: config?.appVersion ?? '0.1.0',
          exportedAt: new Date().toISOString(),
          audit: effective.audit,
        },
        null,
        2,
      ),
      'application/json;charset=utf-8',
    )
    notify('Downloaded audit summary (no secret values).')
  }, [config?.appVersion, effective, file, notify, scanState?.result.meta.binary])

  const handleCopyAnswer = useCallback(async () => {
    const last = [...chatMessages].reverse().find((message) => message.role === 'assistant' && message.content.trim())
    if (!last) return
    const ok = await copyText(last.content)
    notify(ok ? 'Answer copied.' : 'Clipboard is unavailable.')
  }, [chatMessages, notify])

  const handleSelectSession = useCallback(
    async (id: string) => {
      setActiveSessionId(id)
      setChatLoading(true)
      setAnswerError(null)
      setApproval(false)
      try {
        const detail = await getSessionDetail(id)
        setChatMessages(detail.messages)
        setLastAudit(detail.session.audit)
        if (models.some((model) => model.id === detail.session.model)) setSelectedModel(detail.session.model)
      } catch (error) {
        setAnswerError(error instanceof Error ? error.message : 'Could not load session history.')
        setChatMessages([])
      } finally {
        setChatLoading(false)
      }
    },
    [models],
  )

  const handleNewSession = useCallback(() => {
    setActiveSessionId(null)
    setChatMessages([])
    setAnswerError(null)
    setLastAudit(null)
    setApproval(false)
  }, [])

  const handleDeleteSession = useCallback(
    async (id: string) => {
      if (!window.confirm('Delete this session? This removes app metadata, audit rows and the OpenCode session history.')) return
      try {
        await deleteSession(id)
        if (activeSessionId === id) handleNewSession()
        await refreshSessions()
        notify('Session deleted.')
      } catch (error) {
        setSessionsError(error instanceof Error ? error.message : 'Could not delete the session.')
      }
    },
    [activeSessionId, handleNewSession, notify, refreshSessions],
  )

  const mode = config?.aiMode ?? 'disabled'

  return (
    <div className="app-shell">
      <Header
        config={config}
        projects={projectsState.projects}
        activeProjectId={projectsState.activeId}
        onSelectProject={handleSelectProject}
        onCreateProject={handleCreateProject}
      />

      {config?.demoMode ? (
        <div className="demo-banner" role="status">
          <Icon name="sparkles" size={16} />
          <div>
            <strong>Demo mode is on.</strong> Synthetic evidence, fictional model catalog, fake Go usage and simulated answers. No uploaded content is sent to
            any model or external service; the live OpenCode gateway is bypassed.
          </div>
        </div>
      ) : null}
      {configError ? (
        <div className="notice notice-danger" role="alert">
          Could not reach the local app API: {configError}. Make sure the server is running (or use <code>docker compose up</code>).
        </div>
      ) : null}

      <div className="layout">
        <main className="main-column">
          <ModelPanel
            models={models}
            selectedModel={selectedModel}
            onSelect={setSelectedModel}
            defaultModel={defaultModel}
            loading={modelsLoading}
            error={modelsError}
            onRefresh={() => void refreshModels()}
            demo={modelsDemo || mode === 'demo'}
            aiMode={mode}
            disabledReason={config?.reason ?? null}
          />

          <UploadPanel
            config={config}
            file={file}
            scanResult={scanState?.result ?? null}
            scanning={scanning}
            progress={scanProgress}
            scanError={scanError}
            onLoadText={handleLoadText}
            onLoadBinary={handleLoadBinary}
            onClear={() => {
              setFile(null)
              setScanState(null)
              setManual(null)
              setScanError(null)
              setApproval(false)
              handleNewSession()
            }}
          />

          {scanState ? (
            <PolicyPanel
              policy={policyUi}
              onPolicyChange={handlePolicyChange}
              project={activeProject}
              onProjectChange={handleProjectChange}
            />
          ) : null}

          {scanState ? (
            <FindingsPanel
              result={scanState.result}
              decisions={scanState.decisions}
              onDecide={handleDecide}
              onOpenReview={() => setReviewOpen(true)}
            />
          ) : null}

          {scanState ? (
            <PreviewPanel
              fileName={file?.fileName ?? scanState.result.meta.fileName}
              binaryInfo={scanState.result.meta.binary ?? null}
              locked={locked}
              unreviewedHigh={highPending}
              redactionLoading={redactionLoading}
              effective={effective}
              fallbackPreview={scanState.redaction?.preview ?? null}
              manual={manual}
              manualValidateDisabled={!file || manual?.draft === scanState.redaction?.sanitized}
              downloadDisabledReason={
                !effective
                  ? locked
                    ? 'Review high-confidence findings before downloading the sanitized file.'
                    : 'Sanitized payload is not ready.'
                  : manual?.dirty
                    ? 'Re-scan your manual edit before downloading.'
                    : null
              }
              onOpenReview={() => setReviewOpen(true)}
              onOpenManual={openManualEdit}
              onDraftChange={handleManualDraftChange}
              onValidateManual={() => void validateManualEdit()}
              onManualFindingDecide={handleManualFindingDecide}
              onManualRedactHigh={handleManualRedactHigh}
              onCancelManual={() => {
                setManual(null)
                setApproval(false)
              }}
              onDownloadSanitized={handleDownloadSanitized}
              onCopySanitized={() => void handleCopySanitized()}
              onDownloadAudit={handleDownloadAudit}
            />
          ) : null}

          <AskPanel
            config={config}
            selectedModelInfo={selectedModelInfo}
            question={question}
            onQuestionChange={setQuestion}
            approval={approval}
            onApprovalChange={setApproval}
            onSend={() => void handleSend()}
            onStop={handleStop}
            asking={asking}
            elapsedSeconds={elapsedSeconds}
            messages={chatMessages}
            answerError={answerError}
            blockers={blockers}
            canSend={canSend}
            effective={effective}
            activeSessionId={activeSessionId}
            onCopyAnswer={() => void handleCopyAnswer()}
          />
          {chatLoading ? <div className="muted small loading-history">Loading session history…</div> : null}
          {lastAudit && activeSessionId ? (
            <p className="fine-print audit-footnote">
              Active session audit: {formatNumber(lastAudit.counts.redacted)} redacted, {formatNumber(lastAudit.counts.kept)} kept,{' '}
              {formatNumber(lastAudit.counts.falsePositive)} false positive · sha256:{lastAudit.sanitizedSha256.slice(0, 16)}…
            </p>
          ) : null}
        </main>

        <aside className="sidebar">
          <UsagePanel
            usage={usage}
            loading={usageLoading}
            error={usageError}
            onRefresh={() => void refreshUsage()}
            demo={usage?.demo === true || mode === 'demo'}
            aiMode={mode}
          />
          <HistoryPanel
            sessions={sessions}
            loading={sessionsLoading}
            error={sessionsError}
            activeSessionId={activeSessionId}
            onRefresh={() => void refreshSessions()}
            onSelect={(id) => void handleSelectSession(id)}
            onDelete={(id) => void handleDeleteSession(id)}
            onNew={handleNewSession}
          />
          <div className="sidebar-note">
            <Icon name="shield" size={15} />
            <p>
              <strong>Security boundary:</strong> the sanitized workspace volume is the only evidence OpenCode can see. Originals never leave this browser
              tab and are never mounted into the model container.
            </p>
          </div>
        </aside>
      </div>

      <ReviewModal
        open={reviewOpen}
        result={scanState?.result ?? null}
        decisions={scanState?.decisions ?? {}}
        onDecide={handleDecide}
        onClose={() => setReviewOpen(false)}
      />

      {toast ? (
        <div className="toast" role="status" aria-live="polite">
          {toast}
        </div>
      ) : null}
    </div>
  )
}
