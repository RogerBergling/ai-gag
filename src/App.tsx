import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import {
  QUESTION_ONLY_FILE_NAME,
  type AiRequestPayload,
  type ChatMessage,
  type ModelsResponse,
  type PublicConfig,
  type PublicModel,
  type SessionSummary,
  type UsageResponse,
} from './lib/ai/types.ts'
import { deleteSession, getConfig, getModels, getSessionDetail, getSessions, getUsage, streamAi } from './lib/ai/client.ts'
import { DEMO_FILES } from './lib/demo/demoData.ts'
import type {
  BundleFileInput,
  EffectiveBundle,
  EffectiveOutput,
  EvidenceListItem,
  EvidenceUploadInput,
  LoadedFile,
  ManualEditState,
  PolicyUi,
} from './lib/appTypes.ts'
import { loadProjects, newProject, saveProjects, type Project } from './lib/projectStore.ts'
import {
  defaultPolicy,
  isAllowlistableFinding,
  isBlockingFinding,
  isResolvedForSend,
} from './lib/security/policy.ts'
import type { AuditSummary, FindingDecision, PublicFinding, ScanPolicy } from './lib/security/types.ts'
import { binaryReportDownloadName, redactedDownloadName } from './lib/security/filenames.ts'
import { randomUUID } from './lib/security/random.ts'
import { useScanWorker } from './hooks/useScanWorker.ts'
import { copyText, downloadText } from './lib/download.ts'
import { formatBytes, formatNumber } from './lib/format.ts'
import { computeEffectiveOutput, countFindingsState, type RedactionScanState } from './lib/effective.ts'
import { buildEvidenceBundle, MAX_EVIDENCE_FILES } from './lib/bundle.ts'
import { Header } from './components/Header.tsx'
import { ModelPanel } from './components/ModelPanel.tsx'
import { UploadPanel } from './components/UploadPanel.tsx'
import { PolicyPanel } from './components/PolicyPanel.tsx'
import { FindingsPanel } from './components/FindingsPanel.tsx'
import { ReviewModal } from './components/ReviewModal.tsx'
import { PreviewPanel } from './components/PreviewPanel.tsx'
import { BundlePanel } from './components/BundlePanel.tsx'
import { AskPanel } from './components/AskPanel.tsx'
import { UsagePanel } from './components/UsagePanel.tsx'
import { HistoryPanel } from './components/HistoryPanel.tsx'
import { Icon } from './components/Icon.tsx'

type ScanState = RedactionScanState

interface FileUiState {
  scanState: ScanState | null
  scanning: boolean
  scanProgress: { percent: number; label: string }
  scanError: string | null
  redactionLoading: boolean
  manual: ManualEditState | null
}

interface QuestionCheckState {
  source: string
  fingerprint: string
  status: 'ready' | 'error'
  sanitized: string
  findings: PublicFinding[]
  error: string | null
}

const EMPTY_QUESTION_CHECK: QuestionCheckState = {
  source: '',
  fingerprint: '',
  status: 'ready',
  sanitized: '',
  findings: [],
  error: null,
}

const APPROVAL_STORAGE_KEY = 'ai-gag.approved-model'

function createFileUiState(): FileUiState {
  return {
    scanState: null,
    scanning: false,
    scanProgress: { percent: 0, label: '' },
    scanError: null,
    redactionLoading: false,
    manual: null,
  }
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

function placeholderPrefixForOrdinal(ordinal: number): string {
  return ordinal <= 1 ? '' : `FILE${ordinal}`
}

export default function App() {
  const { scan: workerScan, redact: workerRedact, rescan: workerRescan, discard: workerDiscard } = useScanWorker()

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

  const [files, setFiles] = useState<LoadedFile[]>([])
  const [fileStates, setFileStates] = useState<Record<string, FileUiState>>({})
  const [activeFileId, setActiveFileId] = useState<string | null>(null)
  const [uploadError, setUploadError] = useState<string | null>(null)
  const [bundle, setBundle] = useState<EffectiveBundle | null>(null)
  const [bundleBuilding, setBundleBuilding] = useState(false)
  const [bundleError, setBundleError] = useState<string | null>(null)
  const [reviewOpen, setReviewOpen] = useState(false)

  const [question, setQuestion] = useState('')
  const [questionCheck, setQuestionCheck] = useState<QuestionCheckState>(EMPTY_QUESTION_CHECK)
  const [approvedModel, setApprovedModel] = useState<string | null>(() => {
    try {
      return window.sessionStorage.getItem(APPROVAL_STORAGE_KEY)
    } catch {
      return null
    }
  })
  const approval = approvedModel !== null && approvedModel === selectedModel
  const setApproval = useCallback(
    (approved: boolean) => {
      const next = approved ? selectedModel : null
      setApprovedModel(next)
      try {
        if (next) window.sessionStorage.setItem(APPROVAL_STORAGE_KEY, next)
        else window.sessionStorage.removeItem(APPROVAL_STORAGE_KEY)
      } catch {
        // sessionStorage can be unavailable in hardened/private browser contexts.
      }
    },
    [selectedModel],
  )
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
  const nextFileOrdinalRef = useRef(1)
  const scanTokensRef = useRef(new Map<string, number>())
  const redactionTokensRef = useRef(new Map<string, number>())
  const questionScanTokenRef = useRef(0)
  const bundleTokenRef = useRef(0)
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

  const updateFileState = useCallback(
    (fileId: string, updater: (current: FileUiState) => FileUiState) => {
      setFileStates((previous) => {
        const current = previous[fileId]
        if (!current) return previous
        const next = updater(current)
        return next === current ? previous : { ...previous, [fileId]: next }
      })
    },
    [],
  )

  const redactFile = useCallback(
    async (fileId: string, scanId: string, decisions: Record<string, FindingDecision>, manualEditsRescanned = false) => {
      const token = (redactionTokensRef.current.get(fileId) ?? 0) + 1
      redactionTokensRef.current.set(fileId, token)
      updateFileState(fileId, (current) => ({ ...current, redactionLoading: true, scanError: null }))
      try {
        const result = await workerRedact({
          scanId,
          decisions,
          ...(manualEditsRescanned ? { manualEditsRescanned: true } : {}),
        })
        if (redactionTokensRef.current.get(fileId) !== token) return
        updateFileState(fileId, (current) =>
          current.scanState && current.scanState.result.scanId === result.scanId
            ? { ...current, scanState: { ...current.scanState, redaction: result }, redactionLoading: false }
            : { ...current, redactionLoading: false },
        )
      } catch (error) {
        if (redactionTokensRef.current.get(fileId) !== token) return
        updateFileState(fileId, (current) => ({
          ...current,
          redactionLoading: false,
          scanError: error instanceof Error ? error.message : 'Could not build the redacted preview.',
        }))
      }
    },
    [updateFileState, workerRedact],
  )

  const performScan = useCallback(
    async (
      targetFile: LoadedFile,
      nextPolicyUi: PolicyUi,
      nextProject: Project,
      preserveFrom?: Record<string, FindingDecision>,
    ): Promise<void> => {
      const fileId = targetFile.uploadId
      const token = (scanTokensRef.current.get(fileId) ?? 0) + 1
      scanTokensRef.current.set(fileId, token)
      redactionTokensRef.current.set(fileId, (redactionTokensRef.current.get(fileId) ?? 0) + 1)
      updateFileState(fileId, (current) => ({
        ...current,
        scanning: true,
        scanError: null,
        manual: null,
        scanProgress: { percent: 3, label: 'Starting local Web Worker…' },
        redactionLoading: false,
      }))
      try {
        const policy = buildScanPolicy(nextPolicyUi, nextProject)
        const scanInput =
          targetFile.sourceKind === 'binary' && targetFile.binary
            ? {
                fileName: targetFile.fileName,
                binary: targetFile.binary,
                policy,
                documentId: fileId,
                ...(targetFile.placeholderPrefix ? { placeholderPrefix: targetFile.placeholderPrefix } : {}),
              }
            : {
                fileName: targetFile.fileName,
                text: targetFile.text,
                policy,
                documentId: fileId,
                ...(targetFile.placeholderPrefix ? { placeholderPrefix: targetFile.placeholderPrefix } : {}),
              }
        const result = await workerScan(scanInput, {
          onProgress: (percent, label) => {
            if (scanTokensRef.current.get(fileId) !== token) return
            updateFileState(fileId, (current) => ({ ...current, scanProgress: { percent, label } }))
          },
        })
        if (scanTokensRef.current.get(fileId) !== token) return
        const decisions: Record<string, FindingDecision> = {}
        for (const finding of result.findings) {
          decisions[finding.id] = preserveFrom?.[finding.id] ?? 'unreviewed'
        }
        updateFileState(fileId, (current) => ({
          ...current,
          scanProgress: { percent: 100, label: 'Scan complete' },
          scanState: { result, decisions, redaction: null },
          scanning: false,
        }))
        void redactFile(fileId, result.scanId, decisions)
      } catch (error) {
        if (scanTokensRef.current.get(fileId) !== token) return
        updateFileState(fileId, (current) => ({
          ...current,
          scanError: error instanceof Error ? error.message : 'The local scan failed.',
          scanning: false,
          scanState: null,
        }))
      }
    },
    [redactFile, updateFileState, workerScan],
  )

  const resetConversationForEvidence = useCallback(() => {
    setAnswerError(null)
    setQuestion('')
    setLastAudit(null)
    setActiveSessionId(null)
    setChatMessages([])
    setReviewOpen(false)
  }, [])

  const handleLoadInputs = useCallback(
    (inputs: EvidenceUploadInput[]) => {
      if (inputs.length === 0) return
      const maxBytes = (config?.maxUploadMb ?? 20) * 1024 * 1024
      const slots = MAX_EVIDENCE_FILES - files.length
      if (slots <= 0) {
        setUploadError(`At most ${MAX_EVIDENCE_FILES} evidence files can be combined in one analysis. Remove a file or clear all first.`)
        return
      }
      const errors: string[] = []
      const additions: LoadedFile[] = []
      for (const input of inputs) {
        if (additions.length >= slots) {
          errors.push(`Only the first ${slots} file${slots === 1 ? '' : 's'} could be added (limit ${MAX_EVIDENCE_FILES} files per bundle).`)
          break
        }
        const fileName = input.fileName || (input.kind === 'binary' ? 'binary.bin' : 'evidence.txt')
        if (input.sizeBytes > maxBytes) {
          errors.push(
            `${fileName} is ${formatNumber(Math.ceil(input.sizeBytes / (1024 * 1024)))} MiB, above MAX_UPLOAD_MB (${config?.maxUploadMb ?? 20} MiB). Increase MAX_UPLOAD_MB in .env and restart the app, or split the evidence.`,
          )
          continue
        }
        if (input.kind === 'binary') {
          if (input.buffer.byteLength === 0) {
            errors.push(`${fileName} is empty. Choose a binary file with content.`)
            continue
          }
          const ordinal = nextFileOrdinalRef.current
          nextFileOrdinalRef.current += 1
          additions.push({
            uploadId: randomUUID(),
            fileName,
            text: '',
            binary: input.buffer,
            sourceKind: 'binary',
            placeholderPrefix: placeholderPrefixForOrdinal(ordinal),
            sizeBytes: input.buffer.byteLength,
            source: input.source,
            mimeType: input.mimeType,
            lastModified: input.lastModified,
          })
        } else {
          if (!input.text && input.sizeBytes === 0) {
            errors.push(`${fileName} is empty. Choose a HAR, log or text file with content.`)
            continue
          }
          if (input.text.includes('\u0000')) {
            errors.push(`${fileName} appears to be binary. Use a supported binary extension (EXE/COM/DLL) or provide text evidence.`)
            continue
          }
          const ordinal = nextFileOrdinalRef.current
          nextFileOrdinalRef.current += 1
          additions.push({
            uploadId: randomUUID(),
            fileName,
            text: input.text,
            binary: null,
            sourceKind: 'text',
            placeholderPrefix: placeholderPrefixForOrdinal(ordinal),
            sizeBytes: new TextEncoder().encode(input.text).byteLength,
            source: input.source,
            mimeType: input.mimeType,
            lastModified: input.lastModified,
          })
        }
      }
      if (additions.length === 0) {
        setUploadError(errors.join(' ') || 'No files were added.')
        return
      }
      setUploadError(errors.length > 0 ? errors.join(' ') : null)
      const newStates: Record<string, FileUiState> = {}
      for (const added of additions) newStates[added.uploadId] = createFileUiState()
      setFiles((previous) => [...previous, ...additions])
      setFileStates((previous) => ({ ...previous, ...newStates }))
      setActiveFileId(additions[0]!.uploadId)
      resetConversationForEvidence()
      for (const added of additions) void performScan(added, policyUi, activeProject)
    },
    [activeProject, config?.maxUploadMb, files.length, performScan, policyUi, resetConversationForEvidence],
  )

  const questionPolicy = useMemo(() => buildScanPolicy(policyUi, activeProject), [activeProject, policyUi])
  const questionPolicyFingerprint = useMemo(() => JSON.stringify(questionPolicy), [questionPolicy])
  const trimmedQuestion = question.trim()

  useEffect(() => {
    const token = questionScanTokenRef.current + 1
    questionScanTokenRef.current = token
    if (!trimmedQuestion) return
    const timer = window.setTimeout(() => {
      void (async () => {
        try {
          const result = await workerScan(
            {
              fileName: 'question.txt',
              text: trimmedQuestion,
              policy: questionPolicy,
              documentId: 'question-draft',
            },
            { timeoutMs: 15_000 },
          )
          if (questionScanTokenRef.current !== token) return
          const decisions: Record<string, FindingDecision> = {}
          for (const finding of result.findings) decisions[finding.id] = 'redact'
          const redaction = await workerRedact({ scanId: result.scanId, decisions })
          if (questionScanTokenRef.current !== token) return
          setQuestionCheck({
            source: trimmedQuestion,
            fingerprint: questionPolicyFingerprint,
            status: 'ready',
            sanitized: redaction.sanitized,
            findings: result.findings,
            error: null,
          })
        } catch (error) {
          if (questionScanTokenRef.current !== token) return
          setQuestionCheck({
            source: trimmedQuestion,
            fingerprint: questionPolicyFingerprint,
            status: 'error',
            sanitized: '',
            findings: [],
            error: error instanceof Error ? error.message : 'Could not scan the question text locally.',
          })
        }
      })()
    }, 200)
    return () => window.clearTimeout(timer)
  }, [questionPolicy, questionPolicyFingerprint, trimmedQuestion, workerRedact, workerScan])

  useEffect(() => {
    if (!config?.demoMode || !config.demoAutoloadFixture || demoLoadedRef.current) return
    demoLoadedRef.current = true
    const fixture = DEMO_FILES[0]
    if (!fixture) return
    handleLoadInputs([
      {
        kind: 'text',
        fileName: fixture.fileName,
        text: fixture.content,
        sizeBytes: new TextEncoder().encode(fixture.content).byteLength,
        source: 'demo',
        mimeType: 'application/json',
        lastModified: null,
      },
    ])
  }, [config, handleLoadInputs])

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

  const evidenceEntries = useMemo(
    () =>
      files.map((item) => {
        const state = fileStates[item.uploadId] ?? createFileUiState()
        const effectiveForFile = state.scanState ? computeEffectiveOutput(state.scanState, state.manual) : null
        const counts = countFindingsState(state.scanState)
        return { file: item, state, effective: effectiveForFile, ...counts }
      }),
    [files, fileStates],
  )

  const activeEntry =
    evidenceEntries.find((entry) => entry.file.uploadId === activeFileId) ?? evidenceEntries[0] ?? null
  const activeFile = activeEntry?.file ?? null
  const activeState = activeEntry?.state ?? null
  const scanState = activeState?.scanState ?? null
  const redactionLoading = activeState?.redactionLoading ?? false
  const manual = activeState?.manual ?? null
  const effective = activeEntry?.effective ?? null
  const highPending = activeEntry?.highPending ?? 0
  const locked = highPending > 0
  const multiFile = files.length > 1

  const handleDecide = useCallback(
    (ids: string[], decision: FindingDecision) => {
      if (ids.length === 0 || !activeFile || !scanState) return
      const idSet = new Set(ids)
      const selectedFindings = scanState.result.findings.filter((finding) => idSet.has(finding.id))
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
      const nextDecisions = { ...scanState.decisions }
      for (const id of targetIds) nextDecisions[id] = decision
      updateFileState(activeFile.uploadId, (current) =>
        current.scanState && current.scanState.result.scanId === scanState.result.scanId
          ? { ...current, scanState: { ...current.scanState, decisions: nextDecisions } }
          : current,
      )
      void redactFile(activeFile.uploadId, scanState.result.scanId, nextDecisions)
      if (decision === 'false-positive' && allowlistItems.length > 0) {
        const nextProject = addAllowlistForFindings(allowlistItems, activeProject)
        if (nextProject !== activeProject) {
          persistProjectDirect(nextProject)
          notify(`Added ${allowlistItems.length} false positive${allowlistItems.length === 1 ? '' : 's'} to the project allowlist (hashes only).`)
        }
      }
    },
    [activeFile, activeProject, addAllowlistForFindings, notify, persistProjectDirect, redactFile, scanState, updateFileState],
  )

  const rescanAllFiles = useCallback(
    (nextPolicyUi: PolicyUi, nextProject: Project) => {
      for (const item of files) {
        const prior = fileStates[item.uploadId]?.scanState?.decisions
        void performScan(item, nextPolicyUi, nextProject, prior)
      }
    },
    [fileStates, files, performScan],
  )

  const handleRedactAllHigh = useCallback(() => {
    if (files.length === 0) return
    let changed = 0
    for (const item of files) {
      const state = fileStates[item.uploadId]
      if (!state?.scanState) continue
      const nextDecisions = { ...state.scanState.decisions }
      let fileChanged = false
      for (const finding of state.scanState.result.findings) {
        const decision = nextDecisions[finding.id] ?? 'unreviewed'
        if (isResolvedForSend(finding, decision)) continue
        nextDecisions[finding.id] = 'redact'
        fileChanged = true
      }
      if (!fileChanged) continue
      changed += 1
      const scanId = state.scanState.result.scanId
      updateFileState(item.uploadId, (current) =>
        current.scanState && current.scanState.result.scanId === scanId
          ? { ...current, scanState: { ...current.scanState, decisions: nextDecisions } }
          : current,
      )
      void redactFile(item.uploadId, scanId, nextDecisions)
    }
    if (changed > 0) {
      notify(`Redacted unresolved blocking findings in ${changed} file${changed === 1 ? '' : 's'}.`)
    }
  }, [fileStates, files, notify, redactFile, updateFileState])

  const handlePolicyChange = useCallback(
    (next: PolicyUi) => {
      setPolicyUi(next)
      rescanAllFiles(next, activeProject)
    },
    [activeProject, rescanAllFiles],
  )

  const handleProjectChange = useCallback(
    (nextProject: Project) => {
      persistProjectDirect(nextProject)
      rescanAllFiles(policyUi, nextProject)
    },
    [persistProjectDirect, policyUi, rescanAllFiles],
  )

  const handleSelectProject = useCallback(
    (id: string) => {
      const project = projectsState.projects.find((candidate) => candidate.id === id)
      if (!project) return
      const next = { ...projectsState, activeId: id }
      setProjectsState(next)
      saveProjects(next)
      rescanAllFiles(policyUi, project)
    },
    [policyUi, projectsState, rescanAllFiles],
  )

  const handleCreateProject = useCallback(
    (name: string) => {
      const project = newProject(name)
      const next = { ...projectsState, activeId: project.id, projects: [...projectsState.projects, project] }
      setProjectsState(next)
      saveProjects(next)
      rescanAllFiles(policyUi, project)
      notify(`Created project "${project.name}".`)
    },
    [notify, policyUi, projectsState, rescanAllFiles],
  )

  const updateManualFor = useCallback(
    (fileId: string, updater: (previous: ManualEditState | null) => ManualEditState | null) => {
      updateFileState(fileId, (current) => {
        const nextManual = updater(current.manual)
        return nextManual === current.manual ? current : { ...current, manual: nextManual }
      })
    },
    [updateFileState],
  )

  const openManualEdit = useCallback(() => {
    if (!activeFile || !scanState?.redaction) return
    updateManualFor(activeFile.uploadId, () => ({
      draft: effective?.sanitized ?? scanState.redaction!.sanitized,
      dirty: false,
      validating: false,
      error: null,
      rescan: null,
    }))
  }, [activeFile, effective?.sanitized, scanState?.redaction, updateManualFor])

  const handleManualDraftChange = useCallback(
    (draft: string) => {
      if (!activeFile) return
      updateManualFor(activeFile.uploadId, (previous) =>
        previous ? { ...previous, draft, dirty: true, error: null } : previous,
      )
    },
    [activeFile, updateManualFor],
  )

  const validateManualEdit = useCallback(async () => {
    if (!activeFile || !manual || !scanState) return
    const fileId = activeFile.uploadId
    const draft = manual.draft
    updateManualFor(fileId, (previous) => (previous ? { ...previous, validating: true, error: null } : previous))
    const formatHint = scanState.result.format === 'har' || scanState.result.format === 'json' ? scanState.result.format : 'text'
    try {
      const result = await workerRescan({
        text: draft,
        fileName: activeFile.fileName,
        policy: buildScanPolicy(policyUi, activeProject),
        formatHint,
        documentId: `${fileId}:manual`,
        ...(activeFile.placeholderPrefix ? { placeholderPrefix: activeFile.placeholderPrefix } : {}),
      })
      const decisions: Record<string, FindingDecision> = {}
      for (const finding of result.findings) decisions[finding.id] = 'redact'
      const redaction = await workerRedact({ scanId: result.scanId, decisions, manualEditsRescanned: true })
      updateManualFor(fileId, (previous) =>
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
      updateManualFor(fileId, (previous) =>
        previous
          ? { ...previous, validating: false, error: error instanceof Error ? error.message : 'Re-scan failed.' }
          : previous,
      )
    }
  }, [activeFile, activeProject, manual, notify, policyUi, scanState, updateManualFor, workerRedact, workerRescan])

  const recomputeManualRescan = useCallback(
    async (fileId: string, decisions: Record<string, FindingDecision>, scanId: string) => {
      try {
        const redaction = await workerRedact({ scanId, decisions, manualEditsRescanned: true })
        updateManualFor(fileId, (previous) =>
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
        updateManualFor(fileId, (previous) =>
          previous && previous.rescan
            ? { ...previous, rescan: { ...previous.rescan, error: error instanceof Error ? error.message : 'Re-scan failed.' } }
            : previous,
        )
      }
    },
    [updateManualFor, workerRedact],
  )

  const handleManualFindingDecide = useCallback(
    (id: string, decision: FindingDecision) => {
      if (!activeFile || !manual?.rescan) return
      const fileId = activeFile.uploadId
      const finding = manual.rescan.result.findings.find((item) => item.id === id)
      if (decision === 'false-positive' && finding && !isAllowlistableFinding(finding)) {
        notify('Core secret rules cannot be allowlisted for model egress; redact this finding instead.')
        return
      }
      const decisions = { ...manual.rescan.decisions, [id]: decision }
      updateManualFor(fileId, (previous) =>
        previous && previous.rescan ? { ...previous, rescan: { ...previous.rescan, decisions } } : previous,
      )
      if (decision === 'false-positive' && finding) {
        const nextProject = addAllowlistForFindings(
          [{ ruleId: finding.ruleId, valueHash: finding.valueHash, label: finding.label }],
          activeProject,
        )
        if (nextProject !== activeProject) persistProjectDirect(nextProject)
      }
      void recomputeManualRescan(fileId, decisions, manual.rescan.scanId)
    },
    [activeFile, activeProject, addAllowlistForFindings, manual?.rescan, notify, persistProjectDirect, recomputeManualRescan, updateManualFor],
  )

  const handleManualRedactHigh = useCallback(() => {
    if (!activeFile || !manual?.rescan) return
    const fileId = activeFile.uploadId
    const decisions = { ...manual.rescan.decisions }
    for (const finding of manual.rescan.result.findings) {
      if (isBlockingFinding(finding)) decisions[finding.id] = 'redact'
    }
    updateManualFor(fileId, (previous) =>
      previous && previous.rescan ? { ...previous, rescan: { ...previous.rescan, decisions } } : previous,
    )
    void recomputeManualRescan(fileId, decisions, manual.rescan.scanId)
  }, [activeFile, manual?.rescan, recomputeManualRescan, updateManualFor])

  const bundleInputs = useMemo<BundleFileInput[] | null>(() => {
    if (!multiFile) return null
    const inputs: BundleFileInput[] = []
    for (const entry of evidenceEntries) {
      if (entry.state.scanning || entry.state.scanError) return null
      if (!entry.state.scanState || !entry.effective) return null
      inputs.push({
        fileName: entry.file.fileName,
        format: entry.state.scanState.result.format,
        sourceKind: entry.file.sourceKind,
        binaryLabel: entry.state.scanState.result.meta.binary?.label ?? null,
        effective: entry.effective,
      })
    }
    return inputs
  }, [evidenceEntries, multiFile])

  useEffect(() => {
    const token = bundleTokenRef.current + 1
    bundleTokenRef.current = token
    if (!multiFile || !bundleInputs || bundleInputs.length !== files.length) {
      setBundle(null)
      setBundleBuilding(false)
      setBundleError(null)
      return
    }
    setBundle(null)
    setBundleBuilding(true)
    setBundleError(null)
    void buildEvidenceBundle(bundleInputs)
      .then((result) => {
        if (bundleTokenRef.current !== token) return
        setBundle(result)
        setBundleBuilding(false)
      })
      .catch((error: unknown) => {
        if (bundleTokenRef.current !== token) return
        setBundle(null)
        setBundleError(error instanceof Error ? error.message : 'Could not build the combined evidence bundle.')
        setBundleBuilding(false)
      })
  }, [bundleInputs, files.length, multiFile])

  const outbound: EffectiveOutput | null = multiFile ? bundle : effective

  useEffect(() => {
    if (askingSince === null) return
    const tick = () => setElapsedSeconds(Math.max(0, Math.floor((Date.now() - askingSince) / 1000)))
    tick()
    const timer = window.setInterval(tick, 1000)
    return () => window.clearInterval(timer)
  }, [askingSince])

  const questionScanned =
    trimmedQuestion.length > 0 &&
    questionCheck.source === trimmedQuestion &&
    questionCheck.fingerprint === questionPolicyFingerprint
  const questionReady = questionScanned && questionCheck.status === 'ready'
  const questionChecking = trimmedQuestion.length > 0 && !questionScanned
  const questionCheckError = questionScanned && questionCheck.status === 'error' ? questionCheck.error : null
  const sanitizedQuestion = questionReady ? questionCheck.sanitized : ''
  const questionFindings = questionReady ? questionCheck.findings : []

  const selectedModelInfo = models.find((model) => model.id === selectedModel) ?? null

  const totalUnreviewedHigh = evidenceEntries.reduce((total, entry) => total + entry.unreviewedHigh, 0)
  const totalHighPending = evidenceEntries.reduce((total, entry) => total + entry.highPending, 0)
  const anyScanning = evidenceEntries.some((entry) => entry.state.scanning)
  const failedFiles = evidenceEntries.filter((entry) => entry.state.scanError)
  const anyManualDirty = evidenceEntries.some((entry) => entry.state.manual?.dirty === true)
  const anyManualValidating = evidenceEntries.some((entry) => entry.state.manual?.validating === true)
  const anyPostEditBlocked = evidenceEntries.some(
    (entry) =>
      entry.state.manual?.rescan?.redaction &&
      (entry.state.manual.rescan.redaction.remainingHighConfidence > 0 || entry.state.manual.rescan.redaction.unresolvedReview > 0),
  )
  const anyStaleManual = evidenceEntries.some(
    (entry) =>
      entry.state.manual &&
      !entry.state.manual.rescan &&
      entry.state.manual.draft !== (entry.state.scanState?.redaction?.sanitized ?? ''),
  )

  const hasFiles = files.length > 0
  const questionOnly = !hasFiles
  const blockers: string[] = []
  if (!config) blockers.push('Loading app configuration…')
  else if (config.aiMode === 'disabled') blockers.push(config.reason ?? 'AI sending is disabled on this deployment.')
  if (!selectedModelInfo) blockers.push('Choose a model from the catalog.')
  if (hasFiles) {
    if (anyScanning) blockers.push('Wait for all local scans to finish.')
    if (failedFiles.length > 0) {
      blockers.push(`Resolve local scan errors in ${failedFiles.map((entry) => entry.file.fileName).join(', ')}.`)
    }
    if (totalUnreviewedHigh > 0) {
      blockers.push(
        `Review ${totalUnreviewedHigh} unreviewed blocking finding${totalUnreviewedHigh === 1 ? '' : 's'}${multiFile ? ' across all loaded files' : ''}.`,
      )
    } else if (totalHighPending > 0) {
      blockers.push('Blocking high-confidence findings must be redacted; false-positive allowlists cannot bypass core secret rules.')
    }
    if (evidenceEntries.some((entry) => entry.state.redactionLoading && !entry.effective)) {
      blockers.push('Building the sanitized preview and audit…')
    }
    if (anyManualDirty) blockers.push('Validate and re-scan manual edits before sending.')
    if (anyManualValidating) blockers.push('Wait for the manual edit re-scans to finish.')
    if (anyPostEditBlocked) blockers.push('Resolve the post-edit findings before sending.')
    if (anyStaleManual) blockers.push('Re-scan the edited output before sending.')
    const maxAttachmentBytes = (config?.maxAttachmentMb ?? 20) * 1024 * 1024
    if (multiFile) {
      if (bundleBuilding && !bundle) blockers.push('Building combined sanitized evidence bundle…')
      if (bundleError) blockers.push(`Could not build the combined evidence bundle: ${bundleError}`)
      if (bundle && bundle.audit.sanitizedBytes > maxAttachmentBytes) {
        blockers.push(
          `Combined sanitized bundle is ${formatBytes(bundle.audit.sanitizedBytes)}, above the ${config?.maxAttachmentMb ?? 20} MiB OpenCode attachment limit. Remove a file or trim evidence before sending.`,
        )
      }
    }
    if (!outbound && !(multiFile && (bundleBuilding || bundleError)) && !anyScanning && failedFiles.length === 0) {
      blockers.push(multiFile ? 'The combined sanitized evidence bundle is not ready yet.' : 'The sanitized payload is not ready yet.')
    }
  }
  if (!trimmedQuestion) blockers.push('Enter a question for the model.')
  else if (questionCheckError) blockers.push(`Could not check the question text for secrets: ${questionCheckError}`)
  else if (!questionReady) blockers.push('Checking question text locally for secrets…')
  if (!approval) blockers.push('Tick the explicit approval checkbox.')
  if (asking) blockers.push('Waiting for the previous answer.')
  const canSend = blockers.length === 0

  const handleSend = useCallback(async () => {
    const output = multiFile ? bundle : effective
    const singleFile = multiFile ? null : activeFile
    if (!canSend || !config || !sanitizedQuestion) return
    if (!questionOnly && !output) return
    if (!questionOnly && !multiFile && (!singleFile || !scanState)) return
    const policy = buildScanPolicy(policyUi, activeProject)
    const allowlistHashes = [
      ...new Set([
        ...(questionOnly ? [] : evidenceEntries.flatMap((entry) => entry.effective?.allowlistHashes ?? [])),
        ...activeProject.allowlist.map((entry) => entry.valueHash),
      ]),
    ]
    const sentQuestion = sanitizedQuestion
    const originalQuestion = trimmedQuestion
    const basePayload: AiRequestPayload = {
      question: sentQuestion,
      model: selectedModel,
      project: activeProject.name,
      sessionId: activeSessionId,
      fileName: questionOnly
        ? QUESTION_ONLY_FILE_NAME
        : multiFile
          ? (output?.audit.fileName ?? 'evidence-bundle.txt')
          : (singleFile?.fileName ?? output?.audit.fileName ?? 'evidence.txt'),
      format: questionOnly ? 'text' : multiFile ? 'text' : (scanState?.result.format ?? 'text'),
      approval: {
        approved: approval,
        approvedAt: new Date().toISOString(),
        unreviewedHighConfidence: 0,
      },
    }
    let payload: AiRequestPayload
    if (config.demoMode) {
      if (questionOnly) {
        payload = { ...basePayload }
      } else if (output) {
        // Demo requests never carry file content, hashes, custom regex patterns or
        // allowlist hashes — only the user-authored question and summary metadata.
        const demoAudit: AuditSummary = {
          ...output.audit,
          originalBytes: 0,
          sanitizedBytes: 0,
          originalSha256: '',
          sanitizedSha256: '',
          policy: {
            ...output.audit.policy,
            customRules: [],
            allowlistCount: activeProject.allowlist.length,
          },
        }
        delete demoAudit.bundle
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
        return
      }
    } else if (questionOnly) {
      payload = {
        ...basePayload,
        policy: {
          profile: policy.profile,
          pii: policy.pii,
          entropy: policy.entropy,
          customRules: policy.customRules,
          allowlistCount: activeProject.allowlist.length,
        },
        allowlistHashes,
      }
    } else if (output) {
      payload = {
        ...basePayload,
        content: output.sanitized,
        sha256: output.sha256,
        originalSha256: output.audit.originalSha256,
        originalBytes: output.audit.originalBytes,
        policy: {
          profile: policy.profile,
          pii: policy.pii,
          entropy: policy.entropy,
          customRules: policy.customRules,
          allowlistCount: allowlistHashes.length,
        },
        allowlistHashes,
        audit: output.audit,
      }
    } else {
      return
    }
    setAsking(true)
    setAskingSince(Date.now())
    setElapsedSeconds(0)
    setAnswerError(null)
    setQuestion('')
    setChatMessages((previous) => [...previous, { role: 'user', content: sentQuestion }, { role: 'assistant', content: '' }])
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
            if (last && last.role === 'assistant') {
              next[next.length - 1] = {
                ...last,
                content: event.answer,
                ...(event.images && event.images.length > 0 ? { images: event.images } : {}),
              }
            }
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
      setQuestion(originalQuestion)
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
    activeFile,
    activeProject,
    activeSessionId,
    approval,
    bundle,
    canSend,
    config,
    effective,
    evidenceEntries,
    multiFile,
    policyUi,
    questionOnly,
    refreshSessions,
    sanitizedQuestion,
    scanState,
    selectedModel,
    trimmedQuestion,
  ])

  const handleStop = useCallback(() => {
    askAbortRef.current?.abort()
  }, [])

  const handleDownloadSanitized = useCallback(() => {
    if (!effective || !activeFile) return
    const binary = Boolean(scanState?.result.meta.binary)
    const name = binary ? binaryReportDownloadName(activeFile.fileName) : redactedDownloadName(activeFile.fileName)
    const mime =
      !binary && (scanState?.result.format === 'har' || scanState?.result.format === 'json')
        ? 'application/json;charset=utf-8'
        : 'text/plain;charset=utf-8'
    downloadText(name, effective.sanitized, mime)
    notify(`Downloaded ${name}`)
  }, [activeFile, effective, notify, scanState?.result.format, scanState?.result.meta.binary])

  const handleCopySanitized = useCallback(async () => {
    if (!effective) return
    const ok = await copyText(effective.sanitized)
    notify(ok ? 'Sanitized payload copied to clipboard.' : 'Clipboard is unavailable in this browser context.')
  }, [effective, notify])

  const handleDownloadAudit = useCallback(() => {
    if (!effective || !activeFile) return
    const reportName = scanState?.result.meta.binary
      ? binaryReportDownloadName(activeFile.fileName)
      : redactedDownloadName(activeFile.fileName)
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
  }, [activeFile, config?.appVersion, effective, notify, scanState?.result.meta.binary])

  const handleCopyBundle = useCallback(async () => {
    if (!bundle) return
    const ok = await copyText(bundle.sanitized)
    notify(ok ? 'Combined sanitized bundle copied to clipboard.' : 'Clipboard is unavailable in this browser context.')
  }, [bundle, notify])

  const handleDownloadBundle = useCallback(() => {
    if (!bundle) return
    const name = bundle.audit.fileName
    downloadText(name, bundle.sanitized, 'text/plain;charset=utf-8')
    notify(`Downloaded ${name}`)
  }, [bundle, notify])

  const handleDownloadBundleAudit = useCallback(() => {
    if (!bundle) return
    const base = bundle.audit.fileName.replace(/\.[^.]+$/, '')
    downloadText(
      `${base}.audit.json`,
      JSON.stringify(
        {
          tool: 'ai-gag',
          version: config?.appVersion ?? '0.1.0',
          exportedAt: new Date().toISOString(),
          audit: bundle.audit,
        },
        null,
        2,
      ),
      'application/json;charset=utf-8',
    )
    notify('Downloaded bundle audit summary (no secret values).')
  }, [bundle, config?.appVersion, notify])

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

  const handleSelectFile = useCallback((id: string) => {
    setActiveFileId(id)
    setReviewOpen(false)
  }, [])

  const handleRemoveFile = useCallback(
    (id: string) => {
      const remaining = files.filter((item) => item.uploadId !== id)
      const state = fileStates[id]
      const scanIds = [state?.scanState?.result.scanId, state?.manual?.rescan?.scanId].filter(
        (scanId): scanId is string => typeof scanId === 'string',
      )
      if (scanIds.length > 0) void workerDiscard(scanIds).catch(() => undefined)
      scanTokensRef.current.delete(id)
      redactionTokensRef.current.delete(id)
      if (remaining.length === 0) nextFileOrdinalRef.current = 1
      setFiles(remaining)
      setFileStates((previous) => {
        const next = { ...previous }
        delete next[id]
        return next
      })
      if (activeFileId === id) setActiveFileId(remaining[0]?.uploadId ?? null)
      setUploadError(null)
      setBundle(null)
      setBundleBuilding(false)
      setBundleError(null)
      resetConversationForEvidence()
    },
    [activeFileId, fileStates, files, resetConversationForEvidence, workerDiscard],
  )

  const handleClearAll = useCallback(() => {
    const scanIds: string[] = []
    for (const item of files) {
      const state = fileStates[item.uploadId]
      if (state?.scanState?.result.scanId) scanIds.push(state.scanState.result.scanId)
      if (state?.manual?.rescan?.scanId) scanIds.push(state.manual.rescan.scanId)
      scanTokensRef.current.delete(item.uploadId)
      redactionTokensRef.current.delete(item.uploadId)
    }
    if (scanIds.length > 0) void workerDiscard(scanIds).catch(() => undefined)
    nextFileOrdinalRef.current = 1
    setFiles([])
    setFileStates({})
    setActiveFileId(null)
    setUploadError(null)
    setBundle(null)
    setBundleBuilding(false)
    setBundleError(null)
    resetConversationForEvidence()
  }, [fileStates, files, resetConversationForEvidence, workerDiscard])

  const evidenceListItems: EvidenceListItem[] = evidenceEntries.map((entry) => ({
    file: entry.file,
    scanResult: entry.state.scanState?.result ?? null,
    scanning: entry.state.scanning,
    scanProgress: entry.state.scanProgress,
    scanError: entry.state.scanError,
    redactionLoading: entry.state.redactionLoading,
    manualDirty: entry.state.manual?.dirty === true || entry.state.manual?.validating === true,
    unreviewedHigh: entry.unreviewedHigh,
    highPending: entry.highPending,
  }))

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
            items={evidenceListItems}
            activeFileId={activeEntry?.file.uploadId ?? null}
            maxFiles={MAX_EVIDENCE_FILES}
            uploadError={uploadError}
            onLoadInputs={handleLoadInputs}
            onSelectFile={handleSelectFile}
            onRemoveFile={handleRemoveFile}
            onClearAll={handleClearAll}
            onRedactAllHigh={handleRedactAllHigh}
          />

          {files.length > 0 ? (
            <PolicyPanel
              policy={policyUi}
              onPolicyChange={handlePolicyChange}
              project={activeProject}
              onProjectChange={handleProjectChange}
            />
          ) : null}

          {scanState ? (
            <FindingsPanel
              fileName={activeFile?.fileName ?? null}
              result={scanState.result}
              decisions={scanState.decisions}
              onDecide={handleDecide}
              onOpenReview={() => setReviewOpen(true)}
            />
          ) : null}

          {scanState ? (
            <PreviewPanel
              fileName={activeFile?.fileName ?? scanState.result.meta.fileName}
              binaryInfo={scanState.result.meta.binary ?? null}
              locked={locked}
              unreviewedHigh={highPending}
              redactionLoading={redactionLoading}
              effective={effective}
              fallbackPreview={scanState.redaction?.preview ?? null}
              manual={manual}
              manualValidateDisabled={!activeFile || manual?.draft === scanState.redaction?.sanitized}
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
                if (activeFile) updateManualFor(activeFile.uploadId, () => null)
              }}
              onDownloadSanitized={handleDownloadSanitized}
              onCopySanitized={() => void handleCopySanitized()}
              onDownloadAudit={handleDownloadAudit}
            />
          ) : null}

          {multiFile ? (
            <BundlePanel
              bundle={bundle}
              building={bundleBuilding}
              error={bundleError}
              fileCount={files.length}
              onCopy={() => void handleCopyBundle()}
              onDownload={handleDownloadBundle}
              onDownloadAudit={handleDownloadBundleAudit}
            />
          ) : null}

          <AskPanel
            config={config}
            selectedModelInfo={selectedModelInfo}
            question={question}
            sanitizedQuestion={sanitizedQuestion}
            questionFindings={questionFindings}
            questionChecking={questionChecking}
            questionCheckError={questionCheckError}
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
            effective={outbound}
            activeSessionId={activeSessionId}
            fileCount={files.length}
            onCopyAnswer={() => void handleCopyAnswer()}
          />
          {chatLoading ? <div className="muted small loading-history">Loading session history…</div> : null}
          {lastAudit && activeSessionId ? (
            <p className="fine-print audit-footnote">
              {lastAudit.sanitizedSha256 ? (
                <>
                  Active session audit: {formatNumber(lastAudit.counts.redacted)} redacted, {formatNumber(lastAudit.counts.kept)} kept,{' '}
                  {formatNumber(lastAudit.counts.falsePositive)} false positive · sha256:{lastAudit.sanitizedSha256.slice(0, 16)}…
                </>
              ) : (
                'Question-only session · no evidence file attached.'
              )}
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
        fileName={activeFile?.fileName ?? null}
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
