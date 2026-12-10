import { useEffect, useMemo, useRef, useState } from 'react'
import { registerPersona, updatePersona } from '../../actions.ts'
import {
  registerBrowserSessionPersona,
  updateBrowserSessionPersonaAction,
} from '../../actions-auth-capture.ts'
import { canonicalPersonaLoginAdapter } from '../../domain.ts'
import type { PersonaAuthKind, PersonaLoginAdapter, PersonaPrivilege, PublicPersona } from '../../domain.ts'
import { cn } from '../../lib/cn.ts'
import { parseCurlOrHeaderInput } from '../../shared/curl-parse.ts'
import { useAction } from '../common.tsx'
import { Icon } from '../run/icons.tsx'
import { Button } from '../ui/button.tsx'
import { Dialog, DialogBody, DialogContent, DialogHeader, DialogTitle } from '../ui/dialog.tsx'
import { PersonaCaptureBrowserPanel } from './PersonaCaptureBrowserPanel.tsx'
import { PersonaCredentialsStep } from './PersonaCredentialsStep.tsx'
import { PersonaAccountStep, PersonaFormFooter, PersonaMethodStep, PersonaStepper } from './PersonaFormSteps.tsx'
import {
  blankFormBaseline,
  buildProjectDefaultOrigins,
  EMPTY_ASSETS,
  isCapturedBrowserSessionPersona,
  parseOriginList,
  personaSaveGate,
  personaStepLabels,
  readLastAuthMode,
  rememberAuthMode,
  resolveInitialMode,
  stepPersonaFlow,
} from './persona-form-model.ts'
import type {
  CaptureSummary,
  PersonaFormBaseline,
  PersonaStep,
  StaticCredentialKind,
  UniversalAuthMode,
} from './persona-form-model.ts'
import type { ProjectLoaderData } from './types.ts'
import { usePersonaCaptureBrowser, usePersonaCaptureStream } from './usePersonaCaptureBrowser.ts'

// Pure model / helpers live in persona-form-model.ts; this module stays the public entry point.
export {
  buildProjectDefaultOrigins,
  PERSONA_LAST_METHOD_KEY,
  parseStoredAuthMode,
  personaSaveGate,
  personaStepLabels,
  stepPersonaFlow,
} from './persona-form-model.ts'
export type { PersonaStep, StaticCredentialKind, UniversalAuthMode } from './persona-form-model.ts'

interface Props {
  open: boolean
  onClose: () => void
  project: ProjectLoaderData['project']
  assets?: readonly ProjectLoaderData['assets'][number][]
  existingPersonas: readonly Pick<PublicPersona, 'handle' | 'roleLabel'>[]
  editingPersona?: PublicPersona | null
  onCreated: (created: { id: string; handle: string }) => void
  submitLabel?: string
}

export function deriveUniqueHandle(
  label: string,
  existingHandles: readonly string[],
): string {
  const base = label
    .toLowerCase()
    .trim()
    .replace(/[^a-z0-9_-]+/g, '-')
    .replace(/^[^a-z0-9]+/, '')
    .replace(/-+$/g, '')
    .slice(0, 48) || 'account'

  const taken = new Set(existingHandles.map(h => h.toLowerCase()))
  if (!taken.has(base)) return base

  for (let n = 2; n < 10_000; n += 1) {
    const suffix = `-${n}`
    const candidate = `${base.slice(0, 48 - suffix.length).replace(/-+$/g, '') || 'account'}${suffix}`
    if (!taken.has(candidate)) return candidate
  }
  return `${base.slice(0, 39)}-${Date.now().toString(36).slice(-8)}`
}

export function suggestNextAccountLabel(
  existingPersonas: readonly Pick<PublicPersona, 'handle' | 'roleLabel'>[],
): string {
  const handles = new Set(existingPersonas.map(p => p.handle.toLowerCase()))
  const labels = existingPersonas.map(p => p.roleLabel.trim().toLowerCase())

  const isTaken = (token: string): boolean => {
    const lower = token.toLowerCase()
    if (handles.has(`user-${lower}`) || handles.has(`user_${lower}`)) return true
    const re = new RegExp(`^user\\s+${lower}(?:$|[^a-z0-9])`, 'i')
    return labels.some(l => re.test(l))
  }

  for (let code = 65; code <= 90; code += 1) {
    const letter = String.fromCharCode(code)
    if (!isTaken(letter)) return `User ${letter}`
  }

  for (let n = 1; n < 10_000; n += 1) {
    const token = String(n)
    if (!isTaken(token)) return `User ${token}`
  }
  return 'User'
}

export function PersonaFormModal({
  open,
  onClose,
  project,
  assets = EMPTY_ASSETS,
  existingPersonas,
  editingPersona = null,
  onCreated,
  submitLabel = 'Save test account',
}: Props) {
  const defaultProjectOrigins = useMemo(
    () => buildProjectDefaultOrigins(project, assets),
    [project.seeds, project.defaultScope, assets],
  )
  const [authMode, setAuthMode] = useState<UniversalAuthMode>('browser_session')
  const [staticKind, setStaticKind] = useState<StaticCredentialKind>('cookie')
  const [loginAdapter, setLoginAdapter] = useState<PersonaLoginAdapter>('browser_session')
  const [loginEmail, setLoginEmail] = useState('')
  const [loginUrl, setLoginUrl] = useState('')
  const [verifyOrigin, setVerifyOrigin] = useState('')
  const [verifyPath, setVerifyPath] = useState('')
  const [idpOriginsText, setIdpOriginsText] = useState('')
  const [selectedStartOrigin, setSelectedStartOrigin] = useState(() => defaultProjectOrigins[0] ?? '')
  const [roleLabel, setRoleLabel] = useState(() => suggestNextAccountLabel(existingPersonas))
  const [tenantRef, setTenantRef] = useState('')
  const [privilege, setPrivilege] = useState<PersonaPrivilege | ''>('')
  const [headerName, setHeaderName] = useState('')
  const [origins, setOrigins] = useState(() => defaultProjectOrigins.join('\n'))
  const [secret, setSecret] = useState('')
  const [secretError, setSecretError] = useState('')
  const [curlPaste, setCurlPaste] = useState('')
  const [curlNote, setCurlNote] = useState('')
  const [advancedOpen, setAdvancedOpen] = useState(false)
  // Any edit away from the opening values (or a pasted secret / captured session)
  // makes a backdrop click non-dismissing.
  const [formBaseline, setFormBaseline] = useState<PersonaFormBaseline>(
    () => blankFormBaseline(suggestNextAccountLabel(existingPersonas), defaultProjectOrigins),
  )

  // Browser Session live-capture (server-side escrow captureToken) & explicit storageState import state
  const [capturedToken, setCapturedToken] = useState('')
  const [importedStorageStateJson, setImportedStorageStateJson] = useState('')
  const [capturedSummary, setCapturedSummary] = useState<CaptureSummary | null>(null)
  const [importOpen, setImportOpen] = useState(false)
  const [importJsonText, setImportJsonText] = useState('')
  const [importNote, setImportNote] = useState('')
  const [step, setStep] = useState<PersonaStep>(1)
  const [stepDirection, setStepDirection] = useState<1 | -1>(1)
  const methodRadioRef = useRef<HTMLButtonElement | null>(null)

  const roleLabelRef = useRef<HTMLInputElement | null>(null)
  const submitErrorRef = useRef<HTMLParagraphElement | null>(null)
  const personaAction = useAction()

  const startingHostOptions = useMemo(() => {
    const combined = [...parseOriginList(origins), ...defaultProjectOrigins]
    const seen = new Set<string>()
    const result: string[] = []
    for (const item of combined) {
      if (!item || seen.has(item)) continue
      seen.add(item)
      result.push(item)
    }
    return result
  }, [origins, defaultProjectOrigins])

  const effectiveStartOrigin = startingHostOptions.includes(selectedStartOrigin)
    ? selectedStartOrigin
    : (startingHostOptions[0] ?? '')

  const capture = usePersonaCaptureBrowser({
    project,
    origins,
    idpOriginsText,
    effectiveStartOrigin,
    defaultProjectOrigins,
    setAdvancedOpen,
    setOrigins,
    setVerifyOrigin,
    setSelectedStartOrigin,
    setVerifyPath,
    setIdpOriginsText,
    setCapturedToken,
    setImportedStorageStateJson,
    setImportJsonText,
    setCapturedSummary,
  })
  const {
    activeCapture,
    captureBusy,
    captureError,
    setCaptureError,
    setBrowserNavError,
    cancelActiveCaptureSession,
    handleStartInteractiveCapture,
  } = capture
  useEffect(() => {
    // A pasted/parsed secret or a different auth method makes the inline secret error stale.
    setSecretError('')
  }, [authMode, staticKind, loginAdapter, secret])
  useEffect(() => {
    if (!personaAction.error) return
    submitErrorRef.current?.scrollIntoView({ block: 'nearest' })
    submitErrorRef.current?.focus()
  }, [personaAction.error])

  const isBrowserSessionMode = authMode === 'browser_session'
  const isImported = authMode === 'automated_login' && loginAdapter === 'imported'
  const effectiveAuthKind: PersonaAuthKind = authMode === 'header_cookie' ? staticKind : 'login'

  const editingIsLogin = editingPersona?.authKind === 'login'
  const editingIsBrowserSession = Boolean(editingPersona && editingIsLogin && isCapturedBrowserSessionPersona(editingPersona))
  const editingIsImported = editingIsLogin && canonicalPersonaLoginAdapter(editingPersona?.loginConfig?.adapter) === 'imported'

  const keepingSameAuthKind = Boolean(
    editingPersona &&
    (
      (isBrowserSessionMode && editingIsBrowserSession) ||
      (authMode === 'header_cookie' && editingPersona.authKind === staticKind) ||
      (authMode === 'automated_login' && editingPersona.authKind === 'login' && !editingIsBrowserSession &&
        editingIsImported === isImported)
    ),
  )
  const secretRequired = !keepingSameAuthKind

  useEffect(() => () => {
    void cancelActiveCaptureSession()
  }, [])

  // Initialize the stepper only when a new form session starts (closed→open,
  // a different project, or a different target persona). Background loader
  // refreshes re-create `defaultProjectOrigins` / `existingPersonas` /
  // `editingPersona` references while open and must not reset in-progress input.
  const openKey = open ? `${project.id}:${editingPersona?.id ?? 'new'}` : null
  const openKeyRef = useRef<string | null>(null)
  useEffect(() => {
    if (openKeyRef.current === openKey) return
    openKeyRef.current = openKey
    if (openKey === null) {
      void cancelActiveCaptureSession()
      return
    }
    const init = resolveInitialMode(editingPersona)
    setStep(1)
    setStepDirection(1)
    setAuthMode(editingPersona ? init.mode : (readLastAuthMode() ?? init.mode))
    setStaticKind(init.staticKind)
    setLoginAdapter(init.adapter)
    setCaptureError('')
    setBrowserNavError('')
    setCapturedToken('')
    setImportedStorageStateJson('')
    setCapturedSummary(null)
    setImportOpen(false)
    setImportJsonText('')
    setImportNote('')
    if (editingPersona) {
      setRoleLabel(editingPersona.roleLabel)
      setTenantRef(editingPersona.tenantRef ?? '')
      setPrivilege(editingPersona.privilege ?? '')
      setLoginEmail(editingPersona.loginConfig?.email ?? '')
      setLoginUrl(editingPersona.loginConfig?.loginUrl ?? '')
      const cfg = editingPersona.loginConfig
      const nextVerifyOrigin = typeof cfg?.verifyOrigin === 'string' ? cfg.verifyOrigin : ''
      setVerifyOrigin(nextVerifyOrigin)
      setVerifyPath(typeof cfg?.verifyPath === 'string' ? cfg.verifyPath : '')
      setIdpOriginsText(Array.isArray(cfg?.idpOrigins) ? cfg.idpOrigins.join('\n') : '')
      setHeaderName(editingPersona.headerName ?? '')
      setOrigins(editingPersona.originAllowlist.join('\n'))
      setFormBaseline({
        roleLabel: editingPersona.roleLabel,
        origins: editingPersona.originAllowlist.join('\n'),
        tenantRef: editingPersona.tenantRef ?? '',
        loginEmail: editingPersona.loginConfig?.email ?? '',
        loginUrl: editingPersona.loginConfig?.loginUrl ?? '',
        headerName: editingPersona.headerName ?? '',
      })
      setSelectedStartOrigin(
        (nextVerifyOrigin && editingPersona.originAllowlist.includes(nextVerifyOrigin))
          ? nextVerifyOrigin
          : (editingPersona.originAllowlist[0] ?? defaultProjectOrigins[0] ?? ''),
      )
      setSecret('')
      setCurlPaste('')
      setCurlNote('')
      setAdvancedOpen(false)
      return
    }
    const nextRoleLabel = suggestNextAccountLabel(existingPersonas)
    setRoleLabel(nextRoleLabel)
    setFormBaseline(blankFormBaseline(nextRoleLabel, defaultProjectOrigins))
    setTenantRef('')
    setPrivilege('')
    setHeaderName('')
    setLoginEmail('')
    setLoginUrl('')
    setVerifyOrigin('')
    setVerifyPath('')
    setIdpOriginsText('')
    setOrigins(defaultProjectOrigins.join('\n'))
    setSelectedStartOrigin(defaultProjectOrigins[0] ?? '')
    setSecret('')
    setCurlPaste('')
    setCurlNote('')
    setAdvancedOpen(false)
  }, [openKey, defaultProjectOrigins, existingPersonas, editingPersona])

  usePersonaCaptureStream(capture)

  function resetForm() {
    void cancelActiveCaptureSession()
    const nextRoleLabel = suggestNextAccountLabel(existingPersonas)
    setRoleLabel(nextRoleLabel)
    setFormBaseline(blankFormBaseline(nextRoleLabel, defaultProjectOrigins))
    setTenantRef('')
    setPrivilege('')
    setHeaderName('')
    setAuthMode('browser_session')
    setStaticKind('cookie')
    setLoginAdapter('browser_session')
    setLoginEmail('')
    setLoginUrl('')
    setVerifyOrigin('')
    setVerifyPath('')
    setIdpOriginsText('')
    setOrigins(defaultProjectOrigins.join('\n'))
    setSelectedStartOrigin(defaultProjectOrigins[0] ?? '')
    setSecret('')
    setSecretError('')
    setCurlPaste('')
    setCurlNote('')
    setCapturedToken('')
    setImportedStorageStateJson('')
    setCapturedSummary(null)
    setImportOpen(false)
    setImportJsonText('')
    setImportNote('')
    setCaptureError('')
    setBrowserNavError('')
    setAdvancedOpen(false)
  }

  function applyCurlParse(rawText: string) {
    const parsed = parseCurlOrHeaderInput(rawText)
    if (!parsed?.recommended) {
      setCurlNote('Could not detect a Cookie:, Authorization: Bearer, or custom auth header.')
      return
    }
    setAuthMode('header_cookie')
    setStaticKind(parsed.recommended.authKind)
    if (parsed.recommended.headerName) setHeaderName(parsed.recommended.headerName)
    if (parsed.origin && !origins.includes(parsed.origin)) {
      setOrigins(prev => prev.trim() ? `${prev.trim()}\n${parsed.origin}` : parsed.origin!)
    }
    setSecret(parsed.recommended.secret)
    setCurlPaste('')
    setCurlNote(parsed.recommended.summary)
  }

  function validateAndStageStorageStateJson(rawText: string) {
    const trimmed = rawText.trim()
    if (!trimmed) {
      setImportNote('Paste or select a Playwright storageState.json file.')
      return
    }
    try {
      const parsed = JSON.parse(trimmed) as Record<string, unknown>
      const inner = parsed.kind === 'browser_session' && parsed.storageState && typeof parsed.storageState === 'object'
        ? (parsed.storageState as { cookies?: unknown[]; origins?: unknown[] })
        : (parsed as { cookies?: unknown[]; origins?: unknown[] })
      const cookies = Array.isArray(inner.cookies) ? inner.cookies : []
      const originList = Array.isArray(inner.origins) ? inner.origins : []
      if (!cookies.length && !originList.length) {
        setImportNote('JSON must contain a Playwright storageState with "cookies" and/or "origins".')
        return
      }
      const allowlist = origins.split(/[\s,]+/).filter(Boolean)
      const firstOrigin = allowlist[0] || project.seeds[0] || ''
      setCapturedToken('')
      setImportedStorageStateJson(trimmed)
      setCapturedSummary({
        targetOrigin: firstOrigin,
        capturedAt: Date.now(),
        cookieCount: cookies.length,
        originCount: originList.length,
        hasAuthorizationHeader: Boolean(
          parsed.observedHeaders && typeof parsed.observedHeaders === 'object' &&
          'Authorization' in (parsed.observedHeaders as Record<string, unknown>),
        ),
      })
      setImportNote(`Staged storageState.json (${cookies.length} cookies across ${originList.length} origin${originList.length === 1 ? '' : 's'}).`)
      setCaptureError('')
    } catch {
      setImportNote('Invalid JSON — export storageState.json from Playwright or DevTools.')
    }
  }

  function goToStep(next: PersonaStep) {
    if (next === step) return
    setStepDirection(next > step ? 1 : -1)
    setStep(next)
    requestAnimationFrame(() => {
      if (next === 1) roleLabelRef.current?.focus()
      else if (next === 2) methodRadioRef.current?.focus()
    })
  }

  function selectAuthMode(mode: UniversalAuthMode) {
    if (mode !== 'browser_session') void cancelActiveCaptureSession()
    setAuthMode(mode)
    setCaptureError('')
    if (!editingPersona) rememberAuthMode(mode)
  }

  function handleSubmit(event: React.FormEvent) {
    event.preventDefault()
    if (step < 3) {
      goToStep(stepPersonaFlow(step, 1))
      return
    }
    const cleanLabel = roleLabel.trim() || suggestNextAccountLabel(existingPersonas)
    const cleanTenantRef = tenantRef.trim() || null
    const cleanPrivilege: PersonaPrivilege | null = privilege || null
    const generatedHandle = deriveUniqueHandle(
      cleanLabel,
      existingPersonas.map(p => p.handle),
    )
    const allowlist = origins.split(/[\s,]+/).filter(Boolean)
    if (allowlist.length === 0) {
      setAdvancedOpen(true)
    }

    // Mode 1: Universal Browser Session (server-side escrowed captureToken or explicit storageState.json import)
    if (isBrowserSessionMode) {
      const token = capturedToken.trim()
      const storageState = token ? '' : (importedStorageStateJson.trim() || importJsonText.trim())
      if (!keepingSameAuthKind && !token && !storageState) {
        setCaptureError('Sign in with the embedded browser or import a storageState.json file first.')
        return
      }
      const cleanVerifyOrigin = verifyOrigin.trim()
      const cleanVerifyPath = verifyPath.trim()
      const parsedIdpOrigins = parseOriginList(idpOriginsText)
      const saveBrowserMeta = async (personaId: string) => {
        if (!cleanVerifyOrigin && parsedIdpOrigins.length === 0 && !editingPersona) return
        const res = await fetch('/_kovo/auth-capture/persona-config', {
          method: 'POST',
          credentials: 'same-origin',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({
            projectId: project.id,
            personaId,
            verifyOrigin: cleanVerifyOrigin || null,
            ...(cleanVerifyPath ? { verifyPath: cleanVerifyPath } : {}),
            idpOrigins: parsedIdpOrigins,
          }),
        })
        if (!res.ok) {
          const errPayload = await res.json().catch(() => ({})) as { error?: string }
          throw new Error(errPayload.error || `Could not save browser session verification settings (HTTP ${res.status}).`)
        }
      }
      if (editingPersona) {
        void personaAction.submit(async () => {
          const updated = await updateBrowserSessionPersonaAction({ data: {
            requestId: crypto.randomUUID(),
            projectId: project.id,
            personaId: editingPersona.id,
            roleLabel: cleanLabel,
            tenantRef: cleanTenantRef,
            privilege: cleanPrivilege,
            originAllowlist: allowlist,
            ...(token ? { captureToken: token } : storageState ? { storageState } : {}),
            ...(cleanVerifyPath ? { verifyPath: cleanVerifyPath } : {}),
          } })
          await saveBrowserMeta(updated.id)
          return updated
        }, updated => {
          resetForm()
          onClose()
          onCreated(updated)
        })
        return
      }
      void personaAction.submit(async () => {
        const created = await registerBrowserSessionPersona({ data: {
          requestId: crypto.randomUUID(),
          projectId: project.id,
          handle: generatedHandle,
          roleLabel: cleanLabel,
          tenantRef: cleanTenantRef,
          privilege: cleanPrivilege,
          originAllowlist: allowlist,
          ...(token ? { captureToken: token } : { storageState }),
          ...(cleanVerifyPath ? { verifyPath: cleanVerifyPath } : {}),
          canaryMarkers: [],
        } })
        await saveBrowserMeta(created.id)
        return created
      }, created => {
        resetForm()
        onClose()
        onCreated(created)
      })
      return
    }

    // Mode 2 (Header / Cookie / cURL) & Mode 3 (Automated Login CI / Staging)
    if (secretRequired && !secret.trim()) {
      setSecretError(effectiveAuthKind === 'login' && !isImported ? 'Enter the account password.' : 'Enter the credential secret.')
      requestAnimationFrame(() => {
        const el = document.querySelector<HTMLInputElement>('[data-slot="persona-form"] [name="secret"]')
        el?.scrollIntoView({ block: 'nearest' })
        el?.focus()
      })
      return
    }
    const loginUrlRaw = loginUrl.trim()
    if (editingPersona) {
      void personaAction.submit(() => updatePersona({ data: {
        requestId: crypto.randomUUID(),
        projectId: project.id,
        personaId: editingPersona.id,
        roleLabel: cleanLabel,
        tenantRef: cleanTenantRef,
        privilege: cleanPrivilege,
        originAllowlist: allowlist,
        authKind: effectiveAuthKind,
        ...(effectiveAuthKind === 'header' && headerName ? { headerName } : {}),
        ...(effectiveAuthKind === 'login' ? {
          loginConfig: {
            adapter: loginAdapter,
            ...(!isImported ? { email: loginEmail.trim() } : {}),
            ...(loginUrlRaw ? { loginUrl: loginUrlRaw } : {}),
          },
        } : {}),
        ...(secret.trim() ? { secret } : {}),
      } }), updated => {
        resetForm()
        onClose()
        onCreated(updated)
      })
      return
    }
    void personaAction.submit(() => registerPersona({ data: {
      requestId: crypto.randomUUID(),
      projectId: project.id,
      handle: generatedHandle,
      roleLabel: cleanLabel,
      tenantRef: cleanTenantRef,
      privilege: cleanPrivilege,
      originAllowlist: allowlist,
      authKind: effectiveAuthKind,
      ...(effectiveAuthKind === 'header' && headerName ? { headerName } : {}),
      ...(effectiveAuthKind === 'login' ? {
        loginConfig: {
          adapter: loginAdapter,
          ...(!isImported ? { email: loginEmail.trim() } : {}),
          ...(loginUrlRaw ? { loginUrl: loginUrlRaw } : {}),
        },
      } : {}),
      secret,
      canaryMarkers: [],
    } }), created => {
      resetForm()
      onClose()
      onCreated(created)
    })
  }

  const stepLabels = personaStepLabels(authMode)
  const saveGate = personaSaveGate({
    mode: authMode,
    hasCapturedToken: Boolean(capturedToken.trim()),
    hasStorageState: Boolean(importedStorageStateJson.trim() || importJsonText.trim()),
    keepsExistingSession: keepingSameAuthKind,
  })
  const currentFields: PersonaFormBaseline = { roleLabel, origins, tenantRef, loginEmail, loginUrl, headerName }
  const isDirty = [secret, curlPaste, capturedToken, importJsonText, importedStorageStateJson].some(v => v.trim() !== '')
    || (Object.keys(currentFields) as (keyof PersonaFormBaseline)[]).some(key => currentFields[key] !== formBaseline[key])

  return (
    <Dialog
      open={open}
      closeOnEscape={!personaAction.pending && !activeCapture}
      // A stray backdrop click must never kill a live sign-in session or drop pasted credentials.
      disablePointerDismissal={Boolean(activeCapture) || isDirty || personaAction.pending}
      onOpenChange={nextOpen => {
        if (!nextOpen && !personaAction.pending) {
          void cancelActiveCaptureSession()
          onClose()
        }
      }}
    >
      <DialogContent
        data-capture-active={activeCapture ? 'true' : 'false'}
        initialFocus={roleLabelRef}
        className={cn(
          // Size changes snap (no layout tween); only the enter/exit opacity+scale animates.
          'flex flex-col overflow-hidden p-0 transition-[opacity,scale] duration-[var(--d2)] ease-kovo',
          activeCapture
            ? 'h-[92vh] max-h-[92vh] w-[95vw] max-w-[1600px]'
            : 'mb-auto mt-[min(12vh,96px)] max-h-[calc(100vh-min(12vh,96px)-32px)] w-full max-w-[720px]',
        )}
      >
        {activeCapture ? (
          <PersonaCaptureBrowserPanel
            key="capture"
            capture={capture}
            activeCapture={activeCapture}
            roleLabel={roleLabel}
          />
        ) : (
          <form
            key="form"
            className="flex min-h-0 flex-1 flex-col transition-opacity duration-150 ease-kovo starting:opacity-0 motion-reduce:transition-none"
            onSubmit={handleSubmit}
            data-slot="persona-form"
          >
            <DialogHeader className="shrink-0 flex-row items-center justify-between gap-2.5 border-b border-line bg-raise px-4 py-3">
              <DialogTitle className="text-[13.5px] font-semibold text-fg">
                {editingPersona ? 'Edit test account' : 'Add test account'}
              </DialogTitle>
              <Button
                type="button"
                variant="ghost"
                size="icon"
                className="size-[26px]"
                onClick={() => {
                  void cancelActiveCaptureSession()
                  onClose()
                }}
                disabled={personaAction.pending}
                aria-label="Close"
              >
                <Icon name="close" size={14} />
              </Button>
            </DialogHeader>
            <PersonaStepper stepLabels={stepLabels} step={step} personaAction={personaAction} goToStep={goToStep} />

            <DialogBody className="flex h-[min(440px,calc(100vh-min(12vh,96px)-32px-150px))] min-h-0 flex-col overflow-y-auto overflow-x-hidden p-4">
              {step === 1 && (
                <PersonaAccountStep
                  key="step-1"
                  stepDirection={stepDirection}
                  roleLabelRef={roleLabelRef}
                  roleLabel={roleLabel}
                  setRoleLabel={setRoleLabel}
                  privilege={privilege}
                  setPrivilege={setPrivilege}
                  tenantRef={tenantRef}
                  setTenantRef={setTenantRef}
                />
              )}
              {step === 2 && (
                <PersonaMethodStep
                  key="step-2"
                  stepDirection={stepDirection}
                  authMode={authMode}
                  selectAuthMode={selectAuthMode}
                  goToStep={goToStep}
                  methodRadioRef={methodRadioRef}
                  editingPersona={editingPersona}
                />
              )}
              {step === 3 && (
                <PersonaCredentialsStep
                  key="step-3"
                  stepDirection={stepDirection}
                  authMode={authMode}
                  personaAction={personaAction}
                  keepingSameAuthKind={keepingSameAuthKind}
                  saveGate={saveGate}
                  captureBusy={captureBusy}
                  captureError={captureError}
                  capturedSummary={capturedSummary}
                  startingHostOptions={startingHostOptions}
                  effectiveStartOrigin={effectiveStartOrigin}
                  setSelectedStartOrigin={setSelectedStartOrigin}
                  handleStartInteractiveCapture={handleStartInteractiveCapture}
                  importOpen={importOpen}
                  setImportOpen={setImportOpen}
                  importJsonText={importJsonText}
                  setImportJsonText={setImportJsonText}
                  importNote={importNote}
                  validateAndStageStorageStateJson={validateAndStageStorageStateJson}
                  curlPaste={curlPaste}
                  setCurlPaste={setCurlPaste}
                  curlNote={curlNote}
                  applyCurlParse={applyCurlParse}
                  staticKind={staticKind}
                  setStaticKind={setStaticKind}
                  headerName={headerName}
                  setHeaderName={setHeaderName}
                  secret={secret}
                  setSecret={setSecret}
                  secretError={secretError}
                  setSecretError={setSecretError}
                  isImported={isImported}
                  loginEmail={loginEmail}
                  setLoginEmail={setLoginEmail}
                  advancedOpen={advancedOpen}
                  setAdvancedOpen={setAdvancedOpen}
                  verifyOrigin={verifyOrigin}
                  setVerifyOrigin={setVerifyOrigin}
                  verifyPath={verifyPath}
                  setVerifyPath={setVerifyPath}
                  idpOriginsText={idpOriginsText}
                  setIdpOriginsText={setIdpOriginsText}
                  loginAdapter={loginAdapter}
                  setLoginAdapter={setLoginAdapter}
                  loginUrl={loginUrl}
                  setLoginUrl={setLoginUrl}
                  origins={origins}
                  setOrigins={setOrigins}
                />
              )}
            </DialogBody>

            <PersonaFormFooter
              personaAction={personaAction}
              submitErrorRef={submitErrorRef}
              step={step}
              saveGate={saveGate}
              cancelActiveCaptureSession={cancelActiveCaptureSession}
              onClose={onClose}
              goToStep={goToStep}
              editingPersona={editingPersona}
              submitLabel={submitLabel}
            />
          </form>
        )}
      </DialogContent>
    </Dialog>
  )
}
