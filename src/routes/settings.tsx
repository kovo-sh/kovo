import { createFileRoute, Link, useNavigate, useRouter } from '@tanstack/react-router'
import { useEffect, useRef, useState } from 'react'
import {
  clearGithubToken,
  getGithubStatus,
  listGithubRepositories,
  listModels,
  listProviders,
  removeModelProfile,
  saveGithubToken,
  testModel,
  toggleModelProfile,
  updateWorkspaceAction,
  workspaceData,
} from '../actions.ts'
import { getWorkspaceAccessAction } from '../actions-pro.ts'
import { getTelemetryStateAction } from '../actions-telemetry.ts'
import { useAction } from '../components/common.tsx'
import { useGithubDeviceFlow } from '../components/github/useGithubDeviceFlow.ts'
import { GithubInstallBanner } from '../components/project/GithubInstallBanner.tsx'
import { Icon } from '../components/run/icons.tsx'
import {
  GithubDeviceFlowPanel,
  GithubDisconnectDialog,
  githubConnectionKey,
  githubConnectionSummary,
  OtherWaysToConnect,
} from '../components/settings/GithubConnectionParts.tsx'
import type { GithubStatusData } from '../components/settings/GithubConnectionParts.tsx'
import { ModelPoolTable, ModelProfilesEmptyIllustration } from '../components/settings/ModelPoolTable.tsx'
import { ModelProfileSheet } from '../components/settings/ModelProfileSheet.tsx'
import { ProvidersSection } from '../components/settings/ProvidersSection.tsx'
import { poolSummary, toneDotClass, useLiveProfiles } from '../components/settings/model-pool-live.ts'
import { deleteModelProviderSentence } from '../components/settings/delete-model-copy.ts'
import { CLOSE_ICON_CLASS, DANGER_OUTLINE_BTN, UpdatedElsewhereHint } from '../components/settings/settings-ui-shared.tsx'
import { settingsTab, SettingsTabNav, SettingsTabPanel } from '../components/settings/SettingsTabs.tsx'
import type { SettingsTab } from '../components/settings/SettingsTabs.tsx'
import { TelemetrySettingsBand } from '../components/settings/TelemetrySettingsCard.tsx'
import { useServerDraft } from '../components/settings/useServerDraft.ts'
import { Badge } from '../components/ui/badge.tsx'
import { Button } from '../components/ui/button.tsx'
import { Card } from '../components/ui/card.tsx'
import { Dialog, DialogBody, DialogContent, DialogFooter, DialogTitle } from '../components/ui/dialog.tsx'
import { EmptyState } from '../components/ui/empty-state.tsx'
import { Input } from '../components/ui/input.tsx'
import { id } from '../domain.ts'
import type { PublicModelProfile } from '../domain.ts'
import { cn } from '../lib/cn.ts'

export { HEALTH_POLL_MS } from '../components/settings/model-pool-live.ts'

export const Route = createFileRoute('/settings')({
  validateSearch: (search): { runId?: string; tab?: SettingsTab } => ({
    runId: id.safeParse(search.runId).data,
    tab: settingsTab(search.tab),
  }),
  loader: async () => {
    const [profiles, providers, githubStatus, workspaceSummary, telemetry, access] = await Promise.all([
      listModels(),
      listProviders(),
      getGithubStatus(),
      workspaceData(),
      // Telemetry must never break Settings: an unreadable state renders as "Unavailable".
      getTelemetryStateAction().catch(() => null),
      getWorkspaceAccessAction(),
    ])
    return { profiles, providers, githubStatus, workspace: workspaceSummary.workspace, telemetry, access }
  },
  component: SettingsWorkbenchPage,
})

function GithubConnectionBand({ initialStatus }: { initialStatus: GithubStatusData }) {
  const router = useRouter()
  const [status, setStatus] = useState<GithubStatusData>(initialStatus)
  const [reconnecting, setReconnecting] = useState(false)
  // Secrets are never echoed back, so the PAT's server value is always empty: revalidation
  // and polls can never clear a token that is being typed.
  const [patInput, setPatInput] = useServerDraft('')
  const [savingPat, setSavingPat] = useState(false)
  const [disconnecting, setDisconnecting] = useState(false)
  const [confirmDisconnect, setConfirmDisconnect] = useState(false)
  const [loadingInstallations, setLoadingInstallations] = useState(false)
  const [notice, setNotice] = useState('')
  const [error, setError] = useState('')
  const autoFetchedInstallationsRef = useRef(false)

  const device = useGithubDeviceFlow({
    configured: Boolean(status.githubDeviceFlowConfigured),
    disabled: savingPat || disconnecting,
    onStart: () => {
      setError('')
      setNotice('')
    },
    onAuthorized: async result => {
      setReconnecting(false)
      setError('')
      setStatus(result.accountStatus)
      const who = result.login ? ` · @${result.login}` : ''
      const found = result.repoCount === null
        ? 'The repository list could not be loaded yet.'
        : `Found ${result.repoCount} accessible ${result.repoCount === 1 ? 'repository' : 'repositories'}.`
      setNotice(`Connected to GitHub${who}. ${found}`)
      await router.invalidate()
    },
  })
  const {
    flow: deviceFlow,
    starting: startingFlow,
    error: deviceFlowError,
    clientId: clientIdInput,
    setClientId: setClientIdInput,
    codeCopied,
  } = device
  const displayError = error || deviceFlowError
  // The connection itself can change elsewhere (another tab, a paired device). While a token
  // or client ID is being typed the connect panel stays put and offers a reload instead.
  const typingCredential = patInput.length > 0 || clientIdInput.length > 0
  const [, , connection] = useServerDraft(githubConnectionKey(status), { hold: typingCredential })
  const connectionChangedElsewhere = typingCredential && connection.serverChanged

  const isGithubAppSession = status.configured && (status.authKind === 'github_app_device' || status.tokenKind === 'github_app')

  useEffect(() => {
    setStatus(initialStatus)
  }, [initialStatus])

  useEffect(() => {
    if (!isGithubAppSession) {
      autoFetchedInstallationsRef.current = false
      return
    }
    if (status.installations !== undefined || autoFetchedInstallationsRef.current) return
    autoFetchedInstallationsRef.current = true
    let cancelled = false
    setLoadingInstallations(true)
    void listGithubRepositories()
      .then(res => {
        if (!cancelled) setStatus(res.status)
      })
      .catch(() => {
        // Best-effort background refresh; user can still click Refresh
      })
      .finally(() => {
        if (!cancelled) setLoadingInstallations(false)
      })
    return () => { cancelled = true }
  }, [isGithubAppSession, status.installations])

  async function refreshGithubInstallations() {
    if (loadingInstallations || disconnecting || startingFlow || savingPat) return
    setLoadingInstallations(true)
    setError('')
    try {
      const res = await listGithubRepositories()
      setStatus(res.status)
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Could not refresh GitHub installations.')
    } finally {
      setLoadingInstallations(false)
    }
  }

  async function handleSavePat() {
    const trimmed = patInput.trim()
    if (trimmed.length < 10 || savingPat || disconnecting) return
    setSavingPat(true)
    setError('')
    setNotice('')
    try {
      const res = await saveGithubToken({ data: { token: trimmed } })
      setPatInput('')
      setReconnecting(false)
      setStatus(res.status)
      setNotice(`Read-only GitHub token saved privately on your machine. Found ${res.repos.length} accessible ${res.repos.length === 1 ? 'repository' : 'repositories'}.`)
      await router.invalidate()
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Could not save GitHub token.')
    } finally {
      setSavingPat(false)
    }
  }

  async function handleDisconnect() {
    if (disconnecting) return
    setDisconnecting(true)
    setError('')
    setNotice('')
    try {
      const res = await clearGithubToken()
      setStatus(res.status)
      setReconnecting(false)
      setNotice(res.status.configured
        ? 'Removed your saved GitHub credential (a local fallback token is still active).'
        : 'Disconnected GitHub and removed the saved credential from this machine.')
      await router.invalidate()
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Could not remove GitHub credential.')
    } finally {
      setDisconnecting(false)
    }
  }

  const badge = githubConnectionSummary(status)
  const showConnectPanel = !status.configured || reconnecting || connectionChangedElsewhere

  return (
    <section className="flex flex-col gap-3.5 border-t border-line pt-6" aria-labelledby="github-integration-heading">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <p className="m-0 mb-0.5 text-[11.5px] font-medium text-fg-subtle">Source code &amp; dependency sync</p>
          <h2 id="github-integration-heading" className="m-0 text-[16px] font-semibold leading-[22px] tracking-[-0.015em] text-fg">
            GitHub integration
          </h2>
        </div>
        <Badge
          variant={badge.tone}
          className={cn('font-medium', badge.tone === 'neutral' && 'bg-sunk')}
        >
          <i
            className={cn(
              'inline-block size-1.5 flex-none rounded-full',
              badge.tone === 'ok' ? 'bg-ok' : 'bg-fg-faint',
            )}
            aria-hidden="true"
          />
          {badge.label}
        </Badge>
      </div>

      <Card className="overflow-hidden border-line">
        <div className="flex flex-col items-start justify-between gap-2.5 px-4 py-3.5 sm:flex-row sm:gap-5">
          <div className="flex min-w-0 flex-1 flex-col gap-[3px]">
            <span className="text-[13px] font-medium text-fg">
              {status.configured ? 'Read-only GitHub connection' : 'Sign in with GitHub'}
            </span>
            <p
              className="m-0 text-[12.5px] leading-[18px] text-fg-muted"
              title="Credentials are stored privately on this machine"
            >
              {status.configured && status.authKind === 'github_app_device'
                ? 'Authorized with read-only GitHub App access (code and metadata only). Tokens refresh automatically and stay stored privately on your machine.'
                : status.configured
                  ? 'Connected using a read-only GitHub access token stored privately on your machine.'
                  : 'Connect the read-only Kovo Security GitHub App with one-time code sign-in and automatic token refresh, stored privately on your machine.'}
            </p>
          </div>
          <div className="flex flex-none items-center gap-1.5 pt-0.5">
            {status.configured ? (
              <>
                <Button
                  type="button"
                  variant="outline"
                  disabled={disconnecting || startingFlow || savingPat}
                  onClick={() => {
                    setReconnecting(v => !v)
                    setError('')
                    setNotice('')
                  }}
                >
                  {reconnecting ? 'Cancel' : 'Change connection'}
                </Button>
                {status.source === 'vault' && (
                  <Button
                    type="button"
                    variant="outline"
                    className={DANGER_OUTLINE_BTN}
                    disabled={disconnecting || startingFlow || savingPat}
                    onClick={() => setConfirmDisconnect(true)}
                  >
                    {disconnecting ? 'Disconnecting…' : 'Disconnect'}
                  </Button>
                )}
              </>
            ) : !deviceFlow && status.githubDeviceFlowConfigured ? (
              <Button
                type="button"
                variant="default"
                disabled={startingFlow || savingPat}
                onClick={() => void device.start()}
              >
                {startingFlow ? 'Starting…' : 'Sign in with GitHub'}
              </Button>
            ) : null}
          </div>
        </div>

        {isGithubAppSession && !reconnecting && !deviceFlow && (
          <div className="border-t border-line bg-panel px-4 py-3">
            <GithubInstallBanner
              authKind={status.authKind}
              tokenKind={status.tokenKind}
              login={status.login}
              installUrl={status.installUrl}
              installations={status.installations}
              privateRepoCount={status.privateRepoCount}
              needsAppInstall={status.needsAppInstall}
              loading={loadingInstallations}
              onRefresh={() => void refreshGithubInstallations()}
            />
          </div>
        )}

        {showConnectPanel && !deviceFlow && reconnecting && status.githubDeviceFlowConfigured && (
          <div className="flex flex-col gap-2 border-t border-line bg-sunk px-4 pt-3 pb-3.5">
            <div className="flex flex-wrap items-center justify-between gap-2.5 text-[12px]">
              <span className="text-fg-subtle">Switch to a read-only GitHub App Device Flow session.</span>
              <Button
                type="button"
                variant="default"
                disabled={startingFlow || savingPat}
                onClick={() => void device.start()}
              >
                {startingFlow ? 'Starting…' : 'Sign in with GitHub'}
              </Button>
            </div>
          </div>
        )}

        {deviceFlow && (
          <GithubDeviceFlowPanel
            flow={deviceFlow}
            codeCopied={codeCopied}
            onCopyCode={() => void device.copyCode()}
            onCancel={() => void device.cancel()}
          />
        )}

        {showConnectPanel && (
          <OtherWaysToConnect
            status={status}
            showCustomApp={!deviceFlow}
            patInput={patInput}
            onPatInput={setPatInput}
            savingPat={savingPat}
            disconnecting={disconnecting}
            onSavePat={() => void handleSavePat()}
            clientIdInput={clientIdInput}
            onClientIdInput={setClientIdInput}
            startingFlow={startingFlow}
            onStartCustomApp={() => void device.start()}
            changedElsewhere={connectionChangedElsewhere}
            onReloadConnection={() => {
              setPatInput('')
              setClientIdInput('')
              connection.acceptServer()
            }}
          />
        )}

        {status.unreadableFiles.map(file => (
          <div key={file} role="alert" className="min-w-0 border-t border-line bg-danger-soft px-4 py-[9px] text-[12px] text-danger">
            Kovo cannot read its saved file credentials/{file}. Check that its content is valid and that only you can read it (mode 0600).
          </div>
        ))}
        {displayError && (
          <div role="alert" className="min-w-0 border-t border-line bg-danger-soft px-4 py-[9px] text-[12px] text-danger [overflow-wrap:anywhere]">
            {displayError}
          </div>
        )}
        {notice && !error && (
          <div role="status" className="min-w-0 border-t border-line bg-ok-soft px-4 py-[9px] text-[12px] text-ok-text [overflow-wrap:anywhere]">
            {notice}
          </div>
        )}
      </Card>

      <GithubDisconnectDialog
        open={confirmDisconnect}
        disconnecting={disconnecting}
        onClose={() => setConfirmDisconnect(false)}
        onConfirm={() => {
          setConfirmDisconnect(false)
          void handleDisconnect()
        }}
      />
    </section>
  )
}

function WorkspaceSettingsBand({ workspace }: { workspace: { id: string; name: string } }) {
  const [focused, setFocused] = useState(false)
  // Revalidation only replaces the input while it is pristine and unfocused; a dirty or
  // focused draft is never clobbered and gets an "Updated elsewhere · Reload" hint instead.
  const [name, setName, draft] = useServerDraft(workspace.name, { hold: focused })
  const [notice, setNotice] = useState('')
  const action = useAction()

  const trimmed = name.trim()
  const unchanged = trimmed === workspace.name

  return (
    <section className="flex flex-col gap-3.5 border-t border-line pt-6" aria-labelledby="workspace-settings-heading">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <p className="m-0 mb-0.5 text-[11.5px] font-medium text-fg-subtle">General</p>
          <h2 id="workspace-settings-heading" className="m-0 text-[16px] font-semibold leading-[22px] tracking-[-0.015em] text-fg">
            Workspace
          </h2>
        </div>
      </div>

      <Card className="overflow-hidden border-line">
        <form
          onSubmit={event => {
            event.preventDefault()
            if (!trimmed || unchanged) return
            setNotice('')
            void action.submit(() => updateWorkspaceAction({
              data: {
                requestId: crypto.randomUUID(),
                workspaceId: workspace.id,
                name: trimmed,
              },
            }), () => setNotice('Workspace name updated.'))
          }}
        >
          <div className="flex flex-col gap-2.5 px-4 py-3.5 sm:flex-row sm:items-end sm:gap-3">
            <div className="grid flex-1 gap-1.5">
              <div className="flex min-h-4 flex-wrap items-center justify-between gap-x-3 gap-y-1">
                <label htmlFor="workspace-name-input" className="text-[12px] font-medium text-fg-muted">Workspace name</label>
                {draft.serverChanged && name !== workspace.name && (
                  <UpdatedElsewhereHint onReload={() => {
                    draft.acceptServer()
                    setNotice('')
                  }} />
                )}
              </div>
              <Input
                id="workspace-name-input"
                className="w-full"
                name="workspaceName"
                value={name}
                onFocus={() => setFocused(true)}
                onBlur={() => setFocused(false)}
                onChange={e => {
                  setName(e.target.value)
                  if (notice) setNotice('')
                }}
                placeholder="Personal workspace"
                maxLength={160}
                required
                disabled={action.pending}
              />
            </div>
            <Button
              type="submit"
              variant="default"
              disabled={action.pending || !trimmed || unchanged}
            >
              {action.pending ? 'Saving…' : 'Save'}
            </Button>
          </div>
          {action.error && (
            <div role="alert" className="min-w-0 border-t border-line bg-danger-soft px-4 py-[9px] text-[12px] text-danger [overflow-wrap:anywhere]">
              {action.error}
            </div>
          )}
          {notice && !action.error && (
            <div role="status" className="min-w-0 border-t border-line bg-ok-soft px-4 py-[9px] text-[12px] text-ok-text [overflow-wrap:anywhere]">
              {notice}
            </div>
          )}
        </form>
      </Card>
    </section>
  )
}

function SettingsWorkbenchPage() {
  const { profiles: loaderProfiles, providers, githubStatus, workspace, telemetry, access } = Route.useLoaderData()
  const live = useLiveProfiles(loaderProfiles)
  const profiles = live.profiles
  const { runId, tab = 'general' } = Route.useSearch()
  const navigate = useNavigate()
  const poolAction = useAction()

  const [sheetOpen, setSheetOpen] = useState(false)
  const [editing, setEditing] = useState<PublicModelProfile>()
  const [testingId, setTestingId] = useState<string | null>(null)
  const [pageStatus, setPageStatus] = useState('')
  const [confirmDelete, setConfirmDelete] = useState<PublicModelProfile | null>(null)

  const pool = poolSummary(profiles)
  const enabledCount = profiles.filter(p => p.enabled).length

  function openCreate() {
    setEditing(undefined)
    setPageStatus('')
    setSheetOpen(true)
  }

  function openEdit(profile: PublicModelProfile) {
    setEditing(profile)
    setPageStatus('')
    setSheetOpen(true)
  }

  function handleRowTest(profile: PublicModelProfile) {
    setPageStatus('')
    setTestingId(profile.id)
    void poolAction.submit(
      // The model's provider supplies endpoint, protocol and key; no key ever leaves the server.
      () => testModel({
        data: {
          id: profile.id,
          providerId: profile.providerId,
          name: profile.name,
          model: profile.model,
          priority: profile.priority,
          enabled: profile.enabled,
          contextWindow: profile.contextWindow,
          maxTokens: profile.maxTokens,
          thinkingLevel: profile.thinkingLevel,
          roleAffinity: profile.roleAffinity,
          inputCostPerMtok: profile.inputCostPerMtok,
          cachedInputCostPerMtok: profile.cachedInputCostPerMtok,
          outputCostPerMtok: profile.outputCostPerMtok,
        },
      }),
      () => {
        setTestingId(null)
        setPageStatus(
          profile.healthState === 'closed'
            ? `${profile.name}: connection verified. The model streamed a valid tool call.`
            : `${profile.name}: connection verified. Cooldown cleared and profile marked healthy.`,
        )
      },
    ).finally(() => setTestingId(null))
  }

  return (
    <main className="flex min-h-0 flex-1 flex-col bg-panel font-sans text-[13px] leading-5 tracking-[-0.003em] text-fg">
      <header className="sticky top-0 z-10 flex-none border-b border-line bg-panel px-4 sm:px-6">
        <div className="flex min-h-11 min-w-0 flex-wrap items-center gap-x-2.5 gap-y-1.5 py-2">
          {runId ? (
            <>
              <Link
                to="/runs/$runId"
                params={{ runId }}
                className="whitespace-nowrap text-[12.5px] text-fg-subtle no-underline transition-colors hover:text-fg"
              >
                ← Back to run
              </Link>
              <span className="text-[12px] text-fg-faint" aria-hidden="true">/</span>
            </>
          ) : (
            <>
              <Link
                to="/"
                className="whitespace-nowrap text-[12.5px] text-fg-subtle no-underline transition-colors hover:text-fg"
              >
                Projects
              </Link>
              <span className="text-[12px] text-fg-faint" aria-hidden="true">/</span>
            </>
          )}
          <h1 className="m-0 truncate text-[13.5px] font-semibold leading-5 tracking-[-0.012em] text-fg">
            Settings
          </h1>
          <Badge
            variant={pool.tone}
            className={cn('min-w-0 max-w-full shrink font-medium tabular-nums', pool.tone === 'neutral' && 'bg-sunk')}
          >
            <i className={cn('inline-block size-1.5 flex-none rounded-full', toneDotClass(pool.tone))} aria-hidden="true" />
            {pool.label}
          </Badge>
          <span className="min-w-2 flex-1" />
          {profiles.length > 0 && (
            <div className="flex flex-none items-center gap-2">
              <Button type="button" variant="default" onClick={openCreate}>
                <span aria-hidden="true">+</span>
                <span className="max-[560px]:sr-only">Add model profile</span>
              </Button>
            </div>
          )}
        </div>
      </header>
      <SettingsTabNav current={tab} runId={runId} />

      {(poolAction.error || live.reorderError) && (
        <div
          role="alert"
          className="flex min-w-0 flex-none items-center gap-2.5 border-b border-line bg-danger-soft px-4 py-2 text-[12.5px] text-danger [overflow-wrap:anywhere] sm:px-6"
        >
          <span className="min-w-0 flex-1">{poolAction.error || live.reorderError}</span>
        </div>
      )}
      {pageStatus && !poolAction.error && !live.reorderError && (
        <div
          role="status"
          className="flex min-w-0 flex-none items-center gap-2.5 border-b border-line bg-ok-soft px-4 py-2 text-[12.5px] text-ok-text [overflow-wrap:anywhere] sm:px-6"
        >
          <span className="min-w-0 flex-1">{pageStatus}</span>
          <Button
            type="button"
            variant="ghost"
            className="h-6 rounded-[5px] px-[7px] text-[12px]"
            onClick={() => setPageStatus('')}
          >
            Dismiss
          </Button>
        </div>
      )}

      <div className="min-h-0 flex-1 overflow-auto">
        <div className="mx-auto flex w-full max-w-[1040px] flex-col gap-8 px-4 pt-6 pb-[72px] sm:px-6">
        {tab !== 'general' ? <SettingsTabPanel tab={tab} access={access} /> : <>
        <section className="flex flex-col gap-3" aria-labelledby="model-pool-heading">
          <div className="flex flex-wrap items-end justify-between gap-4">
            <div>
              <p className="m-0 mb-0.5 text-[11.5px] font-medium text-fg-subtle">Automatic failover pool</p>
              <h2 id="model-pool-heading" className="m-0 text-[16px] font-semibold leading-[22px] tracking-[-0.015em] text-fg">
                Model profiles
              </h2>
            </div>
            <span
              className="text-[12px] tabular-nums text-fg-subtle"
              title="Keys are stored privately on this machine"
            >
              {profiles.length > 0
                ? `${enabledCount} of ${profiles.length} enabled · tried in failover order, top first`
                : '0 profiles configured · keys stored privately on your machine'}
            </span>
          </div>

          {live.stale && (
            <p role="status" className="m-0 text-[12px] text-warn-text [overflow-wrap:anywhere]">
              Model health may be out of date; Kovo could not refresh it. {live.stale}
            </p>
          )}
          {profiles.length === 0 ? (
            <Card className="border-line">
              <EmptyState
                className="max-w-[560px] gap-3.5 px-6 py-10 [&>[data-slot=empty-state-icon]]:h-auto [&>[data-slot=empty-state-icon]]:w-full [&>[data-slot=empty-state-icon]>svg]:h-auto [&>[data-slot=empty-state-icon]>svg]:w-full [&>[data-slot=empty-state-icon]>svg]:max-w-[180px]"
                icon={<ModelProfilesEmptyIllustration />}
                title="No model profiles configured"
                description="Connect OpenRouter or any OpenAI / Anthropic compatible provider so Kovo can map attack surfaces, investigate security issues, and verify findings."
                action={(
                  <Button type="button" variant="default" onClick={openCreate}>
                    Add model profile
                  </Button>
                )}
              />
            </Card>
          ) : (
            <ModelPoolTable
              profiles={profiles}
              providers={providers}
              now={live.now}
              busy={poolAction.pending}
              reordering={live.reordering}
              testingId={poolAction.pending ? testingId : null}
              onTest={handleRowTest}
              onEdit={openEdit}
              onToggle={profile => {
                setPageStatus('')
                void poolAction.submit(
                  () => toggleModelProfile({ data: { profileId: profile.id, enabled: !profile.enabled } }),
                  () => setPageStatus(`${profile.name} ${profile.enabled ? 'disabled' : 'enabled'}.`),
                )
              }}
              onDelete={profile => {
                setPageStatus('')
                setConfirmDelete(profile)
              }}
              onMove={(profile, delta) => {
                setPageStatus('')
                return live.reorder(profile.id, delta).then(ok => {
                  if (ok) setPageStatus(`${profile.name} moved ${delta < 0 ? 'up' : 'down'} in the failover order.`)
                  return ok
                })
              }}
            />
          )}
        </section>

        <ProvidersSection providers={providers} onStatus={setPageStatus} />
        {/* Before the first sign-in the GitHub flow makes an admin, so connecting repositories waits until then. */}
        {access.actor.kind !== 'unclaimed' && <GithubConnectionBand initialStatus={githubStatus} />}
        <WorkspaceSettingsBand workspace={workspace} />
        <TelemetrySettingsBand initialState={telemetry} />
        </>}
        </div>
      </div>

      <ModelProfileSheet
        open={sheetOpen}
        editing={editing}
        profiles={profiles}
        providers={providers}
        onClose={() => {
          setSheetOpen(false)
          setEditing(undefined)
        }}
        onSaved={async message => {
          setSheetOpen(false)
          setEditing(undefined)
          setPageStatus(message)
          if (runId) await navigate({ to: '/runs/$runId', params: { runId } })
        }}
      />

      <Dialog
        open={Boolean(confirmDelete)}
        closeOnEscape={!poolAction.pending}
        onOpenChange={(nextOpen, details) => {
          if (!nextOpen) {
            if (poolAction.pending) {
              details.cancel()
              return
            }
            setConfirmDelete(null)
          }
        }}
      >
        <DialogContent
          role="alertdialog"
          className="max-w-[440px] overflow-hidden rounded-2xl border-line-2 bg-raise p-0"
        >
          <div className="flex items-center justify-between gap-3 border-b border-line px-4 py-3">
            <DialogTitle id="sw-delete-profile-title">Delete model profile?</DialogTitle>
            <Button
              type="button"
              variant="ghost"
              size="icon"
              className="size-6 flex-none rounded-[5px] p-0 text-fg-subtle"
              disabled={poolAction.pending}
              onClick={() => setConfirmDelete(null)}
              aria-label="Close"
            >
              <Icon name="close" size={14} className={CLOSE_ICON_CLASS} />
            </Button>
          </div>
          <DialogBody className="p-4 text-[12.5px] leading-5 text-fg-muted">
            {confirmDelete && (
              <p className="m-0">
                Remove <strong className="text-fg">{confirmDelete.name}</strong> from the failover pool.{' '}
                {deleteModelProviderSentence(confirmDelete, profiles)}
              </p>
            )}
          </DialogBody>
          <DialogFooter className="gap-1.5 px-4 py-2.5">
            <Button
              type="button"
              variant="ghost"
              disabled={poolAction.pending}
              onClick={() => setConfirmDelete(null)}
            >
              Cancel
            </Button>
            <Button
              type="button"
              variant="outline"
              className={DANGER_OUTLINE_BTN}
              disabled={poolAction.pending}
              onClick={() => {
                if (!confirmDelete) return
                const profile = confirmDelete
                void poolAction.submit(
                  () => removeModelProfile({ data: { profileId: profile.id } }),
                  () => {
                    if (editing?.id === profile.id) {
                      setEditing(undefined)
                      setSheetOpen(false)
                    }
                    setConfirmDelete(null)
                    setPageStatus(`${profile.name} deleted.`)
                  },
                )
              }}
            >
              {poolAction.pending ? 'Deleting…' : 'Delete profile'}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </main>
  )
}
