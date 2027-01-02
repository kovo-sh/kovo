import type { getGithubStatus } from '../../actions.ts'
import type { ActiveDeviceFlow } from '../github/useGithubDeviceFlow.ts'
import { Icon } from '../run/icons.tsx'
import { Badge } from '../ui/badge.tsx'
import { Button, buttonVariants } from '../ui/button.tsx'
import { Dialog, DialogBody, DialogContent, DialogFooter, DialogTitle } from '../ui/dialog.tsx'
import { Disclosure, DisclosureContent, DisclosureTrigger } from '../ui/disclosure.tsx'
import { Input } from '../ui/input.tsx'
import { cn } from '../../lib/cn.ts'
import {
  CLOSE_ICON_CLASS,
  DANGER_OUTLINE_BTN,
  UpdatedElsewhereHint,
} from './settings-ui-shared.tsx'

export type GithubStatusData = Awaited<ReturnType<typeof getGithubStatus>>

export function githubConnectionSummary(status: GithubStatusData): {
  label: string
  tone: 'ok' | 'neutral'
} {
  if (status.unreadableFiles.includes('github.pat')) {
    return { label: 'Saved sign-in unreadable', tone: 'neutral' }
  }
  if (!status.configured) return { label: 'Not connected', tone: 'neutral' }
  return {
    label: status.login ? `GitHub connected · @${status.login}` : 'GitHub connected',
    tone: 'ok',
  }
}

/** Identity of the saved GitHub connection (no secrets): changes when it is connected, switched or removed. */
export function githubConnectionKey(status: GithubStatusData): string {
  return [
    status.configured ? 'on' : 'off',
    status.authKind,
    status.tokenKind,
    status.login,
    status.source,
    status.clientIdSource,
  ]
    .map(part => part ?? '')
    .join('|')
}

const SUBTLE_DISCLOSURE_TRIGGER =
  'h-auto w-full rounded-none bg-transparent px-0 py-0.5 text-[12.5px] font-medium whitespace-normal text-fg-muted shadow-none hover:bg-transparent hover:text-fg'

interface OtherWaysToConnectProps {
  status: GithubStatusData
  showCustomApp: boolean
  patInput: string
  onPatInput: (value: string) => void
  savingPat: boolean
  disconnecting: boolean
  onSavePat: () => void
  clientIdInput: string
  onClientIdInput: (value: string) => void
  startingFlow: boolean
  onStartCustomApp: () => void
  changedElsewhere: boolean
  onReloadConnection: () => void
}

/**
 * Secondary connection paths (read-only PAT, custom GitHub App) behind one
 * collapsed disclosure, so the GitHub App sign-in stays the single prominent action.
 * Opens by default only when no App sign-in is available.
 */
export function OtherWaysToConnect(props: OtherWaysToConnectProps) {
  const { status, changedElsewhere } = props
  return (
    <div className="border-t border-line px-4 py-3">
      <Disclosure defaultOpen={!status.githubDeviceFlowConfigured || changedElsewhere}>
        <DisclosureTrigger className={SUBTLE_DISCLOSURE_TRIGGER}>
          Other ways to connect
          <span className="font-normal text-fg-subtle">Read-only token · Custom app</span>
        </DisclosureTrigger>
        <DisclosureContent
          className="flex flex-col gap-3.5 pt-2.5"
          aria-label="Other ways to connect GitHub"
        >
          {changedElsewhere && <UpdatedElsewhereHint onReload={props.onReloadConnection} />}
          <PatConnectSection {...props} />
          {props.showCustomApp && <CustomAppConnectSection {...props} />}
        </DisclosureContent>
      </Disclosure>
    </div>
  )
}

function PatConnectSection({
  patInput,
  onPatInput,
  savingPat,
  disconnecting,
  onSavePat,
}: OtherWaysToConnectProps) {
  return (
    <div className="flex flex-col gap-2" data-slot="github-pat">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <span
          className="text-[12.5px] leading-[18px] text-fg-muted"
          title="Stored privately on this machine"
        >
          <strong className="font-medium text-fg">Read-only access token.</strong> Scope it to{' '}
          <strong className="text-fg">Contents: Read-only</strong> and paste it below (stored
          privately on your machine).
        </span>
        <a
          className={cn(
            buttonVariants({ variant: 'outline' }),
            'h-6 rounded-[5px] px-[7px] text-[12px] no-underline',
          )}
          href="https://github.com/settings/personal-access-tokens/new"
          target="_blank"
          rel="noopener noreferrer"
        >
          Create read-only token ↗
        </a>
      </div>
      <div className="flex items-center gap-2">
        <Input
          className="flex-1 font-mono text-[12px]!"
          type="password"
          value={patInput}
          onChange={e => onPatInput(e.target.value)}
          placeholder="github_pat_…"
          autoComplete="off"
          disabled={savingPat || disconnecting}
          aria-label="Read-only GitHub access token"
        />
        <Button
          type="button"
          variant="default"
          disabled={savingPat || disconnecting || patInput.trim().length < 10}
          onClick={onSavePat}
        >
          {savingPat ? 'Saving…' : 'Save token'}
        </Button>
      </div>
    </div>
  )
}

function CustomAppConnectSection({
  status,
  clientIdInput,
  onClientIdInput,
  startingFlow,
  savingPat,
  onStartCustomApp,
}: OtherWaysToConnectProps) {
  return (
    <div className="flex flex-col gap-2 border-t border-line pt-3" data-slot="github-custom-app">
      <span className="text-[12.5px] leading-[18px] text-fg-muted">
        <strong className="font-medium text-fg">Custom GitHub App.</strong>{' '}
        {status.clientIdSource === 'env'
          ? 'A custom GitHub App Client ID is active via KOVO_GITHUB_CLIENT_ID. Enter a Client ID below to override it for this sign-in.'
          : status.clientIdSource === 'vault'
            ? 'A custom GitHub App Client ID is saved on this machine. Enter another Client ID below to switch apps.'
            : 'By default, Kovo uses the official Kovo Security GitHub App. Enter a Client ID only if your organization has its own GitHub App on github.com.'}
      </span>
      <div className="flex items-center gap-2">
        <Input
          className="flex-1 font-mono text-[12px]!"
          type="text"
          value={clientIdInput}
          onChange={e => onClientIdInput(e.target.value)}
          placeholder="Iv23li…"
          autoComplete="off"
          disabled={startingFlow || savingPat}
          aria-label="Custom GitHub App Client ID"
        />
        <Button
          type="button"
          variant="outline"
          disabled={startingFlow || savingPat || clientIdInput.trim().length < 6}
          onClick={onStartCustomApp}
        >
          {startingFlow ? 'Starting…' : 'Sign in with custom App'}
        </Button>
      </div>
    </div>
  )
}

/** One-time device code panel shown while GitHub authorization is pending. */
export function GithubDeviceFlowPanel({
  flow,
  codeCopied,
  onCopyCode,
  onCancel,
}: {
  flow: ActiveDeviceFlow
  codeCopied: boolean
  onCopyCode: () => void
  onCancel: () => void
}) {
  return (
    <div
      className="flex flex-col gap-2 border-t border-line bg-sunk px-4 pt-3 pb-3.5"
      role="region"
      aria-label="GitHub device authorization"
    >
      <div className="flex items-center justify-between gap-2.5 text-[12px]">
        <strong className="text-fg">Enter this verification code on GitHub</strong>
        <Badge variant="accent" className="font-medium tabular-nums">
          Polling every {flow.intervalSec}s
        </Badge>
      </div>
      <div className="flex flex-wrap items-center gap-2">
        <span className="select-all rounded-md border border-line-2 bg-panel px-3 py-[5px] font-mono text-[18px] font-semibold tracking-[0.14em] text-fg">
          {flow.userCode}
        </span>
        <Button type="button" variant="outline" onClick={onCopyCode}>
          {codeCopied ? 'Copied code' : 'Copy code'}
        </Button>
        <a
          className={cn(buttonVariants({ variant: 'default' }), 'no-underline')}
          href={flow.verificationUri}
          target="_blank"
          rel="noopener noreferrer"
        >
          Open GitHub verification ↗
        </a>
        <Button type="button" variant="ghost" onClick={onCancel}>
          Cancel
        </Button>
      </div>
      <span className="text-[11.5px] text-fg-subtle">
        Waiting for GitHub approval… This view updates automatically once authorized.
      </span>
    </div>
  )
}

/** Confirmation before removing the saved GitHub credential from this machine. */
export function GithubDisconnectDialog({
  open,
  disconnecting,
  onClose,
  onConfirm,
}: {
  open: boolean
  disconnecting: boolean
  onClose: () => void
  onConfirm: () => void
}) {
  return (
    <Dialog
      open={open}
      closeOnEscape={!disconnecting}
      onOpenChange={(nextOpen, details) => {
        if (!nextOpen) {
          if (disconnecting) {
            details.cancel()
            return
          }
          onClose()
        }
      }}
    >
      <DialogContent
        role="alertdialog"
        className="max-w-[440px] overflow-hidden rounded-2xl border-line-2 bg-raise p-0"
      >
        <div className="flex items-center justify-between gap-3 border-b border-line px-4 py-3">
          <DialogTitle id="sw-disconnect-title">Disconnect GitHub?</DialogTitle>
          <Button
            type="button"
            variant="ghost"
            size="icon"
            className="size-6 flex-none rounded-[5px] p-0 text-fg-subtle"
            disabled={disconnecting}
            onClick={onClose}
            aria-label="Close"
          >
            <Icon name="close" size={14} className={CLOSE_ICON_CLASS} />
          </Button>
        </div>
        <DialogBody className="p-4 text-[12.5px] leading-5 text-fg-muted">
          <p className="m-0">
            This removes the saved GitHub credential from this machine. Source sync and repository
            discovery stop until you connect again.
          </p>
        </DialogBody>
        <DialogFooter className="gap-1.5 px-4 py-2.5">
          <Button type="button" variant="ghost" disabled={disconnecting} onClick={onClose}>
            Cancel
          </Button>
          <Button
            type="button"
            variant="outline"
            className={DANGER_OUTLINE_BTN}
            disabled={disconnecting}
            onClick={onConfirm}
          >
            {disconnecting ? 'Disconnecting…' : 'Disconnect'}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}
