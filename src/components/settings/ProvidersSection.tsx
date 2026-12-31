/**
 * Settings → Providers: one API key per provider account, shared by every model profile on it (decision
 * PROVIDER-KEYS a). Lists providers with their key health and the models using them, and adds a provider (one Kovo knows
 * by name, or any address), rotates its key or removes it. Saving a key checks it with the provider and the row shows the result; a stored key is never sent
 * back to the browser.
 */
import { useState } from 'react'
import { removeProvider, rotateProviderKey, saveProvider } from '../../actions.ts'
import {
  DEFAULT_PROVIDER,
  isOpenRouterEndpoint,
  knownProviderAt,
  knownProviders,
  providerProtocols,
} from '../../domain.ts'
import type {
  KnownProvider,
  ProviderKeyCheck,
  PublicModelProvider,
  SignedInKey,
} from '../../domain.ts'
import { cn } from '../../lib/cn.ts'
import { useAction } from '../common.tsx'
import { Icon } from '../run/icons.tsx'
import { Badge } from '../ui/badge.tsx'
import { Button } from '../ui/button.tsx'
import { Card } from '../ui/card.tsx'
import { Dialog, DialogBody, DialogContent, DialogFooter, DialogTitle } from '../ui/dialog.tsx'
import { Input, NativeSelect } from '../ui/input.tsx'
import { pickOption, PROTOCOL_LABEL } from './model-profile-form.ts'
import { ProviderKeyEntry } from './ProviderKeyEntry.tsx'
import { CLOSE_ICON_CLASS, DANGER_OUTLINE_BTN } from './settings-ui-shared.tsx'

const TH_CLASS =
  'h-8 whitespace-nowrap border-b border-line bg-sunk px-3.5 text-[11.5px] font-medium text-fg-subtle'
const ROW_BUTTON = 'h-6 rounded-[5px] px-[7px] text-[12px]'
const FIELD_CLASS = 'flex flex-col gap-1 text-[12px] font-medium text-fg-muted'
/** Choice of the add dialog for a provider Kovo does not know by name. */
const OTHER_ADDRESS = 'other'

/** Operator-facing label and tone of a provider's key health (a key problem shows once, on the provider). */
export function providerKeyStatus(provider: Pick<PublicModelProvider, 'keyHealth'>): {
  label: string
  tone: 'ok' | 'warn' | 'danger'
  detail: string
} {
  const health = provider.keyHealth
  switch (health.state) {
    case 'ok':
      return { label: 'Key saved', tone: 'ok', detail: '' }
    case 'rejected':
      return { label: 'Key rejected', tone: 'danger', detail: health.error }
    case 'no_credit':
      return { label: 'No credit', tone: 'warn', detail: health.error }
  }
}

/** Status line for the save-time key check; a rejected key is still saved and the provider row shows it. */
export function keyCheckSentence(check: ProviderKeyCheck): string {
  switch (check.kind) {
    case 'ok':
      return 'The provider accepted the key.'
    case 'rejected':
      return `The key was saved, but the provider rejected it: ${check.error}`
    case 'no_credit':
      return `The key was saved, but the account has no credit: ${check.error}`
    case 'unchecked':
      return `The key was saved but could not be checked (${check.reason}); its status is unchanged.`
  }
}

/** Key-health chip shared by the Providers table and the model sheet's provider summary. */
export function ProviderKeyBadge({
  provider,
}: {
  provider: Pick<PublicModelProvider, 'keyHealth'>
}) {
  const status = providerKeyStatus(provider)
  return (
    <Badge variant={status.tone} className="font-medium" data-testid="provider-key-status">
      {status.label}
    </Badge>
  )
}

/** Host + path of a provider endpoint ("openrouter.ai/api/v1"), falling back to the raw value. */
export function endpointLabel(endpoint: string): string {
  try {
    const { host, pathname } = new URL(endpoint)
    return `${host}${pathname}`.replace(/\/$/, '')
  } catch {
    return endpoint
  }
}

type ProviderDialogState =
  | { readonly kind: 'add' }
  | { readonly kind: 'rotate'; readonly provider: PublicModelProvider }
  | { readonly kind: 'remove'; readonly provider: PublicModelProvider }

export function ProvidersSection({
  providers,
  onStatus,
}: {
  providers: readonly PublicModelProvider[]
  onStatus: (message: string) => void
}) {
  // The last dialog stays rendered while it fades out; `seq` remounts it per open so no stale error carries over.
  const [dialog, setDialog] = useState<{
    state: ProviderDialogState
    open: boolean
    seq: number
  } | null>(null)
  const openDialog = (state: ProviderDialogState) =>
    setDialog(prev => ({ state, open: true, seq: (prev?.seq ?? 0) + 1 }))
  const closeDialog = () => setDialog(prev => (prev ? { ...prev, open: false } : prev))
  return (
    <section
      className="flex flex-col gap-3"
      aria-labelledby="model-providers-heading"
      data-testid="model-providers"
    >
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <p className="m-0 mb-0.5 text-[11.5px] font-medium text-fg-subtle">
            One API key per provider
          </p>
          <h2
            id="model-providers-heading"
            className="m-0 text-[16px] font-semibold leading-[22px] tracking-[-0.015em] text-fg"
          >
            Providers
          </h2>
        </div>
        <Button type="button" variant="outline" onClick={() => openDialog({ kind: 'add' })}>
          Add provider
        </Button>
      </div>
      {providers.length === 0 ? (
        <Card className="border-line px-4 py-3.5 text-[12.5px] text-fg-muted">
          No providers yet. Adding a model profile saves its provider and key here.
        </Card>
      ) : (
        <Card className="overflow-x-auto border-line">
          <table className="w-full border-collapse text-left" aria-label="Model providers">
            <thead>
              <tr>
                <th className={cn(TH_CLASS, 'w-[34%]')}>Provider</th>
                <th className={TH_CLASS}>API key</th>
                <th className={TH_CLASS}>Models</th>
                <th className={cn(TH_CLASS, 'text-right')}>Actions</th>
              </tr>
            </thead>
            <tbody>
              {providers.map(provider => (
                <ProviderRow
                  key={provider.id}
                  provider={provider}
                  onRotate={() => openDialog({ kind: 'rotate', provider })}
                  onRemove={() => openDialog({ kind: 'remove', provider })}
                />
              ))}
            </tbody>
          </table>
        </Card>
      )}
      {dialog && (
        <ProviderDialog
          key={dialog.seq}
          state={dialog.state}
          open={dialog.open}
          onClose={closeDialog}
          onDone={message => {
            closeDialog()
            onStatus(message)
          }}
        />
      )}
    </section>
  )
}

function ProviderRow({
  provider,
  onRotate,
  onRemove,
}: {
  provider: PublicModelProvider
  onRotate: () => void
  onRemove: () => void
}) {
  const status = providerKeyStatus(provider)
  const inUse = provider.models.length > 0
  const modelNames = provider.models.map(model => model.name).join(', ')
  return (
    <tr
      data-provider-id={provider.id}
      className="border-b border-line last:border-b-0 hover:bg-hover"
    >
      <td className="max-w-[360px] px-3.5 py-[11px] align-middle">
        <div className="flex min-w-[180px] flex-col gap-[3px] contain-inline-size">
          <span
            className="line-clamp-2 font-medium text-fg [overflow-wrap:anywhere]"
            title={provider.name}
          >
            {provider.name}
          </span>
          <span className="truncate text-[12px] text-fg-subtle" title={provider.endpoint}>
            <span className="font-mono text-[11.5px]">{endpointLabel(provider.endpoint)}</span>
            {' · '}
            {PROTOCOL_LABEL[provider.protocol]}
          </span>
        </div>
      </td>
      <td className="px-3.5 py-[11px] align-middle">
        <div className="flex max-w-[320px] flex-col items-start gap-1">
          <ProviderKeyBadge provider={provider} />
          {status.detail && (
            <span
              className={cn(
                'line-clamp-2 text-[11.5px] [overflow-wrap:anywhere]',
                status.tone === 'danger' ? 'text-danger' : 'text-warn-text',
              )}
              title={status.detail}
              data-slot="provider-key-error"
            >
              {status.detail}
            </span>
          )}
        </div>
      </td>
      <td className="px-3.5 py-[11px] align-middle text-[12px] text-fg-muted">
        {inUse ? (
          <span className="line-clamp-2 max-w-[240px] [overflow-wrap:anywhere]" title={modelNames}>
            {modelNames}
          </span>
        ) : (
          <span className="text-fg-subtle">No models</span>
        )}
      </td>
      <td className="px-3.5 py-[11px] text-right align-middle">
        <div className="inline-flex items-center justify-end gap-1 whitespace-nowrap">
          <Button type="button" variant="outline" className={ROW_BUTTON} onClick={onRotate}>
            Rotate key
          </Button>
          <Button
            type="button"
            variant="outline"
            className={cn(
              ROW_BUTTON,
              'border-0 bg-transparent text-fg-subtle shadow-none hover:bg-danger-soft hover:text-danger',
            )}
            disabled={inUse}
            title={inUse ? `Used by ${modelNames}. Move or delete those models first.` : undefined}
            aria-label={
              inUse
                ? `Remove ${provider.name} (in use by ${provider.models.length})`
                : `Remove ${provider.name}`
            }
            onClick={onRemove}
          >
            Remove
          </Button>
        </div>
      </td>
    </tr>
  )
}

const rotatedMessage = (provider: PublicModelProvider, models: number, check: ProviderKeyCheck) =>
  `${provider.name}: API key rotated for ${models} model${models === 1 ? '' : 's'}. ${keyCheckSentence(check)}`

const addedMessage = (name: string, check: ProviderKeyCheck) =>
  `Provider ${name} added. ${keyCheckSentence(check)}`

const DIALOG_TITLE: Record<ProviderDialogState['kind'], string> = {
  add: 'Add provider',
  rotate: 'Rotate API key',
  remove: 'Remove provider?',
}

function ProviderDialog({
  state,
  open,
  onClose,
  onDone,
}: {
  state: ProviderDialogState
  open: boolean
  onClose: () => void
  onDone: (message: string) => void
}) {
  const action = useAction()
  const close = () => {
    if (!action.pending) onClose()
  }
  /** The server already saved the key: show the fresh list, then say so. */
  const onSignedIn = ({ models, keyCheck }: SignedInKey) =>
    action.submit(
      () => Promise.resolve(),
      () =>
        onDone(
          state.kind === 'rotate'
            ? rotatedMessage(state.provider, models, keyCheck)
            : addedMessage('OpenRouter', keyCheck),
        ),
    )
  return (
    <Dialog
      open={open}
      closeOnEscape={!action.pending}
      onOpenChange={(nextOpen, details) => {
        if (nextOpen) return
        if (action.pending) details.cancel()
        else onClose()
      }}
    >
      <DialogContent
        {...(state.kind === 'remove' ? { role: 'alertdialog' } : {})}
        className="max-w-[480px] overflow-hidden rounded-2xl border-line-2 bg-raise p-0"
      >
        <div className="flex items-center justify-between gap-3 border-b border-line px-4 py-3">
          <DialogTitle className="truncate">{DIALOG_TITLE[state.kind]}</DialogTitle>
          <Button
            type="button"
            variant="ghost"
            size="icon"
            className="size-6 flex-none rounded-[5px] p-0 text-fg-subtle"
            disabled={action.pending}
            onClick={close}
            aria-label="Close"
          >
            <Icon name="close" size={14} className={CLOSE_ICON_CLASS} />
          </Button>
        </div>
        <form
          className="flex flex-col"
          onSubmit={event => {
            event.preventDefault()
            const form = new FormData(event.currentTarget)
            const key = String(form.get('key') ?? '')
            if (state.kind === 'add') {
              const known = knownProviders.find(({ id }) => id === form.get('known'))
              const { name, endpoint, protocol } = known ?? {
                name: String(form.get('name') ?? '').trim(),
                endpoint: String(form.get('endpoint') ?? ''),
                protocol: pickOption(
                  providerProtocols,
                  form.get('protocol'),
                  DEFAULT_PROVIDER.protocol,
                ),
              }
              const data = { name, endpoint, protocol, key }
              void action.submit(
                () => saveProvider({ data }),
                result =>
                  onDone(
                    result.kind === 'renamed'
                      ? `Provider ${data.name} saved.`
                      : addedMessage(data.name, result.keyCheck),
                  ),
              )
            } else if (state.kind === 'rotate') {
              const { provider } = state
              void action.submit(
                () => rotateProviderKey({ data: { providerId: provider.id, key } }),
                result => onDone(rotatedMessage(provider, result.models, result.keyCheck)),
              )
            } else {
              const { provider } = state
              void action.submit(
                () => removeProvider({ data: { providerId: provider.id } }),
                result => {
                  if (result.kind === 'in_use') throw new Error(result.message)
                  onDone(`${provider.name} removed.`)
                },
              )
            }
          }}
        >
          <DialogBody className="flex flex-col gap-3 p-4 text-[12.5px] leading-5 text-fg-muted">
            <ProviderDialogFields state={state} busy={action.pending} onSignedIn={onSignedIn} />
            {action.error && (
              <p role="alert" className="m-0 text-[12px] text-danger [overflow-wrap:anywhere]">
                {action.error}
              </p>
            )}
          </DialogBody>
          <DialogFooter className="gap-1.5 px-4 py-2.5">
            <Button type="button" variant="ghost" disabled={action.pending} onClick={close}>
              Cancel
            </Button>
            <Button
              type="submit"
              variant={state.kind === 'remove' ? 'outline' : 'default'}
              className={state.kind === 'remove' ? DANGER_OUTLINE_BTN : undefined}
              disabled={action.pending}
            >
              {state.kind === 'add'
                ? 'Save provider'
                : state.kind === 'rotate'
                  ? 'Rotate key'
                  : 'Remove provider'}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  )
}

/** Address, protocol and prompt storage of a provider Kovo knows, in place of the fields for them. */
function KnownProviderSummary({ known }: { known: KnownProvider }) {
  return (
    <div className="flex flex-col gap-1.5 rounded-lg border border-line bg-sunk px-[11px] py-[9px]">
      <div className="flex flex-wrap items-center gap-1.5">
        <Badge variant="neutral" className="bg-panel font-mono font-medium text-fg-muted">
          {endpointLabel(known.endpoint)}
        </Badge>
        <Badge variant="neutral" className="font-medium">
          {PROTOCOL_LABEL[known.protocol]}
        </Badge>
      </div>
      <span className="text-[11.5px] leading-4 text-fg-subtle">
        {known.promptStorage.says}{' '}
        <a
          className="font-medium text-accent-text no-underline hover:underline"
          href={known.promptStorage.source}
          target="_blank"
          rel="noopener noreferrer"
        >
          {known.name} on prompt storage ↗
        </a>
      </span>
    </div>
  )
}

function OtherAddressFields() {
  return (
    <>
      <label className={FIELD_CLASS}>
        Provider name
        <Input className="w-full" name="name" required maxLength={150} placeholder="My provider" />
      </label>
      <label className={FIELD_CLASS}>
        Base URL
        <Input
          className="w-full font-mono"
          name="endpoint"
          type="url"
          required
          placeholder="https://api.example.com/v1"
        />
      </label>
      <label className={FIELD_CLASS}>
        Protocol
        <NativeSelect
          className="w-full bg-panel font-normal text-fg"
          name="protocol"
          defaultValue={DEFAULT_PROVIDER.protocol}
        >
          {providerProtocols.map(protocol => (
            <option key={protocol} value={protocol}>
              {PROTOCOL_LABEL[protocol]}
            </option>
          ))}
        </NativeSelect>
      </label>
    </>
  )
}

function AddProviderFields({
  busy,
  onSignedIn,
}: {
  busy: boolean
  onSignedIn: (saved: SignedInKey) => Promise<void>
}) {
  const [knownId, setKnownId] = useState(knownProviders[0]?.id ?? OTHER_ADDRESS)
  const known = knownProviders.find(({ id }) => id === knownId)
  return (
    <>
      <label className={FIELD_CLASS}>
        Provider
        <NativeSelect
          className="w-full bg-panel font-normal text-fg"
          name="known"
          value={knownId}
          onChange={event => setKnownId(event.target.value)}
        >
          {knownProviders.map(({ id, name }) => (
            <option key={id} value={id}>
              {name}
            </option>
          ))}
          <option value={OTHER_ADDRESS}>Another address…</option>
        </NativeSelect>
      </label>
      {known ? <KnownProviderSummary known={known} /> : <OtherAddressFields />}
      <ProviderKeyEntry
        key={knownId}
        label={known ? `${known.name} API key` : 'API key'}
        known={known}
        signIn={
          known && isOpenRouterEndpoint(known.endpoint)
            ? { kind: 'add', protocol: known.protocol }
            : null
        }
        busy={busy}
        onSignedIn={onSignedIn}
      />
    </>
  )
}

function ProviderDialogFields({
  state,
  busy,
  onSignedIn,
}: {
  state: ProviderDialogState
  busy: boolean
  onSignedIn: (saved: SignedInKey) => Promise<void>
}) {
  switch (state.kind) {
    case 'add':
      return <AddProviderFields busy={busy} onSignedIn={onSignedIn} />
    case 'rotate': {
      const { id: providerId, name, endpoint, models } = state.provider
      return (
        <>
          <p className="m-0">
            Replace the key of <strong className="text-fg">{name}</strong>. Every model on this
            provider ({models.length === 1 ? '1 model' : `${models.length} models`}) uses the new
            key from its next call, and the old key is deleted from this machine.
          </p>
          <ProviderKeyEntry
            label="New API key"
            placeholder="Paste the new key"
            known={knownProviderAt(endpoint)}
            signIn={isOpenRouterEndpoint(endpoint) ? { kind: 'replace', providerId } : null}
            busy={busy}
            onSignedIn={onSignedIn}
          />
        </>
      )
    }
    case 'remove':
      return (
        <p className="m-0">
          Remove <strong className="text-fg">{state.provider.name}</strong> and delete its saved API
          key from this machine. This cannot be undone.
        </p>
      )
  }
}
