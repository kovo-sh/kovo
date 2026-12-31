import { useEffect, useRef, useState } from 'react'
import { saveModel, testModel } from '../../actions.ts'
import {
  DEFAULT_PROVIDER,
  hostRegions,
  MIN_EXPLICIT_CONTEXT_WINDOW,
  promptRetentions,
  providerProtocols,
  roleAffinities,
  thinkingLevels,
} from '../../domain.ts'
import type { PublicModelProfile, PublicModelProvider, ThinkingLevel } from '../../domain.ts'
import { cn } from '../../lib/cn.ts'
import { namesAnthropicModel } from '../../shared/anthropic-model.ts'
import { useAction } from '../common.tsx'
import { Icon } from '../run/icons.tsx'
import { Badge } from '../ui/badge.tsx'
import { Button } from '../ui/button.tsx'
import { Checkbox } from '../ui/checkbox.tsx'
import { Dialog, DialogContent, DialogTitle } from '../ui/dialog.tsx'
import { Disclosure, DisclosureContent, DisclosureTrigger } from '../ui/disclosure.tsx'
import { Input, NativeSelect } from '../ui/input.tsx'
import {
  AUTO_LIMIT_FIELDS,
  type AutoLimitField,
  autoLimitPrefill,
  isOpenRouterBaseUrl,
  pickOption,
  type ProfileFormDefaults,
  PROTOCOL_LABEL,
  readAutoLimitFields,
  readHostLimitFields,
  REGION_LABEL,
  RETENTION_LABEL,
  ROLE_LABEL,
} from './model-profile-form.ts'
import {
  defaultSetupProvider,
  NEW_PROVIDER,
  pickerProviders,
  ProviderPicker,
  SavedDefaultKey,
} from './ModelProviderPicker.tsx'
import { API_KEY_INPUT_PROPS, API_KEY_MASK_CLASS, CLOSE_ICON_CLASS } from './settings-ui-shared.tsx'
import { useServerDraft } from './useServerDraft.ts'

export interface ModelProfileSheetProps {
  open: boolean
  editing: PublicModelProfile | undefined
  profiles: PublicModelProfile[]
  /** Saved providers: a model on one of them reuses its API key (never asked for again). */
  providers: readonly PublicModelProvider[]
  onClose: () => void
  onSaved: (message: string) => void | Promise<void>
}

type SetupMode = 'default' | 'custom'

const FIELD_CLASS = 'flex flex-col gap-1 text-[12px] font-medium text-fg-muted'
const SELECT_CLASS = 'w-full bg-panel font-normal text-fg'

function OpenRouterIllustration() {
  return (
    <svg
      className="block h-10 w-16 flex-none text-fg"
      viewBox="0 0 64 40"
      fill="none"
      aria-hidden="true"
    >
      <rect x="1.5" y="1.5" width="61" height="37" rx="7" fill="var(--sunk)" stroke="var(--line-2)" strokeWidth="1.2" />
      <path d="M14 20h10.5c3.5 0 4.5-7 9-7H47" stroke="var(--accent)" strokeWidth="1.6" strokeLinecap="round" />
      <path d="M14 20h10.5c3.5 0 4.5 7 9 7H47" stroke="var(--fg-4)" strokeWidth="1.3" strokeLinecap="round" strokeDasharray="2.5 2.5" />
      <circle cx="14" cy="20" r="3" fill="var(--panel)" stroke="currentColor" strokeWidth="1.5" />
      <circle cx="49" cy="13" r="3.25" fill="var(--accent)" />
      <circle cx="49" cy="27" r="2.75" fill="var(--panel)" stroke="var(--fg-3)" strokeWidth="1.3" />
      <path d="M31.5 11.2 34 13l-2.5 1.8" stroke="var(--accent)" strokeWidth="1.4" strokeLinecap="round" strokeLinejoin="round" />
    </svg>
  )
}

function CustomProviderIllustration() {
  return (
    <svg
      className="block h-10 w-16 flex-none text-fg"
      viewBox="0 0 64 40"
      fill="none"
      aria-hidden="true"
    >
      <rect x="1.5" y="1.5" width="61" height="37" rx="7" fill="var(--sunk)" stroke="var(--line-2)" strokeWidth="1.2" />
      <path d="M12 13h40M12 20h40M12 27h40" stroke="var(--line-strong)" strokeWidth="1.4" strokeLinecap="round" />
      <circle cx="24" cy="13" r="3.2" fill="var(--panel)" stroke="var(--accent)" strokeWidth="1.6" />
      <circle cx="40" cy="20" r="3.2" fill="var(--panel)" stroke="currentColor" strokeWidth="1.5" />
      <circle cx="29" cy="27" r="3.2" fill="var(--panel)" stroke="currentColor" strokeWidth="1.5" />
    </svg>
  )
}

const THINKING_LABEL: Record<ThinkingLevel, string> = {
  off: 'Off', low: 'Low', medium: 'Medium', high: 'High', xhigh: 'Extra high',
}
const PRICE_FIELDS: ReadonlyArray<{ name: Exclude<AutoLimitField, 'contextWindow'>; label: string }> = [
  { name: 'inputCostPerMtok', label: 'Input cost ($ / 1M)' },
  { name: 'cachedInputCostPerMtok', label: 'Cached input ($ / 1M)' },
  { name: 'outputCostPerMtok', label: 'Output cost ($ / 1M)' },
]

/** Default-provider endpoint badge ("openrouter.ai/api/v1"), derived from the structured endpoint. */
const DEFAULT_ENDPOINT_BADGE = (({ host, pathname }: URL) => `${host}${pathname}`.replace(/\/$/, ''))(
  new URL(DEFAULT_PROVIDER.endpoint),
)

/** The default model's known limits and prices; only the fixed default-provider form prefills them. */
const DEFAULT_PROVIDER_AUTO_LIMITS: Required<Pick<ProfileFormDefaults, AutoLimitField>> = {
  contextWindow: DEFAULT_PROVIDER.contextWindow,
  inputCostPerMtok: DEFAULT_PROVIDER.inputCostPerMtok,
  cachedInputCostPerMtok: DEFAULT_PROVIDER.cachedInputCostPerMtok,
  outputCostPerMtok: DEFAULT_PROVIDER.outputCostPerMtok,
}

/** Editable configuration of a profile (no health fields), used to detect edits made elsewhere. */
function profileConfigKey(profile: PublicModelProfile): string {
  const { providerId, name, endpoint, model, protocol, priority, enabled, contextWindow, maxTokens } = profile
  const { thinkingLevel, roleAffinity, inputCostPerMtok, cachedInputCostPerMtok, outputCostPerMtok } = profile
  const { retention, region } = profile
  return JSON.stringify([
    providerId, name, endpoint, model, protocol, priority, enabled, contextWindow, maxTokens,
    thinkingLevel, roleAffinity, inputCostPerMtok, cachedInputCostPerMtok, outputCostPerMtok, retention, region,
  ])
}

/**
 * Pre-fill suggestion only: the server (`resolveUniqueProfileName`) is authoritative and de-duplicates on insert,
 * so this mirror just keeps the suggested name from visibly colliding with an existing row.
 */
function suggestUniqueProfileName(baseName: string, profiles: readonly PublicModelProfile[]): string {
  const base = baseName.trim()
  const existing = new Set(profiles.map(profile => profile.name.trim().toLowerCase()))
  if (!existing.has(base.toLowerCase())) return base
  for (let n = 2; n < 10_000; n += 1) {
    const suffix = ` (${n})`
    const candidate = `${base.slice(0, 160 - suffix.length)}${suffix}`
    if (!existing.has(candidate.toLowerCase())) return candidate
  }
  return `${base.slice(0, 150)} (new)`
}

export function ModelProfileSheet({
  open,
  editing,
  profiles,
  providers,
  onClose,
  onSaved,
}: ModelProfileSheetProps) {
  const action = useAction()
  const [mode, setMode] = useState<SetupMode>('default')
  // The provider the model uses (`NEW_PROVIDER` = add one inline with endpoint, protocol and key).
  const [providerId, setProviderId] = useState(NEW_PROVIDER)
  const [feedback, setFeedback] = useState('')
  const [advancedOpen, setAdvancedOpen] = useState(Boolean(editing))
  const [formKey, setFormKey] = useState(0)
  // Edit mode is draft-safe: background polls never re-key the form. If the profile's
  // configuration changes elsewhere while the sheet is open, offer a reload instead.
  const [openedFor, setOpenedFor] = useState<string | null>(null)
  const [formSource, setFormSource] = useState<PublicModelProfile>()
  // Auto fields (window/prices) the operator typed into since the form was (re)keyed; never auto-cleared.
  const touchedAutoFields = useRef(new Set<string>())
  // Model ID and base URL typed since the form was (re)keyed, for the Anthropic warning and the OpenRouter fields.
  const [typed, setTyped] = useState<{ model?: string; endpoint?: string }>({})
  const liveEditing = editing ? profiles.find(profile => profile.id === editing.id) ?? editing : undefined
  const [, , serverDraft] = useServerDraft(liveEditing ? profileConfigKey(liveEditing) : '', {
    hold: Boolean(open && editing && openedFor === editing.id),
  })

  useEffect(() => {
    if (!open) {
      setOpenedFor(null)
      return
    }
    setMode(editing ? 'custom' : 'default')
    setProviderId(editing ? editing.providerId : defaultSetupProvider(providers)?.id ?? NEW_PROVIDER)
    setFeedback('')
    setAdvancedOpen(Boolean(editing))
    setFormSource(undefined)
    setOpenedFor(editing?.id ?? null)
    setFormKey(k => k + 1)
  }, [open, editing])

  const isEditing = Boolean(editing)
  const isDefaultMode = !isEditing && mode === 'default'
  const choices = pickerProviders(providers, editing)
  const savedDefault = isDefaultMode ? defaultSetupProvider(providers) : undefined
  const reusedDefault = savedDefault && providerId === savedDefault.id ? savedDefault : undefined
  const newProvider = providerId === NEW_PROVIDER

  const nextPriority = profiles.length === 0 ? 100 : Math.max(10, Math.min(...profiles.map(p => p.priority)) - 10)
  const suggestedName = isDefaultMode || profiles.length === 0
    ? suggestUniqueProfileName(DEFAULT_PROVIDER.name, profiles)
    : suggestUniqueProfileName(`Custom profile ${profiles.length + 1}`, profiles)
  // A new custom profile leaves the window and prices blank: omitted fields let the server discover the real window
  // and apply conservative fallback pricing instead of silently inheriting the default model's 1M window and rates.
  const defaults: ProfileFormDefaults = (editing ? formSource ?? editing : undefined) ?? {
    name: suggestedName,
    endpoint: DEFAULT_PROVIDER.endpoint,
    model: DEFAULT_PROVIDER.model,
    protocol: DEFAULT_PROVIDER.protocol,
    priority: nextPriority,
    enabled: true,
    maxTokens: DEFAULT_PROVIDER.maxTokens,
    thinkingLevel: DEFAULT_PROVIDER.thinkingLevel,
    roleAffinity: DEFAULT_PROVIDER.roleAffinity,
    retention: 'none',
    region: 'any',
    ...(isDefaultMode ? DEFAULT_PROVIDER_AUTO_LIMITS : {}),
  }

  useEffect(() => {
    touchedAutoFields.current = new Set()
    setTyped({})
  }, [formKey])

  const endpointInUse = newProvider
    ? typed.endpoint ?? defaults.endpoint
    : choices.find(provider => provider.id === providerId)?.endpoint ?? ''
  const anthropicProfile = !isDefaultMode && [typed.model ?? defaults.model, endpointInUse].some(namesAnthropicModel)

  function selectMode(next: SetupMode) {
    if (next === mode) return
    setMode(next)
    setProviderId(next === 'default' ? defaultSetupProvider(providers)?.id ?? NEW_PROVIDER : NEW_PROVIDER)
    setFeedback('')
    setFormKey(k => k + 1)
  }

  function reloadFromServer() {
    setFormSource(liveEditing)
    if (liveEditing) setProviderId(liveEditing.providerId)
    serverDraft.acceptServer()
    setFeedback('')
    setFormKey(k => k + 1)
  }

  return (
    <Dialog
      open={open}
      closeOnEscape={!action.pending}
      onOpenChange={(nextOpen, details) => {
        if (!nextOpen) {
          if (action.pending) {
            details.cancel()
            return
          }
          onClose()
        }
      }}
    >
      <DialogContent className="flex max-h-[calc(100vh-48px)] max-w-[620px] flex-col overflow-hidden rounded-2xl border-line-2 bg-raise p-0">
        <div className="flex flex-none items-center justify-between gap-3 border-b border-line px-4 py-3">
          <div className="min-w-0 flex-1">
            <DialogTitle
              className="truncate text-[14px] font-semibold tracking-[-0.01em] text-fg"
              title={editing ? editing.name : undefined}
            >
              {editing ? `Edit profile · ${editing.name}` : 'Add model profile'}
            </DialogTitle>
          </div>
          <Button
            type="button"
            variant="ghost"
            size="icon"
            className="size-6 flex-none rounded-[5px] p-0 text-fg-subtle"
            disabled={action.pending}
            onClick={onClose}
            aria-label="Close modal"
          >
            <Icon name="close" size={14} className={CLOSE_ICON_CLASS} />
          </Button>
        </div>

        {isEditing && serverDraft.serverChanged && (
          <div role="status" data-testid="updated-elsewhere" className="flex flex-none flex-wrap items-center gap-x-2 gap-y-1 border-b border-line bg-warn-soft px-4 py-2 text-[12px] text-warn-text">
            <span className="min-w-0 flex-1">Updated elsewhere · this profile changed since you opened it.</span>
            <Button type="button" variant="outline" className="h-6 rounded-[5px] px-[7px] text-[12px]" disabled={action.pending} onClick={reloadFromServer}>
              Reload
            </Button>
          </div>
        )}

        <form
          key={formKey}
          className="flex min-h-0 min-w-0 flex-1 flex-col"
          onInput={event => {
            setFeedback('')
            const target = event.target as HTMLInputElement
            if ((AUTO_LIMIT_FIELDS as readonly string[]).includes(target.name)) touchedAutoFields.current.add(target.name)
            if (target.name === 'endpoint') setTyped(prev => ({ ...prev, endpoint: target.value }))
            if (target.name !== 'model') return
            setTyped(prev => ({ ...prev, model: target.value }))
            // Editing the model ID: untouched window/price fields stop carrying the previous model's values.
            for (const field of AUTO_LIMIT_FIELDS) {
              const input = event.currentTarget.elements.namedItem(field)
              if (input instanceof HTMLInputElement && !touchedAutoFields.current.has(field)) {
                input.value = autoLimitPrefill(defaults, field, target.value)
              }
            }
          }}
          onSubmit={event => {
            event.preventDefault()
            setFeedback('')
            const form = new FormData(event.currentTarget)
            const command = (event.nativeEvent as SubmitEvent).submitter?.getAttribute('value')
            const chosenProvider = String(form.get('providerId') ?? NEW_PROVIDER)
            const model = {
              ...(editing ? { id: editing.id } : {}),
              name: String(form.get('name') ?? '').trim() || defaults.name,
              model: String(form.get('model') ?? DEFAULT_PROVIDER.model),
              priority: Number(form.get('priority') ?? nextPriority),
              enabled: form.has('enabled'),
              maxTokens: Number(form.get('maxTokens') ?? DEFAULT_PROVIDER.maxTokens),
              thinkingLevel: pickOption(thinkingLevels, form.get('thinkingLevel'), DEFAULT_PROVIDER.thinkingLevel),
              roleAffinity: pickOption(roleAffinities, form.get('roleAffinity'), DEFAULT_PROVIDER.roleAffinity),
              ...readAutoLimitFields(form),
              ...readHostLimitFields(form),
            }
            // A saved provider supplies endpoint, protocol and key. A new key for the saved default provider is an
            // explicit rotation (`providerId` + `key`); "Add a new provider…" sends endpoint, protocol and key, which
            // reuses the provider holding that exact key or creates a new one (never rotates another provider's key).
            const key = String(form.get('key') ?? '')
            const data = chosenProvider !== NEW_PROVIDER
              ? { ...model, providerId: chosenProvider }
              : savedDefault
                ? { ...model, providerId: savedDefault.id, key }
                : {
                    ...model,
                    endpoint: String(form.get('endpoint') ?? DEFAULT_PROVIDER.endpoint),
                    protocol: pickOption(providerProtocols, form.get('protocol'), DEFAULT_PROVIDER.protocol),
                    key,
                  }
            const element = event.currentTarget
            void action.submit(
              () => command === 'test' ? testModel({ data }) : saveModel({ data }),
              async () => {
                if (command === 'test') {
                  setFeedback('Connection verified. The model streamed a valid tool call.')
                  return
                }
                const input = element.elements.namedItem('key') as HTMLInputElement | null
                if (input) input.value = ''
                await onSaved(editing ? 'Model profile updated.' : 'Model profile added.')
              },
            )
          }}
        >
          <div className="flex max-h-[calc(82vh-108px)] flex-col gap-[13px] overflow-y-auto p-4">
            {!isEditing && (
              <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2" role="radiogroup" aria-label="Provider setup mode">
                <button
                  type="button"
                  role="radio"
                  aria-checked={mode === 'default'}
                  className={cn(
                    'flex h-auto w-full cursor-pointer flex-col gap-2.5 whitespace-normal rounded-[9px] border px-[13px] py-3 text-left font-normal shadow-none transition-colors',
                    mode === 'default'
                      ? 'border-accent-line bg-accent-soft text-fg hover:bg-accent-soft'
                      : 'border-line-2 bg-panel text-fg hover:border-line-strong hover:bg-hover',
                  )}
                  onClick={() => selectMode('default')}
                >
                  <div className="flex w-full items-start justify-between gap-2">
                    <OpenRouterIllustration />
                    <Badge variant="accent" className="font-medium">Recommended</Badge>
                  </div>
                  <div className="flex flex-col gap-[3px]">
                    <strong className="text-[13px] font-semibold leading-[18px] text-fg">
                      Default provider
                    </strong>
                    <span className="text-[11.5px] leading-4 text-fg-muted">
                      {DEFAULT_PROVIDER.name}. Paste one key; Kovo pre-fills endpoint, model, and limits.
                    </span>
                  </div>
                </button>

                <button
                  type="button"
                  role="radio"
                  aria-checked={mode === 'custom'}
                  className={cn(
                    'flex h-auto w-full cursor-pointer flex-col gap-2.5 whitespace-normal rounded-[9px] border px-[13px] py-3 text-left font-normal shadow-none transition-colors',
                    mode === 'custom'
                      ? 'border-accent-line bg-accent-soft text-fg hover:bg-accent-soft'
                      : 'border-line-2 bg-panel text-fg hover:border-line-strong hover:bg-hover',
                  )}
                  onClick={() => selectMode('custom')}
                >
                  <div className="flex w-full items-start justify-between gap-2">
                    <CustomProviderIllustration />
                    <Badge variant="neutral" className="font-medium">Flexible</Badge>
                  </div>
                  <div className="flex flex-col gap-[3px]">
                    <strong className="text-[13px] font-semibold leading-[18px] text-fg">
                      Custom provider
                    </strong>
                    <span className="text-[11.5px] leading-4 text-fg-muted">
                      OpenAI, Anthropic, local Ollama/vLLM, or any compatible endpoint
                    </span>
                  </div>
                </button>
              </div>
            )}

            {isDefaultMode ? (
              <>
                <input type="hidden" name="endpoint" value={DEFAULT_PROVIDER.endpoint} />
                <input type="hidden" name="model" value={DEFAULT_PROVIDER.model} />
                <input type="hidden" name="protocol" value={DEFAULT_PROVIDER.protocol} />

                <div
                  className="flex flex-wrap items-center gap-1.5 rounded-lg border border-line bg-sunk px-[11px] py-[9px]"
                  aria-label="Pre-filled OpenRouter defaults"
                >
                  <Badge variant="neutral" className="bg-panel font-mono font-medium text-fg-muted">
                    {DEFAULT_ENDPOINT_BADGE}
                  </Badge>
                  <Badge variant="neutral" className="bg-panel font-mono font-medium text-fg-muted">
                    {DEFAULT_PROVIDER.model}
                  </Badge>
                  <Badge variant="neutral" className="font-medium">{PROTOCOL_LABEL[DEFAULT_PROVIDER.protocol]}</Badge>
                </div>

                {reusedDefault ? (
                  <SavedDefaultKey provider={reusedDefault} onUseNewKey={() => setProviderId(NEW_PROVIDER)} />
                ) : (
                <label className={FIELD_CLASS}>
                  <span className="flex items-center justify-between gap-2">
                    <span>OpenRouter API key</span>
                    <a
                      className="text-[11.5px] font-medium text-accent no-underline hover:underline"
                      href="https://openrouter.ai/keys"
                      target="_blank"
                      rel="noopener noreferrer"
                    >
                      Get an API key ↗
                    </a>
                  </span>
                  <Input
                    {...API_KEY_INPUT_PROPS}
                    className={cn('w-full font-mono', API_KEY_MASK_CLASS)}
                    name="key"
                    required
                    minLength={8}
                    maxLength={512}
                    autoFocus
                    placeholder="sk-or-v1-..."
                  />
                  <small className="text-[11.5px] font-normal text-fg-subtle" title="Stored privately on this machine">
                    {savedDefault
                      ? `Replaces the saved key of ${savedDefault.name} for every model on it.`
                      : 'Stored privately on your machine; never returned to the browser or target environments.'}
                  </small>
                </label>
                )}

                <div className="overflow-hidden rounded-lg border border-line bg-sunk">
                  <Disclosure>
                    <DisclosureTrigger className="rounded-none bg-transparent px-3 py-2 text-[12px] font-medium text-fg-muted shadow-none hover:bg-hover hover:text-fg">
                      Customize profile name &amp; limits
                    </DisclosureTrigger>
                    <DisclosureContent keepMounted className="flex flex-col gap-2.5 border-t border-line p-3">
                      <ProfileBasicsFields defaults={defaults} />
                      <EnabledCheckbox defaultChecked={defaults.enabled} />
                      <HostLimitFields defaults={defaults} />
                      <LimitsPricingFields defaults={defaults} />
                    </DisclosureContent>
                  </Disclosure>
                </div>
              </>
            ) : (
              <>
                <ProfileBasicsFields defaults={defaults} />

                <ProviderPicker
                  providers={choices}
                  value={providerId}
                  onChange={next => {
                    setProviderId(next)
                    // The base URL field remounts with its default value.
                    setTyped(({ model }) => ({ model }))
                  }}
                />

                {newProvider && (
                  <label className={FIELD_CLASS}>
                    Base URL
                    <Input className="w-full font-mono" name="endpoint" type="url" required defaultValue={defaults.endpoint} />
                    <small className="text-[11.5px] font-normal text-fg-subtle" data-testid="local-model-hint">
                      For a local model (Ollama, vLLM), start Kovo with <code className="font-mono">KOVO_ALLOW_LOCAL_MODEL=1</code>.
                    </small>
                  </label>
                )}

                <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2">
                  <label className={FIELD_CLASS}>
                    Model ID
                    <Input className="w-full font-mono" name="model" required defaultValue={defaults.model} />
                  </label>
                  {newProvider && (
                    <label className={FIELD_CLASS}>
                      Protocol
                      <NativeSelect className={SELECT_CLASS} name="protocol" defaultValue={defaults.protocol}>
                        {providerProtocols.map(protocol => (
                          <option key={protocol} value={protocol}>{PROTOCOL_LABEL[protocol]}</option>
                        ))}
                      </NativeSelect>
                    </label>
                  )}
                </div>

                {anthropicProfile && <AnthropicProfileWarning />}

                {newProvider && (
                  <label className={FIELD_CLASS}>
                    API key
                    <Input
                      {...API_KEY_INPUT_PROPS}
                      className={cn('w-full', API_KEY_MASK_CLASS)}
                      name="key"
                      required
                      minLength={8}
                      maxLength={512}
                      placeholder="Enter your provider key"
                    />
                    <small className="text-[11.5px] font-normal text-fg-subtle" title="Stored privately on this machine">
                      Stored privately on your machine; never returned to the browser or target environments.
                    </small>
                  </label>
                )}

                {isOpenRouterBaseUrl(endpointInUse) && <HostLimitFields defaults={defaults} />}

                <EnabledCheckbox defaultChecked={defaults.enabled} />

                <Disclosure open={advancedOpen} onOpenChange={setAdvancedOpen}>
                  <DisclosureTrigger className="-ml-1.5 h-6 w-auto gap-1.5 rounded-[5px] bg-transparent px-1.5 py-0 text-[12px] font-medium text-fg-muted shadow-none hover:bg-hover hover:text-fg">
                    Limits &amp; pricing
                  </DisclosureTrigger>

                  <DisclosureContent
                    keepMounted
                    className="mt-2 flex flex-col gap-2.5 rounded-lg border border-line bg-sunk p-3"
                  >
                    <LimitsPricingFields defaults={defaults} />
                  </DisclosureContent>
                </Disclosure>
              </>
            )}

          </div>

          <div className="flex flex-wrap items-center justify-between gap-2.5 border-t border-line bg-sunk px-4 py-2.5">
            <SheetFeedback error={action.error} feedback={feedback} />
            <span className="text-[11.5px] text-fg-subtle">
              Automatic failover only switches providers before a response begins streaming.
            </span>
            <div className="ml-auto flex items-center gap-1.5">
              <Button type="button" variant="ghost" disabled={action.pending} onClick={onClose}>
                Cancel
              </Button>
              <Button type="submit" value="test" variant="outline" disabled={action.pending}>
                Test connection
              </Button>
              <Button type="submit" value="save" variant="default" disabled={action.pending}>
                {isEditing ? 'Update profile' : 'Save model'}
              </Button>
            </div>
          </div>
        </form>
      </DialogContent>
    </Dialog>
  )
}

function ProfileBasicsFields({ defaults }: { defaults: ProfileFormDefaults }) {
  return (
    <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-3">
      <label className={FIELD_CLASS}>
        Profile name
        <Input className="w-full" name="name" required maxLength={160} defaultValue={defaults.name} />
      </label>
      <label className={FIELD_CLASS}>
        Priority (higher tried first)
        <Input
          className="w-full tabular-nums"
          name="priority"
          type="number"
          min={0}
          max={1000}
          step={1}
          required
          defaultValue={defaults.priority}
        />
      </label>
      <label className={FIELD_CLASS}>
        Role affinity
        <NativeSelect className={SELECT_CLASS} name="roleAffinity" defaultValue={defaults.roleAffinity}>
          {roleAffinities.map(role => <option key={role} value={role}>{ROLE_LABEL[role]}</option>)}
        </NativeSelect>
      </label>
    </div>
  )
}

/** One Anthropic profile in the pool that serves scans makes the server skip the whole Tier 2 review. */
function AnthropicProfileWarning() {
  return (
    <div
      role="status"
      data-testid="anthropic-profile-warning"
      className="flex items-start gap-2.5 rounded-lg border border-warn-line bg-warn-soft px-3 py-2.5 text-[12px] leading-[17px] text-fg"
    >
      <Icon name="alert" size={14} className="mt-0.5 flex-none text-warn" />
      <span className="min-w-0 flex-1">
        <strong className="font-medium">Anthropic models cannot run the Tier 2 review.</strong>{' '}
        {`If this profile can serve scans, Kovo skips that review for the whole run. Set its role to “${ROLE_LABEL.reasoning}” or “${ROLE_LABEL.fast}”, and keep another model enabled for “${ROLE_LABEL.tactical}”.`}
      </span>
    </div>
  )
}

function EnabledCheckbox({ defaultChecked }: { defaultChecked: boolean }) {
  return (
    <label className="inline-flex cursor-pointer select-none items-center gap-2 text-[12.5px] font-[450] text-fg-muted">
      <Checkbox
        name="enabled"
        defaultChecked={defaultChecked}
        aria-label="Enable this profile for automatic failover"
      />
      Enable this profile for automatic failover
    </label>
  )
}

/** Which OpenRouter hosts may serve the model. Another provider ignores both settings, so the sheet hides them there. */
function HostLimitFields({ defaults }: { defaults: ProfileFormDefaults }) {
  return (
    <div className="flex flex-col gap-1" data-testid="openrouter-host-limits">
      <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2">
        <label className={FIELD_CLASS}>
          Prompt storage
          <NativeSelect className={SELECT_CLASS} name="retention" defaultValue={defaults.retention}>
            {promptRetentions.map(option => <option key={option} value={option}>{RETENTION_LABEL[option]}</option>)}
          </NativeSelect>
        </label>
        <label className={FIELD_CLASS}>
          Region
          <NativeSelect className={SELECT_CLASS} name="region" defaultValue={defaults.region}>
            {hostRegions.map(option => <option key={option} value={option}>{REGION_LABEL[option]}</option>)}
          </NativeSelect>
        </label>
      </div>
      <small className="text-[11.5px] font-normal text-fg-subtle">
        Limits which OpenRouter hosts may serve this model. If none fits, calls fail until you allow more hosts.
      </small>
    </div>
  )
}

/** Window and prices are optional: blank means the server discovers the window and applies fallback pricing. */
function LimitsPricingFields({ defaults }: { defaults: ProfileFormDefaults }) {
  return (
    <>
      <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-3">
        <label className={FIELD_CLASS}>
          Context window
          <Input
            className="w-full tabular-nums"
            name="contextWindow"
            type="number"
            min={MIN_EXPLICIT_CONTEXT_WINDOW}
            max={2000000}
            step={1}
            placeholder="Auto-detect"
            defaultValue={defaults.contextWindow ?? ''}
          />
        </label>
        <label className={FIELD_CLASS}>
          Max output tokens
          <Input
            className="w-full tabular-nums"
            name="maxTokens"
            type="number"
            min={512}
            max={393216}
            step={1}
            required
            defaultValue={defaults.maxTokens}
          />
        </label>
        <label className={FIELD_CLASS}>
          Thinking level
          <NativeSelect className={SELECT_CLASS} name="thinkingLevel" defaultValue={defaults.thinkingLevel}>
            {thinkingLevels.map(level => <option key={level} value={level}>{THINKING_LABEL[level]}</option>)}
          </NativeSelect>
        </label>
      </div>

      <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-3">
        {PRICE_FIELDS.map(({ name, label }) => (
          <label key={name} className={FIELD_CLASS}>
            {label}
            <Input
              className="w-full tabular-nums"
              name={name}
              type="number"
              min={0}
              max={500}
              step="any"
              placeholder="Auto"
              defaultValue={defaults[name] ?? ''}
            />
          </label>
        ))}
      </div>
    </>
  )
}

/** Save/Test outcome rendered in the sticky footer, right above the buttons that caused it. */
function SheetFeedback({ error, feedback }: { error: string; feedback: string }) {
  if (!error && !feedback) return null
  return (
    <div className="max-h-24 w-full min-w-0 overflow-y-auto">
      {error
        ? <p role="alert" className="m-0 min-w-0 whitespace-pre-wrap text-[12px] text-danger [overflow-wrap:anywhere]">{error}</p>
        : <p role="status" className="m-0 min-w-0 text-[12px] text-ok-text [overflow-wrap:anywhere]">{feedback}</p>}
    </div>
  )
}
