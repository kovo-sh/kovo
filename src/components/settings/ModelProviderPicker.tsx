/**
 * Model sheet → provider choice: a model either uses an existing provider (its endpoint, protocol and saved API key,
 * so no key is asked for) or adds a new provider inline (endpoint + protocol + key fields in the sheet).
 */
import { knownProviders } from '../../domain.ts'
import type { KnownProvider, PublicModelProfile, PublicModelProvider } from '../../domain.ts'
import { Badge } from '../ui/badge.tsx'
import { Button } from '../ui/button.tsx'
import { NativeSelect } from '../ui/input.tsx'
import { endpointLabel, PROTOCOL_LABEL } from './model-profile-form.ts'
import { ProviderKeyBadge } from './ProvidersSection.tsx'

/** `providerId` form value meaning "add a new provider" (endpoint + protocol + key in the sheet). */
export const NEW_PROVIDER = ''

const FIELD_CLASS = 'flex flex-col gap-1 text-[12px] font-medium text-fg-muted'

/** The saved provider the default setup at `known` reuses, so a second default model never asks for the key. */
export function defaultSetupProvider(
  known: KnownProvider,
  providers: readonly PublicModelProvider[],
): PublicModelProvider | undefined {
  const matches = providers.filter(
    p => p.protocol === known.protocol && p.endpoint === known.endpoint,
  )
  return matches.find(p => p.keyHealth.state === 'ok') ?? matches[0]
}

/** The provider a new default model starts with: the first one with a saved key, else the first of the table. */
export const firstSetupProvider = (providers: readonly PublicModelProvider[]): KnownProvider =>
  knownProviders.find(known => defaultSetupProvider(known, providers)) ?? knownProviders[0]!

/**
 * Providers the sheet offers. The edited model's own provider is always present, even when the provider list could
 * not be loaded, so an edit never silently switches the model to "new provider".
 */
export function pickerProviders(
  providers: readonly PublicModelProvider[],
  editing: PublicModelProfile | undefined,
): PublicModelProvider[] {
  if (!editing || providers.some(p => p.id === editing.providerId)) return [...providers]
  return [
    ...providers,
    {
      id: editing.providerId,
      name: endpointLabel(editing.endpoint),
      endpoint: editing.endpoint,
      protocol: editing.protocol,
      keyHealth: { state: 'ok' },
      models: [{ id: editing.id, name: editing.name }],
      updatedAt: editing.updatedAt,
    },
  ]
}

/** Read-only endpoint, protocol and key health of the chosen provider. */
function ProviderSummary({ provider, note }: { provider: PublicModelProvider; note: string }) {
  return (
    <div
      className="flex flex-col gap-1.5 rounded-lg border border-line bg-sunk px-[11px] py-[9px]"
      data-testid="model-provider-summary"
    >
      <div className="flex flex-wrap items-center gap-1.5">
        <Badge
          variant="neutral"
          className="bg-panel font-mono font-medium text-fg-muted"
          title={provider.endpoint}
        >
          {endpointLabel(provider.endpoint)}
        </Badge>
        <Badge variant="neutral" className="font-medium">
          {PROTOCOL_LABEL[provider.protocol]}
        </Badge>
        <ProviderKeyBadge provider={provider} />
      </div>
      <span className="text-[11.5px] font-normal text-fg-subtle">{note}</span>
    </div>
  )
}

/** Custom / edit mode: choose a saved provider or add a new one inline. */
export function ProviderPicker({
  providers,
  value,
  onChange,
}: {
  providers: readonly PublicModelProvider[]
  value: string
  onChange: (providerId: string) => void
}) {
  const chosen = providers.find(p => p.id === value)
  return (
    <div className="flex flex-col gap-2">
      <label className={FIELD_CLASS}>
        Provider
        <NativeSelect
          className="w-full bg-panel font-normal text-fg"
          name="providerId"
          value={value}
          data-testid="model-provider-select"
          onChange={event => onChange(event.target.value)}
        >
          {providers.map(provider => (
            <option key={provider.id} value={provider.id}>
              {`${provider.name} · ${endpointLabel(provider.endpoint)}`}
            </option>
          ))}
          <option value={NEW_PROVIDER}>Add a new provider…</option>
        </NativeSelect>
      </label>
      {chosen && (
        <ProviderSummary
          provider={chosen}
          note="Uses this provider's saved API key. Rotate it under Settings → Providers."
        />
      )}
    </div>
  )
}

/** Default setup with a saved provider: reuse its key, or switch to entering a new one. */
export function SavedDefaultKey({
  provider,
  onUseNewKey,
}: {
  provider: PublicModelProvider
  onUseNewKey: () => void
}) {
  return (
    <div className="flex flex-col gap-1.5">
      <input type="hidden" name="providerId" value={provider.id} />
      {/* The endpoint, model and protocol badges are already shown above: only the key is summarized here. */}
      <div
        className="flex flex-wrap items-center gap-2 rounded-lg border border-line bg-sunk px-[11px] py-[9px] text-[12px] text-fg-muted"
        data-testid="model-provider-summary"
      >
        <ProviderKeyBadge provider={provider} />
        <span className="min-w-0 [overflow-wrap:anywhere]">{`Uses the saved API key of ${provider.name}; no key needed.`}</span>
      </div>
      <Button
        type="button"
        variant="ghost"
        className="h-auto self-start whitespace-normal px-1.5 py-0.5 text-[12px] font-medium text-accent-text shadow-none"
        onClick={onUseNewKey}
      >
        Use a different API key
      </Button>
    </div>
  )
}
