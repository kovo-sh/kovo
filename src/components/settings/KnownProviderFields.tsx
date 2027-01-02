/**
 * The providers Kovo knows by name, wherever the dashboard offers them (add-provider dialog, model sheet): the choice, what
 * is worth knowing before pasting a key, and where the model runs.
 */
import { DEFAULT_MODEL_LABEL, defaultModelAt, inItsRegion, knownProviders } from '../../domain.ts'
import type { HostRegion, KnownProvider } from '../../domain.ts'
import { cn } from '../../lib/cn.ts'
import { Badge } from '../ui/badge.tsx'
import { NativeSelect } from '../ui/input.tsx'
import {
  endpointLabel,
  knownPriceSentence,
  pickOption,
  PROTOCOL_LABEL,
  REGION_LABEL,
} from './model-profile-form.ts'

/** Choice of a provider Kovo does not know by name. */
export const OTHER_ADDRESS = 'other'

/** Where the user guide and the CLI send problems too. */
const PROBLEMS_URL = 'https://github.com/kovo-sh/kovo/issues'

const LINK_CLASS = 'font-medium text-accent-text no-underline hover:underline'
const FIELD_CLASS = 'flex flex-col gap-1 text-[12px] font-medium text-fg-muted'
const SELECT_CLASS = 'w-full bg-panel font-normal text-fg'

export function KnownProviderSelect({
  value,
  onChange,
}: {
  /** `KnownProvider.id`, or `OTHER_ADDRESS`. */
  value: string
  onChange: (id: string) => void
}) {
  return (
    <label className={FIELD_CLASS}>
      Provider
      <NativeSelect
        className={SELECT_CLASS}
        name="known"
        value={value}
        onChange={event => onChange(event.target.value)}
      >
        {knownProviders.map(({ id, name }) => (
          <option key={id} value={id}>
            {name}
          </option>
        ))}
        <option value={OTHER_ADDRESS}>Another address…</option>
      </NativeSelect>
    </label>
  )
}

/** Address, model, prompt storage and price of a provider Kovo knows, in place of the fields for them. */
export function KnownProviderSummary({
  known,
  region = 'any',
}: {
  known: KnownProvider
  region?: HostRegion
}) {
  const model = defaultModelAt(known)
  const place = inItsRegion({ endpoint: known.endpoint, model, region })
  // The badge cuts a long label off; on a phone these wrap instead, so the whole model name can be read.
  const mono = cn(
    'h-auto max-w-full whitespace-normal bg-panel font-mono font-medium text-fg-muted [overflow-wrap:anywhere]',
    '[&>[data-slot=badge-label]]:whitespace-normal',
  )
  return (
    <div
      className="flex flex-col gap-1.5 rounded-lg border border-line bg-sunk px-[11px] py-[9px]"
      data-testid="known-provider-summary"
    >
      <div className="flex flex-wrap items-center gap-1.5">
        <Badge variant="neutral" className={mono}>
          {endpointLabel(place.endpoint)}
        </Badge>
        <Badge variant="neutral" className={mono}>
          {place.model}
        </Badge>
        <Badge variant="neutral" className="font-medium">
          {PROTOCOL_LABEL[known.protocol]}
        </Badge>
      </div>
      <span className="text-[11.5px] leading-4 text-fg-subtle">
        {known.promptStorage.says}{' '}
        <a
          className={LINK_CLASS}
          href={known.promptStorage.source}
          target="_blank"
          rel="noopener noreferrer"
        >
          {known.name} on prompt storage ↗
        </a>
      </span>
      {known.cardCharges && (
        <span
          className="text-[11.5px] leading-4 text-fg-subtle"
          data-testid="known-provider-card-charges"
        >
          {known.cardCharges.says}{' '}
          <a
            className={LINK_CLASS}
            href={known.cardCharges.source}
            target="_blank"
            rel="noopener noreferrer"
          >
            {known.name} on payment ↗
          </a>
        </span>
      )}
      <span
        className="text-[11.5px] leading-4 tabular-nums text-fg-subtle"
        data-testid="known-provider-price"
      >
        {DEFAULT_MODEL_LABEL}: {knownPriceSentence(known, region)}
      </span>
      {known.testedWithAccount === null && (
        <span
          className="text-[11.5px] leading-4 text-fg-subtle"
          data-testid="known-provider-untested"
        >
          Not fully tested with this provider yet. If something does not work, please{' '}
          <a className={LINK_CLASS} href={PROBLEMS_URL} target="_blank" rel="noopener noreferrer">
            report it
          </a>
          .
        </span>
      )}
    </div>
  )
}

/** Where the model runs, at a provider that has a choice of its own (OpenRouter's is in `OpenRouterHostFields`). */
export function RegionField({
  regions,
  value,
  onChange,
}: {
  regions: readonly HostRegion[]
  value: HostRegion
  onChange: (region: HostRegion) => void
}) {
  return (
    <label className={FIELD_CLASS}>
      Where the model runs
      <NativeSelect
        className={SELECT_CLASS}
        name="region"
        value={value}
        onChange={event => onChange(pickOption(regions, event.target.value, 'any'))}
      >
        {regions.map(option => (
          <option key={option} value={option}>
            {REGION_LABEL[option]}
          </option>
        ))}
      </NativeSelect>
    </label>
  )
}
