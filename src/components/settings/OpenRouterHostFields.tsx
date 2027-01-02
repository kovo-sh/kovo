/**
 * Model sheet → which OpenRouter hosts may run the model: whether they may store prompts, and where they are. Says how
 * many hosts the two choices leave and what those cost, before anything is saved.
 */
import { useEffect, useState } from 'react'
import { openRouterHostChoices } from '../../actions.ts'
import { hostRegions } from '../../domain.ts'
import type { HostChoices, HostRegion, PromptRetention } from '../../domain.ts'
import { cn } from '../../lib/cn.ts'
import { Checkbox } from '../ui/checkbox.tsx'
import { NativeSelect } from '../ui/input.tsx'
import { hostsLeftSentence, pickOption, REGION_LABEL } from './model-profile-form.ts'

/** The hosts OpenRouter lists for the model; `null` while Kovo asks. */
function useHostChoices(model: string, profileId: string | undefined): HostChoices | null {
  const [answer, setAnswer] = useState<{ model: string; choices: HostChoices } | null>(null)
  useEffect(() => {
    let over = false
    openRouterHostChoices({ data: { model, ...(profileId ? { profileId } : {}) } })
      .catch((error: unknown): HostChoices => ({
        kind: 'unreadable',
        why: error instanceof Error ? error.message : 'no answer',
      }))
      .then(choices => {
        if (!over) setAnswer({ model, choices })
      })
    return () => {
      over = true
    }
  }, [model, profileId])
  return answer?.model === model ? answer.choices : null
}

export function OpenRouterHostFields({
  model,
  profileId,
  defaultRetention,
  defaultRegion,
}: {
  model: string
  /** The edited profile, whose own provider routing narrows the hosts too. */
  profileId: string | undefined
  defaultRetention: PromptRetention
  defaultRegion: HostRegion
}) {
  const [retention, setRetention] = useState(defaultRetention)
  const [region, setRegion] = useState(defaultRegion)
  const choices = useHostChoices(model, profileId)
  const left = choices && hostsLeftSentence(choices, retention, region)
  return (
    <fieldset
      className="m-0 flex min-w-0 flex-col gap-2.5 rounded-lg border border-line p-3"
      data-testid="openrouter-hosts"
    >
      <legend className="px-1 text-[12px] font-medium text-fg-muted">Who may run this model</legend>
      <div className="grid grid-cols-1 items-start gap-2.5 sm:grid-cols-2">
        <div className="flex flex-col gap-1">
          <label className="inline-flex cursor-pointer select-none items-center gap-2 text-[12.5px] font-[450] text-fg-muted">
            <Checkbox
              name="storesPrompts"
              aria-label="Hosts that store prompts"
              checked={retention === 'allowed'}
              onCheckedChange={checked => setRetention(checked ? 'allowed' : 'none')}
            />
            Hosts that store prompts
          </label>
          {retention === 'allowed' && (
            <span
              className="text-[11.5px] leading-4 text-warn-text"
              data-testid="stores-prompts-meaning"
            >
              Hosts may keep what Kovo sends, including your source code, and some may train on it.
            </span>
          )}
        </div>
        <label className="flex flex-col gap-1 text-[12px] font-medium text-fg-muted">
          Where the model runs
          <NativeSelect
            className="w-full bg-panel font-normal text-fg"
            name="region"
            value={region}
            onChange={event => setRegion(pickOption(hostRegions, event.target.value, 'any'))}
          >
            {hostRegions.map(option => (
              <option key={option} value={option}>
                {REGION_LABEL[option]}
              </option>
            ))}
          </NativeSelect>
        </label>
      </div>
      <p
        role="status"
        data-testid="hosts-left"
        className={cn(
          'm-0 text-[11.5px] leading-4 tabular-nums [overflow-wrap:anywhere]',
          left?.tone === 'warn' ? 'font-medium text-warn-text' : 'text-fg-subtle',
        )}
      >
        {left ? left.text : 'Asking OpenRouter which hosts are left…'}
      </p>
    </fieldset>
  )
}
