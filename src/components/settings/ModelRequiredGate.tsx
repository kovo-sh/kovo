import { useState } from 'react'
import { listModels, listProviders } from '../../actions.ts'
import { DEFAULT_PROVIDER } from '../../domain.ts'
import type { PublicModelProfile, PublicModelProvider } from '../../domain.ts'
import { cn } from '../../lib/cn.ts'
import { Icon } from '../run/icons.tsx'
import { ModelProfileSheet } from './ModelProfileSheet.tsx'
import { CreateOpenRouterKey } from './ProviderKeyEntry.tsx'

/** Shared copy for every "no enabled model profile" scan gate (New run, Re-run, scope approval, resume). */
export const MODEL_REQUIRED_TITLE = 'Add an AI model provider to start scanning'
export const MODEL_REQUIRED_BODY =
  'Kovo requires an enabled LLM model profile (e.g. OpenRouter, OpenAI, or local Ollama/vLLM) to run scans. ' +
  'Local models also need Kovo started with KOVO_ALLOW_LOCAL_MODEL=1. Anthropic models cannot run the Tier 2 review.'
export const CONFIGURE_MODEL_LABEL = 'Configure a model'

/**
 * In-place Quick-Add Model flow: opens `ModelProfileSheet` over the current view (no navigation, so
 * the caller's form state survives) and runs `onConfigured` after a profile is saved so the caller can
 * refresh `hasModel` and unlock its scan CTA.
 */
export function useQuickAddModel(onConfigured: () => unknown) {
  const [open, setOpen] = useState(false)
  const [opening, setOpening] = useState(false)
  const [profiles, setProfiles] = useState<PublicModelProfile[]>([])
  const [providers, setProviders] = useState<PublicModelProvider[]>([])

  async function openSheet() {
    if (open || opening) return
    setOpening(true)
    try {
      // Existing (possibly disabled) profiles only seed unique-name/priority suggestions, and saved providers let the
      // new model reuse a key; if either list cannot be read, the sheet still opens (asking for a key) and the save
      // path reports any real error.
      const [nextProfiles, nextProviders] = await Promise.all([listModels(), listProviders()])
      setProfiles(nextProfiles)
      setProviders(nextProviders)
    } catch (err) {
      console.warn('Quick-add model: could not load existing model profiles or providers.', err)
      setProfiles([])
      setProviders([])
    } finally {
      setOpening(false)
    }
    setOpen(true)
  }

  const sheet = (
    <ModelProfileSheet
      open={open}
      editing={undefined}
      profiles={profiles}
      providers={providers}
      onClose={() => setOpen(false)}
      onSaved={async () => {
        setOpen(false)
        await onConfigured()
      }}
    />
  )

  return { open, opening, openSheet: () => void openSheet(), sheet }
}

/**
 * Restrained amber inline callout explaining why scanning is blocked. `onKeySaved` opens the model sheet, which then
 * offers the key just made with OpenRouter.
 */
export function ModelRequiredCallout({ className, onKeySaved }: { className?: string; onKeySaved: () => void }) {
  return (
    <div
      role="status"
      data-testid="model-required-callout"
      className={cn(
        'flex items-start gap-2.5 rounded-lg border border-warn-line bg-warn-soft px-3 py-2.5 text-[12px] leading-[17px] text-fg',
        className,
      )}
    >
      <Icon name="alert" size={14} className="mt-0.5 flex-none text-warn" />
      <div className="flex min-w-0 flex-1 flex-col gap-0.5">
        <span className="font-medium text-fg">{MODEL_REQUIRED_TITLE}</span>
        <span className="text-fg-muted">{MODEL_REQUIRED_BODY}</span>
        <CreateOpenRouterKey
          className="mt-1.5"
          target={{ kind: 'add', protocol: DEFAULT_PROVIDER.protocol }}
          onSignedIn={onKeySaved}
        />
      </div>
    </div>
  )
}
