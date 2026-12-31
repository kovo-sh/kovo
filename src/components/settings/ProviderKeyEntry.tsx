/**
 * One way to give Kovo a provider's key, wherever the dashboard asks for it (model sheet, add and replace-key dialogs,
 * "no model is set up"): make one with OpenRouter's sign-in, or paste one. A key made by signing in goes from OpenRouter
 * to the Kovo server; the browser only learns that it is saved.
 */
import { useEffect, useId, useRef, useState } from 'react'
import { openRouterSignInProgress, startOpenRouterSignIn } from '../../actions.ts'
import { openRouterReturnOrigin } from '../../domain.ts'
import type {
  KnownProvider,
  OpenRouterSignInProgress,
  OpenRouterSignInTarget,
  SignedInKey,
} from '../../domain.ts'
import { cn } from '../../lib/cn.ts'
import { Icon } from '../run/icons.tsx'
import { Button } from '../ui/button.tsx'
import { Input } from '../ui/input.tsx'
import { API_KEY_INPUT_PROPS, API_KEY_MASK_CLASS } from './settings-ui-shared.tsx'

export const KEY_HINT =
  'Stored privately on your machine; never returned to the browser or target environments.'

const LINK_CLASS = 'text-[11.5px] font-medium text-accent-text no-underline hover:underline'
const SIGN_IN_POLL_MS = 1_500

type SignInView =
  | { readonly kind: 'idle' }
  | { readonly kind: 'starting' }
  | { readonly kind: 'open'; readonly signInId: string; readonly url: string }
  | { readonly kind: 'stopped'; readonly why: string }
  /** The key is saved, and `onSignedIn` takes it over. */
  | { readonly kind: 'taking' }
  | { readonly kind: 'not_taken'; readonly saved: SignedInKey; readonly why: string }

/** Why a sign-in ended without a key; `null` while it can still end well. */
function whyStopped(progress: Exclude<OpenRouterSignInProgress, { kind: 'saved' }>): string | null {
  switch (progress.kind) {
    case 'waiting':
    case 'saving':
      return null
    case 'refused':
      return 'OpenRouter sent you back without a key. Try again or paste one.'
    case 'failed':
      return progress.reason
    case 'gone':
      return 'This sign-in is no longer open. Start it again.'
  }
}

/**
 * Whether OpenRouter can send the browser back to the address this dashboard is open under. False on the server and in
 * the first render.
 */
function useReturnsHere(): boolean {
  const [returns, setReturns] = useState(false)
  useEffect(() => setReturns(openRouterReturnOrigin(window.location.origin) !== null), [])
  return returns
}

/** Opens OpenRouter's sign-in in a new tab and waits for the key. Renders nothing where OpenRouter cannot return to. */
export function CreateOpenRouterKey({
  target,
  disabled = false,
  className,
  onSignedIn,
}: {
  target: OpenRouterSignInTarget
  disabled?: boolean
  className?: string
  onSignedIn: (saved: SignedInKey) => void | Promise<void>
}) {
  const returnsHere = useReturnsHere()
  const [view, setView] = useState<SignInView>({ kind: 'idle' })
  const signedIn = useRef(onSignedIn)
  signedIn.current = onSignedIn
  const signInId = view.kind === 'open' ? view.signInId : null

  /** From here on the key is saved, so an error is never one of the sign-in. */
  async function take(saved: SignedInKey) {
    setView({ kind: 'taking' })
    try {
      await signedIn.current(saved)
      setView({ kind: 'idle' })
    } catch (error) {
      const why = error instanceof Error ? error.message : 'Kovo did not answer.'
      setView({ kind: 'not_taken', saved, why })
    }
  }

  useEffect(() => {
    if (signInId === null) return
    let over = false
    let asking = false
    const ask = async () => {
      if (over || asking) return
      asking = true
      try {
        const progress = await openRouterSignInProgress({ data: { signInId } })
        if (over) return
        if (progress.kind === 'saved') {
          over = true
          await take(progress.saved)
          return
        }
        const why = whyStopped(progress)
        if (why !== null) setView({ kind: 'stopped', why })
      } catch (error) {
        const why = error instanceof Error ? error.message : 'Kovo did not answer.'
        if (!over) setView({ kind: 'stopped', why })
      } finally {
        asking = false
      }
    }
    const timer = window.setInterval(() => void ask(), SIGN_IN_POLL_MS)
    // Browsers slow the timers of a hidden tab down: ask at once when the user comes back to this one.
    const onVisible = () => void ask()
    document.addEventListener('visibilitychange', onVisible)
    return () => {
      over = true
      window.clearInterval(timer)
      document.removeEventListener('visibilitychange', onVisible)
    }
  }, [signInId])

  async function start() {
    // Opened within the click, or the browser blocks it. The tab gets no handle on this page.
    const tab = window.open('', '_blank')
    if (tab) tab.opener = null
    setView({ kind: 'starting' })
    try {
      const { signInId: started, url } = await startOpenRouterSignIn({ data: target })
      if (tab) tab.location.href = url
      setView({ kind: 'open', signInId: started, url })
    } catch (error) {
      tab?.close()
      const why = error instanceof Error ? error.message : 'Kovo could not start the sign-in.'
      setView({ kind: 'stopped', why })
    }
  }

  if (!returnsHere) return null
  return (
    <div
      className={cn('flex flex-col items-start gap-1.5', className)}
      data-testid="openrouter-sign-in"
    >
      <Button
        type="button"
        variant="outline"
        disabled={disabled || ['starting', 'taking', 'not_taken'].includes(view.kind)}
        onClick={() => void start()}
      >
        Create a key with OpenRouter
        <Icon name="ext" size={12} className="flex-none" />
        <span className="sr-only">(opens a new tab)</span>
      </Button>
      <div role="status" className="text-[11.5px] leading-4 text-fg-muted empty:hidden">
        {view.kind === 'open' && (
          <>
            Waiting for you to finish in the OpenRouter tab.{' '}
            <a className={LINK_CLASS} href={view.url} target="_blank" rel="noopener noreferrer">
              Open it again
            </a>
          </>
        )}
        {view.kind === 'taking' && 'The key is saved. Reading the list of providers…'}
      </div>
      {view.kind === 'not_taken' && (
        <>
          <p
            role="alert"
            className="m-0 text-[11.5px] leading-4 text-danger [overflow-wrap:anywhere]"
          >
            The key is saved, but Kovo could not read the list of providers: {view.why}
          </p>
          <Button type="button" variant="outline" onClick={() => void take(view.saved)}>
            Read the list again
          </Button>
        </>
      )}
      {view.kind === 'stopped' && (
        <p
          role="alert"
          className="m-0 text-[11.5px] leading-4 text-danger [overflow-wrap:anywhere]"
        >
          {view.why}
        </p>
      )}
    </div>
  )
}

export function ProviderKeyEntry({
  label,
  placeholder = 'Enter your provider key',
  hint = KEY_HINT,
  known,
  signIn,
  busy,
  autoFocus,
  onSignedIn,
}: {
  label: string
  placeholder?: string
  hint?: string
  /** The provider the key is for, when Kovo knows it by name. */
  known: KnownProvider | undefined
  /** What a key made by signing in is for; `null`: the provider is not OpenRouter. */
  signIn: OpenRouterSignInTarget | null
  busy: boolean
  autoFocus?: boolean
  onSignedIn: (saved: SignedInKey) => void | Promise<void>
}) {
  const inputId = useId()
  return (
    <div className="flex flex-col gap-2.5" data-testid="provider-key-entry">
      {signIn && <CreateOpenRouterKey target={signIn} disabled={busy} onSignedIn={onSignedIn} />}
      <div className="flex flex-col gap-1 text-[12px] font-medium text-fg-muted">
        <span className="flex items-center justify-between gap-2">
          <label htmlFor={inputId}>{label}</label>
          {known && (
            <a
              className={LINK_CLASS}
              href={known.keysUrl}
              target="_blank"
              rel="noopener noreferrer"
            >
              Your {known.name} keys ↗
            </a>
          )}
        </span>
        <Input
          {...API_KEY_INPUT_PROPS}
          id={inputId}
          aria-describedby={`${inputId}-hint`}
          className={cn('w-full font-mono', API_KEY_MASK_CLASS)}
          name="key"
          required
          minLength={8}
          maxLength={512}
          autoFocus={autoFocus}
          placeholder={placeholder}
        />
        <small id={`${inputId}-hint`} className="text-[11.5px] font-normal text-fg-subtle">
          {hint}
        </small>
      </div>
    </div>
  )
}
