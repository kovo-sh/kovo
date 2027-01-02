/**
 * One step that the host drives in a sign-in browser (`layer: boundary`), for `form-login-write-guard.ts`: what it is about to
 * do, how far it is, and which requests are the step's own.
 */
import { isTypedBasic, type SignInRequest } from './sign-in-write-surface.ts'

/** What the host is about to do in one step, and the value it typed for it. */
export type SignInStepIntent =
  /** Go to an identity provider, or answer it: nothing typed goes to the app. */
  | { readonly kind: 'handoff' }
  | { readonly kind: 'identifier'; readonly typed: string }
  | { readonly kind: 'secret'; readonly typed: string; readonly account: string }
  | { readonly kind: 'mfa'; readonly typed: string }
  /** Open the link the app mailed the account: nothing is typed. */
  | { readonly kind: 'mailed_link'; readonly url: string }
  /** Press the one button of the page that link opened. `tokens`: the parts of the link that are one. */
  | { readonly kind: 'mailed_link_button'; readonly tokens: readonly string[] }

/** What a step tells the host that drives it, and what the host tells the step. */
export interface SignInStepHandle {
  /** Aborted once the step admits no more writes. */
  readonly over: AbortSignal
  /** Aborted once a write was refused after an identity provider answered the secret: the page may wait for it for good. */
  readonly stopped: AbortSignal
  /** Called right before the host presses the control that submits the step. */
  press(): void
  /** Called when the sign-in stops in this step: no answer still due is waited for. */
  giveUp(): void
}

/** What an answer to a write that committed nothing leaves for the ones after it in the step. */
type Latch =
  | { readonly kind: 'open' }
  | { readonly kind: 'refuse_with_cookies' }
  | { readonly kind: 'refuse_all'; readonly reason: string }

/**
 * One step the host drives, from its action's start until its answers are in or the wire ends the step. The object is the
 * fence: an answer counts only while the step its request left in is still the phase.
 */
export interface HostStep {
  readonly kind: 'submitting'
  readonly intent: SignInStepIntent
  readonly over: AbortController
  readonly stopped: AbortController
  latch: Latch
  /** The host has pressed; the first navigation by a write after that is its own. */
  press: 'awaited' | 'pressed' | 'navigated'
  wroteSincePress: boolean
  wrote: boolean
  /** The one write that commits nothing has left. */
  wroteUncommitted: boolean
  /** The typed value signed something already: it is no longer proof of a sign-in under way. */
  spent: boolean
  /** The host's action has returned: nothing new leaves, and what is under way is waited for. */
  closing: boolean
}

/**
 * Whether `request` is the host opening the mailed link of `step`, the page going to exactly that URL for the first time, or
 * where the page goes first once the host pressed the button behind it.
 */
export function followsMailedLink(request: SignInRequest, { intent, press }: HostStep): boolean {
  if (press !== 'pressed') return false
  if (request.target !== 'page_navigation' || request.method !== 'GET') return false
  if (intent.kind === 'mailed_link_button') return true
  if (intent.kind !== 'mailed_link') return false
  const [asked, mailed] = [new URL(request.url), new URL(intent.url)]
  asked.hash = mailed.hash = ''
  return asked.href === mailed.href
}

/** Whether an `Authorization` is the typed account itself. */
export const signsWithTyped = (value: string, intent: SignInStepIntent): boolean =>
  intent.kind === 'secret' && isTypedBasic(value, intent)

/** Whether `request` carries what the host typed in `step`, or the token of the link whose button it pressed. */
export function carriesTyped(request: SignInRequest, step: HostStep): boolean {
  const { intent } = step
  if (intent.kind === 'handoff' || intent.kind === 'mailed_link' || step.spent) return false
  // Nothing is typed there: what the button hands over is the link's own token.
  if (intent.kind === 'mailed_link_button')
    return step.press !== 'awaited' && intent.tokens.some(token => request.carried.has(token))
  return (
    request.carried.has(intent.typed) ||
    request.headers.some(
      ([name, value]) => name === 'authorization' && signsWithTyped(value, intent),
    )
  )
}
