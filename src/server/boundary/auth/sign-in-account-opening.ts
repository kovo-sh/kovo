/**
 * The write that opens a login of two rounds (`layer: boundary`), for `form-login-write-guard.ts`: a page that asks for the salt
 * of a hash, or for the challenge of a proof, names the account first and proves the password after that.
 *
 * A write that says the account's name and nothing else cannot prove the password. In a browser that held nothing of the
 * persona's when the host began to type, and that has sent nothing since that may have signed in, its answer is therefore
 * nobody's, like what an anonymous write gives: it is no session, whatever it holds. So it does not use up the one write of its
 * step that the gate cannot recognise. That one has to follow from it: it names the account too, or carries a value it gave.
 *
 * A first round that says anything more (the public value of SRP-6a) opens nothing: on the wire it is the same as a login by
 * a hash, and the session id in its answer the same as that login's token, which may sign no write.
 */
import { carriedForms } from './issued-session-headers.ts'
import type { HostStep } from './sign-in-step.ts'
import type { RequestRole } from './sign-in-write-roles.ts'
import { headerCarriedValues, ownHeaderValues, saysOnly } from './sign-in-write-surface.ts'
import type { SignInRequest } from './sign-in-write-surface.ts'

type Holds =
  /** Nobody saw the browser empty, or something has left since that may have signed in. */
  | { readonly kind: 'maybe_a_session' }
  /** `sentBefore`: what the browser had sent before the host typed anything, so none of it was made from the password. */
  | { readonly kind: 'nothing'; readonly sentBefore: ReadonlySet<string> }

export class AccountOpening {
  #holds: Holds = { kind: 'maybe_a_session' }
  /** The step an opening left in, and what the answers to its openings gave. */
  #opened: { readonly step: HostStep; readonly gave: Set<string> } | null = null

  /** The host starts typing into a browser that held nothing until now. */
  typingStarts(sent: ReadonlySet<string>): void {
    this.#holds = { kind: 'nothing', sentBefore: new Set(sent) }
  }

  /** The browser may hold a session from here on. */
  close(): void {
    this.#holds = { kind: 'maybe_a_session' }
  }

  /** Whether `request` only names the account whose password the host typed in `step`. */
  isOpening(request: SignInRequest, { intent }: HostStep): boolean {
    const holds = this.#holds
    if (holds.kind !== 'nothing' || intent.kind !== 'secret') return false
    return (
      request.target === 'subresource' &&
      saysOnly(request, intent.account) &&
      ownHeaderValues(request).every(value => holds.sentBefore.has(value))
    )
  }

  /** `role` leaves in `step`. */
  leaves(role: RequestRole, step: HostStep | null): void {
    if (step === null) return
    if (role.kind === 'opening') {
      if (this.#opened?.step !== step) this.#opened = { step, gave: new Set() }
      return
    }
    // An account name that the app takes signs nobody in.
    const proves = role.kind === 'commit' && step.intent.kind !== 'identifier'
    if (proves || role.kind === 'uncommitted') this.close()
  }

  answered(step: HostStep, values: readonly string[]): void {
    if (this.#opened?.step === step) for (const value of values) this.#opened.gave.add(value)
  }

  /** Whether `request` may be what the opening of `step` was for; true as well when nothing opened. */
  isFollowedBy(request: SignInRequest, step: HostStep): boolean {
    if (this.#opened?.step !== step || step.intent.kind !== 'secret') return true
    const { gave } = this.#opened
    return (
      request.carried.has(step.intent.account) ||
      [...request.carried, ...headerCarriedValues(request)]
        .flatMap(carriedForms)
        .some(value => gave.has(value))
    )
  }
}
