/**
 * What a request of a sign-in browser is to its sign-in, and how far that is (`layer: boundary`), for `form-login-write-guard.ts`.
 */
import type { HostStep } from './sign-in-step.ts'

/** What an identity provider gave and the app has not had yet. `signedIn`: the app answered the way back with a cookie. */
export type IdpHandoff =
  | { readonly kind: 'none' }
  | { readonly kind: 'open'; readonly signedIn: boolean }
  | { readonly kind: 'used' }

/** Why a request commits the sign-in. */
type CommitBy = 'typed_value' | 'host_navigation' | 'idp_handoff'
export type RequestRole =
  | { readonly kind: 'commit'; readonly by: CommitBy }
  | { readonly kind: 'uncommitted' }
  /** Only names the account, before anything that may have signed in (`sign-in-account-opening.ts`). */
  | { readonly kind: 'opening' }
  /** A token of the app's own sign-in service, handed over after the first hand-off; it belongs to no step. */
  | { readonly kind: 'later_hand_off' }
  /** Tells the app who signed in there, without a token. */
  | { readonly kind: 'names_user' }
  /** Sent by a script while the browser held nothing of the persona's. */
  | { readonly kind: 'anonymous' }
  | { readonly kind: 'identity_provider'; readonly spends: boolean }
  /** The sign-in at the app's own service: the step waits for its answer as for one of the app. */
  | { readonly kind: 'account_service' }
  /** A read of that service whose answer holds tokens: nothing waits for it. */
  | { readonly kind: 'renewal' }

export interface Dispatched {
  readonly step: HostStep | null
  readonly role: RequestRole
  readonly opaque: boolean
  /** Its answer has begun, so it left with the cookies of its own time; what the answer says may still be read. */
  answered: boolean
}

export type SignInPhase =
  /** Nothing has happened, and nobody said that the browser is empty: reads only. */
  | { readonly kind: 'unattested' }
  /** Nothing was typed, no step has started and no identity provider was visited, in a browser seen to be empty. */
  | { readonly kind: 'anonymous' }
  /** No step is under way: reads only. `lostSignIn`: what ended the last one, if that may have cost this page its sign-in. */
  | { readonly kind: 'idle'; readonly lostSignIn: string | null }
  | HostStep
  /** The sign-in is over while its page is still open: reads only, for good. */
  | { readonly kind: 'signed_in' }
  /** Signed in on a local lab, and the operator's own command drives the page (`persona-checkout.ts`). */
  | { readonly kind: 'operator_step' }

/** Whether the app itself gets it, or its own sign-in service: a commit waits for its answer. */
export const toApp = ({ role }: Dispatched): boolean =>
  role.kind !== 'identity_provider' && role.kind !== 'renewal'
