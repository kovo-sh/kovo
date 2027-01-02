/**
 * Persona auth custody seam types (split from `persona-auth-custody.ts`): the run-bound recovery ADT, the exchange and
 * pre-wire hop views the custody judges, and the degraded-reason projection of a recovery ADT.
 */
import type { PersonaSessionPool } from '../auth/persona-auth-pool.ts'
import type { CredentialGeneration } from '../auth/persona-auth-types.ts'
import type { HeaderBag } from '../../core/http/header-read.ts'
import type { EgressUniverse } from '../../core/ids/exchange-universe.ts'
import type { ResolvedPersona } from '../custody/vault-types.ts'
import type { BrokerHttpRequest } from './broker-types.ts'
import {
  type PersonaCredentialCarrier,
  remintDegradedReason,
} from './persona-credential-carrier.ts'
import type { WireSessionCookies } from './persona-death-attribution.ts'
import type { PersonaLane } from './persona-round-lease.ts'

/** A freshly minted credential value for the persona's configured credential header (bearer token / API key). */
export interface MintedCredential {
  readonly secret: string
}

/** How a confirmed-dead shared persona session recovers: re-mint a credential, or an explicit unrecoverable static one. */
export type PersonaReauth =
  | { readonly kind: 'remint'; readonly mint: (signal: AbortSignal) => Promise<MintedCredential> }
  | { readonly kind: 'static_unrecoverable'; readonly reason: string }

/** Run-scoped persona custody: each persona's recovery ADT + the clone pool an adopted credential heals atomically. */
export interface RunPersonaCustodyBinding {
  readonly reauth: ReadonlyMap<string, PersonaReauth>
  readonly pool: Pick<
    PersonaSessionPool,
    | 'has'
    | 'session'
    | 'rotate'
    | 'noteSuccess'
    | 'observeRotations'
    | 'observeBeforePeriodicRefresh'
  >
}

/** One persona-bound exchange as the custody sees it (isolated sessions feed only `observeIsolated` + the fence). */
export interface CustodyExchange {
  readonly runKey: string
  readonly personaKey: string
  readonly handle: string
  readonly persona: ResolvedPersona | undefined
  readonly origin: string
  readonly pathAndQuery: string
  readonly template: string
  readonly method: string
  readonly mutating: boolean
  readonly status: number
  /** Epoch ms the exchange was sent (a success sent after a suspect mutation clears the suspicion). */
  readonly startedAt: number
  /** Pool generation of the shared credential the exchange carried. */
  readonly servedGeneration: CredentialGeneration
  /** Session cookies the exchange sent + whether a session jar adopts its `Set-Cookie` (death attribution input). */
  readonly wireCookies: WireSessionCookies
  /** Caller-set credential headers beside the vault carrier (`persona-caller-carrier.ts`; never session evidence). */
  readonly callerAuthHeaders: readonly string[]
  /** Vault headers the broker left out, so that no persona credential rode the hop (never session evidence either). */
  readonly withheldAuthHeaders: readonly string[]
  /** The caller changed the login or may be ending the session itself (`isDeclaredHop`): it says nothing of its end. */
  readonly declared: boolean
}

/** Escrow input planes: a sibling login's minted headers + the shared persona's current ones (absent: no credential). */
export interface SiblingMintEscrow {
  readonly mintedHeaders: HeaderBag
  readonly sharedHeaders: HeaderBag
}

/** One persona-bound hop as the pre-wire custody shields see it (`handle` null = the hop carries no persona). */
export interface CustodyPreWireHop {
  readonly runKey: string
  readonly handle: string | null
  /** Where the hop's wire lands: a fork hop reaches a disposable clone, so no live-account shield judges it. */
  readonly universe: EgressUniverse
  /** The hop's declared persona lane (`null` = undeclared): an `admin_mutation` hop is lane-isolated. */
  readonly lane: PersonaLane | null
  /** The hop EFFECTIVELY rides a minted isolated session (a failed mint rides the shared one). */
  readonly isolated: boolean
  readonly method: string
  readonly origin: string
  readonly template: string
  readonly pathname: string
}

/** The caller's opt-ins of one hop (a mutated-credential probe, an explicit session-destructive opt-in, probe class). */
export type CustodyPreWireRequest = Pick<
  BrokerHttpRequest,
  'authMutation' | 'allowSessionDestructive' | 'probeClass'
>

/** The `[auth_degraded]` reason of an unrecoverable death under `reauth`. */
export function degradedReason(
  reauth: PersonaReauth | undefined,
  refreshFailed: boolean,
  carrier: PersonaCredentialCarrier | null,
): string {
  if (reauth === undefined) return refreshFailed ? 'refresh_failed' : 'no_reauth_bound'
  switch (reauth.kind) {
    case 'static_unrecoverable':
      return `static_unrecoverable: ${reauth.reason}`
    case 'remint':
      return remintDegradedReason(carrier)
    default: {
      const unhandled: never = reauth
      throw new Error(`unhandled PersonaReauth ${String(unhandled)}`)
    }
  }
}
