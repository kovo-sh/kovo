/**
 * Proof-API and run-ledger primitives of the production coding swarm (`coordinator-engine.ts`), also imported by the
 * eval harnesses so every swarm session routes through ONE implementation.
 *
 * - `tallyLedgerSend`: the one writer of the run ledger's brokered-send tallies.
 * - `renderNewestWithinBytes`: bounded renderer for run-scoped logs replayed into fresh session opening turns.
 * - `CODING_SWARM_PROOF_API_PREAMBLE` (`SCRIPT_API_CORE`): the ONE engine-neutral script API contract every swarm
 *   system prompt embeds (<~500 tokens: the universal `kovo.prove` marker, member names and witness kinds from
 *   `SDK_SURFACE_SPEC`; the oracle catalog, signatures and recipes are read on demand from
 *   `kovo-run --help` and the generated `kovo.d.ts`; never a copied table).
 * - `isSwarmNonAuthzOracle`: the single non-AuthZ tally classifier of the engine's result totals.
 */
import type { PersonaSignInSurface } from './host-signin-seed-read.ts'
import { foldPersonaSend, type PersonaStatusCount } from './persona-auth-401-rate.ts'
import type { PersonaCustodyPolicy } from '../../../domain/persona.ts'
import {
  resolveOracleRoute,
  routeSettlesNonAuthz,
} from '../../verify/coding-prove/prove-oracle-routing.ts'
import type { TypedPersonaPrivilege } from '../../core/auth/persona-rank.ts'
import { foldOutcome, outcomeIsOk } from '../../protocol/wire-outcome.ts'
import { CODING_SWARM_PROOF_API_PREAMBLE } from './swarm-proof-api-preamble.ts'

/** Host broker exchange-id response header (the fact-log id of the recorded hop). */
export const EXCHANGE_ID_HEADER = 'x-kovo-exchange-id'
/**
 * Who asked the host to settle a verdict, tagged as `source` on every `v9.option7.verify_result` event: `agent_prove` =
 * an agent's proof script (`kernel.runProofScript`).
 */
export const VERIFY_SETTLEMENT_SOURCES = ['agent_prove'] as const
export type VerifySettlementSource = (typeof VERIFY_SETTLEMENT_SOURCES)[number]

/** A verify-result event's `source` tag; `untagged` for a row without a live tag (never inferred from `mode`). */
export function verifySettlementSourceOf(
  detail: Readonly<Record<string, unknown>>,
): VerifySettlementSource | 'untagged' {
  return VERIFY_SETTLEMENT_SOURCES.find(s => s === detail.source) ?? 'untagged'
}

export interface SwarmFloorPersona extends TypedPersonaPrivilege {
  readonly id: string
  readonly authenticated: boolean
  /** Host-attested tenant of the persona's principal; `null` = anonymous or unresolved (never guessed). */
  readonly tenant: string | null
  /** Host-attested role of the persona's principal; `null` = anonymous or unrecorded (never guessed). */
  readonly role: string | null
  /**
   * Origins the broker injects this persona's credentials on (the grant's `originAllowlist`, the list the broker
   * enforces); absent = unscoped. A send outside it is refused pre-broker (`origin_not_in_persona_allowlist`).
   */
  readonly originAllowlist?: readonly string[]
  /**
   * Operator-registered canary markers of the persona's pre-seeded records (the grant's `canaryMarkers`, non-secret
   * metadata; any marker overlapping the persona's credential is withheld); absent = none registered.
   */
  readonly canaryMarkers?: readonly string[]
  /**
   * The vault-attested sign-in surface of the persona (`personaSignInSurfaceOf`); absent = no login provider attested.
   */
  readonly signIn?: PersonaSignInSurface
  /** The grant persona's vault custody policy (`personaCustodyOf`); absent = `shared_any` (no sidecar declared one). */
  readonly custody?: PersonaCustodyPolicy
  /** The host vault holds a usable enrolled TOTP factor for the persona (never the seed); absent = none attested. */
  readonly hasStepUpFactor?: boolean
}

/** The run ledger's brokered-send tallies and per-oracle confirmations. */
export interface SwarmFloorLedger {
  sends: number
  sends2xx: number
  /** Sends the target answered HTTP 403 (the Root's `status_403` share). */
  sends403: number
  /** Sends per persona, their HTTP 401 answers and their sign-in redirects (`persona_401`, `persona_login_redirect`). */
  readonly sendsByPersona: Map<string, PersonaStatusCount>
  readonly ok2xxOps: Set<string>
  readonly confirmedByOracle: Record<string, number>
}

/** A fresh run ledger's send tallies ({@link tallyLedgerSend} is their one writer). */
export const emptySendTally = (): Pick<
  SwarmFloorLedger,
  'sends' | 'sends2xx' | 'sends403' | 'sendsByPersona' | 'ok2xxOps'
> => ({
  sends: 0,
  sends2xx: 0,
  sends403: 0,
  sendsByPersona: new Map(),
  ok2xxOps: new Set(),
})

/**
 * Fold one brokered send into the run ledger's send tallies; true when it was a 2xx, which also records `op` (its
 * `METHOD /path` key; `null`: a send that names no surface op) in `ok2xxOps`. `location` is the scrubbed target of a `3xx`.
 */
export function tallyLedgerSend(
  ledger: SwarmFloorLedger,
  persona: string,
  status: number,
  op: string | null,
  location: string | null,
): boolean {
  ledger.sends += 1
  const responseHeaders = location === null ? null : { location }
  const outcome = foldOutcome({ status, responseHeaders }, { envelope: false })
  foldPersonaSend(ledger.sendsByPersona, persona, outcome)
  if (outcome.kind === 'forbidden') ledger.sends403 += 1
  const ok = outcomeIsOk(outcome)
  if (ok) {
    ledger.sends2xx += 1
    if (op !== null) ledger.ok2xxOps.add(op)
  }
  return ok
}

export interface BoundedRender {
  readonly text: string
  /** Entries dropped (oldest first) to stay within the byte ceiling. */
  readonly omitted: number
}

/**
 * Render `lines` newest-last within `maxBytes` (UTF-8), dropping the OLDEST lines first and prefixing an explicit
 * `…N older entries omitted` marker. Never silent: callers record `omitted` in telemetry.
 */
export function renderNewestWithinBytes(
  lines: readonly string[],
  maxBytes: number,
  omittedHint = '',
): BoundedRender {
  const kept: string[] = []
  let used = 0
  for (let i = lines.length - 1; i >= 0; i -= 1) {
    const bytes = Buffer.byteLength(lines[i]!, 'utf8') + 1
    if (used + bytes > maxBytes) break
    kept.push(lines[i]!)
    used += bytes
  }
  kept.reverse()
  const omitted = lines.length - kept.length
  if (omitted === 0) return { text: kept.join('\n'), omitted }
  const marker = `…${omitted} older entries omitted${omittedHint ? ` (${omittedHint})` : ''}`
  return { text: [marker, ...kept].join('\n'), omitted }
}

// ---------------------------------------------------------------------------------------------------------------
// Proof-script API contract
// ---------------------------------------------------------------------------------------------------------------

/** The Script API core (`swarm-proof-api-preamble.ts`): one universal `kovo.prove` proof path. */
export { CODING_SWARM_PROOF_API_PREAMBLE }

/**
 * Non-AuthZ tally classifier for an engine-facing oracle name: the `ORACLE_SPEC_REGISTRY` route it resolves to (canonical
 * or alias) settles a non-AuthZ class. AuthZ routes (`bola`, tenancy / RBAC, auth settlements) and names the registry
 * does not route (kernel v8 family ids, unknown ids) are never non-AuthZ (fail closed toward the AuthZ tally).
 */
export function isSwarmNonAuthzOracle(oracle: string): boolean {
  const route = resolveOracleRoute(oracle)
  return route !== null && routeSettlesNonAuthz(route)
}
