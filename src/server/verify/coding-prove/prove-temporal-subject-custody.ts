/**
 * Temporal-revocation subject custody (`layer: verify`): which principal a `temporal_revocation` round revokes, and
 * whether the host may let that revocation stand as proof.
 *
 * A revoker-issued or account-scoped revocation (`account_disable`, `grant_revoke`, `share_revoke`, `password_reset`)
 * acts on the subject's ACCOUNT or grant, not on one login token: every session of that account (the shared persona
 * session every other round and worker rides included) is disabled, demoted or re-keyed with it. Such a round may only
 * revoke a principal provisioned for the round itself (a `round_owned_disposable` vault pool user, or an identity the
 * round minted), never a shared run persona. A `logout` / `token_revoke` ends only the subject's own isolated upstream
 * login (`prove-session-lifecycle-custody.ts`), so its subject custody is `session_scoped`.
 *
 * Provenance is the host's attested persona registry (`ProveHostCore.personaMap`: the vault grant's `lifecycle`,
 * canonical persona id; `hostPersonaSessions`: which round signed an identity in, and how) plus, for an external-flow
 * `user.loginAs` identity, the round's own wire order (the revocation names an id the round minted before signing it
 * in) — no name, route or wordlist decides it. A refusal is a typed host gap the next round fixes by revoking a
 * disposable subject (`flash_suppliable`), never a refutation of the lead. Before the wire, the run broker's
 * session-ending shield (`persona-round-lease.ts`) refuses any write naming a shared persona's attested principal.
 */
import { assertNever } from '../../../shared/run-status.ts'
import { decodeURIComponentSafe } from '../../core/url/decode-uri-component.ts'
import { isReplaySafeReadMethod } from '../../core/http/method-semantics.ts'
import {
  parseWireJsonText,
  readSpelledLeaf,
  spelledJsonReading,
} from '../../core/json/wire-json.ts'
import type { RevocationKind } from '../../kernel/index.ts'
import { HANDSHAKE_HOP_ROLE } from './prove-handshake-ledger.ts'
import { personaInfoOf, type ProveHostCore } from './prove-host-core.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import type { RoundState } from './prove-round-state.ts'
import { isUnauthenticatedPersonaId } from '../../core/auth/unauthenticated-persona.ts'
import { isPrincipalCredentialHeader } from '../../core/http/credential-headers.ts'
import {
  boundRevocationKindOf,
  type PersonaProvenance,
  type RoundSessionLifecycle,
  type RoundSubjectCustody,
  temporalSubjectPersonaOf,
} from './prove-session-lifecycle-custody.ts'

const TEMPORAL_SUBJECT_IS_SHARED_PERSONA = 'temporal_subject_is_shared_persona'

export type TemporalSubjectCustody =
  | { readonly kind: 'session_scoped'; readonly session: 'upstream_login' }
  | { readonly kind: 'ephemeral_principal'; readonly principalId: string }
  | {
      readonly kind: 'refused'
      readonly code: typeof TEMPORAL_SUBJECT_IS_SHARED_PERSONA
      readonly hint: string
    }

/** Whether a revocation of `kind` acts on the subject's account or grant (every session of it), not one login token. */
function revocationActsOnAccount(kind: RevocationKind): boolean {
  switch (kind) {
    case 'logout':
    case 'token_revoke':
      return false
    case 'account_disable':
    case 'grant_revoke':
    case 'share_revoke':
    case 'password_reset':
      return true
    default:
      return assertNever(kind, 'RevocationKind')
  }
}

/** Typed refusal hint (persona ids and the kind only, never a credential or body). */
function sharedSubjectHint(kind: RevocationKind, persona: string): string {
  return (
    `${TEMPORAL_SUBJECT_IS_SHARED_PERSONA}: a ${kind} revocation acts on persona "${persona}"'s account, which ` +
    'every other round shares; revoke a principal provisioned for this round instead ' +
    '(kovo.users.disposableUser, or an account the round itself signs up).'
  )
}

/** The arms whose persona is the revoked subject (its baseline, its replay and both effect reads). */
const SUBJECT_ROLES = [
  'baselineAuthRead',
  'postRevokeReplay',
  'effectBefore',
  'effectAfter',
] as const

/**
 * The subject custody of a sealed revocation round: the subject is the `baselineAuthRead` arm's persona (the
 * principal whose credential the replay re-presents). An account-scoped kind is `refused` when ANY subject-side arm
 * ({@link SUBJECT_ROLES}) rides a `shared` persona.
 */
export function temporalSubjectCustodyOf(
  kind: RevocationKind,
  arms: ReadonlyMap<string, RecordedProveExchange>,
  provenanceOf: (persona: string) => PersonaProvenance,
): TemporalSubjectCustody {
  if (!revocationActsOnAccount(kind)) return { kind: 'session_scoped', session: 'upstream_login' }
  const baseline = arms.get('baselineAuthRead')
  if (baseline === undefined) {
    // Unreachable after the settlement's arm check: fail closed on a shape the caller never sealed.
    return {
      kind: 'refused',
      code: TEMPORAL_SUBJECT_IS_SHARED_PERSONA,
      hint: 'no baselineAuthRead arm names the revoked subject',
    }
  }
  const personas = new Set(SUBJECT_ROLES.flatMap(r => arms.get(r)?.actorPersona ?? []))
  for (const persona of personas) {
    const provenance = provenanceOf(persona)
    switch (provenance.kind) {
      case 'shared':
        return {
          kind: 'refused',
          code: TEMPORAL_SUBJECT_IS_SHARED_PERSONA,
          hint: sharedSubjectHint(kind, persona),
        }
      case 'round_provisioned':
        continue
      default:
        return assertNever(provenance, 'PersonaProvenance')
    }
  }
  return { kind: 'ephemeral_principal', principalId: baseline.actorPersona }
}

/** Where one persona's identity comes from, as the host registry attests it before any settlement evidence. */
type RegistryProvenance =
  | PersonaProvenance
  /** An external-flow `user.loginAs` identity THIS round signed in: which account it is, only the wire can say. */
  | { readonly kind: 'round_sign_in' }

const SHARED: PersonaProvenance = Object.freeze({ kind: 'shared' })
const ROUND_PROVISIONED: PersonaProvenance = Object.freeze({ kind: 'round_provisioned' })

/**
 * The registry provenance of `persona` in `state`'s round: a vault pool user (`round_owned_disposable`, its login
 * generations included) or an unauthenticated id is `round_provisioned`; an external-flow sign-in this round
 * registered is a `round_sign_in`; every other authenticated persona (a configured run persona, or a vault login
 * generation of one) is `shared`.
 */
function registryProvenanceOf(
  core: ProveHostCore,
  state: RoundState,
  persona: string,
): RegistryProvenance {
  const info = personaInfoOf(core, persona)
  if (!info.authenticated || info.lifecycle === 'round_owned_disposable') return ROUND_PROVISIONED
  const slot = core.hostPersonaSessions.get(info.id)
  if (slot?.kind !== 'registered' || slot.owner !== state) return SHARED
  switch (slot.rides.kind) {
    case 'vault_persona':
      return SHARED // a vault login of a shared persona is that persona's account
    case 'anonymous_jar':
    case 'carrier_isolated':
      return { kind: 'round_sign_in' }
    default:
      return assertNever(slot.rides, 'HostPersonaRide')
  }
}

/**
 * The provenance `sessionEndingPersonaSession` keys a temporal round persona's transport session by, judged at its
 * first hop (before any revocation exists): a round sign-in rides as `round_provisioned` there (its own login, the
 * safe session); settlement re-judges it from the wire ({@link personaProvenanceOf}).
 */
export function roundPersonaProvenanceOf(
  core: ProveHostCore,
  state: RoundState,
  persona: string,
): PersonaProvenance {
  const registry = registryProvenanceOf(core, state, persona)
  return registry.kind === 'round_sign_in' ? ROUND_PROVISIONED : registry
}

/**
 * Whether `state`'s round holds a principal provisioned for it: a vault pool user it leased, or an identity it signed
 * in through an external flow (never a vault login of a shared persona).
 */
export function roundSubjectCustodyOf(core: ProveHostCore, state: RoundState): RoundSubjectCustody {
  for (const slot of core.disposablePool.vaultUsers.values())
    if (slot.kind === 'held' && slot.round === state) return 'provisioned_subject_held'
  for (const slot of core.hostPersonaSessions.values())
    if (slot.kind === 'registered' && slot.owner === state && slot.rides.kind !== 'vault_persona')
      return 'provisioned_subject_held'
  return 'no_provisioned_subject'
}

/**
 * Structural pre-wire refusal of a session-ending temporal-revocation round's send view: once the round binds an
 * account-scoped `revocationKind`, holds no provisioned subject ({@link roundSubjectCustodyOf}) and its structural
 * subject (`temporalSubjectPersonaOf`: the first authenticated reader; with no such reader, the hop's own sender) is a
 * shared run persona, every authenticated state-changing hop is refused before the wire, whatever its path names (the run broker's session-ending shield only
 * sees a path naming an attested principal). `null` = admitted; the kernel still judges every admitted arm.
 */
export function temporalSharedSubjectPreWireRefusal(
  core: ProveHostCore,
  state: RoundState,
  lifecycle: Extract<RoundSessionLifecycle, { kind: 'session_ending' }>,
  hop: { readonly persona: string; readonly method: string; readonly boundKind: unknown },
): string | null {
  if (lifecycle.endingRole !== 'revocationEvent') return null
  if (isUnauthenticatedPersonaId(hop.persona) || isReplaySafeReadMethod(hop.method)) return null
  const kind = boundRevocationKindOf(hop.boundKind)
  if (kind === null || !revocationActsOnAccount(kind)) return null
  if (roundSubjectCustodyOf(core, state) === 'provisioned_subject_held') return null
  // No authenticated read precedes this write (or the first authenticated hop was itself a write): the sender is the
  // only principal the round has put forward, so it is the subject the write acts on (a first-hop shared write).
  const subject = temporalSubjectPersonaOf(state.exchanges) ?? hop.persona
  if (roundPersonaProvenanceOf(core, state, subject).kind !== 'shared') return null
  core.onCounter?.('coding_prove.temporal_revocation.shared_subject_refused')
  return sharedSubjectHint(kind, subject)
}

/**
 * The shared persona ids the round's session-ending transport shield protects (`ProveSessionEndingRoundPort.open`):
 * every authenticated configured persona that is not a vault pool user (host sign-ins ride no broker persona handle).
 */
export function sharedRunPersonasOf(core: ProveHostCore): ReadonlySet<string> {
  const out = new Set<string>()
  for (const p of core.personaMap.values())
    if (
      p.authenticated &&
      p.lifecycle !== 'round_owned_disposable' &&
      !core.hostPersonaSessions.has(p.id)
    )
      out.add(p.id)
  return out
}

/**
 * Whether `pathname` addresses an attested shared persona's own principal id, per the run broker's
 * self-principal ledger (`ProveSessionEndingRoundPort.addressesSharedPrincipal`). Without a run broker (`unavailable`:
 * retest / offline) there is no ledger to ask: `false`.
 */
export function addressesSharedRunPrincipal(core: ProveHostCore, pathname: string): boolean {
  const port = core.wire.sessionEndingRounds
  switch (port.kind) {
    case 'bound':
      return port.addressesSharedPrincipal(pathname, sharedRunPersonasOf(core))
    case 'unavailable':
      return false
    default:
      return assertNever(port, 'ProveSessionEndingRoundPort')
  }
}

/**
 * {@link addressesSharedRunPrincipal} of a recorded revocation; with no run broker,
 * {@link revocationNamesRoundMintedId} alone fails closed.
 */
export const revocationAddressesSharedPrincipal = (
  core: ProveHostCore,
  revocation: RecordedProveExchange,
): boolean => addressesSharedRunPrincipal(core, revocation.path)

/**
 * The settlement provenance of `persona` (the settlement first refuses a revocation addressing an attested shared
 * persona's own principal, {@link revocationAddressesSharedPrincipal}): its registry provenance, where an external-flow sign-in is `round_provisioned` ONLY when the revocation names an identifier the
 * round itself minted for it ({@link revocationNamesRoundMintedId}); a sign-in into any other account (a shared
 * persona's credentials) stays `shared`.
 */
export function personaProvenanceOf(
  core: ProveHostCore,
  state: RoundState,
  revocation: RecordedProveExchange,
  persona: string,
): PersonaProvenance {
  const registry = registryProvenanceOf(core, state, persona)
  switch (registry.kind) {
    case 'shared':
    case 'round_provisioned':
      return registry
    case 'round_sign_in':
      return revocationNamesRoundMintedId(
        state.exchanges,
        revocation,
        persona,
        sharedRunPersonasOf(core),
      )
        ? ROUND_PROVISIONED
        : SHARED
    default:
      return assertNever(registry, 'RegistryProvenance')
  }
}

/**
 * Every string / number leaf of a response body as it crossed the wire (`spelledJsonReading`: a number keeps its wire
 * numeral, never a lossy double). A body that is not one complete, duplicate-free JSON document yields none.
 */
function wireScalarsOf(body: string): Set<string> {
  const out = new Set<string>()
  const wj = parseWireJsonText(body)
  if (wj.kind !== 'unique') return out
  const walk = (node: unknown): void => {
    if (typeof node === 'string') {
      const leaf = readSpelledLeaf(node)
      if (leaf !== null) out.add(leaf.spelling)
    } else if (Array.isArray(node)) for (const v of node) walk(v)
    else if (node !== null && typeof node === 'object') for (const v of Object.values(node)) walk(v)
  }
  walk(spelledJsonReading(wj))
  return out
}

/** A committed (`2xx`) state-changing script exchange (never a host auth-handshake hop). */
const committedScriptWrite = (e: RecordedProveExchange): boolean =>
  e.status >= 200 &&
  e.status < 300 &&
  !isReplaySafeReadMethod(e.method) &&
  e.roleTag !== HANDSHAKE_HOP_ROLE

const NO_ATTESTED: ReadonlySet<string> = new Set()

/**
 * An anonymous write whose response issued a session credential (`Set-Cookie`, RFC 6265, or a principal credential
 * header): a sign-in into whichever account the id names, never proof the write created that account.
 */
const anonymousCredentialIssue = (e: RecordedProveExchange): boolean =>
  isUnauthenticatedPersonaId(e.actorPersona) &&
  Object.keys(e.responseHeaders).some(
    h => h.trim().toLowerCase() === 'set-cookie' || isPrincipalCredentialHeader(h, NO_ATTESTED),
  )

/**
 * Whether `revocation`'s path names an identifier the round minted for `subject`: a path segment whose value FIRST
 * appears in the round (host order, any exchange, request or response) in the response of a committed state-changing
 * script exchange that does not carry it in its own request (a minted id, never an echo), sent before `subject`'s first
 * hop (the account was created, then signed in). A login response naming an existing account is a handshake hop, an
 * anonymous write issuing a session credential ({@link anonymousCredentialIssue}), or carries an id an earlier exchange
 * already showed or a shared persona's own handle, so it never qualifies; any doubt reads `false` (shared).
 */
function revocationNamesRoundMintedId(
  exchanges: readonly RecordedProveExchange[],
  revocation: RecordedProveExchange,
  subject: string,
  sharedPersonas: ReadonlySet<string>,
): boolean {
  const ordered = [...exchanges].sort((a, b) => a.seq - b.seq)
  const subjectFirst = ordered.find(e => e.actorPersona === subject)?.seq ?? revocation.seq
  const horizon = Math.min(subjectFirst, revocation.seq)
  const named = new Set(revocation.path.split('/').filter(Boolean).map(decodeURIComponentSafe))
  const seen = new Set<string>()
  for (const e of ordered) {
    if (e.seq >= horizon) break
    const request = `${e.pathAndQuery}\n${e.requestBody ?? ''}`
    if (committedScriptWrite(e) && !anonymousCredentialIssue(e))
      for (const value of wireScalarsOf(e.responseBody))
        if (
          named.has(value) &&
          !seen.has(value) &&
          !sharedPersonas.has(value) &&
          !request.includes(value)
        )
          return true
    for (const value of named)
      if (request.includes(value) || e.responseBody.includes(value)) seen.add(value)
  }
  return false
}
