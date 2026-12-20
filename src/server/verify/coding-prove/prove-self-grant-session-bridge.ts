/**
 * `self_role_grant` login-generation session bridge (`layer: verify`, selection only; the untouched C59 kernel judges).
 *
 * An app that bakes the role into the session only serves a self grant to a FRESH login: principal_a writes `M` under
 * `C_0`, re-logs in (`user.loginAs(alice)` mints the `persona_login` generation `alice#g<n>`, `prove-auth-handshake.ts`)
 * and reads `G` under `C_1`. The host reads that rotation off its own custody, never off a script tag:
 *  - lineage: a generation registered by THIS round's handshake whose ride is the vault login of persona `p`
 *    (`HostPersonaRide` `vault_persona`) is `p`'s session; tag-free slot derivation groups it with `p`;
 *  - emitter: the generation's minted liveness read on the handshake ledger (`auth_handshake` hop riding it) is the
 *    bridge hop that emitted `C_1`; its handle is the run-HMAC fingerprint the handshake minted for that login;
 *  - every later hop riding the generation consumes that handle;
 *  - `otherVaultCredentialHandles`: every other persona's attested fingerprint (a foreign vault holding the same `C_1`
 *    rejects as `rotation_credential_unbound`).
 * A post-grant read riding a generation that is not the principal's, two generations, or a generation with no minted
 * liveness read stays unprojected: the kernel rejects the chain (`chain_actor_mismatch` / custody), never a guess.
 * Explicit `sessionBridge` role tags still join the hops (host order).
 */
import type { RawFactExchangeInput } from '../../kernel/fact-graph/types.ts'
import { HANDSHAKE_HOP_ROLE } from './prove-handshake-ledger.ts'
import type { ProveHostCore } from './prove-host-core.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import type { RoundState } from './prove-round-state.ts'
import type { SessionBridgeObservation } from './prove-self-grant-settlement.ts'

/** Live counter: a post-grant read rode the principal's round login generation (rotation attested). */
const LOGIN_GENERATION_BRIDGE_COUNTER = 'coding_prove.self_grant.login_generation_bridge'
/** Live counter prefix: a post-grant read rode a session the host could not attest as the principal's generation. */
const LOGIN_GENERATION_UNBOUND_COUNTER = 'coding_prove.self_grant.login_generation_unbound'

/** The persona each round persona is a session of: a round-owned vault login generation maps to its vault persona. */
export function selfGrantLineageOf(
  core: Pick<ProveHostCore, 'hostPersonaSessions'>,
  state: RoundState,
): (persona: string) => string {
  return persona => {
    const slot = core.hostPersonaSessions.get(persona)
    return slot?.kind === 'registered' &&
      slot.owner === state &&
      slot.rides.kind === 'vault_persona'
      ? slot.rides.persona
      : persona
  }
}

/**
 * The round exchanges that stand on the run fact log (the quiesce window's members): the handshake ledger's own hops
 * carry host-minted ids no fact-log row matches, and lie inside the window the script's exchanges already span (a
 * login hop never moves its anchor or end); every mutating fact-log hop in that window still counts.
 */
export function factLogMembersOf(
  exchanges: readonly RecordedProveExchange[],
): readonly RecordedProveExchange[] {
  return exchanges.filter(e => e.roleTag !== HANDSHAKE_HOP_ROLE)
}

/** The bridge the kernel reads, and the transcript projection carrying its custody. */
export interface SelfGrantSessionBridge {
  readonly observation: SessionBridgeObservation
  /** Projects one kernel fact: a generation hop becomes the principal's, carrying the emitted / consumed handle. */
  readonly factOf: (fact: RawFactExchangeInput) => RawFactExchangeInput
  readonly otherVaultCredentialHandles: readonly string[]
}

type BridgeCore = Pick<
  ProveHostCore,
  'hostPersonaSessions' | 'personaMap' | 'attestedCredentials' | 'onCounter'
>

/** Every persona's attested credential handles outside `principal`'s lineage (configured and run-observed). */
function foreignHandlesOf(
  core: BridgeCore,
  lineage: (persona: string) => string,
  principal: string,
): string[] {
  const out = new Set<string>()
  for (const info of core.personaMap.values()) {
    if (lineage(info.id) === principal) continue
    if (info.credentialFingerprint) out.add(info.credentialFingerprint)
    const attested = core.attestedCredentials.get(info.id)
    if (attested) out.add(attested)
  }
  return [...out]
}

/**
 * The round's session bridge between `M` (`probe`) and the post-grant reads `post` (`grantedAfter`, `aliveAfter`):
 * the principal's login generation when `post` rides one, else `C_0` carried throughout (explicit tags only).
 */
export function selfGrantSessionBridgeOf(
  core: BridgeCore,
  state: RoundState,
  probe: RecordedProveExchange,
  post: readonly RecordedProveExchange[],
): SelfGrantSessionBridge {
  const principal = probe.actorPersona
  const lineage = selfGrantLineageOf(core, state)
  const tagged = state.exchanges.filter(e => e.roleTag === 'sessionBridge')
  const otherVaultCredentialHandles = foreignHandlesOf(core, lineage, principal)
  const unprojected = (reason: string | null): SelfGrantSessionBridge => {
    if (reason !== null) core.onCounter?.(`${LOGIN_GENERATION_UNBOUND_COUNTER}.${reason}`)
    return {
      observation: { hopExchangeIds: tagged.map(e => e.exchangeId), rotation: null },
      factOf: fact => fact,
      otherVaultCredentialHandles,
    }
  }
  const riders = [...new Set(post.map(e => e.actorPersona))].filter(p => p !== principal)
  if (riders.length === 0) return unprojected(null)
  const [generation] = riders
  if (riders.length > 1 || generation === undefined) return unprojected('split_sessions')
  if (lineage(generation) !== principal) return unprojected('foreign_session')
  const minted = state.exchanges.find(
    e => e.roleTag === HANDSHAKE_HOP_ROLE && e.actorPersona === generation,
  )
  if (minted === undefined) return unprojected('liveness_unread')
  // The run-HMAC fingerprint of the credential THAT login minted (`MintedGeneration`), registered with the generation.
  const handle = core.personaMap.get(generation)?.credentialFingerprint
  if (!handle) return unprojected('handle_unattested')
  core.onCounter?.(LOGIN_GENERATION_BRIDGE_COUNTER)
  const hops = [...tagged, minted].sort((a, b) => a.seq - b.seq)
  return {
    observation: {
      hopExchangeIds: hops.map(e => e.exchangeId),
      rotation: { credentialHandle: handle, emittedByExchangeId: minted.exchangeId },
    },
    factOf: fact =>
      fact.actorPersona !== generation
        ? fact
        : {
            ...fact,
            actorPersona: principal,
            ...(fact.exchangeId === minted.exchangeId
              ? { emittedCapabilities: [handle] }
              : { consumedCapabilities: [handle] }),
          },
    otherVaultCredentialHandles,
  }
}
