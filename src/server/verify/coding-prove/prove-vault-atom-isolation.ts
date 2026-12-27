/**
 * Lone-credential re-proof of a multi-cookie `forced_session_invalidation` (`layer: verify`; recall-a86a57f88a). A login
 * that sets a session cookie beside a second one (an anti-forgery cookie) sends both on every read, so the kernel cannot
 * tell which of them the denied anonymous replay lacked and rejects `bystander_read_unproven`. The host then finds, by
 * wire answers only (never by cookie name), each credential that alone keeps the bystander served and alone leaves the
 * ended session denied, and re-proves the same script from the start with every session read carrying that one
 * credential. The untouched kernel judges the re-proof like any other.
 *
 *  - {@link withVaultAtomCandidates}: at the end of round 1's settlement, while its logins are still open, replays both
 *    reads once per shared credential. The replays ride a post-verdict sub-round, never the settled transcript.
 *  - {@link proveOnOneVaultAtom}: runs the candidates as fresh 2-round proofs (fresh logins); the first confirmation
 *    stands, else round 1's own rejection does.
 */
import { isReplaySafeReadMethod } from '../../core/http/method-semantics.ts'
import type { AttestedWireAtom } from '../../core/ports/arm-identity-port.ts'
import type {
  ProofCleanupWarning,
  ProofScriptInput,
  ProofScriptOutcome,
} from '../../core/ports/kovo-scan-runtime.ts'
import type { HostOnlyVaultAtom } from '../../boundary/transport/broker-types.ts'
import { ANONYMOUS_PERSONA } from './persona-aliases.ts'
import { alignProbeNegotiation } from './prove-anon-replay-headers.ts'
import { postVerdictSubRound } from './choreography/spine.ts'
import { isUniversalProveOracle } from './kovo-run-grammar.ts'
import { protocolSubOracleOf } from './projector/builders/protocol-state.ts'
import { causalRoleReceipts } from './prove-exchange-views.ts'
import { dispatchExchange } from './prove-host-dispatch.ts'
import type { ProveHostCore } from './prove-host-core.ts'
import type { DecisiveSlot } from './prove-host-gap.ts'
import { evidenceFactLog } from './prove-host-ports.ts'
import { contractOf } from './prove-protocol-state-contracts.ts'
import { replayProveWireBody } from './prove-recorded-wire-body.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import type {
  LoneVaultAtomReads,
  RoundExecutionResult,
  RoundState,
  VaultAtomRead,
} from './prove-round-state.ts'
import { sameTarget } from './prove-sealed-round-facts.ts'
import { ProveHttpTransportError } from './prove-transport-error.ts'

const FSI = 'forced_session_invalidation'
const BYSTANDER_READ_UNPROVEN = `${FSI}_bystander_read_unproven`
const COUNTER = `coding_prove.${FSI}.vault_atom`

/** The credentials the broker attested on a recorded hop (`[]`: unattested, so it isolates nothing). */
function wireAtomsOf(core: ProveHostCore, ex: RecordedProveExchange): readonly AttestedWireAtom[] {
  const id = evidenceFactLog(core.evidence)?.getExchange(ex.exchangeId)?.armIdentity
  return id?.kind === 'attested' ? id.atoms : []
}

const carrierOf = (a: AttestedWireAtom): HostOnlyVaultAtom | null =>
  a.source.kind === 'persona_vault' && (a.carrier === 'cookie' || a.carrier === 'header')
    ? { carrier: a.carrier, name: a.name }
    : null

const inSlot = (a: AttestedWireAtom, slot: HostOnlyVaultAtom): boolean =>
  a.carrier === slot.carrier && a.name === slot.name

/** The vault slots both reads carried, each with a value of its own persona. */
function sharedSlotsOf(
  bystander: readonly AttestedWireAtom[],
  victim: readonly AttestedWireAtom[],
): readonly HostOnlyVaultAtom[] {
  return bystander.flatMap(a => {
    const slot = carrierOf(a)
    const own = (b: AttestedWireAtom) => carrierOf(b) !== null && b.valueHmac !== a.valueHmac
    return slot !== null && victim.some(b => inSlot(b, slot) && own(b)) ? [slot] : []
  })
}

/** Round 1's bystander read and ended victim read, when the round is one a lone credential could still prove. */
function isolableReadsOf(
  core: ProveHostCore,
  state: RoundState,
): { readonly bystander: RecordedProveExchange; readonly victim: RecordedProveExchange } | null {
  const roles = ['controlAliveBefore', 'victimAfter']
  const receipts = causalRoleReceipts(state.exchanges, [contractOf(FSI)], roles)
  if (receipts.kind === 'refused') return null
  const [bystander, victim] = [
    receipts.receiptOf('controlAliveBefore'),
    receipts.receiptOf('victimAfter'),
  ]
  if (bystander === undefined || victim === undefined || victim.status !== 401) return null
  if (![bystander, victim].every(e => isReplaySafeReadMethod(e.method))) return null
  const anon = state.exchanges.filter(
    e => e.actorPersona === ANONYMOUS_PERSONA && sameTarget(e, bystander),
  )
  const denied = anon.length > 0 && anon.every(e => e.status === 401 || e.status === 403)
  return denied && wireAtomsOf(core, bystander).length >= 2 ? { bystander, victim } : null
}

const readOf = (e: RecordedProveExchange): VaultAtomRead => ({
  ...{ persona: e.actorPersona, method: e.method, path: e.path },
})

/**
 * The status of `src` re-sent on its persona's own login with the credential of `lone` alone, or `null`: nothing was
 * answered, or the broker did not attest exactly that credential on the wire.
 */
async function replayAlone(
  core: ProveHostCore,
  state: RoundState,
  src: RecordedProveExchange,
  lone: LoneVaultAtomReads,
): Promise<number | null> {
  const sub = postVerdictSubRound(state, name => core.onCounter?.(name))
  sub.vaultAtomReads = lone
  try {
    const sent = await dispatchExchange(core, sub, src.actorPersona, {
      ...{ method: src.method, url: src.rawRequestUrl, body: src.rawRequestBody },
      headers: alignProbeNegotiation(core, src.rawRequestHeaders, src),
      ...replayProveWireBody(src),
    })
    const [only, ...others] = wireAtomsOf(core, sent)
    return only && others.length === 0 && inSlot(only, lone.atom) ? sent.status : null
  } catch (err) {
    if (!(err instanceof ProveHttpTransportError)) throw err
    core.onCounter?.(`${COUNTER}.replay_failed.${err.reasonCode}`)
    return null
  }
}

/**
 * `settled` with the lone credentials worth a re-proof, when it is a declared round 1 the kernel rejected only because
 * its bystander read carried several credentials; else `settled` itself. A phase deadline during the replays leaves
 * `settled` standing.
 */
export async function withVaultAtomCandidates(
  core: ProveHostCore,
  state: RoundState,
  input: Pick<ProofScriptInput, 'oracle' | 'mode'>,
  settled: RoundExecutionResult,
): Promise<RoundExecutionResult> {
  if (settled.confirmed || settled.reasonCode !== BYSTANDER_READ_UNPROVEN) return settled
  if (state.round !== 1 || state.vaultAtomReads.kind !== 'whole_login') return settled
  // A universal round rides the shared sessions: it has no login of its own to replay or to mint again.
  if (isUniversalProveOracle(input.oracle) || protocolSubOracleOf(input, state) !== FSI)
    return settled
  const reads = isolableReadsOf(core, state)
  if (reads === null) return settled
  const { bystander, victim } = reads
  const candidates: LoneVaultAtomReads[] = []
  state.standingSettlement = async () => settled
  try {
    for (const atom of sharedSlotsOf(wireAtomsOf(core, bystander), wireAtomsOf(core, victim))) {
      const lone = { kind: 'lone_atom', atom, reads: [readOf(bystander), readOf(victim)] } as const
      const served = await replayAlone(core, state, bystander, lone)
      if (served === null || served < 200 || served > 299) continue
      if ((await replayAlone(core, state, victim, lone)) === 401) candidates.push(lone)
    }
  } finally {
    state.standingSettlement = null
  }
  core.onCounter?.(`${COUNTER}.${candidates.length > 0 ? 'candidates_found' : 'no_candidate'}`)
  return candidates.length > 0 ? { ...settled, vaultAtomCandidates: candidates } : settled
}

/**
 * Re-prove a rejected round 1 on each of its candidates through `prove` (a whole fresh 2-round proof). `null`: it has
 * none. When none confirms, `rejected` and round 1's own decisive facts stand. Every re-proof's cleanup failures are kept.
 */
export async function proveOnOneVaultAtom(
  round1: Pick<RoundExecutionResult, 'vaultAtomCandidates'>,
  rejected: ProofScriptOutcome,
  decisive: DecisiveSlot,
  prove: (reads: LoneVaultAtomReads) => Promise<ProofScriptOutcome>,
  onCounter: (name: string) => void,
): Promise<ProofScriptOutcome | null> {
  if (round1.vaultAtomCandidates === undefined) return null
  const own = { ...decisive }
  const cleanupWarnings: ProofCleanupWarning[] = []
  for (const reads of round1.vaultAtomCandidates) {
    const out = await prove(reads)
    cleanupWarnings.push(...(out.cleanupWarnings ?? []))
    if (!out.confirmed) continue
    onCounter(`${COUNTER}.confirmed`)
    return { ...out, cleanupWarnings }
  }
  Object.assign(decisive, own)
  onCounter(`${COUNTER}.rejected`)
  return { ...rejected, cleanupWarnings }
}
