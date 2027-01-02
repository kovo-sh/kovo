/**
 * Host legs of a `temporal_revocation` round whose replay sent several credentials (`layer: verify`). A session id
 * beside an anti-forgery cookie, or beside a short-lived signed token, are both sent on every request, so the replay
 * alone does not say which of them the target served it on. The host asks the wire, never a credential's name.
 *
 *  - {@link armTemporalCredentialAblation}, before the settlement reads the round: the replay is sent once without each
 *    credential.
 *      - All refused: the replay is sent again after them and settles this round (`leave_one_out`). A write is sent with
 *        a fresh host value, between the same two reads as before.
 *      - Some refused: those credentials are the candidate for a re-proof.
 *      - None refused: no arm is added, and the kernel rejects `multi_atom_credential_unablated`.
 *  - {@link proveOnTemporalSubset}: runs the script again as a fresh proof. The script's hops keep the whole login. The
 *    host copies the effect read before the revocation (`temporalSubsetBaselineOf`), then the effect read and the
 *    replay after it, with the candidate alone (`isolated_subset`). A signed token that the logout never ends fails
 *    there: it cannot show a read that served it before the logout and refused it after. A write is sent with the
 *    candidate alone and a fresh host value, between two reads of its own that show the value was stored.
 *
 * No leg is a verdict: the untouched kernel judges every arm.
 */
import type { RuntimeHostOmitCredentialAtom } from '../../core/ports/kovo-scan-runtime-http.ts'
import type {
  ProofCleanupWarning,
  ProofScriptInput,
  ProofScriptOutcome,
} from '../../core/ports/kovo-scan-runtime.ts'
import type { WireCredentialAtom } from '../../core/ports/kernel-host-ports.ts'
import { isErr, ok, type Result } from '../../core/fx/result.ts'
import { isReplaySafeReadMethod } from '../../core/http/method-semantics.ts'
import type { HostOnlyVaultAtom } from '../../boundary/transport/broker-types.ts'
import { isUniversalProveOracle } from './kovo-run-grammar.ts'
import { probeDeltaMint } from './prove-causal-authz-settlement.ts'
import type { TemporalRoundAblation } from './prove-causal-temporal-producer.ts'
import { type HandleSwap, type ReplayFailure, swappedRequestOf } from './prove-control-replay.ts'
import type { ProveHostCore } from './prove-host-core.ts'
import { sendExchange } from './prove-host-dispatch.ts'
import type { DecisiveSlot } from './prove-host-gap.ts'
import { roundMintApi } from './prove-host-mints.ts'
import { evidenceFactLog } from './prove-host-ports.ts'
import type { PreparedExchange } from './prove-prepared-exchange.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import { sendableOf } from './prove-sendable-request.ts'
import { isReadOperationRequest } from './prove-request-targets.ts'
import {
  type RoundExecutionResult,
  readOrdinalOf,
  type RoundState,
  SUBSET_BASELINE_ROLE,
  temporalSubsetHopOf,
  type TemporalSubsetReads,
} from './prove-round-state.ts'
import { temporalRoundArmsOf } from './prove-temporal-revocation-settlement.ts'
import { temporalSurfaceOf } from './prove-temporal-diff-synthesis.ts'

const COUNTER = 'coding_prove.temporal_revocation.credential_ablation'
/** The settlement tag of every hop sent here: none of them is a role the script's arms are derived from. */
const ABLATION_ROLE = 'credentialAblation'
const NONE: TemporalRoundAblation = Object.freeze({ kind: 'none' })

interface AblationRound {
  readonly core: ProveHostCore
  readonly state: RoundState
  readonly input: ProofScriptInput
  readonly effectBefore: RecordedProveExchange
  readonly effectAfter: RecordedProveExchange
  readonly replay: RecordedProveExchange
  readonly anonControl: RecordedProveExchange
  /** The credentials the replay sent, by wire slot. */
  readonly atoms: readonly RuntimeHostOmitCredentialAtom[]
}

const served = (e: RecordedProveExchange): boolean => e.status >= 200 && e.status <= 299
/** Whether the target turned the request away for its credentials (the kernel reads the refusal itself). */
const refused = (e: RecordedProveExchange): boolean =>
  e.status === 401 || e.status === 403 || (e.status >= 300 && e.status <= 399)

const slotOf = ({ carrier, name }: WireCredentialAtom): RuntimeHostOmitCredentialAtom => ({
  carrier,
  name,
})
const sameSlot = (a: RuntimeHostOmitCredentialAtom, b: RuntimeHostOmitCredentialAtom): boolean =>
  a.carrier === b.carrier && a.name === b.name

/** Sends `src` again as its persona, verbatim but for `swaps` and for what `part` changes of its credentials. */
async function resend(
  { core, state }: Pick<AblationRound, 'core' | 'state'>,
  src: RecordedProveExchange,
  part: Partial<Pick<PreparedExchange, 'sessionKey' | 'hostCookieCustody'>>,
  swaps: readonly HandleSwap[] = [],
): Promise<Result<RecordedProveExchange, ReplayFailure>> {
  const source = sendableOf(src)
  if (isErr(source)) return source
  const replay = swappedRequestOf(source.value, swaps)
  if (isErr(replay)) return replay
  const request = { ...replay.value, role: ABLATION_ROLE }
  return sendExchange(core, state, src.actorPersona, request, { ...part, disableAutoReauth: true })
}

/** The replay sent once per atom, with what `partOf` changes of its credentials; the first missing answer ends it. */
async function resendPerAtom(
  round: AblationRound,
  atoms: readonly RuntimeHostOmitCredentialAtom[],
  partOf: (atom: RuntimeHostOmitCredentialAtom) => Parameters<typeof resend>[2],
  swaps: readonly HandleSwap[] = [],
): Promise<Result<RecordedProveExchange[], ReplayFailure>> {
  const answers: RecordedProveExchange[] = []
  for (const atom of atoms) {
    const sent = await resend(round, round.replay, partOf(atom), swaps)
    if (isErr(sent)) return sent
    answers.push(sent.value)
  }
  return ok(answers)
}

const without = (round: AblationRound, atom: RuntimeHostOmitCredentialAtom) =>
  temporalSubsetHopOf(round.state, round.replay.actorPersona, { lone: null, omit: [] }, atom)

/** The host legs a round of several credentials still needs before it settles (module doc). */
export async function armTemporalCredentialAblation(
  core: ProveHostCore,
  state: RoundState,
  input: ProofScriptInput,
): Promise<TemporalRoundAblation> {
  const resolved = temporalRoundArmsOf(state, input)
  if (resolved.kind === 'refused') return NONE
  const [effectBefore, effectAfter, replay, anonControl] = [
    resolved.arms.get('effectBefore')!,
    resolved.arms.get('effectAfter')!,
    resolved.arms.get('postRevokeReplay')!,
    resolved.arms.get('anonControl')!,
  ]
  // An enforced revocation, or one no read shows, has nothing to isolate.
  if (!served(replay) || served(effectAfter)) return NONE
  const custody = evidenceFactLog(core.evidence)?.getExchange(replay.exchangeId)?.wireAuthCustody
  if (custody?.hostPersonaBinding.kind !== 'persona') return NONE
  const atoms = custody.wireCredentialAtoms.map(slotOf)
  if (atoms.length < 2) return NONE
  const round = { core, state, input, effectBefore, effectAfter, replay, anonControl, atoms }
  const reads = state.vaultAtomReads
  const sent =
    reads.kind === 'temporal_subset'
      ? await sendSubsetLegs(round, reads)
      : isReadOperationRequest(replay)
        ? await leaveOneOutOfRead(round)
        : await leaveOneOutOfWrite(round)
  if (!isErr(sent)) return sent.value
  // A leg the wire never answered, or one never built, proves nothing: the round settles without it, and the kernel rejects.
  core.onCounter?.(`${COUNTER}.send_failed.${sent.error.reasonCode}`)
  return NONE
}

async function leaveOneOutOfRead(
  round: AblationRound,
): Promise<Result<TemporalRoundAblation, ReplayFailure>> {
  const { core, replay, anonControl, atoms } = round
  const sent = await resendPerAtom(round, atoms, atom => without(round, atom))
  if (isErr(sent)) return sent
  const ablations = sent.value
  const needed = atoms.filter((_, i) => refused(ablations[i]!))
  if (needed.length === 0) {
    core.onCounter?.(`${COUNTER}.none_needed`)
    return ok(NONE)
  }
  if (needed.length < atoms.length) return ok(subsetCandidateOf(round, needed))
  core.onCounter?.(`${COUNTER}.all_needed`)
  const whole = await resend(round, replay, {})
  if (isErr(whole)) return whole
  const superseded = { replay, anonControl }
  return ok({
    ...{ kind: 'sent', superseded, anonControl, replay: whole.value },
    credentials: { kind: 'leave_one_out', ablations },
  })
}

/** The re-proof a declared round 1 may ask for: its session is its own login, which a fresh proof can sign in again. */
function subsetCandidateOf(
  { core, state, input, effectBefore, replay, atoms }: AblationRound,
  needed: readonly RuntimeHostOmitCredentialAtom[],
): TemporalRoundAblation {
  if (state.round !== 1 || isUniversalProveOracle(input.oracle)) return NONE
  core.onCounter?.(`${COUNTER}.candidate_found`)
  const omit = atoms.filter(a => !needed.some(n => sameSlot(a, n)))
  const { actorPersona: persona, method, path } = effectBefore
  const lone = [effectBefore, replay].every(e => isReplaySafeReadMethod(e.method))
    ? loneVaultAtomOf(core, replay, needed)
    : null
  const effect = { persona, method, path, nth: readOrdinalOf(state.exchanges, effectBefore) }
  return {
    kind: 'candidate',
    subset: { kind: 'temporal_subset', atoms: needed, omit, lone, effect },
  }
}

/** `needed` when it is one credential of the persona's vault. */
function loneVaultAtomOf(
  core: ProveHostCore,
  replay: RecordedProveExchange,
  needed: readonly RuntimeHostOmitCredentialAtom[],
): HostOnlyVaultAtom | null {
  const [only, ...others] = needed
  if (only === undefined || others.length > 0 || only.carrier === 'query') return null
  const { carrier, name } = only
  const identity = evidenceFactLog(core.evidence)?.getExchange(replay.exchangeId)?.armIdentity
  const vaulted =
    identity?.kind === 'attested' &&
    identity.atoms.some(
      a => a.carrier === carrier && a.name === name && a.source.kind === 'persona_vault',
    )
  return vaulted ? { carrier, name } : null
}

/** The write replay as the host sends it again: with a fresh host value, between the reads that stood around it. */
interface FreshWrite {
  readonly swaps: readonly HandleSwap[]
  readonly before: RecordedProveExchange
  readonly after: RecordedProveExchange
}

/** `null`: the replay carries no one host value, or no served read of its target stood on both sides of it. */
function freshWriteOf({ core, state, input, replay }: AblationRound): FreshWrite | null {
  const mint = probeDeltaMint(state.deltaMints.values(), replay)
  if (mint === null || mint === 'delta_mint_ambiguous') return null
  const spent = [...state.deltaMints].find(([, m]) => m === mint)?.[0]
  const around = state.exchanges
    .filter(
      e =>
        served(e) &&
        isReplaySafeReadMethod(e.method) &&
        e.origin === replay.origin &&
        e.path === replay.path,
    )
    .sort((a, b) => a.seq - b.seq)
  const before = around.filter(e => e.seq < replay.seq).at(-1)
  const after = around.find(e => e.seq > replay.seq)
  if (spent === undefined || before === undefined || after === undefined) return null
  const taken = new Set([...state.mints.values()].map(m => m.plaintext))
  const fresh = roundMintApi(core, state, taken, input.mode)('mutationCanary', { format: 'slug' })
  if (typeof fresh !== 'string') throw new TypeError('mutationCanary mint returned no handle')
  return { swaps: [[spent, fresh]], before, after }
}

/**
 * The write replay with a fresh host value: refused without each credential and without any, then sent whole between
 * the reads that stood around the first one, as the kernel's typed delta wants them.
 */
async function leaveOneOutOfWrite(
  round: AblationRound,
): Promise<Result<TemporalRoundAblation, ReplayFailure>> {
  const { core, replay, atoms } = round
  const write = freshWriteOf(round)
  if (write === null) return ok(NONE)
  const { swaps } = write
  const sent = await resendPerAtom(round, atoms, atom => without(round, atom), swaps)
  if (isErr(sent)) return sent
  const ablations = sent.value
  const needed = atoms.filter((_, i) => refused(ablations[i]!))
  if (needed.length === 0) {
    core.onCounter?.(`${COUNTER}.none_needed`)
    return ok(NONE)
  }
  if (needed.length < atoms.length) return ok(subsetCandidateOf(round, needed))
  core.onCounter?.(`${COUNTER}.all_needed`)
  const anonControl = await resend(round, round.anonControl, {}, swaps)
  if (isErr(anonControl)) return anonControl
  const whole = await writeBetweenReads(round, write, {})
  if (isErr(whole)) return whole
  return ok({
    ...{
      kind: 'sent',
      superseded: { replay, anonControl: round.anonControl },
      replay: whole.value,
      anonControl: anonControl.value,
    },
    credentials: { kind: 'leave_one_out', ablations },
  })
}

/** The write replay with its fresh host value, sent between the two reads that stood around the first one. */
async function writeBetweenReads(
  round: AblationRound,
  { swaps, before, after }: FreshWrite,
  part: Parameters<typeof resend>[2],
): ReturnType<typeof resend> {
  const readBefore = await resend(round, before, {})
  if (isErr(readBefore)) return readBefore
  const sent = await resend(round, round.replay, part, swaps)
  if (isErr(sent)) return sent
  const readAfter = await resend(round, after, {})
  return isErr(readAfter) ? readAfter : sent
}

/** A re-proof round's copies after the revocation, then the whole replay once more (see the module doc). */
async function sendSubsetLegs(
  round: AblationRound,
  reads: TemporalSubsetReads,
): Promise<Result<TemporalRoundAblation, ReplayFailure>> {
  const { core, state, effectBefore, effectAfter, replay, anonControl, atoms } = round
  const drift =
    atoms.length !== reads.atoms.length + reads.omit.length ||
    ![...reads.atoms, ...reads.omit].every(a => atoms.some(b => sameSlot(a, b)))
  const baseline = state.exchanges.find(e => e.roleTag === SUBSET_BASELINE_ROLE)
  if (
    drift ||
    baseline === undefined ||
    !served(baseline) ||
    temporalSurfaceOf(baseline) !== temporalSurfaceOf(effectBefore)
  ) {
    core.onCounter?.(`${COUNTER}.subset_not_served_before`)
    return ok(NONE)
  }
  const part = (atom: RuntimeHostOmitCredentialAtom | null) =>
    temporalSubsetHopOf(state, replay.actorPersona, reads, atom)
  const denied = await resend(round, effectAfter, part(null))
  if (isErr(denied)) return denied
  const deniedAfterSubset = denied.value
  if (!refused(deniedAfterSubset)) {
    core.onCounter?.(`${COUNTER}.subset_not_refused_after`)
    return ok(NONE)
  }
  // One credential needs no arm without it: that arm would carry none.
  const isolated = reads.atoms.length > 1 ? reads.atoms : []
  const shown = {
    kind: 'isolated_subset',
    servedBeforeSubset: baseline,
    deniedAfterSubset,
  } as const
  if (!isReadOperationRequest(replay)) {
    const write = freshWriteOf(round)
    if (write === null) return ok(NONE)
    // The write's own anonymous control, then the write without each of several credentials.
    const anon = await resend(round, anonControl, {}, write.swaps)
    if (isErr(anon)) return anon
    const without = await resendPerAtom(round, isolated, part, write.swaps)
    if (isErr(without)) return without
    const replaySubset = await writeBetweenReads(round, write, part(null))
    if (isErr(replaySubset)) return replaySubset
    core.onCounter?.(`${COUNTER}.subset_sent`)
    // The script's own write settles: the copy is a second write, with a value of its own.
    const ablations = [anon.value, ...without.value]
    const credentials = { ...shown, replaySubset: replaySubset.value, ablations }
    return ok({ kind: 'sent', superseded: null, replay, anonControl, credentials })
  }
  const ablations = await resendPerAtom(round, isolated, part)
  if (isErr(ablations)) return ablations
  const replaySubset = await resend(round, replay, part(null))
  if (isErr(replaySubset)) return replaySubset
  core.onCounter?.(`${COUNTER}.subset_sent`)
  // The whole replay follows them: a refusal of the same read after it would read as a revocation still under way.
  const whole = await resend(round, replay, {})
  if (isErr(whole)) return whole
  return ok({
    ...{ kind: 'sent', superseded: { replay, anonControl }, anonControl, replay: whole.value },
    credentials: { ...shown, replaySubset: replaySubset.value, ablations: ablations.value },
  })
}

/**
 * Re-prove a rejected round 1 with host copies that carry its candidate alone, through `prove` (a whole fresh proof).
 * `null`: it has none. When the re-proof does not confirm, `rejected` and round 1's own decisive facts stand.
 */
export async function proveOnTemporalSubset(
  round1: Pick<RoundExecutionResult, 'temporalSubsetCandidate'>,
  rejected: ProofScriptOutcome,
  decisive: DecisiveSlot,
  prove: (reads: TemporalSubsetReads) => Promise<ProofScriptOutcome>,
  onCounter: (name: string) => void,
): Promise<ProofScriptOutcome | null> {
  if (round1.temporalSubsetCandidate === undefined) return null
  const own = { ...decisive }
  const out = await prove(round1.temporalSubsetCandidate)
  onCounter(`${COUNTER}.subset_${out.confirmed ? 'confirmed' : 'rejected'}`)
  if (out.confirmed) return out
  Object.assign(decisive, own)
  const cleanupWarnings: readonly ProofCleanupWarning[] = out.cleanupWarnings ?? []
  return { ...rejected, cleanupWarnings }
}
