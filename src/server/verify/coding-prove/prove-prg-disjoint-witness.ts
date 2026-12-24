/**
 * P38 Part B: the host choreography of the two-create differential injectivity witness (`layer: verify`; host sends
 * only, never a verdict input).
 *
 * A server-rendered create answers `POST -> 302 / 303` and its landing page often links another reference at the new
 * object's own id slot (`<a href="/area/model/add/">` on `/area/model/42/change/`). No wire fact of ONE create tells that
 * static chrome from a listed sibling record, so the kernel refuses the read `victim_object_binding_missing`. After such a
 * rejection the host sends, strictly post-probe, as the create's own persona on its own jar:
 *   1. the owner's create again, its canary swapped for a FRESH host mint (`prg_witness` custody, same strict-field
 *      format) and nothing else changed; a non-PRG answer or the first create's own `Location` ends the witness here;
 *   2. two bare `GET`s of the second `Location`: the first may render one-shot flash, the second is stored state;
 *   3. two bare `GET`s of the first `Location`: the second create reopened the lineage's flash slot, so the kernel
 *      (`flashSlot`) reads the first of them as possible flash and anchors only on the second.
 * The untouched kernel (`prgDisjointCreateWitness`) then judges the enlarged round; a shared or sharded board, a
 * reflected or unminted token, and a refused prober all still reject. The hops carry no role tag, so no
 * `[anchor, probe]` selection ever sees them as a setup, readback or control.
 *
 * Read rounds only: a post-probe witness needs the first object still rendering its canary, which a write or delete
 * probe removes. Counts `coding_prove.tenancy.prg_witness.create_sent` once the second create is on its way.
 */
import { headerCI } from '../../core/http/header-read.ts'
import { exchangeIsPostRedirectGet } from '../../kernel/support/typed-outcome.ts'
import { probeAnonReplayHeaders } from './prove-anon-replay-headers.ts'
import {
  replayBodyOf,
  type FreshReanchorClaim,
  type FreshReanchorPolicy,
} from './prove-fresh-object-reanchor.ts'
import { wireSwapMint } from './prove-handle-subst.ts'
import type { ProveHostCore } from './prove-host-core.ts'
import { dispatchExchange } from './prove-host-dispatch.ts'
import { mintPrgWitnessCanary } from './prove-host-mints.ts'
import { custodiedCreatedLocation } from './prove-redirect-create.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import { decodedRequestOf } from './prove-request-targets.ts'
import type { RoundState } from './prove-round-state.ts'
import { withHostSendFailure } from './support/prove-armer-helpers.ts'

/** Why no complete witness was recorded (the `ineligible` counter suffix). */
export type PrgWitnessIneligible =
  | 'non_read_mode'
  | 'no_victim_canary_create'
  | 'create_not_prg'
  | 'create_carries_other_mints'
  | 'second_create_not_prg'
  | 'second_create_same_location'
  | 'send_failed'

export type PrgWitnessOutcome =
  | { readonly kind: 'recorded' }
  | { readonly kind: 'ineligible'; readonly reason: PrgWitnessIneligible }

/** The rejected settlement's custody facts the witness reads. */
export type PrgWitnessClaim = Pick<FreshReanchorClaim, 'mode' | 'victimMint' | 'victimSetup'>

const CREATE_SENT_COUNTER = 'coding_prove.tenancy.prg_witness.create_sent'

/** The broker-attested created `Location` a PRG (302 / 303) answer names, else `null` (fail closed). */
const prgLocationOf = (ex: RecordedProveExchange): string | null =>
  exchangeIsPostRedirectGet(ex) ? (custodiedCreatedLocation(ex)?.target.href ?? null) : null

/** Records the witness hops on `state` (see the module doc); a typed host send refusal ends it `send_failed`. */
export async function recordPrgDisjointWitness(
  core: ProveHostCore,
  state: RoundState,
  claim: PrgWitnessClaim,
  policy: Extract<FreshReanchorPolicy, { kind: 'enabled' }>,
): Promise<PrgWitnessOutcome> {
  const ineligible = (reason: PrgWitnessIneligible) => ({ kind: 'ineligible', reason }) as const
  const { victimMint, victimSetup: create } = claim
  if (claim.mode !== 'read') return ineligible('non_read_mode')
  if (!victimMint || !create || victimMint.mintedInExchangeId !== create.exchangeId)
    return ineligible('no_victim_canary_create')
  const first = decodedRequestOf(create).isReadOperation ? null : prgLocationOf(create)
  if (first === null) return ineligible('create_not_prg')
  if (create.usedHandles.some(h => h !== victimMint.handle))
    return ineligible('create_carries_other_mints')

  const sent = await withHostSendFailure<PrgWitnessOutcome>(async () => {
    const handle = mintPrgWitnessCanary(state, policy.usedPlaintexts, victimMint.format)
    const swap = (t: string): string => wireSwapMint(t, victimMint.plaintext, handle)
    const { headers } = probeAnonReplayHeaders(core, create)
    core.onCounter?.(CREATE_SENT_COUNTER)
    const again = await dispatchExchange(core, state, create.actorPersona, {
      method: create.method.toUpperCase(),
      url: `${create.origin}${swap(create.pathAndQuery)}`,
      headers: Object.fromEntries(Object.entries(headers).map(([k, v]) => [k, swap(String(v))])),
      ...replayBodyOf(create, swap),
    })
    const second = prgLocationOf(again)
    if (second === null) return ineligible('second_create_not_prg')
    if (second === first) return ineligible('second_create_same_location')
    const accept = headerCI(create.requestHeaders, 'accept')
    for (const url of [second, second, first, first])
      await dispatchExchange(core, state, create.actorPersona, {
        method: 'GET',
        url,
        headers: accept === '' ? {} : { accept },
      })
    return { kind: 'recorded' }
  })
  return sent.kind === 'done' ? sent.value : ineligible('send_failed')
}
