/**
 * The decoy read of a request handle (`layer: verify`): a served write of the round answered with a fresh value, and a later
 * read that sent it was shown a value the host planted. The host asks that read once more, as the same sender, with a value
 * of the same shape that nobody was issued. Only the answer to that tells a handle that opens the record from an argument
 * the route ignores (`issued-handle-reach.ts` reads it, in the Tier 2 review alone).
 *
 * It is sent once the settlement has rejected the round, so no Tier 1 verdict of the round can rest on it or change with it.
 * A settlement control that wrote in between leaves the handle without a quiet decoy, and the review refuses it. A script
 * that sent its own decoy gets none, nor does a handle sent as a credential header, whose control is the same request
 * without it (`minted-reach-effect.ts`), nor an owner that reads back its own record.
 */
import { isErr } from '../../core/fx/result.ts'
import { CREDENTIAL_HEADERS } from '../../core/http/credential-headers.ts'
import { capabilityStringsOf } from '../policy-corroboration/issued-capability.ts'
import { requestSlotsOf, swappedValueOf } from '../policy-corroboration/decoy-selector-control.ts'
import { kisFactOf } from '../replay/kernel-input-snapshot.ts'
import { absentIdLike } from './choreography/anon-control.ts'
import { swappedRequestOf } from './prove-control-replay.ts'
import { isUnauthenticatedPersonaId } from '../../core/ports/kernel-host-ports.ts'
import { roundAuthJarIdOf } from './prove-auth-jar-transition.ts'
import type { ProveHostCore } from './prove-host-core.ts'
import { dispatchPreparedExchange, prepareExchange } from './prove-host-dispatch.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import { replayableReadOf } from './prove-replayable-read.ts'
import { isHttp2xx, isReadOperationRequest } from './prove-request-targets.ts'
import type { RoundExecutionResult, RoundState } from './prove-round-state.ts'
import { sendableOf } from './prove-sendable-request.ts'
import { withHostSendFailure } from './support/prove-armer-helpers.ts'

const COUNTER = 'coding_prove.decoy_handle_replay'

interface HandleRead {
  readonly read: RecordedProveExchange
  readonly handle: string
}

/**
 * The value `read` sent whole, outside a credential header, that the answer of an earlier write by its sender issued (by
 * anyone, for a signed-out read). Never one of `owners`, whose data the read shows: what their own create answers is the id
 * of their record, and no handle on it.
 */
function sentHandleOf(
  state: RoundState,
  read: RecordedProveExchange,
  owners: ReadonlySet<string | null | undefined>,
): string | null {
  const credentialSlots = new Set([...CREDENTIAL_HEADERS].map(name => `header ${name}`))
  const slots = requestSlotsOf(kisFactOf(read)) ?? new Map<string, unknown>()
  const sent = new Set([...slots].flatMap(([at, v]) => (credentialSlots.has(at) ? [] : [v])))
  const isAnonymous = isUnauthenticatedPersonaId(read.actorPersona)
  for (const write of state.exchanges) {
    if (write.seq >= read.seq || isReadOperationRequest(write) || !isHttp2xx(write.status)) continue
    if (write.origin !== read.origin || owners.has(write.actorPersona)) continue
    if (!isAnonymous && write.actorPersona !== read.actorPersona) continue
    const handle = capabilityStringsOf(write.responseBody).find(v => sent.has(v))
    if (handle !== undefined) return handle
  }
  return null
}

/** The first read of the round whose handle still needs its decoy, or `null`. */
function handleReadOf(state: RoundState): HandleRead | null {
  for (const read of state.exchanges) {
    if (!isHttp2xx(read.status) || replayableReadOf(read).kind !== 'replayable') continue
    const shown = state.canaries.filter(
      c => c.ownerPersona !== read.actorPersona && read.responseBody.includes(c.plaintext),
    )
    if (shown.length === 0) continue
    if (roundAuthJarIdOf(state, read.exchangeId) !== null) continue
    const handle = sentHandleOf(state, read, new Set(shown.map(c => c.ownerPersona)))
    if (handle === null || shown.some(c => handle.includes(c.plaintext))) continue
    const asked = kisFactOf(read)
    const hasDecoy = state.exchanges.some(
      e =>
        e.actorPersona === read.actorPersona &&
        swappedValueOf(asked, kisFactOf(e), handle) !== null,
    )
    if (!hasDecoy) return { read, handle }
  }
  return null
}

async function sendDecoy(
  core: ProveHostCore,
  state: RoundState,
  { read, handle }: HandleRead,
): Promise<void> {
  const decoy = absentIdLike(handle)
  if (decoy === null) return core.onCounter?.(`${COUNTER}.no_decoy`)
  const source = sendableOf(read)
  if (isErr(source)) return core.onCounter?.(`${COUNTER}.failed.${source.error.reasonCode}`)
  const request = swappedRequestOf(source.value, [[handle, decoy]])
  if (isErr(request)) return core.onCounter?.(`${COUNTER}.failed.${request.error.reasonCode}`)
  const sent = await withHostSendFailure(async () => {
    const prepared = await prepareExchange(core, state, read.actorPersona, request.value, false)
    // A refused decoy is the answer asked for: it never signs the sender in again.
    return dispatchPreparedExchange(core, state, { ...prepared, disableAutoReauth: true })
  })
  core.onCounter?.(sent.kind === 'done' ? `${COUNTER}.sent` : `${COUNTER}.failed.${sent.code}`)
}

/** Sends the decoy read of a round its settlement rejected, when the round has a handle read without one. */
export async function sendDecoyHandleRead(
  core: ProveHostCore,
  state: RoundState,
  { confirmed, errorClass }: RoundExecutionResult,
): Promise<void> {
  if (confirmed || errorClass !== undefined || core.kernelSnapshots.kind === 'unavailable') return
  const due = handleReadOf(state)
  if (due !== null) await sendDecoy(core, state, due)
}
