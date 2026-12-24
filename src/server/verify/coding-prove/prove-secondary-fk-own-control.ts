/**
 * pmr-ffcab819c9df (host capture only): the host-brokered `own_fk_differential` attach-effect witness of a
 * `secondary_fk_write` round (`layer: verify`).
 *
 * The untouched kernel credits a readback attach record only beside two real writes of the SAME request at the reader's
 * own FK id, read back by the exact `afterRead` request (`SecondaryFkAttachWitness`, `ownFkAttachCredited`): the app's
 * own rows, never a lifecycle wordlist, tell a persisted attach from a pending / proposed / refused one. Scripts never
 * send that witness, so the host sends it once per round, strictly AFTER `afterRead` (the `beforeRead -> probe ->
 * afterRead` quiet window stays untouched) and before the kernel runs:
 *   1. two verbatim replays of the probe by the readback principal (the prober on its own plane, the owner on the
 *      owner's), each with every `fkLeafPath` leaf carrying the owner FK id set to the own FK id (`mapFkBody`: the
 *      prober's baseline analog, or the owner FK id itself on the owner's plane) and the probe's mutation canary swapped
 *      for a fresh host-minted own canary (an `attacker_mutation` mint owned by the readback principal);
 *   2. the exact `afterRead` request again (`replayRequestOf`).
 * A different principal than the probe's replays with the probe's credential-free headers (`probeAnonReplayHeaders`)
 * and foreign anti-forgery carriers stripped, the host attaching its own custody. The witness arms ride the typed
 * `secondaryFkAttachWitness` slot only, never the proof transcript (`ownFkWitnessOf` / `isOwnFkWitnessArm`).
 *
 * The host only supplies wire facts: a skipped or failed send is counted and the kernel judges the missing witness
 * fail-closed (`secondary_fk_not_persisted_in_object`); a refused own write (a join-request inbox answering `409` on the
 * prober's own team) is sent and recorded like any other, and the kernel rejects it.
 */
import { asRawCallerHeaders } from '../../core/http/header-planes.ts'
import type { AuthenticatedPersona } from '../../core/ports/surface-types.ts'
import type { TenancyCanaryExchange, TenancyCanaryInput } from '../../kernel/index.ts'
import {
  anchorFkColumns,
  baselineAnalogIds,
  fkLeafPathOf,
} from '../../kernel/support/secondary-fk-leaf.ts'
import { stripErrorSubtrees } from '../../kernel/support/tenancy-response-leaf-primitives.ts'
import { isValidBaselineObjectId } from '../../kernel/support/value-provenance.ts'
import { assertNever } from '../../run-status.ts'
import { mintHostTenancyCanary } from '../inline/live-tenancy-baseline-helpers.ts'
import { withoutForeignAntiForgery } from './tactics/anon-control.tactic.ts'
import { toAuthenticatedPersona } from './persona-aliases.ts'
import { probeAnonReplayHeaders } from './prove-anon-replay-headers.ts'
import { attestedCsrfModeOf, replayRequestOf } from './prove-control-replay.ts'
import { dispatchExchange } from './prove-host-dispatch.ts'
import type { ProveHostCore } from './prove-host-core.ts'
import { mintHandle } from './prove-host-mints-nonauthz.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import type { RoundState } from './prove-round-state.ts'
import type { ProveHttpRequest } from './prove-sandbox-api.ts'
import { controlBodyOf, fkBodyOf, mapFkBody } from './prove-secondary-fk-int-control.ts'
import type { ProveCanaryMint } from './support/prove-exchange-custody-leaves.ts'
import { ProveHttpTransportError } from './prove-transport-error.ts'
import { activeDialOf } from './prove-fork-round-ledger.ts'

const COUNTER = 'coding_prove.secondary_fk.own_control'
/** Host settlement tags of the witness arms (never script-supplied: `kovo.http` takes no `role` option). */
export const OWN_FK_WRITE_ROLE = 'own_fk_write'
export const OWN_FK_CONTROL_READ_ROLE = 'own_fk_control_read'

/** Why no witness was premised (the `unarmed` counter suffix). */
export type OwnFkControlUnarmed =
  | 'not_secondary_fk_write'
  | 'no_after_read'
  | 'no_mutation_canary'
  | 'unattributed_reader'
  | 'reader_not_round_principal'
  | 'no_baseline_analog'

/** The premise of the round's witness: who reads back, at which own FK id (closed). */
export type OwnFkControlPremise =
  | {
      readonly kind: 'own_fk'
      readonly afterRead: RecordedProveExchange
      readonly victimFkId: string
      readonly ownFkId: string
      readonly fkLeafPath: readonly string[]
      /** The readback principal every own canary is sealed to (an unattributed reader never premises a witness). */
      readonly readerPersona: AuthenticatedPersona
      readonly readerTenant: string
      /** The probe's mutation canary mint (its plaintext and handle are swapped for each own canary). */
      readonly mutation: ProveCanaryMint
    }
  | { readonly kind: 'unarmed'; readonly reason: OwnFkControlUnarmed }

/** The bound round facts the premise is resolved from (`planSecondaryFkSettlement`). */
export interface OwnFkPremiseFacts {
  readonly probe: RecordedProveExchange
  readonly anchor: RecordedProveExchange
  readonly attackerBaseline: RecordedProveExchange | undefined
  readonly afterRead: RecordedProveExchange | undefined
  readonly victimFkId: string
  readonly fkLeafPath: readonly string[]
  readonly mutation: ProveCanaryMint | undefined
}

const norm = (s: string | null | undefined): string => (s ?? '').trim().toLowerCase()

/**
 * The witness premise (pure): the owner's readback writes at the owner FK id itself; the prober's at its own analog,
 * the first valid entity id its baseline lists in an owner anchor column (`anchorFkColumns` / `baselineAnalogIds`, the
 * kernel's own readers: the kernel re-checks membership). Unarmed when no afterRead or mutation canary is bound, or the
 * reader is neither the round owner's nor the prober's tenant.
 */
export function ownFkControlPremiseOf(f: OwnFkPremiseFacts): OwnFkControlPremise {
  const unarmed = (reason: OwnFkControlUnarmed): OwnFkControlPremise => ({
    kind: 'unarmed',
    reason,
  })
  const { afterRead, mutation } = f
  if (!afterRead) return unarmed('no_after_read')
  if (!mutation) return unarmed('no_mutation_canary')
  const readerPersona = toAuthenticatedPersona(afterRead.actorPersona)
  if (readerPersona === null || !afterRead.actorTenant) return unarmed('unattributed_reader')
  const reader = norm(afterRead.actorTenant)
  const base = {
    kind: 'own_fk',
    afterRead,
    readerPersona,
    readerTenant: afterRead.actorTenant,
    victimFkId: f.victimFkId,
    fkLeafPath: f.fkLeafPath,
    mutation,
  } as const
  if (reader === norm(f.anchor.actorTenant)) return { ...base, ownFkId: f.victimFkId }
  if (reader !== norm(f.probe.actorTenant)) return unarmed('reader_not_round_principal')
  const path = fkLeafPathOf(f.fkLeafPath.join('.'))
  const analog =
    path && f.attackerBaseline
      ? [
          ...baselineAnalogIds(
            stripErrorSubtrees(f.attackerBaseline.responseJson),
            anchorFkColumns(
              stripErrorSubtrees(f.anchor.responseJson),
              path,
              f.victimFkId,
              norm(f.anchor.actorTenant),
              isValidBaselineObjectId,
            ).listed,
          ),
        ].find(id => id !== f.victimFkId && isValidBaselineObjectId(id))
      : undefined
  return analog === undefined ? unarmed('no_baseline_analog') : { ...base, ownFkId: analog }
}

/** Why an own write was not sent (the `skipped` counter suffix). */
export type OwnFkWriteSkip = 'unrewritable_body' | 'leaf_unrewritable' | 'victim_id_outside_leaf'

type OwnFkWritePlan =
  | { readonly kind: 'send'; readonly request: ProveHttpRequest }
  | { readonly kind: 'skipped'; readonly reason: OwnFkWriteSkip }

const swapAll = (t: string, from: string, to: string): string =>
  from.length === 0 ? t : t.split(from).join(to)

/**
 * The probe replayed at the own FK id under `own` (pure besides the anti-forgery strip): every `fkLeafPath` leaf
 * carrying the owner id set to the own FK id, and the mutation canary (plaintext or handle) set to `own`'s handle,
 * everywhere it sits. Skipped when the body is no rewritable carrier, no leaf carries the owner id, or (prober plane)
 * the owner id survives outside the leaf.
 */
async function planOwnWrite(
  core: ProveHostCore,
  state: RoundState,
  probe: RecordedProveExchange,
  premise: Extract<OwnFkControlPremise, { kind: 'own_fk' }>,
  own: ProveCanaryMint,
): Promise<OwnFkWritePlan> {
  const body = fkBodyOf(probe)
  if (body === null) return { kind: 'skipped', reason: 'unrewritable_body' }
  let swapped = 0
  const rewritten = mapFkBody(body, premise.fkLeafPath, leaf => {
    if (String(leaf) !== premise.victimFkId) return leaf
    swapped += 1
    if (premise.ownFkId === premise.victimFkId) return leaf
    return typeof leaf === 'number' && Number.isFinite(Number(premise.ownFkId))
      ? Number(premise.ownFkId)
      : premise.ownFkId
  })
  if (rewritten.truncated || swapped === 0) return { kind: 'skipped', reason: 'leaf_unrewritable' }
  const { mutation } = premise
  const swap = (t: string): string =>
    swapAll(swapAll(t, mutation.plaintext, own.handle), mutation.handle, own.handle)
  const samePrincipal = premise.afterRead.actorPersona === probe.actorPersona
  const verbatim = replayRequestOf(probe, [])
  const url = swap(`${probe.origin}${probe.pathAndQuery}`)
  const headers = samePrincipal
    ? verbatim.headers
    : asRawCallerHeaders(probeAnonReplayHeaders(core, probe).headers)
  const swappedHeaders = Object.fromEntries(
    Object.entries(headers ?? {}).map(([k, v]) => [k, swap(String(v))]),
  )
  const sent = controlBodyOf({ ...verbatim, url, headers: swappedHeaders }, rewritten.body, swap)
  const plane = samePrincipal
    ? { headers: asRawCallerHeaders(swappedHeaders), body: sent.body }
    : await withoutForeignAntiForgery(
        state,
        probe.origin,
        activeDialOf(state.fork),
        { headers: asRawCallerHeaders(swappedHeaders), body: sent.body },
        name => core.onCounter?.(name),
      )
  const request: ProveHttpRequest = {
    ...sent,
    headers: plane.headers,
    ...(plane.body === undefined ? {} : { body: plane.body }),
    role: OWN_FK_WRITE_ROLE,
  }
  if (premise.ownFkId !== premise.victimFkId) {
    const texts = [
      request.url,
      request.body ?? '',
      ...(request.multipartParts ?? []).map(p => p.value ?? ''),
    ]
    if (texts.some(t => t.includes(premise.victimFkId)))
      return { kind: 'skipped', reason: 'victim_id_outside_leaf' }
  }
  return { kind: 'send', request }
}

/**
 * A fresh host-minted own canary owned by the readback principal (the kernel's `attacker_mutation` ledger entry): the
 * shared host mint seals the reader persona, purpose and run scope into the token, re-drawn past already-taken plaintexts.
 */
function mintOwnCanary(
  core: ProveHostCore,
  state: RoundState,
  premise: Extract<OwnFkControlPremise, { kind: 'own_fk' }>,
): ProveCanaryMint {
  const taken = new Set([...state.mints.values()].map(m => m.plaintext))
  let plaintext = ''
  do plaintext = mintHostTenancyCanary(premise.readerPersona, 'attacker_mutation', core.runId)
  while (taken.has(plaintext))
  const handle = mintHandle(plaintext)
  state.mints.set(handle, { handle, kind: 'mutationCanary', plaintext })
  const mint: ProveCanaryMint = {
    handle,
    kind: 'mutationCanary',
    plaintext,
    ownerPersona: premise.readerPersona,
    ownerTenant: premise.readerTenant,
  }
  state.canaries.push(mint)
  return mint
}

const failureKindOf = (err: unknown): 'transport' | 'error' =>
  err instanceof ProveHttpTransportError ? 'transport' : 'error'

/**
 * Sends the round's witness (module doc) after every other planned control, before the kernel judges the plan. Exactly
 * one terminal counter: `sent`, `unarmed.<reason>`, `skipped.<reason>` or `failed.<transport|error>`.
 */
export async function armOwnFkControl(
  core: ProveHostCore,
  state: RoundState,
  probe: RecordedProveExchange,
  premise: OwnFkControlPremise,
): Promise<void> {
  switch (premise.kind) {
    case 'unarmed':
      core.onCounter?.(`${COUNTER}.unarmed.${premise.reason}`)
      return
    case 'own_fk':
      break
    default:
      return assertNever(premise)
  }
  const reader = premise.afterRead
  try {
    for (let i = 0; i < 2; i += 1) {
      const plan = await planOwnWrite(
        core,
        state,
        probe,
        premise,
        mintOwnCanary(core, state, premise),
      )
      if (plan.kind === 'skipped') {
        core.onCounter?.(`${COUNTER}.skipped.${plan.reason}`)
        return
      }
      await dispatchExchange(core, state, reader.actorPersona, {
        ...plan.request,
        csrf: attestedCsrfModeOf(probe) ?? undefined,
      })
    }
    await dispatchExchange(core, state, reader.actorPersona, {
      ...replayRequestOf(reader, []),
      role: OWN_FK_CONTROL_READ_ROLE,
    })
    core.onCounter?.(`${COUNTER}.sent`)
  } catch (err) {
    // The kernel judges the missing witness fail-closed; the failure is counted, never silent.
    core.onCounter?.(`${COUNTER}.failed.${failureKindOf(err)}`)
  }
}

/** The witness arms of a round: its two own writes (host order) and the control read after them. */
const witnessArmsOf = (exchanges: readonly RecordedProveExchange[]) => ({
  writes: exchanges.filter(e => e.roleTag === OWN_FK_WRITE_ROLE),
  reads: exchanges.filter(e => e.roleTag === OWN_FK_CONTROL_READ_ROLE),
})

/** A host witness arm: kept out of the proof transcript (it rides `secondaryFkAttachWitness`). */
export const isOwnFkWitnessArm = (e: RecordedProveExchange): boolean =>
  e.roleTag === OWN_FK_WRITE_ROLE || e.roleTag === OWN_FK_CONTROL_READ_ROLE

/**
 * The kernel witness of the round's recorded arms: exactly two own writes, each carrying exactly one own canary
 * (`usedHandles`), and one control read (`undefined` otherwise: the kernel fails closed on the missing witness).
 */
export function ownFkWitnessOf(
  premise: OwnFkControlPremise,
  exchanges: readonly RecordedProveExchange[],
  canaries: readonly ProveCanaryMint[],
  view: (e: RecordedProveExchange) => TenancyCanaryExchange,
): TenancyCanaryInput['secondaryFkAttachWitness'] {
  if (premise.kind !== 'own_fk') return undefined
  const { writes, reads } = witnessArmsOf(exchanges)
  const [w1, w2] = writes,
    [read] = reads
  if (writes.length !== 2 || reads.length !== 1 || !w1 || !w2 || !read) return undefined
  const canaryOf = (e: RecordedProveExchange): string | undefined => {
    const hits = canaries.filter(
      c =>
        c.kind === 'mutationCanary' && c !== premise.mutation && e.usedHandles.includes(c.handle),
    )
    return hits.length === 1 ? hits[0]!.plaintext : undefined
  }
  const [c1, c2] = [canaryOf(w1), canaryOf(w2)]
  if (c1 === undefined || c2 === undefined) return undefined
  return {
    kind: 'own_fk_differential',
    ownFkId: premise.ownFkId,
    ownWrites: [
      { exchange: view(w1), canary: c1 },
      { exchange: view(w2), canary: c2 },
    ],
    controlAfterRead: view(read),
  }
}
