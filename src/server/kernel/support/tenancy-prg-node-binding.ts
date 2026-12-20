/**
 * DJ6-S1 split of `tenancy-graph-binding.ts`: the OB-B2 sole PRG binding of a tenancy probe. The mint's PRG start ids
 * (`prgStartIds`) are judged in full by the k2 PRG leg (`prgObjectLeg`) over ONE sealed run (`tenancy-sealed-run.ts`);
 * "not PRG" and "PRG refused" stay distinct verdicts, so a refused PRG never falls through to a legacy HTML binding.
 *
 * Pure and synchronous: no I/O, clocks, randomness, env, or module-level mutable state.
 */
import type { EvidenceFactGraph } from '../fact-graph/types.ts'
import { objectBindingKey, victimPrivateObjectHandle } from './entity-handle.ts'
import { prgObjectLeg, prgStartIds } from './object-binding-prg-legs.ts'
import type { PrgArm } from './object-binding-prg-legs.ts'
import type { BindingExchange } from './object-binding-types.ts'
import { prgClaimOf, sealedRun } from './tenancy-sealed-run.ts'
import type { PrgRunInput, TranscriptSealPort } from './tenancy-sealed-run.ts'
import type { TenancyCanaryExchange } from './tenancy-types.ts'

export type { PrgRunInput } from './tenancy-sealed-run.ts'

/**
 * The k2 PRG leg's verdict on the probe (OB-B2 sign-off gap 2: "not PRG" and "PRG refused" are distinct, so a refused PRG
 * never falls through to a legacy HTML binding):
 *   - `not_prg`: the mint has no PRG start id (a JSON create, no PRG source): other legs decide;
 *   - `bound`: exactly ONE PRG-created node binds (`id`: exactly as the create's `Location` / show page spells it);
 *   - `write_unlanded`: a write addresses the ONE node while its owner after-read never rendered the mutation canary (the
 *     id stands, the effect is unproven);
 *   - `refused`: the mint IS a PRG create and the leg refused the probe (or two nodes bind): nothing binds (fail closed);
 *   - `unsealed`: the seal refused the transcript, so the leg could not judge (the caller fails closed on a non-JSON
 *     create, the only kind with a PRG start id).
 */
export type PrgNodeBinding =
  | { readonly kind: 'not_prg' }
  | { readonly kind: 'bound'; readonly id: string; readonly arm: PrgArm }
  | { readonly kind: 'write_unlanded'; readonly id: string }
  | { readonly kind: 'refused'; readonly detail: string }
  | { readonly kind: 'unsealed' }

/**
 * OB-B2: the sole PRG binding of the probe over ONE sealed view of the graph's facts. The mint's PRG start id
 * (`prgStartIds`) is judged in full by the k2 PRG leg; exactly ONE bound (or write-unlanded) node binds, and anything
 * else on a PRG create (a refusal, two nodes) is `refused` (fail closed).
 */
export function prgNodeBinding(
  graph: EvidenceFactGraph,
  input: PrgRunInput,
  mintKey: string,
  seal: TranscriptSealPort,
): PrgNodeBinding {
  const opt = (x: TenancyCanaryExchange | undefined) => (x === undefined ? [] : [x])
  const pending = [
    ...opt(input.victimSetupExchange),
    input.probeExchange,
    ...opt(input.attackerBaselineExchange),
    ...opt(input.beforeReadExchange),
    ...opt(input.afterReadExchange),
    ...(input.controlExchanges ?? []),
    ...(input.anonExchanges ?? []),
  ]
  const run = sealedRun(graph, input, mintKey, pending, seal)
  if (run === null) return { kind: 'unsealed' }
  const sealed = {
    view: run.view,
    ledger: run.ledger,
    probe: run.probeRow,
    owner: run.owner,
    nodeMint: run.mintRow,
    canary: input.victimCanary,
    responseHeaderValues: (x: BindingExchange) => x.responseHeaderValues,
    prg: prgClaimOf(input, run.row),
  }
  type Refused = Extract<PrgNodeBinding, { kind: 'refused' }>
  const legs = prgStartIds(sealed).map((id): PrgNodeBinding => {
    const node = objectBindingKey(victimPrivateObjectHandle(id))
    const leg = node === null ? null : prgObjectLeg({ ...sealed, node })
    if (leg === null) return { kind: 'refused', detail: 'unkeyable_start_id' }
    if (leg.kind === 'bound') return { kind: 'bound', id, arm: leg.arm }
    if (leg.kind === 'not_prg') return { kind: 'not_prg' }
    if (leg.refusal === 'write_unlanded') return { kind: 'write_unlanded', id }
    return { kind: 'refused', detail: `${leg.refusal}` }
  })
  const hits = legs.filter(l => l.kind === 'bound' || l.kind === 'write_unlanded')
  if (hits.length === 1) return hits[0]!
  if (hits.length > 1) return { kind: 'refused', detail: `${hits.length} PRG nodes bind` }
  const refusals = legs.filter((l): l is Refused => l.kind === 'refused')
  return refusals.length > 0
    ? { kind: 'refused', detail: refusals.map(r => r.detail).join(', ') }
    : { kind: 'not_prg' }
}
