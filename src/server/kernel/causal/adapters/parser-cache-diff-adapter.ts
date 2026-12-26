/**
 * LKD W0d: the `parser_cache_differential` causal adapter (`layer: kernel` k2; pure, sync, zero-I/O, zero-LLM,
 * zero-regex, zero-wordlist). Same contract as `./crypto-scope-replay-adapter.ts`: every gate only vetoes, and the only
 * confirm is `settlePersonaBounded`'s `evaluateCausalProof` discharge of a `cross_tenant` spec. Two modes:
 *  - `cache_primed`: the actor's request is answered without the victim's planted secret (`withheld`), the victim's own
 *    read of the same target serves it (`prime`), and the actor's identical request then serves it (`probe`). Only the
 *    victim's read lies between the two answers, so the shared cache is what crossed the tenant line.
 *  - `framing_differential`: the actor's canonical request is wire-denied and a request differing only in framing is
 *    served: another spelling of the same canonical path, or one non-credential header. The kind is derived from the
 *    sealed bytes, never a caller label. A repeated JSON key is not an arm: two readings of one body never seal.
 *
 * Both keep the evaluator's third-tenant control, so a framing bypass open to EVERY tenant (the peer is served too) does
 * not confirm here. The caller owes the run-wide grant provenance veto, as for `./crypto-scope-replay-adapter.ts`.
 */
import { all, need, quiet } from '../../primitives/obligation-core.ts'
import type { CodesOf } from '../../primitives/obligation-types.ts'
import { credentialHeaderEntries } from '../../support/request-credentials.ts'
import { normalizedRedirectPath } from '../../support/redirect-target-grammar.ts'
import {
  foldSealedOutcome,
  outcomeAdmits,
  type CustodyArm,
  type FactEvidenceProjection,
} from '../../support/typed-outcome.ts'
import { sealedBodyText } from '../../wire-leaves.ts'
import {
  documentOf,
  responseShows,
  type ReadDisclosureEffect,
} from '../effects/read-disclosure-effect.ts'
import { readCodecPath } from '../entity-binding.ts'
import { controlQuietWrites, victimArm } from '../evaluator-helpers.ts'
import {
  armIsPersona,
  settlePersonaBounded,
  type OwnedTargetEffect,
  type PersonaBounded,
} from './crypto-scope-replay-adapter.ts'
import {
  adapterMiss,
  armsForeign,
  assertNever,
  obligationGate,
  servedOk,
  type CausalAdapterEvaluation,
  type CausalAdapterFail,
} from './non-authz-causal-adapter.ts'
import { deniedOnWire } from './temporal-revocation-adapter.ts'

const FAMILY = 'parser_cache_differential'

export type ParserCacheDiffEvidence =
  | (PersonaBounded & {
      readonly family: typeof FAMILY
      readonly mode: 'cache_primed'
      /** The actor's request after the plant and before the prime, answered without the secret. */
      readonly withheld: CustodyArm
      /** The victim's own read of the same target, served with the secret. */
      readonly prime: CustodyArm
      /** The plant, the actor's baseline and its exposure (the probe). */
      readonly disclosure: Extract<ReadDisclosureEffect, { readonly kind: 'secret_mint' }>
    })
  | (PersonaBounded & {
      readonly family: typeof FAMILY
      readonly mode: 'framing_differential'
      /** The actor's canonical request, wire-denied. */
      readonly canonical: CustodyArm
      /** The same request under another framing, served. */
      readonly probe: CustodyArm
      readonly effect: OwnedTargetEffect
    })

const ACTOR_REQUEST = ['origin', 'operation', 'object', 'principal', 'requestPlane'] as const
const CACHE_PRIMED = all(
  need({ kind: 'before', a: 'plant', b: 'withheld' }, 'cache_withheld_before_plant'),
  need({ kind: 'before', a: 'withheld', b: 'prime' }, 'cache_prime_precedes_withheld'),
  need({ kind: 'before', a: 'prime', b: 'probe' }, 'cache_probe_precedes_prime'),
  need({ kind: 'same', a: 'probe', b: 'withheld', axis: ACTOR_REQUEST }, 'cache_withheld_unbound'),
  need(
    { kind: 'same', a: 'probe', b: 'prime', axis: ['origin', 'operation', 'object'] },
    'cache_prime_other_target',
  ),
  need({ kind: 'whole', a: 'withheld' }, 'cache_withheld_not_whole'),
  need({ kind: 'whole', a: 'prime' }, 'cache_prime_not_whole'),
)
/** The canonical denial is current: after the victim's target exists, with no write between it and the probe. */
const FRAMING = all(
  need({ kind: 'before', a: 'victim', b: 'canonical' }, 'framing_canonical_before_target'),
  need({ kind: 'before', a: 'canonical', b: 'probe' }, 'framing_probe_precedes_canonical'),
  need(
    { kind: 'same', a: 'canonical', b: 'probe', axis: ['origin', 'principal'] },
    'framing_canonical_unbound',
  ),
  quiet('canonical', 'probe', 'writes', 'framing_window_intruded'),
)

type ParserCacheMiss =
  | 'cache_arm_other_persona'
  | 'cache_withheld_unanswered'
  | 'cache_secret_before_prime'
  | 'cache_prime_omits_secret'
  | 'framing_arm_other_persona'
  | 'framing_canonical_not_denied'
  | 'framing_contrast_unproven'
/** Every code this adapter itself rejects with, beside `PersonaBoundReject` (`reject-codes/causal-proof.ts`). */
export type ParserCacheDiffCausalReject =
  | ParserCacheMiss
  | CodesOf<typeof CACHE_PRIMED>
  | CodesOf<typeof FRAMING>

const no = (reason: ParserCacheMiss): CausalAdapterFail =>
  adapterMiss('causal_boundary_uncontrolled', FAMILY, reason, 'capture_lossless_body')

function cachePrimedMiss(
  p: FactEvidenceProjection,
  e: Extract<ParserCacheDiffEvidence, { readonly mode: 'cache_primed' }>,
): CausalAdapterFail | null {
  const { plant, exposure, mint, fieldPath } = e.disclosure
  const unowned = armsForeign(p, FAMILY, [e.withheld, e.prime, plant, exposure], [])
  if (unowned !== null) return unowned
  if (!armIsPersona(p, e.withheld, e.actor) || !armIsPersona(p, e.prime, e.victim))
    return no('cache_arm_other_persona')
  const arms = {
    plant: plant.fact.exchangeId,
    withheld: e.withheld.fact.exchangeId,
    prime: e.prime.fact.exchangeId,
    probe: exposure.fact.exchangeId,
  }
  const unbound = obligationGate(
    p,
    CACHE_PRIMED,
    { arms, groups: {} },
    'causal_boundary_uncontrolled',
  )
  if (unbound !== null) return unbound
  // A `5xx` or an unsealed answer never shows the actor went without the secret.
  const answered =
    servedOk(p, e.withheld) ||
    deniedOnWire(p, e.withheld) ||
    outcomeAdmits(foldSealedOutcome(p.view, e.withheld.ref), 'not_found', 'credit')
  if (!answered) return no('cache_withheld_unanswered')
  if (responseShows(p, e.withheld, mint.value)) return no('cache_secret_before_prime')
  const read = readCodecPath(documentOf(p, e.prime), fieldPath)
  const primed =
    servedOk(p, e.prime) &&
    read.ok &&
    read.leaf.kind === 'string' &&
    read.leaf.value.includes(mint.value)
  return primed ? null : no('cache_prime_omits_secret')
}

const targetOf = (arm: CustodyArm): readonly [path: string, query: string] => {
  const t = arm.fact.pathAndQuery
  const q = t.indexOf('?')
  return q < 0 ? [t, ''] : [t.slice(0, q), t.slice(q)]
}

/** The two requests differ only in framing: one canonical path spelled twice, or one non-credential header. */
function framingOnly(p: FactEvidenceProjection, a: CustodyArm, b: CustodyArm): boolean {
  const [bodyA, bodyB] = [a, b].map(x => sealedBodyText(p.view, x.ref, 'request'))
  if (a.fact.method !== b.fact.method || bodyA === null || bodyA !== bodyB) return false
  const [ha, hb] = [a.fact.requestHeaders, b.fact.requestHeaders]
  const headers = [...new Set([...Object.keys(ha), ...Object.keys(hb)])].filter(
    k => ha[k] !== hb[k],
  )
  const [[pathA, queryA], [pathB, queryB]] = [targetOf(a), targetOf(b)]
  if (queryA !== queryB) return false
  if (pathA === pathB) {
    const credentials = (x: CustodyArm) => JSON.stringify(credentialHeaderEntries(x.fact))
    return headers.length === 1 && credentials(a) === credentials(b)
  }
  const canonical = normalizedRedirectPath(pathA, false)
  return (
    headers.length === 0 && canonical !== null && canonical === normalizedRedirectPath(pathB, false)
  )
}

function framingMiss(
  p: FactEvidenceProjection,
  e: Extract<ParserCacheDiffEvidence, { readonly mode: 'framing_differential' }>,
): CausalAdapterFail | null {
  const victim = victimArm(e.effect)
  const unowned = armsForeign(p, FAMILY, [e.canonical, e.probe, victim], [])
  if (unowned !== null) return unowned
  if (!armIsPersona(p, e.canonical, e.actor)) return no('framing_arm_other_persona')
  if (!deniedOnWire(p, e.canonical)) return no('framing_canonical_not_denied')
  const arms = {
    victim: victim.fact.exchangeId,
    canonical: e.canonical.fact.exchangeId,
    probe: e.probe.fact.exchangeId,
  }
  return (
    obligationGate(
      p,
      FRAMING,
      { arms, groups: { writes: controlQuietWrites(e.effect) } },
      'causal_boundary_uncontrolled',
    ) ?? (framingOnly(p, e.canonical, e.probe) ? null : no('framing_contrast_unproven'))
  )
}

export function adaptParserCacheDiff(
  e: ParserCacheDiffEvidence,
  p: FactEvidenceProjection,
): CausalAdapterEvaluation {
  switch (e.mode) {
    case 'cache_primed': {
      const effect = { kind: 'read_disclosure', disclosure: e.disclosure } as const
      return (
        cachePrimedMiss(p, e) ?? settlePersonaBounded(FAMILY, e, e.disclosure.exposure, effect, p)
      )
    }
    case 'framing_differential':
      return framingMiss(p, e) ?? settlePersonaBounded(FAMILY, e, e.probe, e.effect, p)
    default:
      return assertNever(e)
  }
}
