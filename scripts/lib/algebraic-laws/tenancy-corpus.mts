/** The recorded tenancy rounds of the parity corpus as law bases: the kernel's verdict on one, live and replayed. */
import { evaluateTenancyCanary } from '../../../src/server/kernel/index.ts'
import { handleUniverseOf } from '../../../src/server/kernel/support/tenancy-foreign-fork.ts'
import type {
  TenancyCanaryExchange,
  TenancyCanaryInput,
} from '../../../src/server/kernel/support/tenancy-types.ts'
import { evaluateSnapshot } from '../../../src/server/verify/diagnostics/counterfactual-diff.ts'
import type { KernelInputSnapshotV1 } from '../../../src/server/verify/replay/kernel-input-snapshot.ts'
import {
  CORPUS_ORIGIN,
  corpusTenancyInput,
  loadInlineTenancyCorpus,
  type PinnedCorpusCase,
} from '../../../tests/helpers/ep-corpus-tenancy-input.ts'
import { captureCorpusTenancySnapshot } from '../../../tests/helpers/pre-w1-tenancy-capsule.ts'
import type { Rng } from '../seeded-rng.mts'

type CorpusInput = ReturnType<typeof corpusTenancyInput>
export interface Verdict {
  readonly confirmed: boolean
  readonly code: string | null
}

let split: { readonly tp: PinnedCorpusCase[]; readonly fp: PinnedCorpusCase[] } | null = null
/** The corpus by pinned verdict. Its one exchange-id collision case has no capsule (capture refuses it), so it is left out. */
export function corpusRounds(): NonNullable<typeof split> {
  if (split === null) {
    const all = loadInlineTenancyCorpus().filter(
      c => new Set(c.exchanges.map(e => e.id)).size === c.exchanges.length && capturable(c),
    )
    split = {
      tp: all.filter(c => c.expected.confirmed),
      fp: all.filter(c => !c.expected.confirmed),
    }
  }
  return split
}
/** A pin that re-ids an exchange onto another recorded id describes no capturable round. */
function capturable(c: PinnedCorpusCase): boolean {
  const pin = c.tenancyPin as { readonly priorRunGrantIds?: Readonly<Record<string, string>> }
  const ids = new Set(c.exchanges.map(e => e.id))
  return !Object.values(pin.priorRunGrantIds ?? {}).some(id => ids.has(id))
}

/** Alternate recorded true positives and clean twins, so every run exercises both verdicts. */
export function drawRound(rng: Rng, index: number): PinnedCorpusCase {
  const { tp, fp } = corpusRounds()
  return rng.pick(index % 2 === 0 ? tp : fp)
}

const verdictOf = (v: ReturnType<typeof evaluateTenancyCanary>): Verdict => ({
  confirmed: v.confirmed,
  code: v.confirmed ? null : v.rejectedBy,
})
export const liveVerdict = (input: TenancyCanaryInput): Verdict =>
  verdictOf(evaluateTenancyCanary(input))

/** The live verdict on `input` and the capsule the settlement captures from it. */
export function captureRound(input: CorpusInput): {
  readonly live: Verdict
  readonly captured: KernelInputSnapshotV1
} {
  const v = evaluateTenancyCanary(input)
  const captured = captureCorpusTenancySnapshot(input, v, {
    ...(input.bindingLedger ? { bindingLedger: input.bindingLedger } : {}),
    ...(input.runGrantCustody ? { runGrantCustody: input.runGrantCustody } : {}),
  })
  return { live: verdictOf(v), captured }
}

export function replayVerdict(snapshot: KernelInputSnapshotV1): Verdict {
  const r = evaluateSnapshot(snapshot)
  if (r === null) throw new Error('the capsule has no offline replay')
  return { confirmed: r.confirmed, code: r.confirmed ? null : r.reasonCode }
}

export const showVerdict = (v: Verdict): string =>
  v.confirmed ? 'confirmed' : `rejected ${v.code}`
export const stratumOf = (v: Verdict): string => (v.confirmed ? 'confirmed' : 'rejected')

/** Opaque letters-only text: no shape a decoder reads as an id, a date or a number. */
export function opaque(rng: Rng, prefix: string, length = 14): string {
  let s = prefix
  for (let i = 0; i < length; i += 1) s += 'bcdfghjkmnpqrstvwxz'[rng.int(0, 18)]
  return s
}

/**
 * Hops of a third tenant that share no value with any corpus round: a fresh persona, tenant, credential and object id per
 * hop. Grants, invites, role writes and logins included: on another lab fork none of them can reach the round.
 */
export function disjointHop(rng: Rng, n: number): { label: string; hop: TenancyCanaryExchange } {
  const [persona, object, token] = [opaque(rng, 'fp'), opaque(rng, 'fo'), opaque(rng, 'ft', 24)]
  const json = (v: unknown) => ({ responseJson: v, responseBody: JSON.stringify(v) })
  const write = (v: unknown) => ({ requestBody: JSON.stringify(v) })
  const kinds: Readonly<Record<string, Partial<TenancyCanaryExchange>>> = {
    grant: {
      method: 'POST',
      path: `/${opaque(rng, 'fr')}/${object}/share`,
      ...write({ target: opaque(rng, 'fg') }),
      ...json({ ref: object }),
    },
    role_write: {
      method: 'PATCH',
      path: `/${opaque(rng, 'fr')}/${object}/role`,
      ...write({ grade: opaque(rng, 'fg') }),
      ...json({ ref: object }),
    },
    read: { method: 'GET', path: `/${opaque(rng, 'fr')}/${object}`, ...json({ ref: object }) },
    refused: {
      method: 'GET',
      path: `/${opaque(rng, 'fr')}/${object}`,
      status: 403,
      ...json({ ref: object }),
    },
  }
  const kind = rng.pick(Object.keys(kinds))
  const hop: TenancyCanaryExchange = {
    exchangeId: `law-foreign-${n}`,
    seq: 0,
    origin: CORPUS_ORIGIN,
    method: 'GET',
    path: '/',
    requestHeaders: {
      authorization: `Bearer ${token}`,
      'content-type': 'application/json',
    },
    status: 200,
    responseHeaders: { 'content-type': 'application/json' },
    actorPersona: persona,
    actorTenant: opaque(rng, 'fn'),
    actorRole: opaque(rng, 'fl'),
    ...kinds[kind],
  }
  return { label: `${kind} ${hop.method} ${hop.path}`, hop }
}

type Universe = ReturnType<typeof handleUniverseOf>
/** `x` as the host's dispatch ledger attests it: reached `universe`. */
export const onUniverse = <X extends TenancyCanaryExchange>(
  x: X,
  stateUniverse: Universe,
): X & { readonly stateUniverse: Universe } => ({ ...x, stateUniverse })
