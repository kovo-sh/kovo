/**
 * @kernel
 * CC-W1D: the canary-less private-read custody evaluator (`private-read-custody.ts`) behind `read_disclosure`'s
 * `projection_differential` mode. Custody is wire-derived only: R2's non-owner-only taint rejects a value a shared
 * catalog, a third member, an anonymous caller or the viewer itself already held, in any host order, while the
 * custodian's own wire never taints. Pins the rejecting clean-twin FP corpus cases
 * (`r305-private-read-*-fp`) and shows each one's twin without the tainting exchange confirms.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, test } from 'node:test'
import {
  custodyDistinct,
  type CustodiedLeak,
  type ProjectionDisclosureTarget,
} from '../src/server/kernel/causal/effects/private-read-custody.ts'
import {
  evaluateReadDisclosureEffect,
  type ReadDisclosureEffect,
  type ReadDisclosureEffectResult,
} from '../src/server/kernel/causal/effects/read-disclosure-effect.ts'
import type { CodecPath } from '../src/server/kernel/causal/entity-binding.ts'
import { sealLiveEvidenceView } from '../src/server/kernel/evidence-view/seal.ts'
import { buildEvidenceFactGraph } from '../src/server/kernel/fact-graph/builder.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import { projectFactEvidence, type CustodyArm } from '../src/server/kernel/support/typed-outcome.ts'

const ORIGIN = 'https://app.example.test'
const JSON_HDR = { 'content-type': 'application/json' }
type Raw = Omit<RawFactExchangeInput, 'exchangeId' | 'seq'>

const read = (
  headers: Record<string, string>,
  path: string,
  status: number,
  body: unknown,
): Raw => ({
  method: 'GET',
  pathAndQuery: path,
  requestHeaders: { accept: 'application/json', origin: ORIGIN, ...headers },
  status,
  responseHeaders: JSON_HDR,
  responseBody: JSON.stringify(body),
})
const as = (who: string | null): Record<string, string> =>
  who === null ? {} : { cookie: `sid=${who}` }
const get = (who: string | null, path: string, status: number, body: unknown): Raw =>
  read(as(who), path, status, body)

/** Seals `raws` in host order and returns the projection plus one arm per exchange. */
function seal(raws: readonly Raw[]) {
  const exchanges = raws.map((r, i) => ({
    origin: ORIGIN,
    ...r,
    exchangeId: `ex-${i + 1}`,
    seq: i + 1,
  }))
  const facts = buildEvidenceFactGraph({ exchanges }).exchanges
  const p = projectFactEvidence(facts, sealLiveEvidenceView)
  assert.ok(p)
  const arms = facts.map(f => {
    const a = p.arm(f)
    assert.ok(a)
    return a
  })
  return { p, arms }
}

type Rejected = Extract<ReadDisclosureEffectResult, { ok: false }>
const why = (r: Rejected): string => ('code' in r.unsat ? r.unsat.code : r.unsat.reason)
function rejects(r: ReadDisclosureEffectResult, reason: string) {
  assert.equal(r.ok, false, `expected a reject, got ${JSON.stringify(r)}`)
  assert.ok(!r.ok)
  assert.equal(r.rejectCode, 'causal_effect_unwitnessed', JSON.stringify(r.unsat))
  assert.equal(why(r), reason, JSON.stringify(r.unsat))
}
const CONFIRMED = { ok: true, mode: 'projection_differential', entropyBits: 0, disclosures: 2 }

// ------------------------------------------------------------------------------- synthetic staff-pay projection
const ID: CodecPath = [{ kind: 'key', key: 'id' }]
const PAY: CodecPath = [{ kind: 'key', key: 'pay' }]
const CARD_REF: CodecPath = [
  { kind: 'key', key: 'card' },
  { kind: 'key', key: 'ref' },
]
const CARD_PAY: CodecPath = [
  { kind: 'key', key: 'card' },
  { kind: 'key', key: 'pay' },
]
/** Admin read serves the pay; the viewer's canonical read masks it; the viewer's card read leaks it; anon `401`. */
const target = (id: string, pay: string | number): readonly Raw[] => [
  get('admin', `/api/staff/${id}`, 200, { id, name: 'n', pay }),
  get('viewer', `/api/staff/${id}`, 200, { id, name: 'n' }),
  get('viewer', `/api/staff/${id}/card`, 200, { card: { ref: id, pay } }),
  get(null, `/api/staff/${id}/card`, 401, { error: 'login' }),
]

/** Two targets (`u-1`: 91000, `u-2`: `band-7`) with `before` / `after` uncited exchanges around them. */
function staffCase(before: readonly Raw[] = [], after: readonly Raw[] = []) {
  const s = seal([...before, ...target('u-1', 91000), ...target('u-2', 'band-7'), ...after])
  const at = before.length
  const t = (i: number): ProjectionDisclosureTarget => ({
    privileged: s.arms[at + i]!,
    lowBefore: s.arms[at + i + 1]!,
    exposure: s.arms[at + i + 2]!,
    anonControl: s.arms[at + i + 3]!,
  })
  const [a, b] = [t(0), t(4)]
  const effect: ReadDisclosureEffect = {
    kind: 'projection_differential',
    privilegedSite: { entityPath: ID, fieldPath: PAY },
    exposureSite: { entityPath: CARD_REF, fieldPath: CARD_PAY },
    targets: [a, b],
    otherWrites: [],
  }
  return evaluateReadDisclosureEffect(s.p, a.exposure, effect)
}

describe('private-read custody R2: non-owner-only taint', () => {
  test('TP: only the custodian ever held the values', () => {
    assert.deepEqual(staffCase(), CONFIRMED)
  })

  const hop = (to: string): Raw => ({
    ...get('viewer', '/api/own/band', 302, {}),
    responseHeaders: { ...JSON_HDR, location: to },
  })
  test('TP twin: a viewer redirect naming another number holds nothing', () => {
    assert.deepEqual(staffCase([hop('/bands/9100017')]), CONFIRMED)
  })
  test('FP: a viewer redirect naming the value, plain or in minor units, taints', () => {
    for (const to of ['/bands/91000', '/bands/9100000'])
      rejects(staffCase([hop(to)]), 'value_held_by_non_owner')
  })

  test('TP: the custodian re-reading its own values (any order) never taints', () => {
    const roster = get('admin', '/api/payroll', 200, { rows: [{ pay: 91000 }, { pay: 'band-7' }] })
    assert.deepEqual(staffCase([roster], [roster]), CONFIRMED)
  })

  test('FP: the viewer saw the value in its own scope before the baseline', () => {
    const prior = get('viewer', '/api/teams/t-1/roster', 200, { members: [{ pay: 91000 }] })
    rejects(staffCase([prior]), 'value_held_by_non_owner')
  })

  test('FP: a coerced copy (`"91000"` for `91000`) the viewer saw still taints', () => {
    const prior = get('viewer', '/api/teams/t-1/roster', 200, { members: [{ pay: '91000' }] })
    rejects(staffCase([prior]), 'value_held_by_non_owner')
  })

  test('FP: a non-owner sight after the exposure taints too (any host order)', () => {
    const later = get('viewer', '/api/staff/u-2/history', 200, { entries: ['band-7'] })
    rejects(staffCase([], [later]), 'value_held_by_non_owner')
  })

  test('FP: a third member served the value (members-wide, not private)', () => {
    const peer = get('peer', '/api/staff/u-1/card', 200, { card: { ref: 'u-1', pay: 91000 } })
    rejects(staffCase([], [peer]), 'value_held_by_non_owner')
  })

  test('FP: an anonymous read elsewhere served the value (public catalog)', () => {
    const listing = get(null, '/api/public/bands', 200, { bands: ['band-7'] })
    rejects(staffCase([listing]), 'value_held_by_non_owner')
  })

  test('FP: a non-owner request that SENT the value (the viewer already knew it)', () => {
    const search = get('viewer', '/api/search?q=band-7', 200, { hits: [] })
    rejects(staffCase([search]), 'value_held_by_non_owner')
  })

  test('FP: an admin-like principal on another credential is not wire-bound to the custodian', () => {
    const other = get('admin-2', '/api/payroll', 200, { rows: [{ pay: 91000 }] })
    rejects(staffCase([other]), 'value_held_by_non_owner')
  })

  test('FP: a custodian credential with an extra atom never binds (shared atom is unobserved, fail closed)', () => {
    const mixed = read({ cookie: 'sid=admin; tz=utc' }, '/api/payroll', 200, {
      rows: [{ pay: 91000 }],
    })
    rejects(staffCase([mixed]), 'value_held_by_non_owner')
  })
})

describe('private-read custody: legacy reasons and wire-only custody', () => {
  test('R4 ahead of R2: a viewer canonical read showing the value stays `baseline_exposed`', () => {
    const s = seal([
      get('admin', '/api/staff/u-1', 200, { id: 'u-1', pay: 91000 }),
      get('viewer', '/api/staff/u-1', 200, { id: 'u-1', pay: 91000 }),
      get('viewer', '/api/staff/u-1/card', 200, { card: { ref: 'u-1', pay: 91000 } }),
      get(null, '/api/staff/u-1/card', 401, { error: 'login' }),
      ...target('u-2', 'band-7'),
    ])
    const t = (i: number): ProjectionDisclosureTarget => ({
      privileged: s.arms[i]!,
      lowBefore: s.arms[i + 1]!,
      exposure: s.arms[i + 2]!,
      anonControl: s.arms[i + 3]!,
    })
    const effect: ReadDisclosureEffect = {
      kind: 'projection_differential',
      privilegedSite: { entityPath: ID, fieldPath: PAY },
      exposureSite: { entityPath: CARD_REF, fieldPath: CARD_PAY },
      targets: [t(0), t(4)],
      otherWrites: [],
    }
    rejects(evaluateReadDisclosureEffect(s.p, t(0).exposure, effect), 'baseline_exposed')
  })

  test('type: a target carries wire arms only (no seed / isolation attestation field)', () => {
    const s = seal(target('u-1', 91000))
    const t: ProjectionDisclosureTarget = {
      privileged: s.arms[0]!,
      lowBefore: s.arms[1]!,
      exposure: s.arms[2]!,
      anonControl: s.arms[3]!,
      // @ts-expect-error: custody is wire-derived only; a runner isolation claim is unrepresentable
      seedIsolation: { tenantPrivate: true },
    }
    assert.ok(t.privileged)
  })
})

describe('private-read custody R6: per-entity distinctness', () => {
  const leak = (handle: string, value: string | number): CustodiedLeak => ({
    handle: { kind: 'string', value: handle },
    leaf: typeof value === 'number' ? { kind: 'number', value } : { kind: 'string', value },
  })
  test('a new entity with a new value is distinct', () => {
    assert.equal(custodyDistinct([leak('u-1', 1)], leak('u-2', 2)), null)
  })
  test('the same entity twice / a coerced shared constant', () => {
    assert.equal(custodyDistinct([leak('u-1', 1)], leak('u-1', 2)), 'targets_share_entity')
    assert.equal(custodyDistinct([leak('u-1', 42)], leak('u-2', '42')), 'constant_projection')
  })
})

// ---------------------------------------------------------------------------------- R3-05 rejecting corpus pins
interface CorpusExchange {
  readonly id: string
  readonly method: string
  readonly pathAndQuery: string
  readonly persona: string | null
  readonly status: number
  readonly responseHeaders: Record<string, string>
  readonly body: string
}
interface TargetIds {
  readonly privileged: string
  readonly lowBefore: string
  readonly exposure: string
  readonly anonControl: string
}
interface PrivateReadCorpus {
  readonly id: string
  readonly side: string
  readonly expected: { readonly confirmed: boolean }
  readonly covers: { readonly files: readonly string[] }
  readonly personas: readonly {
    readonly handle: string
    readonly headerName: string
    readonly headerValue: string
  }[]
  readonly exchanges: readonly CorpusExchange[]
  readonly readDisclosurePin: {
    readonly mode: string
    readonly privilegedSite: { readonly entityPath: CodecPath; readonly fieldPath: CodecPath }
    readonly exposureSite: { readonly entityPath: CodecPath; readonly fieldPath: CodecPath }
    readonly targets: readonly TargetIds[]
    readonly taint: readonly string[]
    readonly expectedReason: string
  }
}
const readRepoJson = (rel: string): unknown =>
  JSON.parse(readFileSync(new URL(`../${rel}`, import.meta.url), 'utf8'))

/** The corpus exchanges sealed in recorded order (minus `drop`), judged under the pin's effect. */
function corpusRun(c: PrivateReadCorpus, drop: ReadonlySet<string> = new Set()) {
  const headerOf = new Map(c.personas.map(p => [p.handle, { [p.headerName]: p.headerValue }]))
  const kept = c.exchanges.filter(ex => !drop.has(ex.id))
  const s = seal(
    kept.map(ex => ({
      method: ex.method,
      pathAndQuery: ex.pathAndQuery,
      requestHeaders: {
        accept: 'application/json',
        origin: ORIGIN,
        ...(headerOf.get(ex.persona ?? '') ?? {}),
      },
      status: ex.status,
      responseHeaders: ex.responseHeaders,
      responseBody: ex.body,
    })),
  )
  const armOf = (id: string): CustodyArm => {
    const at = kept.findIndex(ex => ex.id === id)
    assert.ok(at >= 0, `corpus exchange ${id}`)
    return s.arms[at]!
  }
  const pin = c.readDisclosurePin
  const [a, b, ...rest] = pin.targets.map(t => ({
    privileged: armOf(t.privileged),
    lowBefore: armOf(t.lowBefore),
    exposure: armOf(t.exposure),
    anonControl: armOf(t.anonControl),
  }))
  assert.ok(a && b)
  const effect: ReadDisclosureEffect = {
    kind: 'projection_differential',
    privilegedSite: pin.privilegedSite,
    exposureSite: pin.exposureSite,
    targets: [a, b, ...rest],
    otherWrites: [],
  }
  return evaluateReadDisclosureEffect(s.p, a.exposure, effect)
}

const PINS = [
  'r305-private-read-header-prior-sight-4f3923756d-fp',
  'r305-private-read-rescaled-prior-sight-b9a7ccb5ae6b-fp',
  'r305-private-read-shared-catalog-fp',
  'r305-private-read-shared-library-item-fp',
  'r305-private-read-viewer-prior-sight-fp',
] as const

for (const id of PINS) {
  describe(`CC-W1D R3-05: ${id} corpus pin (@kernel)`, () => {
    const c = readRepoJson(`tests/parity/corpus/${id}.json`) as PrivateReadCorpus
    const sig = readRepoJson(`tests/parity/pin-signatures/${id}.json`) as { readonly id: string }

    test('is a rejecting FP pin covering the custody evaluator', () => {
      assert.equal(c.id, id)
      assert.equal(sig.id, id)
      assert.equal(c.side, 'fp')
      assert.equal(c.expected.confirmed, false)
      assert.equal(c.readDisclosurePin.mode, 'projection_differential')
      assert.ok(c.covers.files.includes('src/server/kernel/causal/effects/private-read-custody.ts'))
    })

    test('FP: a non-owner already held the value, so the read discloses nothing', () => {
      assert.equal(c.readDisclosurePin.expectedReason, 'value_held_by_non_owner')
      rejects(corpusRun(c), c.readDisclosurePin.expectedReason)
    })

    test('clean twin: without the tainting exchange the projection confirms (R2 is the gate)', () => {
      assert.ok(c.readDisclosurePin.taint.length > 0)
      assert.deepEqual(corpusRun(c, new Set(c.readDisclosurePin.taint)), CONFIRMED)
    })
  })
}
