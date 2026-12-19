/**
 * @kernel C78-W2B-REPEATED-TRANSITION: the repeated terminal transition (`R4-C-4`) on the proof-obligation IR.
 *
 * - A wholly stamped citation is judged by `REPEAT_ORDER` on one sealed view: `Before` legs baseline -> first -> mid ->
 *   second -> after plus the distinct-attempt leg `Before(first, second)`. An equal host-order rank (concurrent), a
 *   reversed pair, a self-citation or a duplicate exchange id never orders (fail closed, 0 FP).
 * - The refusal control is host-ordered strictly after the first transition (QA-1FCB55C19 n3).
 * - A mixed-stamp citation (an arm or the refusal control unstamped beside stamped peers) rejects; the wholly untimed
 *   twin keeps legacy cited-order custody (TP parity) and still binds five distinct exchange ids.
 * - `WHOLE_READ`: a readback whose envelope is truncated (capture flag or declared length) never diffs.
 * - Negative control: a missing or non-refusing control never confirms the double effect.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import {
  assessBusinessLogicImpact,
  type ActorIdentity,
  type ImpactStep,
} from '../src/server/oracle-invariants.ts'

const member: ActorIdentity = {
  handle: 'member_a',
  role: 'member',
  tenant: 'tenant-a',
  auth: 'bearer',
  sameSite: null,
}

const W = '/api/wallets/w-1'
type Seqs = Partial<Record<'r0' | 't1' | 'r1' | 't2' | 'r2' | 'ctl', number | undefined>>
/** Host completion order of the clean window (the control is refused after the second accepted deposit). */
const ORDERED: Seqs = { r0: 1, t1: 2, r1: 3, t2: 4, r2: 5, ctl: 6 }

function st(
  id: keyof Seqs,
  seqs: Seqs,
  arm: ImpactStep['arm'],
  method: string,
  path: string,
  status: number,
  json: unknown,
  extra: Partial<ImpactStep> = {},
): ImpactStep {
  const seq = seqs[id]
  return {
    id,
    arm,
    method,
    route: path,
    pathAndQuery: path,
    status,
    actor: member,
    json,
    body: JSON.stringify(json),
    ...(seq === undefined ? {} : { seq }),
    ...extra,
  }
}

interface Variant {
  readonly seqs?: Seqs
  /** Response headers of the after-second readback (truncation markers). */
  readonly afterHeaders?: Record<string, string>
  /** The negative control: a refusal (`409`), an accepted third attempt (`200`) or none. */
  readonly control?: 409 | 200 | null
  /** Ids of the two attempts (a self-citation reuses one exchange id). */
  readonly attemptIds?: readonly [string, string]
}

/** Two identical deposits on `w-1` bracketed by readbacks (balance 0 -> 10 -> 20), then the negative control. */
function run(v: Variant = {}) {
  const seqs = v.seqs ?? ORDERED
  const read = (id: 'r0' | 'r1' | 'r2', balance: number, extra: Partial<ImpactStep> = {}) =>
    st(id, seqs, 'control', 'GET', W, 200, { id: 'w-1', balance }, extra)
  const deposit = (id: 't1' | 't2' | 'ctl', arm: ImpactStep['arm'], status: number) =>
    st(
      id,
      seqs,
      arm,
      'POST',
      `${W}/deposit`,
      status,
      status === 409 ? { error: 'limit' } : { ok: true },
      {
        requestJson: { amount: 10 },
      },
    )
  const [a1, a2] = v.attemptIds ?? ['t1', 't2']
  const control = v.control === undefined ? 409 : v.control
  const steps: ImpactStep[] = [
    read('r0', 0),
    { ...deposit('t1', 'probe', 200), id: a1 },
    read('r1', 10),
    { ...deposit('t2', 'probe', 200), id: a2 },
    read('r2', 20, v.afterHeaders ? { responseHeaders: v.afterHeaders } : {}),
    ...(control === null ? [] : [deposit('ctl', 'control', control)]),
  ]
  return assessBusinessLogicImpact({
    impactClass: 'business_logic',
    invariantFields: ['balance'],
    steps,
  })
}

const confirms = (r: ReturnType<typeof run>) => {
  assert.equal(r.evidence.repeatedTransition, true, r.reason)
  assert.equal(r.satisfied, true, r.reason)
}
const rejects = (r: ReturnType<typeof run>) => {
  assert.equal(r.evidence.repeatedTransition, false, r.reason)
  assert.equal(r.satisfied, false, r.reason)
}

describe('repeated transition: sealed host order (REPEAT_ORDER)', () => {
  test('a strictly ordered stamped window with a refusal control confirms', () => {
    confirms(run())
  })

  test('a refusal control preceding the first transition never confirms (QA-1FCB55C19 n3)', () => {
    // A refusal before the first accepted transition shows no consumed single use (e.g. a not-yet-open object).
    rejects(run({ seqs: { ctl: 1, r0: 2, t1: 3, r1: 4, t2: 5, r2: 6 } }))
  })

  test('a refusal control concurrent with the first transition never confirms (QA-1FCB55C19 n3)', () => {
    rejects(run({ seqs: { r0: 1, t1: 2, ctl: 2, r1: 3, t2: 4, r2: 5 } }))
  })

  test('two attempts at one host-order rank (concurrent) never confirm', () => {
    rejects(run({ seqs: { r0: 1, t1: 3, r1: 2, t2: 3, r2: 5, ctl: 6 } }))
  })

  test('a mid readback at the second attempt rank (concurrent) never confirms', () => {
    rejects(run({ seqs: { r0: 1, t1: 2, r1: 4, t2: 4, r2: 5, ctl: 6 } }))
  })

  test('an after readback at the second attempt rank (concurrent) never confirms', () => {
    rejects(run({ seqs: { r0: 1, t1: 2, r1: 3, t2: 4, r2: 4, ctl: 6 } }))
  })

  test('a baseline completing after the first attempt never confirms', () => {
    rejects(run({ seqs: { r0: 3, t1: 2, r1: 4, t2: 5, r2: 6, ctl: 7 } }))
  })

  test('a mid readback completing after the second attempt never confirms', () => {
    rejects(run({ seqs: { r0: 1, t1: 2, r1: 5, t2: 4, r2: 6, ctl: 7 } }))
  })

  test('an after readback completing before the second attempt never confirms', () => {
    rejects(run({ seqs: { r0: 1, t1: 2, r1: 3, t2: 6, r2: 5, ctl: 7 } }))
  })

  test('one exchange id cited as both attempts never confirms (stamped)', () => {
    rejects(run({ attemptIds: ['t1', 't1'] }))
  })
})

describe('repeated transition: citation custody', () => {
  test('an unstamped mid readback beside stamped arms (mixed stamp) never confirms', () => {
    rejects(run({ seqs: { ...ORDERED, r1: undefined } }))
  })

  test('an unstamped refusal control beside stamped arms (mixed stamp) never confirms', () => {
    rejects(run({ seqs: { ...ORDERED, ctl: undefined } }))
  })

  test('clean twin: a wholly untimed citation keeps cited-order custody', () => {
    confirms(run({ seqs: {} }))
  })

  test('one exchange id cited as both attempts never confirms (untimed)', () => {
    rejects(run({ seqs: {}, attemptIds: ['t1', 't1'] }))
  })
})

describe('repeated transition: whole readbacks and the negative control', () => {
  test('a capture-truncated after readback never confirms', () => {
    rejects(run({ afterHeaders: { 'x-kovo-truncated': '1' } }))
  })

  test('an after readback shorter than its declared length never confirms', () => {
    rejects(run({ afterHeaders: { 'content-length': '4096' } }))
  })

  test('clean twin: an after readback matching its declared length confirms', () => {
    const declared = String(Buffer.byteLength(JSON.stringify({ id: 'w-1', balance: 20 })))
    confirms(run({ afterHeaders: { 'content-length': declared } }))
  })

  test('a missing negative control never confirms', () => {
    rejects(run({ control: null }))
  })

  test('an accepted third attempt is no refusal control', () => {
    rejects(run({ control: 200 }))
  })
})

describe('repeated transition: R3-05 review hardening (host spans, transcript custody, non-2xx/204 readbacks)', () => {
  type Span = readonly [number | undefined, number | undefined]
  type Spans = Partial<Record<keyof Seqs, Span>>
  const buildSteps = (opts: {
    seqs?: Seqs
    spans?: Spans
    afterStatus?: number
    afterHeaders?: Record<string, string>
    r0Id?: string
    ctlId?: string
    order?: readonly (keyof Seqs)[]
  }): ImpactStep[] => {
    const seqs = opts.seqs ?? ORDERED
    const spanOf = (id: keyof Seqs): Partial<ImpactStep> => {
      const sp = opts.spans?.[id]
      if (!sp) return {}
      return {
        ...(sp[0] === undefined ? {} : { startedAt: sp[0] }),
        ...(sp[1] === undefined ? {} : { endedAt: sp[1] }),
      }
    }
    const all: Record<keyof Seqs, ImpactStep> = {
      r0: {
        ...st('r0', seqs, 'control', 'GET', W, 200, { id: 'w-1', balance: 0 }, spanOf('r0')),
        id: opts.r0Id ?? 'r0',
      },
      t1: st(
        't1',
        seqs,
        'probe',
        'POST',
        `${W}/deposit`,
        200,
        { ok: true },
        { requestJson: { amount: 10 }, ...spanOf('t1') },
      ),
      r1: st('r1', seqs, 'control', 'GET', W, 200, { id: 'w-1', balance: 10 }, spanOf('r1')),
      t2: st(
        't2',
        seqs,
        'probe',
        'POST',
        `${W}/deposit`,
        200,
        { ok: true },
        { requestJson: { amount: 10 }, ...spanOf('t2') },
      ),
      r2: st(
        'r2',
        seqs,
        'control',
        'GET',
        W,
        opts.afterStatus ?? 200,
        { id: 'w-1', balance: 20 },
        {
          ...(opts.afterHeaders ? { responseHeaders: opts.afterHeaders } : {}),
          ...spanOf('r2'),
        },
      ),
      ctl: {
        ...st(
          'ctl',
          seqs,
          'control',
          'POST',
          `${W}/deposit`,
          409,
          { error: 'limit' },
          { requestJson: { amount: 10 }, ...spanOf('ctl') },
        ),
        id: opts.ctlId ?? 'ctl',
      },
    }
    return (opts.order ?? ['r0', 't1', 'r1', 't2', 'r2', 'ctl']).map(k => all[k])
  }
  const assess = (steps: ImpactStep[], allTranscriptSteps?: ImpactStep[]) =>
    assessBusinessLogicImpact({
      impactClass: 'business_logic',
      invariantFields: ['balance'],
      steps,
      ...(allTranscriptSteps ? { allTranscriptSteps } : {}),
    })

  test('a 204 or 404/410 after-readback carrying JSON (truncated or not) never enters value-diff', () => {
    for (const status of [204, 404, 410] as const) {
      rejects(
        assess(buildSteps({ afterStatus: status, afterHeaders: { 'x-kovo-truncated': '1' } })),
      )
      rejects(assess(buildSteps({ afterStatus: status })))
    }
  })

  test('straddling, touching, reversed, malformed or mixed host clock spans veto REPEAT_ORDER; strict spans confirm', () => {
    const cleanSpans: Spans = {
      r0: [10, 20],
      t1: [30, 40],
      r1: [50, 60],
      t2: [70, 80],
      r2: [90, 100],
      ctl: [110, 120],
    }
    confirms(assess(buildSteps({ spans: cleanSpans })))
    // Overlapping mid and second attempt despite strictly increasing seq 1..6.
    rejects(assess(buildSteps({ spans: { ...cleanSpans, r1: [50, 75], t2: [65, 85] } })))
    // Touching boundary (mid.endedAt === second.startedAt).
    rejects(assess(buildSteps({ spans: { ...cleanSpans, r1: [50, 70], t2: [70, 80] } })))
    // Reversed clock spans contradicting seq.
    rejects(assess(buildSteps({ spans: { ...cleanSpans, r1: [75, 85], t2: [50, 60] } })))
    // Malformed (one-sided) and mixed (unspanned mid beside spanned peers).
    rejects(assess(buildSteps({ spans: { ...cleanSpans, r1: [50, undefined] } })))
    rejects(
      assess(
        buildSteps({
          spans: { r0: [10, 20], t1: [30, 40], t2: [70, 80], r2: [90, 100], ctl: [110, 120] },
        }),
      ),
    )
  })

  test('allTranscriptSteps host order overrides untimed or forged cited steps; strictly ordered transcript confirms', () => {
    const untimed = buildSteps({ seqs: {} })
    // Concurrent transcript seq contradicts untimed citation.
    rejects(assess(untimed, buildSteps({ seqs: { r0: 1, t1: 2, r1: 4, t2: 4, r2: 5, ctl: 6 } })))
    // Mixed-stamp transcript rejects untimed citation.
    rejects(assess(untimed, buildSteps({ seqs: { ...ORDERED, r1: undefined } })))
    // Reversed untimed transcript order rejects untimed citation.
    rejects(assess(untimed, buildSteps({ seqs: {}, order: ['r0', 't1', 't2', 'r1', 'r2', 'ctl'] })))
    // Transcript straddling spans override forged clean cited spans.
    const cleanSpans: Spans = {
      r0: [10, 20],
      t1: [30, 40],
      r1: [50, 60],
      t2: [70, 80],
      r2: [90, 100],
      ctl: [110, 120],
    }
    rejects(
      assess(
        buildSteps({ spans: cleanSpans }),
        buildSteps({ spans: { ...cleanSpans, r1: [50, 75], t2: [65, 85] } }),
      ),
    )
    // Off-transcript cited arm fails closed.
    rejects(
      assess(
        buildSteps({}),
        buildSteps({}).filter(s => s.id !== 'r1'),
      ),
    )
    // Clean twin: strictly ordered transcript confirms untimed citation.
    confirms(assess(untimed, buildSteps({ spans: cleanSpans })))
  })

  test('untimed citation with duplicate refusal-control id or empty arm id fails closed as unsealable', () => {
    rejects(assess(buildSteps({ seqs: {}, ctlId: 't1' })))
    rejects(assess(buildSteps({ seqs: {}, r0Id: '' })))
  })
})

describe('repeated transition: QA-61AB3307A n6 + R3-05 absent baseline and array-growth hardening', () => {
  const ORDER_ITEM = '/api/orders/1042'
  const ORDER_COLL = '/api/orders'
  const ORDER_ACTION = '/api/orders/1042/redeem'

  const runArrayWindow = (
    reads: readonly [unknown, unknown, unknown],
    readPath: string = ORDER_ITEM,
  ) =>
    assessBusinessLogicImpact({
      impactClass: 'business_logic',
      steps: [
        st(
          'ctl',
          ORDERED,
          'control',
          'POST',
          ORDER_ACTION,
          409,
          { error: 'limit' },
          {
            requestJson: { coupon: 'C1' },
          },
        ),
        st('r0', ORDERED, 'control', 'GET', readPath, 200, reads[0]),
        st(
          't1',
          ORDERED,
          'probe',
          'POST',
          ORDER_ACTION,
          200,
          { ok: true },
          {
            requestJson: { coupon: 'C1' },
          },
        ),
        st('r1', ORDERED, 'control', 'GET', readPath, 200, reads[1]),
        st(
          't2',
          ORDERED,
          'probe',
          'POST',
          ORDER_ACTION,
          200,
          { ok: true },
          {
            requestJson: { coupon: 'C1' },
          },
        ),
        st('r2', ORDERED, 'control', 'GET', readPath, 200, reads[2]),
      ],
    })

  test('absent baseline / mid row, null/absent array parent, and keyless item read reject', () => {
    // Collection row absent in baseline or mid.
    rejects(
      runArrayWindow(
        [
          [{ id: '9999', coupons: [] }],
          [{ id: '1042', coupons: ['c1'] }],
          [{ id: '1042', coupons: ['c1', 'c2'] }],
        ],
        ORDER_COLL,
      ),
    )
    rejects(
      runArrayWindow(
        [
          [{ id: '1042', coupons: [] }],
          [{ id: '9999', coupons: ['c1'] }],
          [{ id: '1042', coupons: ['c1', 'c2'] }],
        ],
        ORDER_COLL,
      ),
    )
    // Null or absent array parent in item and collection row reads.
    rejects(
      runArrayWindow([
        { id: '1042', coupons: null },
        { id: '1042', coupons: ['c1'] },
        { id: '1042', coupons: ['c1', 'c2'] },
      ]),
    )
    rejects(
      runArrayWindow([
        { id: '1042' },
        { id: '1042', coupons: ['c1'] },
        { id: '1042', coupons: ['c1', 'c2'] },
      ]),
    )
    rejects(
      runArrayWindow(
        [
          [{ id: '1042', coupons: null }],
          [{ id: '1042', coupons: ['c1'] }],
          [{ id: '1042', coupons: ['c1', 'c2'] }],
        ],
        ORDER_COLL,
      ),
    )
    // Keyless item baseline `{}` rejects.
    rejects(
      runArrayWindow([{}, { id: '1042', coupons: ['c1'] }, { id: '1042', coupons: ['c1', 'c2'] }]),
    )
  })

  test('R3-05: null/empty-object placeholders, zero-growth object additions, literal bracket keys, and colliding paths reject', () => {
    // Null-slot placeholder `[null] -> ['c1'] -> ['c1', 'c2']` (actual lengths 1 -> 1 -> 2).
    rejects(
      runArrayWindow([
        { id: '1042', coupons: [null] },
        { id: '1042', coupons: ['c1'] },
        { id: '1042', coupons: ['c1', 'c2'] },
      ]),
    )
    // Empty-object placeholder `[{}] -> [{ discount: 5 }] -> [{ discount: 5 }, { discount: 5 }]` (1 -> 1 -> 2).
    rejects(
      runArrayWindow([
        { id: '1042', coupons: [{}] },
        { id: '1042', coupons: [{ discount: 5 }] },
        { id: '1042', coupons: [{ discount: 5 }, { discount: 5 }] },
      ]),
    )
    // Zero-growth same-length array (fields added to existing element, 1 -> 1 -> 1).
    rejects(
      runArrayWindow([
        { id: '1042', coupons: [{ code: 'a' }] },
        { id: '1042', coupons: [{ code: 'a', discount: 5 }] },
        { id: '1042', coupons: [{ code: 'a', discount: 5, bonus: 5 }] },
      ]),
    )
    // Trailing-null unequal growth `['c0', null] -> ['c0', 'c1', null] -> ['c0', 'c1', 'c2']` (2 -> 3 -> 3).
    rejects(
      runArrayWindow([
        { id: '1042', coupons: ['c0', null] },
        { id: '1042', coupons: ['c0', 'c1', null] },
        { id: '1042', coupons: ['c0', 'c1', 'c2'] },
      ]),
    )
    // Literal bracket key beside empty / null array parent.
    rejects(
      runArrayWindow([
        { id: '1042', coupons: [] },
        { id: '1042', coupons: [], 'coupons[0]': 'c1' },
        { id: '1042', coupons: null, 'coupons[0]': 'c1', 'coupons[1]': 'c2' },
      ]),
    )
    // Colliding nested null and flat empty-array key (`order.coupons`).
    rejects(
      runArrayWindow([
        { id: '1042', order: { coupons: null }, 'order.coupons': [] },
        { id: '1042', order: { coupons: ['c1'] } },
        { id: '1042', order: { coupons: ['c1', 'c2'] } },
      ]),
    )
  })

  test('R3-05: stale-404 rejects null/empty-object wrapper and empty-array baselines', () => {
    for (const b0 of [{ order: null }, { data: {} }, []] as const) {
      const r = assessBusinessLogicImpact({
        impactClass: 'business_logic',
        steps: [
          st(
            'ctl',
            ORDERED,
            'control',
            'PATCH',
            ORDER_ITEM,
            409,
            { error: 'limit' },
            {
              requestJson: { state: 'redeemed' },
            },
          ),
          st('r0', ORDERED, 'control', 'GET', ORDER_ITEM, 200, b0),
          st(
            't1',
            ORDERED,
            'probe',
            'PATCH',
            ORDER_ITEM,
            200,
            { ok: true },
            {
              requestJson: { state: 'redeemed' },
            },
          ),
          st('r1', ORDERED, 'control', 'GET', ORDER_ITEM, 200, { id: '1042', balance: 10 }),
          st(
            't2',
            ORDERED,
            'probe',
            'PATCH',
            ORDER_ITEM,
            200,
            { ok: true },
            {
              requestJson: { state: 'redeemed' },
            },
          ),
          {
            ...st('r2', ORDERED, 'control', 'GET', ORDER_ITEM, 404, undefined),
            json: undefined,
            body: undefined,
          },
        ],
      })
      rejects(r)
    }
  })

  test('clean twins: attested equal array growth confirms (item, collection row, object elements, non-empty baseline)', () => {
    confirms(
      runArrayWindow([
        { id: '1042', coupons: [] },
        { id: '1042', coupons: ['c1'] },
        { id: '1042', coupons: ['c1', 'c2'] },
      ]),
    )
    confirms(
      runArrayWindow(
        [
          [{ id: '1042', coupons: [] }],
          [{ id: '1042', coupons: ['c1'] }],
          [{ id: '1042', coupons: ['c1', 'c2'] }],
        ],
        ORDER_COLL,
      ),
    )
    confirms(
      runArrayWindow([
        { id: '1042', coupons: [] },
        { id: '1042', coupons: [{ discount: 5 }] },
        { id: '1042', coupons: [{ discount: 5 }, { discount: 5 }] },
      ]),
    )
    confirms(
      runArrayWindow([
        { id: '1042', coupons: ['c0'] },
        { id: '1042', coupons: ['c0', 'c1'] },
        { id: '1042', coupons: ['c0', 'c1', 'c2'] },
      ]),
    )
  })
})
