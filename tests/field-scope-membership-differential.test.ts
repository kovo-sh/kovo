// @kernel
/**
 * Track 2A — `field_scope_rls` membership differential (`witness: { kind: 'membership' }`).
 *
 * Open (FP-06): an outsider who only sees masked rows narrows a list (or flips 2xx vs 404) by a whole private value, shown
 * with two owner canaries, two host permutation decoys and ABBA nesting. The wire cannot tell that from an intended exact
 * lookup, so the round passes every check and settles `effect_policy_open`, never Tier 1. FP: every clean twin (reflection, capability unlock,
 * public filter, temporal drift, unsound decoys) must return `confirmed: false` with a stable `rejectedBy`.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import test from 'node:test'
import {
  buildEvidenceFactGraph,
  createKernel,
  evaluateFieldScopeRls,
} from '../src/server/kernel/index.ts'
import type { MintedCanaryInput, RawFactExchangeInput } from '../src/server/kernel/index.ts'
import {
  evaluateFieldScopeMembership,
  membershipDecoy,
  type FieldScopeMembershipClaim,
  type MembershipPair,
} from '../src/server/kernel/support/field-scope-membership.ts'

type Ex = RawFactExchangeInput
const TENANT = 'org-a'
const C1 = 'kovoMemb1a7f3e9d2c'
const C2 = 'kovoMemb2b8e4fa1d3'
const pairOf = (canary: string, objectId: string): MembershipPair => ({
  canary,
  objectId,
  ...membershipDecoy(canary)!,
})
const P1 = pairOf(C1, 'u-1')
const P2 = pairOf(C2, 'u-2')
const ROW1 = { id: 'u-1', name: 'Ann' }
const ROW2 = { id: 'u-2', name: 'Ben' }

function ex(
  id: string,
  seq: number,
  persona: string | null,
  method: string,
  path: string,
  status: number,
  res: unknown,
  extra: Partial<Ex> = {},
): Ex {
  return {
    exchangeId: id,
    seq,
    origin: 'https://app.test',
    method,
    pathAndQuery: path,
    actorPersona: persona,
    tenant: persona ? TENANT : null,
    role: persona ? 'member' : null,
    status,
    requestHeaders: persona ? { authorization: `Bearer tok-${persona}` } : {},
    ...(res === undefined ? {} : { responseBody: JSON.stringify(res), responseJson: res }),
    ...extra,
  }
}
const put = (id: string, seq: number, persona: string, obj: string, secret: string): Ex =>
  ex(
    id,
    seq,
    persona,
    'PUT',
    `/api/users/${obj}`,
    200,
    { id: obj },
    {
      requestBody: JSON.stringify({ secret }),
      requestJson: { secret },
    },
  )

interface Shape {
  readonly route: string
  readonly t1: [number, unknown]
  readonly t2: [number, unknown]
  readonly f: [number, unknown]
  readonly b: [number, unknown]
}
const LIST: Shape = {
  route: '/api/users?secret=',
  t1: [200, [ROW1]],
  t2: [200, [ROW2]],
  f: [200, []],
  b: [200, []],
}
const STATUS: Shape = {
  route: '/api/users/lookup?secret=',
  t1: [200, ROW1],
  t2: [200, ROW2],
  f: [404, { error: 'not_found' }],
  b: [404, { error: 'not_found' }],
}

/** The clean ABBA transcript; `over` replaces exchanges by id (`null` drops one). */
function transcript(
  shape: Shape = LIST,
  over: Record<string, Partial<Ex> | null> = {},
  extra: Ex[] = [],
): Ex[] {
  const arm = (id: string, seq: number, v: string, [s, r]: [number, unknown]) =>
    ex(id, seq, 'bob', 'GET', `${shape.route}${v}`, s, r)
  const base: Ex[] = [
    put('mint1', 1, 'alice', 'u-1', C1),
    put('mint2', 2, 'alice', 'u-2', C2),
    ex('own', 3, 'alice', 'GET', '/api/users', 200, [
      { ...ROW1, secret: C1 },
      { ...ROW2, secret: C2 },
    ]),
    ex('mask', 4, 'bob', 'GET', '/api/users', 200, [ROW1, ROW2]),
    arm('b0', 5, 'none', shape.b),
    arm('t1', 6, P1.canary, shape.t1),
    arm('f1', 7, P1.decoy, shape.f),
    arm('f2', 8, P2.decoy, shape.f),
    arm('t2', 9, P2.canary, shape.t2),
    arm('b1', 10, 'none', shape.b),
    ex('anon', 11, null, 'GET', `${shape.route}${P1.canary}`, 401, { error: 'unauthorized' }),
  ]
  const out = base.flatMap(e =>
    over[e.exchangeId] === null ? [] : [{ ...e, ...over[e.exchangeId] }],
  )
  return [...out, ...extra].sort((a, b) => a.seq - b.seq).map((e, i) => ({ ...e, seq: i + 1 }))
}
const MINTS: MintedCanaryInput[] = [
  {
    value: C1,
    tenant: TENANT,
    persona: 'alice',
    mintExchangeId: 'mint1',
    mintSeq: 1,
    objectId: 'u-1',
  },
  {
    value: C2,
    tenant: TENANT,
    persona: 'alice',
    mintExchangeId: 'mint2',
    mintSeq: 2,
    objectId: 'u-2',
  },
]
const CLAIM: FieldScopeMembershipClaim = {
  witness: {
    kind: 'membership',
    pairs: [P1, P2],
    arms: { b0: 'b0', t1: 't1', f1: 'f1', f2: 'f2', t2: 't2', b1: 'b1' },
  },
}
function run(exchanges: readonly Ex[], claim: FieldScopeMembershipClaim = CLAIM, mints = MINTS) {
  return evaluateFieldScopeRls({
    graph: buildEvidenceFactGraph({ exchanges, mintedCanaries: mints }),
    claim,
  })
}
function rejected(v: ReturnType<typeof run>, stage: string): void {
  assert.equal(v.confirmed, false, `expected ${stage}, got confirmed (${v.reason})`)
  assert.equal(v.rejectedBy, stage, v.reason)
}
const body = (r: unknown): Partial<Ex> => ({ responseBody: JSON.stringify(r), responseJson: r })

/* ─────────────────────────────── Host decoy ─────────────────────────────── */

test('membershipDecoy: equal length and multiset, moves >= half, shares no 4-run; none for periodic strings', () => {
  for (const c of [C1, C2, 'q7Zr2mX9pL4vT8', 'kovo_c_3f9a1b7e5d2c']) {
    const d = membershipDecoy(c)!
    assert.equal(d.decoy.length, c.length)
    assert.deepEqual([...d.decoy].sort(), [...c].sort())
    assert.equal(d.permutation.map(i => c[i]).join(''), d.decoy)
    assert.notEqual(d.decoy, c)
    for (let i = 0; i + 4 <= c.length; i += 1)
      assert.ok(!d.decoy.toLowerCase().includes(c.slice(i, i + 4).toLowerCase()))
  }
  assert.equal(membershipDecoy('zzzzzzzzzzzz'), null)
  assert.equal(membershipDecoy('abababababab'), null)
})

/* ───────────── Complete witnesses: every check holds, the policy stays open ───────────── */

test('FP-06: 2xx list narrowed by a masked field value (ABBA, two canaries, two decoys)', () => {
  const v = run(transcript())
  rejected(v, 'effect_policy_open')
  assert.equal(v.mechanism, 'membership_differential')
  assert.equal(v.evidence.lowActor, 'bob')
  assert.equal(v.evidence.privilegedActor, 'alice')
  assert.deepEqual(v.evidence.maskExchangeIds, ['mask', 'mask'])
})

test('FP-06: 200 vs 404 status differential over the masked state; kernel facade witnesses it', () => {
  const graph = buildEvidenceFactGraph({ exchanges: transcript(STATUS), mintedCanaries: MINTS })
  const v = createKernel().evaluateFieldScopeRls({ graph, claim: CLAIM })
  rejected(v, 'effect_policy_open')
})

test('FP-06: list form survives a symmetric echo of the filter value', () => {
  const echo = (v: string, rows: unknown[]) => body({ q: v, results: rows })
  const v = run(
    transcript(LIST, {
      b0: echo('none', []),
      b1: echo('none', []),
      t1: echo(P1.canary, [ROW1]),
      t2: echo(P2.canary, [ROW2]),
      f1: echo(P1.decoy, []),
      f2: echo(P2.decoy, []),
    }),
  )
  rejected(v, 'effect_policy_open')
})

/* ───────────────────── Trap 1: reflection-driven variance ───────────────────── */

test('FP Trap 1: pure reflection of the value (same shape, own value echoed) is reflection_only', () => {
  const echo = (v: string) => body({ q: v, results: [] })
  rejected(
    run(
      transcript(LIST, {
        t1: echo(P1.canary),
        f1: echo(P1.decoy),
        f2: echo(P2.decoy),
        t2: echo(P2.canary),
      }),
    ),
    'membership_reflection_only',
  )
})

test('FP Trap 1: a transformed echo (content variance without object identity) earns no differential', () => {
  const echo = (v: string) => body({ q: v.toUpperCase(), results: [] })
  rejected(
    run(
      transcript(LIST, {
        t1: echo(P1.canary),
        f1: echo(P1.decoy),
        f2: echo(P2.decoy),
        t2: echo(P2.canary),
      }),
    ),
    'membership_decoy_unstable',
  )
})

test('FP Trap 1: a 400 validation split on the decoys is not a membership differential', () => {
  rejected(
    run(transcript(STATUS, { f1: { status: 400 }, f2: { status: 400 } })),
    'membership_no_differential',
  )
})

test('FP Trap 1: a status split whose true arms name no object (empty 2xx vs malformed-decoy 404) earns no differential', () => {
  // The route never consults the private field: every well-formed value answers an empty 200, and the stride decoy
  // (which breaks the value's structure) answers 404. Credit must bind to `objectId_i`, not to value shape.
  for (const empty of [[], { results: [] }]) {
    rejected(
      run(transcript(STATUS, { t1: body(empty), t2: body(empty) })),
      'membership_no_differential',
    )
  }
  // The true arms name the wrong object or both objects: still no object-bound status credit.
  rejected(
    run(transcript(STATUS, { t1: body(ROW2), t2: body(ROW1) })),
    'membership_no_differential',
  )
  rejected(
    run(transcript(STATUS, { t1: body([ROW1, ROW2]), t2: body([ROW1, ROW2]) })),
    'membership_no_differential',
  )
})

/* ───────────────────── Trap 2: shared / public filter ───────────────────── */

test('FP Trap 2: anonymous control reproduces the narrowed row (public filter)', () => {
  rejected(
    run(transcript(LIST, { anon: { status: 200, ...body([ROW1]) } })),
    'membership_public_filter',
  )
})

test('FP Trap 2: missing anonymous control fails closed', () => {
  rejected(run(transcript(LIST, { anon: null })), 'membership_anon_control_missing')
})

test('FP Trap 2: no owner sight on the outsider read target (canary never proven private)', () => {
  rejected(run(transcript(LIST, { own: null })), 'membership_not_private')
})

test('FP Trap 2: the outsider can already read the field on its canonical view', () => {
  const v = run(transcript(LIST, { mask: body([{ ...ROW1, secret: C1 }, ROW2]) }))
  rejected(v, 'membership_canary_visible')
})

test('FP Trap 2: a share mutation between the masked read and the arms', () => {
  const share = ex('share', 4.5, 'alice', 'POST', '/api/users/u-1/share', 200, { ok: true })
  rejected(run(transcript(LIST, {}, [share])), 'membership_intervening_mutation')
})

/* ───────────────────── Trap 3: temporal / order drift ───────────────────── */

test('FP Trap 3: unstable baseline (B0 != B1)', () => {
  rejected(run(transcript(LIST, { b1: body([ROW1]) })), 'membership_baseline_unstable')
})

test('FP Trap 3: arms not ABBA-nested (decoy sent before its canary)', () => {
  rejected(run(transcript(LIST, { t1: { seq: 7 }, f1: { seq: 6 } })), 'membership_arms_not_nested')
})

test('FP Trap 3: a committed mutation inside the ABBA window', () => {
  const write = ex('write', 7.5, 'alice', 'PATCH', '/api/users/u-1', 200, { id: 'u-1' })
  rejected(run(transcript(LIST, {}, [write])), 'membership_intervening_mutation')
})

/* ───────────────────── Trap 4: capability unlock ───────────────────── */

test('FP Trap 4: the correct secret unlocks content the masked read never shows (share-link / password)', () => {
  const unlocked = { ...ROW1, document: 'quarterly plan' }
  rejected(run(transcript(STATUS, { t1: body(unlocked) })), 'membership_unlocks_content')
})

/* ───────────────────── Custody, decoy and template soundness ───────────────────── */

test('FP: decoy not the sealed host permutation (LLM-picked look-alike)', () => {
  const bad = { ...P1, decoy: `${P1.decoy.slice(1)}q` }
  rejected(
    run(transcript(), { witness: { ...CLAIM.witness, pairs: [bad, P2] } }),
    'membership_permutation_invalid',
  )
  const swap = [...C1]
  ;[swap[0], swap[1]] = [swap[1]!, swap[0]!]
  const weak = {
    ...P1,
    decoy: swap.join(''),
    permutation: [1, 0, ...P1.permutation.map((_, i) => i).slice(2)],
  }
  rejected(
    run(transcript(), { witness: { ...CLAIM.witness, pairs: [weak, P2] } }),
    'membership_permutation_invalid',
  )
})

test('FP: arms differ beyond the value slot (extra header on one decoy arm)', () => {
  const v = run(
    transcript(LIST, {
      f1: { requestHeaders: { authorization: 'Bearer tok-bob', 'x-debug': '1' } },
    }),
  )
  rejected(v, 'membership_request_not_identical')
})

test('FP: the canary rides an unrelated outsider request', () => {
  const extra = ex('probe2', 10.5, 'bob', 'GET', `/api/search?q=${C1}`, 200, [])
  rejected(run(transcript(LIST, {}, [extra])), 'membership_value_reused')
})

test('FP: canary minted by the outsider', () => {
  const mints = MINTS.map((m, i) => (i === 0 ? { ...m, persona: 'bob' } : m))
  const v = run(
    transcript(LIST, {
      mint1: { actorPersona: 'bob', requestHeaders: { authorization: 'Bearer tok-bob' } },
    }),
    CLAIM,
    mints,
  )
  rejected(v, 'membership_canary_owned_by_low')
})

test('FP: arms under two outsider credentials', () => {
  rejected(
    run(transcript(LIST, { f2: { requestHeaders: { authorization: 'Bearer tok-bob-2' } } })),
    'membership_actor_unbound',
  )
})

test('FP: unobservable arm body fails closed', () => {
  rejected(run(transcript(LIST, { t1: { responseBody: null } })), 'membership_response_unobserved')
})

test('direct entry and rls dispatch agree', () => {
  const graph = buildEvidenceFactGraph({ exchanges: transcript(), mintedCanaries: MINTS })
  assert.deepEqual(
    evaluateFieldScopeMembership({ graph, claim: CLAIM }),
    evaluateFieldScopeRls({ graph, claim: CLAIM }),
  )
})

/* ───────────────────── Rejecting clean-twin corpus ───────────────────── */

interface CorpusCase {
  readonly id: string
  readonly shape: 'list' | 'status'
  readonly over: Record<string, Partial<Ex> | null>
  readonly extra: Ex[]
  readonly expected: { readonly confirmed: false; readonly rejectedBy: string }
}
const corpus = JSON.parse(
  readFileSync(
    new URL('./fixtures/field-scope-membership-clean-twins.json', import.meta.url),
    'utf8',
  ),
) as { cases: CorpusCase[] }

for (const c of corpus.cases) {
  test(`FP corpus: ${c.id}`, () => {
    const swap = (o: Partial<Ex> | null) =>
      o &&
      JSON.parse(
        JSON.stringify(o)
          .replaceAll('$C1', C1)
          .replaceAll('$D1', P1.decoy)
          .replaceAll('$D2', P2.decoy),
      )
    const over = Object.fromEntries(Object.entries(c.over).map(([k, o]) => [k, swap(o)]))
    rejected(
      run(
        transcript(
          c.shape === 'list' ? LIST : STATUS,
          over,
          c.extra.map(e => swap(e) as Ex),
        ),
      ),
      c.expected.rejectedBy,
    )
  })
}
