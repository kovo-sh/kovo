/**
 * @kernel KFIX-C query-slot identity proof (`wireSelectorCustody` -> `querySwapProof`): a `whole` (`?copy_task=K`) or
 * `token` (`?q=id K`) query selector of a small-int owner mint binds only when ALL THREE hold:
 *   1. owner wire mint provenance + a clean `ownerAwareCollision`;
 *   2. the prober's exact-slot swap (only K's token swapped for a never-issued integer, path and every other slot
 *      byte-identical, after the mint in a quiet window) answered a clean 4xx or a complete key- and canary-free 2xx;
 *   3. positive non-entitlement: the prober was refused the owner-served canonical read of K (`deniedReadPair`).
 * Rejecting clean twins (0 FP): a shared directory whose `200 []` swap has no denial beside it, an ignored parameter
 * (both values serve the canary), and multi-slot swaps (the path scope or an extra slot changes too).
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import type { AttestedExchangeRef, AttestedObjectId } from '../src/shared/brands.ts'
import { sealLiveEvidenceView } from '../src/server/kernel/evidence-view/seal.ts'
import { hostTenantHandle } from '../src/server/kernel/support/entity-handle.ts'
import { foldRequestHeaders } from '../src/server/kernel/support/object-address-planes.ts'
import {
  wireSelectorCustody,
  type SelectorCustody,
} from '../src/server/kernel/support/object-binding-selector-custody.ts'
import type { BindingExchange } from '../src/server/kernel/support/object-binding-types.ts'

const ORIGIN = 'http://127.0.0.1:4613'
const CANARY = 'kovo_tc_3c8e1a7f5b2d94e6a0c7f1b3d8e2a514'
const JSON_CT = 'application/json'
const KEY = '42' as AttestedObjectId

interface Arm {
  readonly who: string
  readonly tenant: string
  readonly method: string
  readonly target: string
  readonly status: number
  readonly text: string
  readonly body?: string
}

/** One sealed run over `arms` in host order (each arm completes before the next is sent), plus its binding ledger. */
function seal(arms: readonly Arm[]): {
  view: ReturnType<typeof sealLiveEvidenceView>
  ledger: BindingExchange[]
} {
  const headersOf = (a: Arm): Record<string, string> => ({
    authorization: `Bearer ${a.who}-credential`,
    ...(a.body === undefined ? {} : { 'content-type': JSON_CT }),
  })
  const view = sealLiveEvidenceView(
    arms.map((a, i) => ({
      exchangeId: `k${i}`,
      epoch: { id: 'epoch-kfix-c' },
      seq: i + 1,
      sent: 100 * i + 1,
      done: 100 * i + 9,
      target: a.target,
      status: a.status,
      responseBody: {
        kind: 'raw_wire' as const,
        text: a.text,
        wireBytes: Buffer.byteLength(a.text),
        declaredBytes: null,
        captureTruncated: false,
      },
      request: {
        origin: ORIGIN,
        method: a.method,
        headers: headersOf(a),
        attestedAuthHeaders: ['authorization'],
        body: a.body ?? null,
      },
      wire: {
        requestHeaders: Object.entries(headersOf(a)),
        responseHeaders: [['content-type', JSON_CT] as const],
      },
    })),
  )
  const ledger: BindingExchange[] = arms.map((a, i) => {
    const ref = view.ref(`k${i}`)
    assert.ok(!('kind' in ref), `k${i} sealed`)
    return {
      ref: ref as AttestedExchangeRef,
      principal: a.who,
      credentialFingerprint: a.who,
      tenant: hostTenantHandle(a.tenant),
      roleTier: { kind: 'host_attested', tier: 'member' } as const,
      origin: ORIGIN,
      generation: 'current' as const,
      responseHeaderValues: [JSON_CT],
      request: {
        method: a.method,
        target: a.target,
        headers: foldRequestHeaders(headersOf(a)),
        attestedAuthHeaders: ['authorization'],
        body: a.body ?? null,
      },
    }
  })
  return { view, ledger }
}

const owner = (method: string, target: string, status: number, text: string): Arm => ({
  who: 'owner',
  tenant: 'tenant-a',
  method,
  target,
  status,
  text,
})
const member = (target: string, status: number, text: string, method = 'GET'): Arm => ({
  who: 'member',
  tenant: 'tenant-b',
  method,
  target,
  status,
  text,
})
const MINT: Arm = {
  ...owner('POST', '/api/tasks', 201, '{"taskId":42}'),
  body: `{"title":"${CANARY}"}`,
}
const RECORD = `{"taskId":42,"title":"${CANARY}"}`
const HIT = `{"results":[{"taskId":42,"title":"${CANARY}"}]}`
const EMPTY = '{"results":[]}'
const NOT_FOUND = '{"error":"not_found"}'
/** Positive non-entitlement: the owner is served the canonical read of 42, the prober is refused that exact read. */
const DENIAL: readonly Arm[] = [
  owner('GET', '/api/tasks/42', 200, RECORD),
  member('/api/tasks/42', 403, '{"error":"forbidden"}'),
]
const TOKEN = (v: string): string => `/123/directory?q=id%20${v}`
const WHOLE = (v: string): string => `/tasks/new?copy_task=${v}`

/** The selector custody of exchange `probe` (default: the last) over the owner's mint at `mint` (default: `k0`). */
function custody(
  arms: readonly Arm[],
  at: { probe?: number; mint?: number } = {},
): SelectorCustody {
  const { view, ledger } = seal(arms)
  return wireSelectorCustody({
    view,
    ledger,
    probe: ledger.at(at.probe ?? -1)!,
    owner: 'owner',
    node: KEY,
    provenance: { kind: 'owner_wire_mint', mint: ledger[at.mint ?? 0]!.ref },
    canary: CANARY,
    effect: { kind: 'read' },
  })
}
const codeOf = (c: SelectorCustody): string => (c.kind === 'bound' ? `bound:${c.spelling}` : c.code)

test('KFIX-C positive: token `?q=id 42` binds on an empty-2xx or 404 swap conjoined with the denied canonical read', () => {
  const empty = custody([
    MINT,
    ...DENIAL,
    member(TOKEN('999999'), 200, EMPTY),
    member(TOKEN('42'), 200, HIT),
  ])
  assert.equal(codeOf(empty), 'bound:token')
  assert.ok(empty.kind === 'bound' && empty.differential === null, 'no third-tenant differential')
  const refused = custody([
    MINT,
    ...DENIAL,
    member(TOKEN('999999'), 404, NOT_FOUND),
    member(TOKEN('42'), 200, HIT),
  ])
  assert.equal(codeOf(refused), 'bound:token')
})

test('KFIX-C positive: whole `?copy_task=42` binds on an empty-2xx swap conjoined with the denied canonical read', () => {
  const whole = custody([
    MINT,
    ...DENIAL,
    member(WHOLE('999999'), 200, EMPTY),
    member(WHOLE('42'), 200, HIT),
  ])
  assert.equal(codeOf(whole), 'bound:whole')
  // A swap recorded after a quiet read probe credits too (no mutation in between).
  const late = custody(
    [MINT, ...DENIAL, member(WHOLE('42'), 200, HIT), member(WHOLE('999999'), 200, EMPTY)],
    { probe: 3 },
  )
  assert.equal(codeOf(late), 'bound:whole')
})

test('KFIX-C FP pin 1: a shared directory `200 []` swap without a denied canonical read never binds', () => {
  const shared = custody([
    MINT,
    owner('GET', '/api/tasks/42', 200, RECORD),
    member(TOKEN('999999'), 200, EMPTY),
    member(TOKEN('42'), 200, HIT),
  ])
  assert.equal(codeOf(shared), 'baseline_id_invalid')
  // The owner-served canonical read beside a SERVED prober read is no denial either.
  const served = custody([
    MINT,
    owner('GET', '/api/tasks/42', 200, RECORD),
    member('/api/tasks/42', 200, `{"taskId":42,"title":"shared"}`),
    member(TOKEN('999999'), 200, EMPTY),
    member(TOKEN('42'), 200, HIT),
  ])
  assert.equal(codeOf(served), 'victim_anchor_public_or_shared')
})

test('KFIX-C FP pin 2: an ignored query parameter (both values serve the canary) never binds', () => {
  const canaryOnly = `{"results":[{"title":"${CANARY}"}]}`
  const ignored = custody([
    MINT,
    ...DENIAL,
    member(WHOLE('999999'), 200, canaryOnly),
    member(WHOLE('42'), 200, canaryOnly),
  ])
  assert.equal(codeOf(ignored), 'baseline_id_invalid')
  const ignoredToken = custody([
    MINT,
    ...DENIAL,
    member(TOKEN('999999'), 200, canaryOnly),
    member(TOKEN('42'), 200, canaryOnly),
  ])
  assert.equal(codeOf(ignoredToken), 'baseline_id_invalid')
})

test('KFIX-C FP pin 3: a multi-slot swap (path scope or an added slot) never binds', () => {
  const otherScope = custody([
    MINT,
    ...DENIAL,
    member('/456/directory?q=id%20999999', 200, EMPTY),
    member(TOKEN('42'), 200, HIT),
  ])
  assert.equal(codeOf(otherScope), 'baseline_id_invalid')
  const addedSlot = custody([
    MINT,
    ...DENIAL,
    member(`${TOKEN('999999')}&mine=1`, 200, EMPTY),
    member(TOKEN('42'), 200, HIT),
  ])
  assert.equal(codeOf(addedSlot), 'baseline_id_invalid')
  const reframed = custody([
    MINT,
    ...DENIAL,
    member('/123/directory?q=name%20999999', 200, EMPTY),
    member(TOKEN('42'), 200, HIT),
  ])
  assert.equal(codeOf(reframed), 'baseline_id_invalid')
})

test('KFIX-C clean twins: a pre-mint swap, a swap across a mutation, or an issued swap value never binds', () => {
  // Before the mint the directory is empty for every value: no selectivity is shown.
  const pre = custody(
    [member(TOKEN('999999'), 200, EMPTY), MINT, ...DENIAL, member(TOKEN('42'), 200, HIT)],
    { mint: 1 },
  )
  assert.equal(codeOf(pre), 'baseline_id_invalid')
  const acrossMutation = custody([
    MINT,
    ...DENIAL,
    member(TOKEN('999999'), 200, EMPTY),
    owner('POST', '/api/tasks/42/share', 200, '{"ok":true}'),
    member(TOKEN('42'), 200, HIT),
  ])
  assert.equal(codeOf(acrossMutation), 'baseline_id_invalid')
  // 43 is an issued id another tenant's response showed: an empty answer for it proves nothing about 42.
  const issued = custody([
    MINT,
    owner('POST', '/api/tasks', 201, '{"taskId":43}'),
    ...DENIAL,
    member(TOKEN('43'), 200, EMPTY),
    member(TOKEN('42'), 200, HIT),
  ])
  assert.equal(codeOf(issued), 'baseline_id_invalid')
})

test('KFIX-C FP pin 4: a refused owner-only sub-resource or management read of 42 is no positive non-entitlement', () => {
  // A shared directory (every member tenant reads every task) whose task EDIT surface is owner-only: the prober is
  // refused managing task 42, never reading it, so the empty swap stays unbound in either spelling.
  for (const surface of [
    '/api/tasks/42/edit',
    '/api/tasks/edit/42',
    '/admin/api/tasks/42',
    '/api/tasks/42?view=settings',
  ]) {
    const denial = [
      owner('GET', surface, 200, RECORD),
      member(surface, 403, '{"error":"forbidden"}'),
    ]
    for (const [spelling, at] of [
      ['token', TOKEN],
      ['whole', WHOLE],
    ] as const) {
      const c = custody([
        MINT,
        ...denial,
        member(at('999999'), 200, EMPTY),
        member(at('42'), 200, HIT),
      ])
      assert.equal(codeOf(c), 'baseline_id_invalid', `${spelling} ${surface}`)
    }
  }
  // A root mint (`POST /`) has no member address: its `/42` read never denies either.
  const rootMint: Arm = {
    ...owner('POST', '/', 201, '{"taskId":42}'),
    body: `{"title":"${CANARY}"}`,
  }
  const root = custody([
    rootMint,
    owner('GET', '/42', 200, RECORD),
    member('/42', 403, '{"error":"forbidden"}'),
    member(TOKEN('999999'), 200, EMPTY),
    member(TOKEN('42'), 200, HIT),
  ])
  assert.equal(codeOf(root), 'baseline_id_invalid')
})
