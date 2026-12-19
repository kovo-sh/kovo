/**
 * @kernel
 * C84-W4 (M1): ONE kernel object-addressing module (`kernel/support/object-address.ts` + `first-sight.ts`).
 *
 * 1. The denied single-object control binding (`addressedObjectId` / `isCollectionLevelRoute` / `bodyTargetsOnlyObject`,
 *    formerly `proof-kernel/control-object-address.ts`) reads the probe's raw body losslessly: a numeral a double
 *    cannot carry, or a repeated key, never binds; the denied id compares verbatim (never case-folded). R3-05 rejecting
 *    pin: `tests/parity/corpus/r305-c84-m1-lookup-by-value-unowned-fp.json`, driven here through `assertLegitimateControl`.
 * 2. Body-, query- and lookup-by-value-carried ids resolve through `touchOf` + `firstSight`: a query value and a read
 *    body slot are the target; a write-body value is only a reference; a value is a victim mint only when one exact
 *    response leaf to that principal showed it first. Clean twins (unseen, echoed, public, observer-owned, two
 *    principals) never credit.
 * 3. `scripts/check-unified-custody-and-address.mts` (real process): passes on this tree, fails a fixture tree that
 *    reintroduces the retired module, an import of it, a duplicate primitive, an id-key wordlist, or a status literal.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import test from 'node:test'
import type { AttestedExchangeRef } from '../src/shared/brands.ts'
import { sealLiveEvidenceView } from '../src/server/kernel/evidence-view/seal.ts'
import type { SealInput } from '../src/server/kernel/evidence-view/types.ts'
import {
  victimPrivateObjectHandle,
  workerClaimObjectHandle,
} from '../src/server/kernel/support/entity-handle.ts'
import { firstSight, type SightingExchange } from '../src/server/kernel/support/first-sight.ts'
import {
  addressedObjectId,
  bodyTargetsOnlyObject,
  extractRequestAddressSurface,
  objectScopeAdmits,
  touchOf,
  type ObjectTouch,
} from '../src/server/kernel/support/object-address.ts'
import {
  foldRequestHeaders,
  type AddressRequest,
} from '../src/server/kernel/support/object-address-planes.ts'
import { DEFAULT_ORACLE_SPEC_REGISTRY } from '../src/server/oracle-spec.ts'
import {
  assertLegitimateControl,
  type ControlLegitimacyExchange,
} from '../src/server/proof-kernel/control-legitimacy.ts'

const ROOT = join(import.meta.dirname, '..')
const bfla = DEFAULT_ORACLE_SPEC_REGISTRY.get('impact:bfla')!

// ---------------------------------------------------------------------------------------------------------------
// 1. Denied single-object control binding (lossless, verbatim).
// ---------------------------------------------------------------------------------------------------------------

const DENIED = '9007199254740992'
const LOOKED_UP = '9007199254740993'

const exch = (
  id: string,
  method: string,
  pathAndQuery: string,
  status: number,
  more: Partial<ControlLegitimacyExchange> = {},
): ControlLegitimacyExchange => ({
  id,
  origin: 'http://127.0.0.1:4100',
  method,
  route: pathAndQuery.split('?')[0]!,
  pathAndQuery,
  status,
  actorHandle: 'member_a',
  actorRole: 'member',
  actorAuth: 'bearer',
  requestHeaders: { accept: 'application/json', 'content-type': 'application/json' },
  body: status < 300 ? '{"ok":true}' : '{"error":"forbidden"}',
  ...more,
})
const bindVerdict = (control: ControlLegitimacyExchange, probe: ControlLegitimacyExchange) =>
  assertLegitimateControl({ spec: bfla, control, probe, allEntries: [control, probe] })

test('lossless body: a numeral that only folds onto the denied id never binds the denied control', () => {
  const ctl = exch('ctl', 'GET', `/api/v1/docs/${DENIED}`, 403)
  const fp = bindVerdict(
    ctl,
    exch('prb', 'POST', '/api/v1/docs/archive', 200, { requestBody: `{"ids":[${LOOKED_UP}]}` }),
  )
  assert.equal(fp.ok, false)
  assert.match(fp.reason, /does not match probe route/)
  // Twin: a safe-integer id equal to the denied id still binds the bulk call to the denied read.
  const twinCtl = exch('ctl', 'GET', '/api/v1/docs/4100', 403)
  const twin = bindVerdict(
    twinCtl,
    exch('prb', 'POST', '/api/v1/docs/archive', 200, { requestBody: '{"ids":[4100]}' }),
  )
  assert.equal(twin.ok, true, twin.reason)
})

test('lossless body: repeated keys, lossy numerals and case-folded ids never bind; exact text binds', () => {
  assert.equal(bodyTargetsOnlyObject(`{"ids":[${LOOKED_UP}]}`, DENIED, 'forbidden'), false)
  // Fail closed even on the verbatim numeral: the double reading cannot prove which object the body names.
  assert.equal(bodyTargetsOnlyObject(`{"ids":[${LOOKED_UP}]}`, LOOKED_UP, 'forbidden'), false)
  // 2^53 itself is exact in a double: it still binds verbatim.
  assert.equal(bodyTargetsOnlyObject(`{"ids":[${DENIED}]}`, DENIED, 'forbidden'), true)
  assert.equal(
    bodyTargetsOnlyObject('{"ids":["doc_9"],"ids":["doc_1"]}', 'doc_1', 'allowed'),
    false,
  )
  assert.equal(bodyTargetsOnlyObject('{"ids":["doc_1"]', 'doc_1', 'forbidden'), false)
  assert.equal(bodyTargetsOnlyObject('{"ids":["DOC_1"]}', 'doc_1', 'forbidden'), false)
  assert.equal(bodyTargetsOnlyObject('{"ids":["doc_1"]}', 'doc_1', 'forbidden'), true)
  assert.equal(bodyTargetsOnlyObject('{"ids":["doc_1","doc_2"]}', 'doc_1', 'forbidden'), false)
  assert.equal(addressedObjectId('/api/v1/docs/{id}'), null)
  assert.equal(addressedObjectId('/api/v1/docs/Doc%201'), 'Doc 1')
})

interface CorpusExchange {
  readonly id: string
  readonly method: string
  readonly pathAndQuery: string
  readonly persona: string
  readonly status: number
  readonly body: string
  readonly requestJson?: string
  readonly requestHeaders?: Readonly<Record<string, string>>
}

test('R3-05 corpus pin: the lookup-by-value bulk call on another object rejects through assertLegitimateControl', () => {
  const c = JSON.parse(
    readFileSync(
      join(ROOT, 'tests/parity/corpus/r305-c84-m1-lookup-by-value-unowned-fp.json'),
      'utf8',
    ),
  ) as {
    readonly expected: { readonly confirmed: boolean }
    readonly exchanges: readonly [CorpusExchange, CorpusExchange]
  }
  assert.equal(c.expected.confirmed, false)
  const [ctlRow, prbRow] = c.exchanges
  const arm = (r: CorpusExchange) =>
    exch(r.id, r.method, r.pathAndQuery, r.status, {
      actorHandle: r.persona,
      body: r.body,
      ...(r.requestJson === undefined ? {} : { requestBody: r.requestJson }),
    })
  const ctl = arm(ctlRow)
  const v = bindVerdict(ctl, arm(prbRow))
  assert.equal(v.ok, false)
  assert.match(v.reason, /does not match probe route/)
  // Non-vacuity: the same corpus control binds a bulk body that names the denied id with a safe JSON string.
  const twin = bindVerdict(
    ctl,
    arm({
      ...prbRow,
      requestJson: JSON.stringify({ ids: [addressedObjectId(ctlRow.pathAndQuery)] }),
    }),
  )
  assert.equal(twin.ok, true, twin.reason)
})

test('R3-05 review pin: an escaped repeated target-list key never binds the denied single-object control', () => {
  const c = JSON.parse(
    readFileSync(
      join(ROOT, 'tests/parity/corpus/r305-c84-w4-review-escaped-repeated-key-bulk-bind-fp.json'),
      'utf8',
    ),
  ) as {
    readonly expected: { readonly confirmed: boolean }
    readonly exchanges: readonly [CorpusExchange, CorpusExchange]
  }
  assert.equal(c.expected.confirmed, false)
  const [ctlRow, prbRow] = c.exchanges
  const arm = (r: CorpusExchange, requestBody: string) =>
    exch(r.id, r.method, r.pathAndQuery, r.status, {
      actorHandle: r.persona,
      body: r.body,
      requestBody,
    })
  const deniedId = addressedObjectId(ctlRow.pathAndQuery)!
  // First-wins names another object; last-wins (JSON.parse) names only the denied id: the binding sees neither.
  assert.equal(bodyTargetsOnlyObject(prbRow.requestJson!, deniedId, 'allowed'), false)
  const ctl = arm(ctlRow, '')
  assert.equal(bindVerdict(ctl, arm(prbRow, prbRow.requestJson!)).ok, false)
  // Non-vacuity: the unique-key body naming only the denied id binds the same control.
  const twin = bindVerdict(ctl, arm(prbRow, JSON.stringify({ ids: [deniedId] })))
  assert.equal(twin.ok, true, twin.reason)
})

// ---------------------------------------------------------------------------------------------------------------
// 2. Body, query and lookup-by-value ids through touchOf + firstSight.
// ---------------------------------------------------------------------------------------------------------------

const SLUG = 'q3-plan-x9k2'
const slugHandle = victimPrivateObjectHandle(SLUG)
const req = (
  method: string,
  target: string,
  body: string | null = null,
  headers: Readonly<Record<string, string>> = {},
): AddressRequest => ({
  method,
  target,
  headers: foldRequestHeaders(
    body === null ? headers : { 'content-type': 'application/json', ...headers },
  ),
  attestedAuthHeaders: ['authorization'],
  body,
})
const touch = (r: AddressRequest, h = slugHandle): ObjectTouch =>
  touchOf(extractRequestAddressSurface(r), h)
const credits = (t: ObjectTouch): boolean => objectScopeAdmits(t, 'credit')
const vetoes = (t: ObjectTouch): boolean => objectScopeAdmits(t, 'veto')

test('query-param and read-body ids are the request target (sole exact leaf); write-body ids are references', () => {
  const query = touch(req('GET', `/api/plans?slug=${SLUG}`))
  assert.deepEqual(query, {
    kind: 'exact_leaf',
    carrier: { plane: 'query', foldedKey: 'slug' },
    exclusivity: 'sole_target',
  })
  assert.equal(credits(query), true)
  // A non-English query key binds by value alone (no key-name vocabulary).
  assert.equal(credits(touch(req('GET', `/api/plans?kennung=${SLUG}`))), true)
  const readBody = touch(req('GET', '/api/plans/lookup', JSON.stringify({ where: { ref: SLUG } })))
  assert.equal(readBody.kind, 'exact_leaf')
  assert.equal(credits(readBody), true)
  const formBody = touch(
    req('GET', '/api/plans/lookup', `ref=${SLUG}`, {
      'content-type': 'application/x-www-form-urlencoded',
    }),
  )
  assert.equal(credits(formBody), true)
  // Write body (incl. GraphQL / RPC variables over POST): a reference, never the target. The veto still stands.
  for (const write of [
    req('POST', '/api/comments', JSON.stringify({ planRef: SLUG, text: 'hi' })),
    req(
      'POST',
      '/graphql',
      JSON.stringify({
        query: 'query P($s: ID!) { plan(slug: $s) { id } }',
        variables: { s: SLUG },
      }),
    ),
  ]) {
    const t = touch(write)
    assert.equal(t.kind, 'parent_ancestor')
    assert.equal(credits(t), false)
    assert.equal(vetoes(t), true)
  }
})

test('clean twins: unaddressed, listed, duplicated or unattested lookups never earn object credit', () => {
  assert.equal(touch(req('GET', '/api/plans?slug=q3-plan-other')).kind, 'does_not_address')
  assert.equal(credits(touch(req('GET', `/api/plans?slug=${SLUG}&slug=q3-plan-other`))), false)
  assert.equal(
    credits(
      touch(req('GET', '/api/plans/lookup', JSON.stringify({ refs: [SLUG, 'q3-plan-other'] }))),
    ),
    false,
  )
  assert.equal(credits(touch(req('GET', `/api/plans?q=owner:${SLUG}`))), false)
  const claim = touch(req('GET', `/api/plans?slug=${SLUG}`), workerClaimObjectHandle(SLUG))
  assert.deepEqual(claim, { kind: 'undecidable', gap: 'handle_not_attested' })
  assert.equal(credits(claim), false)
})

interface Arm {
  readonly id: string
  readonly principal: string | null
  readonly request: AddressRequest
  readonly response: unknown
}
const arm = (
  id: string,
  principal: string | null,
  request: AddressRequest,
  response: unknown,
): Arm => ({
  id,
  principal,
  request,
  response,
})
/** Seals the arms in host order and returns the first-sight provenance of `value` for `observer`. */
function sightOf(value: string, arms: readonly Arm[], observer: string) {
  const inputs: SealInput[] = arms.map((a, i) => {
    const text = JSON.stringify(a.response)
    return {
      exchangeId: a.id,
      epoch: { id: 'm1-epoch' },
      seq: i + 1,
      sent: i * 10 + 1,
      done: i * 10 + 5,
      target: a.request.target,
      status: 200,
      responseBody: {
        kind: 'raw_wire',
        text,
        wireBytes: Buffer.byteLength(text),
        declaredBytes: null,
        captureTruncated: false,
      },
    }
  })
  const view = sealLiveEvidenceView(inputs)
  const ledger: SightingExchange[] = arms.map(a => {
    const ref = view.ref(a.id)
    assert.ok(!('kind' in ref), a.id)
    return { ref: ref as AttestedExchangeRef, principal: a.principal, request: a.request }
  })
  return { p: firstSight(view, value, ledger, observer), refs: ledger.map(l => l.ref) }
}

const victimCreate = arm(
  'create',
  'victim',
  req('POST', '/api/plans', JSON.stringify({ title: 'Q3 plan' })),
  { plan: { slug: SLUG, title: 'Q3 plan' } },
)

test('lookup-by-value: a slug one exact response leaf minted for the victim is a foreign mint the query addresses', () => {
  const { p, refs } = sightOf(SLUG, [victimCreate], 'attacker')
  assert.deepEqual(p, { kind: 'server_minted', at: refs[0], owner: 'victim' })
  assert.equal(credits(touch(req('GET', `/api/plans?slug=${SLUG}`))), true)
})

test('lookup-by-value clean twins: echoed, public, observer-owned, two-principal and unseen values are never a victim mint', () => {
  const echoed = arm(
    'create',
    'victim',
    req('POST', '/api/plans', JSON.stringify({ slug: SLUG })),
    {
      plan: { slug: SLUG },
    },
  )
  assert.equal(sightOf(SLUG, [echoed], 'attacker').p.kind, 'requester_supplied')
  const anon = arm('featured', null, req('GET', '/api/plans/featured'), { slug: SLUG })
  assert.equal(sightOf(SLUG, [anon, victimCreate], 'attacker').p.kind, 'public')
  const mine = arm('mine', 'attacker', req('GET', '/api/plans/mine'), { slug: SLUG })
  assert.equal(sightOf(SLUG, [mine], 'attacker').p.kind, 'observer_owns_mint')
  // The observer (or any second principal) was shown the slug too: ownership is ambiguous, never the victim's mint.
  const peer = arm('peer', 'peer', req('GET', '/api/plans/peer'), { slug: SLUG })
  for (const first of [mine, peer]) {
    assert.deepEqual(sightOf(SLUG, [first, victimCreate], 'attacker').p, {
      kind: 'value_collision',
      reason: 'multi_principal',
    })
  }
  assert.deepEqual(
    sightOf(SLUG, [{ ...victimCreate, response: { a: SLUG, b: SLUG } }], 'attacker').p,
    {
      kind: 'value_collision',
      reason: 'multi_slot',
    },
  )
  assert.deepEqual(sightOf('q3-plan-never', [victimCreate], 'attacker').p, { kind: 'unsighted' })
})

// ---------------------------------------------------------------------------------------------------------------
// 3. Static guard, real process.
// ---------------------------------------------------------------------------------------------------------------

const GUARD = join(ROOT, 'scripts/check-unified-custody-and-address.mts')
const runGuard = (args: readonly string[]) =>
  spawnSync(process.execPath, [GUARD, ...args], { cwd: ROOT, encoding: 'utf8', timeout: 20_000 })

test('check-unified-custody-and-address passes on this tree', () => {
  const r = runGuard([])
  assert.equal(r.status, 0, r.stderr)
  assert.match(r.stdout, /check-unified-custody-and-address: OK/)
})

test('check-unified-custody-and-address fails every reintroduced second copy (fixture tree)', () => {
  const root = mkdtempSync(join(tmpdir(), 'kovo-m1-guard-'))
  try {
    const put = (rel: string, text: string): void => {
      mkdirSync(dirname(join(root, rel)), { recursive: true })
      writeFileSync(join(root, rel), text)
    }
    put('src/server/kernel/fact-graph/predicates.ts', 'const OBJECT_ID_KEYS = new Set<string>()\n')
    put('src/server/kernel/support/object-address.ts', 'export function touchOf(): void {}\n')
    put('src/server/kernel/support/first-sight.ts', 'export function firstSight(): void {}\n')
    const clean = runGuard(['--root', root, '--json'])
    assert.equal(clean.status, 0, clean.stdout)
    put('src/server/proof-kernel/control-object-address.ts', 'export const x = 1\n')
    put(
      'src/server/proof-kernel/user.ts',
      "import { x } from './control-object-address.ts'\nexport const y = x\n",
    )
    put(
      'src/server/kernel/oracles/local.ts',
      'const DENIAL_STRS = new Set<string>()\nexport const touchOf = () => DENIAL_STRS\n',
    )
    put(
      'src/server/kernel/support/entity-handle.ts',
      'export const denied = (status: number) => status === 403\n',
    )
    const r = runGuard(['--root', root, '--json'])
    assert.equal(r.status, 1)
    const report = JSON.parse(r.stdout) as {
      readonly hits: readonly { readonly rule: string; readonly file: string }[]
    }
    assert.deepEqual(report.hits.map(h => `${h.rule} ${h.file}`).sort(), [
      'duplicate-primitive src/server/kernel/oracles/local.ts',
      'id-key-wordlist src/server/kernel/oracles/local.ts',
      'retired-import src/server/proof-kernel/user.ts',
      'retired-module src/server/proof-kernel/control-object-address.ts',
      'status-literal src/server/kernel/support/entity-handle.ts',
    ])
  } finally {
    rmSync(root, { recursive: true, force: true })
  }
})
