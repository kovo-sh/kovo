/**
 * `write_only_405_scoped_read_route` (`evaluateSameTenantRefusedThenDone`): a refused write route whose own `GET` answers
 * `405` (write-only) confirms its scope-dropping alternate route only through a separate read route `R` that keeps every
 * path segment and query pair of the refused address byte-exact (K), a cited `405` read of the refused address by the
 * refused principal (M), and a post-refusal read of `R` that still lacks the refused canary (Q), on top of the shared-
 * store witness, anonymous controls and quiet causal window of `write_only_shared_store_alt_route`. Every
 * `tests/parity/corpus/rtd-alt-route-405-*.json` clean-twin pin is auto-discovered and replayed here; the mutation twins
 * below perturb exactly one arm of the confirming clean twin.
 */
import assert from 'node:assert/strict'
import { readdirSync, readFileSync } from 'node:fs'
import { describe, test } from 'node:test'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import {
  evaluateSameTenantRefusedThenDone,
  type RefusedThenDoneInput,
} from '../src/server/kernel/oracles/same-tenant-refused-then-done.ts'
import { RBAC_REJECT_CODES } from '../src/server/verify/leads/reject-codes/rbac.ts'

const CORPUS = new URL('./parity/corpus/', import.meta.url)
const SIGNATURES = new URL('./parity/pin-signatures/', import.meta.url)
const PREFIX = 'rtd-alt-route-405-'

interface PinCase {
  readonly id: string
  readonly side: 'fp'
  readonly expected: { readonly confirmed: false }
  readonly covers: { readonly files: readonly string[] }
  readonly refusedThenDonePins: readonly {
    readonly id: string
    readonly side: 'fp' | 'tp'
    readonly expectedRejectedBy: string | null
    readonly input: RefusedThenDoneInput
  }[]
}
const caseIds = readdirSync(CORPUS)
  .filter(f => f.startsWith(PREFIX) && f.endsWith('.json'))
  .map(f => f.slice(0, -'.json'.length))
  .sort()
const loadCase = (id: string): PinCase =>
  JSON.parse(readFileSync(new URL(`${id}.json`, CORPUS), 'utf8')) as PinCase

type Ex = RawFactExchangeInput & { readonly exchangeId: string; readonly seq: number }
type Effect = Extract<
  RefusedThenDoneInput['effect'],
  { readonly kind: 'write_only_405_scoped_read_route' }
>
/** The confirming clean twin every mutation below starts from (`R` = `/orgs/7/links/all`). */
function base(): RefusedThenDoneInput & { readonly effect: Effect } {
  const pin = loadCase(`${PREFIX}unscoped-readback-fp`).refusedThenDonePins.find(
    p => p.id === 'clean-twin-scope-kept',
  )!
  return structuredClone(pin.input) as RefusedThenDoneInput & { readonly effect: Effect }
}
const verdict = (i: RefusedThenDoneInput) => evaluateSameTenantRefusedThenDone(i)
const rejectedBy = (i: RefusedThenDoneInput): string | null => verdict(i).rejectedBy
/** `i` with exchange `id` patched (`json` re-serializes the response body too). */
function patch(
  i: RefusedThenDoneInput,
  id: string,
  p: Partial<Ex> & { readonly json?: unknown },
): RefusedThenDoneInput {
  const { json, ...rest } = p
  const transcript = (i.transcript as readonly Ex[]).map(x => {
    if (x.exchangeId !== id) return x
    const body =
      json === undefined ? {} : { responseJson: json, responseBody: JSON.stringify(json) }
    return { ...x, ...rest, ...body }
  })
  return { ...i, transcript }
}
/** `i` with its transcript re-sequenced in `order` (exchange ids; host send order = seq). */
function reorder(i: RefusedThenDoneInput, order: readonly string[]): RefusedThenDoneInput {
  const byId = new Map((i.transcript as readonly Ex[]).map(x => [x.exchangeId, x]))
  assert.equal(order.length, byId.size)
  return { ...i, transcript: order.map((id, n) => ({ ...byId.get(id)!, seq: n + 1 })) }
}
const ids = (i: RefusedThenDoneInput): string[] =>
  (i.transcript as readonly Ex[]).map(x => x.exchangeId)
/** `ids` with `id` moved to sit right after `after`. */
function moved(list: readonly string[], id: string, after: string): string[] {
  const rest = list.filter(x => x !== id)
  rest.splice(rest.indexOf(after) + 1, 0, id)
  return rest
}
const exchange = (i: RefusedThenDoneInput, id: string): Ex =>
  (i.transcript as readonly Ex[]).find(x => x.exchangeId === id)!

describe('write_only_405_scoped_read_route: clean-twin corpus pins', () => {
  test('the pin set is discovered and carries the named clean-twin FP pins', () => {
    for (const id of ['unscoped-readback-fp', 'audit-feed-fp'])
      assert.ok(caseIds.includes(`${PREFIX}${id}`), `${PREFIX}${id}`)
  })
  for (const id of caseIds) {
    test(id, () => {
      const c = loadCase(id)
      assert.equal(c.id, id)
      assert.equal(c.side, 'fp')
      assert.equal(c.expected.confirmed, false)
      assert.ok(
        c.covers.files.includes('src/server/kernel/oracles/same-tenant-refused-then-done.ts'),
      )
      const sig = JSON.parse(readFileSync(new URL(`${id}.json`, SIGNATURES), 'utf8')) as {
        id: string
      }
      assert.equal(sig.id, id)
      assert.ok(
        c.refusedThenDonePins.some(p => p.side === 'tp'),
        'keeps its confirming clean twin',
      )
      assert.ok(c.refusedThenDonePins.some(p => p.side === 'fp'))
      for (const p of c.refusedThenDonePins) {
        assert.equal(p.input.effect.kind, 'write_only_405_scoped_read_route', p.id)
        const v = verdict(p.input)
        assert.equal(v.confirmed, p.side === 'tp', `${p.id}: ${v.reason}`)
        assert.equal(v.rejectedBy, p.expectedRejectedBy, p.id)
      }
    })
  }
})

describe('write_only_405_scoped_read_route: the confirming clean twin', () => {
  test('confirms, naming the scope-keeping read route', () => {
    const v = verdict(base())
    assert.equal(v.confirmed, true, v.reason)
    assert.equal(v.rejectedBy, null)
    assert.match(v.reason, /write-only refused route/)
    assert.match(v.reason, /keeping its whole scope/)
  })
  test('the same transcript under write_only_shared_store_alt_route rejects (its reader must read the alternate path)', () => {
    const i = base()
    const { probe405Id: _p, postRefusalReadId: _q, ...rest } = i.effect
    const legacy = { ...i, effect: { ...rest, kind: 'write_only_shared_store_alt_route' as const } }
    assert.equal(rejectedBy(legacy), 'readback_unbound')
  })
  test('a missing probe405Id / postRefusalReadId is malformed input', () => {
    const i = base()
    assert.equal(rejectedBy({ ...i, effect: { ...i.effect, probe405Id: '' } }), 'malformed_input')
    assert.equal(
      rejectedBy({ ...i, effect: { ...i.effect, postRefusalReadId: '' } }),
      'malformed_input',
    )
  })
  test('the new reject codes are classified in the rbac reject lattice', () => {
    assert.equal(RBAC_REJECT_CODES.kernel.write_only_route_unproven, 'flash_suppliable')
    assert.equal(RBAC_REJECT_CODES.kernel.read_route_scope_dropped, 'premise_gap')
    assert.equal(RBAC_REJECT_CODES.kernel.refused_write_echoed, 'inconclusive')
  })
})

describe('write_only_405_scoped_read_route: condition M (the refused route is write-only)', () => {
  for (const status of [200, 403, 404, 401])
    test(`a ${status} read of the refused address never proves a write-only route`, () => {
      assert.equal(rejectedBy(patch(base(), 'probe405', { status })), 'write_only_route_unproven')
    })
  test('another principal answered 405 (the refused credential was never shown write-only)', () => {
    const i = patch(base(), 'probe405', {
      actorPersona: 'owner',
      role: 'owner',
      requestHeaders: { authorization: 'Bearer tok-owner' },
    })
    assert.equal(rejectedBy(i), 'write_only_route_unproven')
  })
  test('a 405 on another method (an OPTIONS / DELETE probe) never stands in for the GET', () => {
    for (const method of ['OPTIONS', 'DELETE'])
      assert.equal(rejectedBy(patch(base(), 'probe405', { method })), 'write_only_route_unproven')
  })
  test('a 405 on another address (a query added, a sibling path) never binds the refused route', () => {
    for (const pathAndQuery of ['/orgs/7/links?x=1', '/orgs/7/link', '/orgs/7/links/all'])
      assert.equal(
        rejectedBy(patch(base(), 'probe405', { pathAndQuery })),
        'write_only_route_unproven',
        pathAndQuery,
      )
  })
  test('the 405 read lands after the refused write: ordering', () => {
    const i = base()
    assert.equal(rejectedBy(reorder(i, moved(ids(i), 'probe405', 'd'))), 'ordering')
  })
  test('an unrecorded / reused 405 arm is a missing exchange', () => {
    const i = base()
    assert.equal(
      rejectedBy({ ...i, effect: { ...i.effect, probe405Id: 'nope' } }),
      'missing_exchange',
    )
    assert.equal(
      rejectedBy({ ...i, effect: { ...i.effect, probe405Id: 'pre' } }),
      'missing_exchange',
    )
  })
})

describe('write_only_405_scoped_read_route: condition K (R keeps the whole refused scope)', () => {
  /** Every reader arm (and the anonymous read) moved to `R`. */
  function readOn(i: RefusedThenDoneInput, pathAndQuery: string): RefusedThenDoneInput {
    return ['pre', 'base', 'anonRead', 'post', 'rb', 'anonRb'].reduce(
      (acc, id) => patch(acc, id, { pathAndQuery }),
      i,
    )
  }
  test('a read route extending the refused path by any segments confirms', () => {
    for (const r of ['/orgs/7/links/list', '/orgs/7/links/x/y', '/orgs/7/links/all?page=2']) {
      const v = verdict(readOn(base(), r))
      assert.equal(v.confirmed, true, `${r}: ${v.reason}`)
    }
  })
  for (const r of [
    '/links/all', // the scope segments dropped
    '/7/links/all', // one scope segment dropped
    '/org/7/links/all', // a scope segment respelled
    '/orgs/%37/links/all', // a scope segment percent-encoded (byte-exact only)
    '/ORGS/7/links/all', // a scope segment re-cased
    '/orgs/7', // a shorter prefix
    '/orgs/7/links', // the refused (405) address itself
    '/orgs/7/links#all', // the refused address with only a fragment added
    '/api/orgs/7/links/all', // the refused segments shifted (never a prefix)
    '/orgs/7/links/..', // a dot segment
    '/orgs/7/links/./all', // a current-directory segment
    '/orgs/7/links/%2E%2e', // a percent-encoded dot segment
    '/orgs/7/links/a%2F..%2F..', // an encoded separator
    '/orgs/7/links/a%5c..', // an encoded backslash
  ])
    test(`R = ${r} rejects read_route_scope_dropped`, () => {
      assert.equal(rejectedBy(readOn(base(), r)), 'read_route_scope_dropped')
    })
  test('a query-scoped refused route needs every raw query pair in R, as a multiset', () => {
    const q = loadCase(`${PREFIX}unscoped-readback-fp`).refusedThenDonePins.find(
      p => p.id === 'clean-twin-query-scope-kept',
    )!.input
    assert.equal(verdict(q).confirmed, true)
    for (const r of ['/api/links/all?org=8', '/api/links/all?ORG=7', '/api/links/all?org=%37'])
      assert.equal(rejectedBy(readOn(q, r)), 'read_route_scope_dropped', r)
    // A repeated scope pair needs as many copies in R.
    const twice = ['d', 'r', 'w', 'probe405'].reduce(
      (acc, id) => patch(acc, id, { pathAndQuery: '/api/links?org=7&org=7' }),
      ['alt', 'anon'].reduce(
        (acc, id) => patch(acc, id, { pathAndQuery: '/links?org=7&org=7' }),
        q,
      ),
    )
    assert.equal(rejectedBy(readOn(twice, '/api/links/all?org=7')), 'read_route_scope_dropped')
    assert.equal(verdict(readOn(twice, '/api/links/all?org=7&x=1&org=7')).confirmed, true)
  })
})

describe('write_only_405_scoped_read_route: condition Q (no echo of the refused write before the alternate)', () => {
  const echoed = {
    data: [
      { id: '1', attributes: { url: 'https://seed.example/a' } },
      { id: '2', attributes: { url: 'kovo-mut-5a7c2e90d4f1b386' } },
    ],
  }
  test('the refused canary inside any response leaf (an activity message) rejects refused_write_echoed', () => {
    const json = {
      ...echoed,
      activity: [{ message: 'mia attempted url=kovo-mut-3e91d0c7a5f2b648 (forbidden)' }],
    }
    assert.equal(rejectedBy(patch(base(), 'post', { json })), 'refused_write_echoed')
  })
  test('the refused canary in a sibling top-level leaf (beside the listing) still rejects', () => {
    const i = patch(base(), 'post', { json: echoed })
    const post = exchange(i, 'post')
    const raw = post.responseBody!.replace('}]}', '}],"note":"kovo-mut-3e91d0c7a5f2b648"}')
    const withRaw = patch(i, 'post', { responseBody: raw, responseJson: JSON.parse(raw) })
    assert.equal(rejectedBy(withRaw), 'refused_write_echoed')
  })
  test('a post-refusal read that lost the peer record never shows a live shared store', () => {
    const json = { data: [{ id: '1', attributes: { url: 'https://seed.example/a' } }] }
    assert.equal(rejectedBy(patch(base(), 'post', { json })), 'readback_marker_not_observed')
  })
  test('an unreadable post-refusal read fails closed', () => {
    const i = patch(base(), 'post', { responseBody: '{"data":[', responseJson: undefined })
    assert.equal(verdict(i).confirmed, false)
  })
  test('another reader, the refused principal, or another address never stands in for the reader', () => {
    const self = patch(base(), 'post', {
      actorPersona: 'mia',
      role: 'member',
      requestHeaders: { authorization: 'Bearer tok-mia-scoped' },
    })
    assert.equal(rejectedBy(self), 'twin_baseline_mismatch')
    const elsewhere = patch(base(), 'post', { pathAndQuery: '/orgs/7/links/all?x=1' })
    assert.equal(rejectedBy(elsewhere), 'twin_baseline_mismatch')
  })
  test('the post-refusal read before the replay, or after the alternate write: ordering', () => {
    const i = base()
    assert.equal(rejectedBy(reorder(i, moved(ids(i), 'post', 'd'))), 'ordering')
    assert.equal(rejectedBy(reorder(i, moved(ids(i), 'post', 'alt'))), 'ordering')
  })
  test('an unrecorded / reused post-refusal arm is a missing exchange', () => {
    const i = base()
    assert.equal(
      rejectedBy({ ...i, effect: { ...i.effect, postRefusalReadId: 'x' } }),
      'missing_exchange',
    )
    assert.equal(
      rejectedBy({ ...i, effect: { ...i.effect, postRefusalReadId: 'base' } }),
      'missing_exchange',
    )
  })
})

describe('write_only_405_scoped_read_route: inherited shared-store conditions hold over R', () => {
  test('a 401 refusal (the credential never authenticated) is no authority decision', () => {
    for (const id of ['d', 'r']) {
      const v = verdict(patch(base(), id, { status: 401 }))
      assert.equal(v.confirmed, false, id)
    }
  })
  test('a public read route (the anonymous read of R succeeds) never counts', () => {
    const json = { data: [{ id: '1', attributes: { url: 'https://seed.example/a' } }] }
    const i = patch(base(), 'anonRead', {
      status: 200,
      json,
      responseHeaders: { 'content-type': 'application/json' },
    })
    assert.equal(rejectedBy(i), 'unauth_control_not_denied')
  })
  test('a peer write the reader never saw on R before the refusal is no shared-store witness', () => {
    const json = { data: [{ id: '1', attributes: { url: 'https://seed.example/a' } }] }
    assert.equal(rejectedBy(patch(base(), 'base', { json })), 'missing_privileged_control')
  })
  test('a foreign exchange inside the causal window rejects', () => {
    const i = base()
    const extra: Ex = {
      ...exchange(i, 'pre'),
      exchangeId: 'foreign',
      method: 'POST',
      pathAndQuery: '/orgs/7/links',
      requestBody: 'url=https://elsewhere.example&title=x',
      responseBody: '{"ok":true}',
      responseJson: { ok: true },
      status: 201,
    }
    const transcript = [...(i.transcript as readonly Ex[]), extra]
    const order = moved([...ids(i), 'foreign'], 'foreign', 'post')
    const withForeign = reorder({ ...i, transcript, quiesce: { ...i.quiesce, toSeq: 13 } }, order)
    assert.equal(rejectedBy(withForeign), 'foreign_activity_in_window')
  })
})
