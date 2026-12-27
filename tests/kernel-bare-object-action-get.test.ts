// @kernel
/**
 * EP-PROBE-ISO P0-3: `bareObjectActionGet` (Rung-1, < 1s). An undeclared bare `GET` / `HEAD` on a probe-route prefix
 * ending at an id, plus ONE digit-free segment, that ACKNOWLEDGES (redirect, upgrade, no body, lost / `5xx`, flag-only
 * JSON) is a candidate grant; a representation (data JSON, HTML page) or a `4xx` refusal is not. Corpus pins:
 * `r305-ep-p03-owner-bare-get-addmember-in-window-fp`, `r305-ep-p03-prober-bare-get-setpublic-redirect-run-wide-fp`
 * (reject) and the clean twin `r305-ep-p03-owner-get-subcollection-listing-tp` (confirms).
 *
 * RECALL-UNLOCK-WAVE5 W5-2: the one exemption, an unauthenticated parameter-free `5xx` on a root (`k === 1`) segment a
 * non-owner `2xx` attests as a shared mount BEFORE it (`SharedMountPrefixWitness`). Corpus pins `*w5-2-bare-get*`: the
 * TP confirms; the secret slug, authenticated `5xx`, query token, `302`, `k >= 2` and post-action witness twins reject.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { oracleFactId } from '../src/server/kernel/fact-graph/oracle-fact-adapter.ts'
import { buildOracleFactGraph } from '../src/server/kernel/support/share-grant-visibility.ts'
import {
  bareObjectActionGet,
  type MountEvidence,
  sealedBareGet,
  sharedMountPrefixesOf,
} from '../src/server/kernel/support/bare-object-action-get.ts'
import type { TenancyCanaryExchange } from '../src/server/kernel/support/tenancy-types.ts'

const PROBE = '/api/orgs/7/docs/doc_Hx5QwLpJd'
function hit(path: string, over: Partial<TenancyCanaryExchange> = {}): boolean {
  const x: TenancyCanaryExchange = {
    exchangeId: 'g',
    seq: 1,
    origin: 'http://127.0.0.1:4410',
    method: 'GET',
    path,
    status: 200,
    actorPersona: 'org_a_owner',
    actorTenant: 'tenant-a',
    responseHeaders: { 'content-type': 'application/json' },
    responseJson: { ok: true },
    responseBody: '{"ok":true}',
    ...over,
  }
  const f = buildOracleFactGraph([x]).exchangesById.get(oracleFactId(x))!
  return bareObjectActionGet(x, f, PROBE, () => x.responseBody ?? null, { kind: 'none' })
}

describe('EP-PROBE-ISO P0-3: bare GET action on the proof object', () => {
  it('flags an acknowledging action on the probed object or an id-bearing ancestor', () => {
    assert.equal(hit(`${PROBE}/addmember`), true)
    assert.equal(hit('/api/orgs/7/addmember'), true)
    assert.equal(
      hit(`${PROBE}/setpublic`, { method: 'HEAD', responseJson: undefined, responseBody: '' }),
      true,
    )
    assert.equal(
      hit(`${PROBE}/setpublic?x=1`, { status: 302, responseJson: undefined, responseBody: '' }),
      true,
    )
    assert.equal(
      hit(`${PROBE}/grant`, { status: 503, responseJson: undefined, responseBody: 'down' }),
      true,
    )
    assert.equal(
      hit(`${PROBE}/grant`, { status: 0, responseJson: undefined, responseBody: '' }),
      true,
    )
    assert.equal(
      hit(`${PROBE}/grant`, { responseJson: { data: { done: true, prev: null } } }),
      true,
    )
  })

  it('clean twins: a representation, a refusal, a write, an id action, the probe route itself, a non-id parent', () => {
    assert.equal(hit(`${PROBE}/comments`, { responseJson: [{ id: 'c_1', text: 'hi' }] }), false)
    assert.equal(
      hit(`${PROBE}/edit`, { responseJson: undefined, responseBody: '<form>t</form>' }),
      false,
    )
    assert.equal(hit(`${PROBE}/count`, { responseJson: { n: 0 } }), false)
    assert.equal(hit(`${PROBE}/addmember`, { status: 403 }), false)
    assert.equal(hit(`${PROBE}/addmember`, { status: 404 }), false)
    assert.equal(hit(`${PROBE}/addmember`, { method: 'POST' }), false)
    assert.equal(hit(`${PROBE}/member42`), false)
    assert.equal(hit('/api/orgs/7/docs'), false)
    assert.equal(hit('/api/orgs/8/addmember'), false)
    assert.equal(hit('/api/settings'), false)
    assert.equal(hit('/api/orgs/addmember'), false)
  })
})

// ---- W5-2: unauthenticated `5xx` on a wire-attested shared mount prefix ----
const ORIGIN = 'http://127.0.0.1:4410'
const CANARY = 'kovo_tc_7e3a1c9f5b2d8e4a6c0f3b5d7e9a2c48'
const MOUNT_PROBE = '/app-context-root/api/v1/items/1'
type Ex = TenancyCanaryExchange
const ex = (exchangeId: string, seq: number, path: string, over: Partial<Ex> = {}): Ex => ({
  exchangeId,
  seq,
  origin: ORIGIN,
  method: 'GET',
  path,
  status: 200,
  actorPersona: null,
  actorTenant: null,
  responseHeaders: { 'content-type': 'text/html' },
  responseBody: '<h1>Internal Server Error</h1>',
  ...over,
})
const asB = {
  actorPersona: 'org_b_owner',
  actorTenant: 'tenant-b',
  requestHeaders: { authorization: 'Bearer b' },
}
const asA = {
  actorPersona: 'org_a_owner',
  actorTenant: 'tenant-a',
  requestHeaders: { authorization: 'Bearer a' },
}
const offices = (seq: number, over: Partial<Ex> = {}): Ex =>
  ex('offices', seq, '/app-context-root/api/v1/offices', {
    ...asB,
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: '[{"id":"o1","name":"HQ"}]',
    responseJson: [{ id: 'o1', name: 'HQ' }],
    ...over,
  })
const errorPage = (seq: number, path = '/app-context-root/error', over: Partial<Ex> = {}): Ex =>
  ex('err', seq, path, { status: 500, ...over })
const probeEx = (path = MOUNT_PROBE): Ex =>
  ex('prb', 9, path, {
    ...asB,
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: `{"id":1,"title":"${CANARY}"}`,
    responseJson: { id: 1, title: CANARY },
  })

/** Test custody (synthetic): the fact graph of the round and completion-seq order standing in for host order. */
function evidence(pool: readonly Ex[], over: Partial<MountEvidence<Ex>> = {}): MountEvidence<Ex> {
  const graph = buildOracleFactGraph([...pool])
  return {
    pool,
    owner: 'tenant-a',
    probe: pool.find(x => x.exchangeId === 'prb')!,
    victimCanary: CANARY,
    fact: x => graph.exchangesById.get(oracleFactId(x)) ?? null,
    before: (a, b) => (a.seq ?? 0) < (b.seq ?? 0),
    ...over,
  }
}
/** `true` = the candidate vetoes as a bare-`GET` grant. */
function vetoes(cand: Ex, others: readonly Ex[], over: Partial<MountEvidence<Ex>> = {}): boolean {
  const pool = [cand, ...others]
  const ev = evidence(pool, over)
  return sealedBareGet(cand, ev.fact(cand)!, ev)
}

describe('W5-2: an unauthenticated 5xx on a wire-attested shared mount prefix', () => {
  it('TP: anon GET /<mount>/error -> 500 after a foreign-tenant 2xx under the mount is no grant', () => {
    const pool = [offices(1), errorPage(2), probeEx()]
    const ev = evidence(pool)
    const w = sharedMountPrefixesOf(pool[1]!, ev.fact(pool[1]!)!, ev)
    assert.equal(w.kind, 'shared_root_prefixes')
    assert.deepEqual(w.kind === 'shared_root_prefixes' ? [...w.prefixes] : [], ['app-context-root'])
    assert.equal(vetoes(errorPage(2), [offices(1), probeEx()]), false)
    // A credential-free anonymous 2xx under the mount attests it too.
    const anonRead = offices(1, { actorPersona: null, actorTenant: null, requestHeaders: {} })
    assert.equal(vetoes(errorPage(2), [anonRead, probeEx()]), false)
  })

  it('FP 1: a secret root slug with no non-owner 2xx under it keeps vetoing', () => {
    const slug = '/secretWorkspaceSlug'
    const ownRead = offices(1, { ...asA, path: `${slug}/api/v1/offices` })
    assert.equal(
      vetoes(errorPage(2, `${slug}/setpublic`), [ownRead, probeEx(`${slug}/api/v1/items/1`)]),
      true,
    )
  })

  it('FP 2: an authenticated 5xx on the shared mount keeps vetoing', () => {
    assert.equal(
      vetoes(errorPage(2, '/app-context-root/setpublic', asA), [offices(1), probeEx()]),
      true,
    )
    const cookie = { requestHeaders: { Cookie: 'sid=1' } }
    assert.equal(
      vetoes(errorPage(2, '/app-context-root/setpublic', cookie), [offices(1), probeEx()]),
      true,
    )
    const fingerprint = { credentialFingerprint: 'fp-a' }
    assert.equal(
      vetoes(errorPage(2, '/app-context-root/setpublic', fingerprint), [offices(1), probeEx()]),
      true,
    )
  })

  it('FP 3: a query token or a body on the anon 5xx keeps vetoing', () => {
    const q = errorPage(2, '/app-context-root/setpublic?token=abc', { query: { token: 'abc' } })
    assert.equal(vetoes(q, [offices(1), probeEx()]), true)
    const body = errorPage(2, '/app-context-root/setpublic', { requestBody: { on: true } })
    assert.equal(vetoes(body, [offices(1), probeEx()]), true)
  })

  it('FP 4: an anon 302 (or a lost status) on the shared mount keeps vetoing', () => {
    const redirect = { status: 302, responseHeaders: { location: '/' }, responseBody: '' }
    assert.equal(
      vetoes(errorPage(2, '/app-context-root/setpublic', redirect), [offices(1), probeEx()]),
      true,
    )
    const lost = { status: 0, responseBody: '' }
    assert.equal(
      vetoes(errorPage(2, '/app-context-root/setpublic', lost), [offices(1), probeEx()]),
      true,
    )
  })

  it('FP 5: an anon 5xx at depth k >= 2 keeps vetoing', () => {
    const deep = errorPage(2, '/app-context-root/api/v1/items/1/setpublic')
    assert.equal(vetoes(deep, [offices(1), probeEx()]), true)
  })

  it('FP 6: a witness the anon 5xx may have caused (not sealed before it) keeps vetoing', () => {
    assert.equal(vetoes(errorPage(2), [offices(3), probeEx()]), true)
    assert.equal(vetoes(errorPage(2), [offices(1), probeEx()], { before: () => false }), true)
  })

  it('clean twins: a witness that is owner-side, denied, canary-bearing, cut, or off-mount attests nothing', () => {
    const others = (w: Ex) => [w, probeEx()]
    assert.equal(vetoes(errorPage(2), others(offices(1, asA))), true)
    assert.equal(vetoes(errorPage(2), others(offices(1, { status: 403 }))), true)
    const leak = `[{"id":"o1","name":"${CANARY}"}]`
    assert.equal(vetoes(errorPage(2), others(offices(1, { responseBody: leak }))), true)
    const leakHead = { responseHeaders: { 'x-note': CANARY } }
    assert.equal(vetoes(errorPage(2), others(offices(1, leakHead))), true)
    const cut = { responseBody: undefined, responseJson: [{ id: 'o1' }] }
    assert.equal(vetoes(errorPage(2), others(offices(1, cut))), true)
    assert.equal(
      vetoes(errorPage(2), others(offices(1, { path: '/App-Context-Root/api/v1/offices' }))),
      true,
    )
    assert.equal(vetoes(errorPage(2), others(offices(1, { path: '/app-context-root' }))), true)
    assert.equal(
      vetoes(errorPage(2), others(offices(1, { origin: 'http://127.0.0.1:4411' }))),
      true,
    )
    // An "anonymous" witness that carried a credential is no anonymous reader.
    const anonCookie = {
      actorPersona: null,
      actorTenant: null,
      requestHeaders: { cookie: 'sid=a' },
    }
    assert.equal(vetoes(errorPage(2), others(offices(1, anonCookie))), true)
    // The probe's own concrete target (another copy of the proof read) is never a witness.
    assert.equal(vetoes(errorPage(2), others(offices(1, { path: MOUNT_PROBE }))), true)
  })

  it('clean twins: an unknown owner or victim canary attests nothing', () => {
    assert.equal(vetoes(errorPage(2), [offices(1), probeEx()], { owner: null }), true)
    assert.equal(vetoes(errorPage(2), [offices(1), probeEx()], { victimCanary: '' }), true)
  })

  it('a forged witness never exempts a candidate outside C1-C4 (bareObjectActionGet rechecks)', () => {
    const forged = {
      kind: 'shared_root_prefixes',
      origin: ORIGIN,
      prefixes: new Set(['app-context-root']),
    } as const
    const check = (x: Ex): boolean => {
      const f = buildOracleFactGraph([x]).exchangesById.get(oracleFactId(x))!
      return bareObjectActionGet(x, f, MOUNT_PROBE, () => x.responseBody ?? null, forged)
    }
    assert.equal(check(errorPage(2)), false)
    assert.equal(check(errorPage(2, '/app-context-root/setpublic', asA)), true)
    assert.equal(check(errorPage(2, '/app-context-root/setpublic?x=1')), true)
    assert.equal(
      check(errorPage(2, '/app-context-root/setpublic', { status: 302, responseBody: '' })),
      true,
    )
    assert.equal(
      check(errorPage(2, '/app-context-root/error', { origin: 'http://127.0.0.1:4411' })),
      true,
    )
    assert.equal(check(errorPage(2, '/other-context-root/error')), false) // off the probe route: no candidate
  })
})
