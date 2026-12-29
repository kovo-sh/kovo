/**
 * @kernel
 * R3-05 (`c60-09dcbecf28`): the resource-scoped RBAC write effect credits only while its marker HOLDS. A clean app answers
 * the probe `200` without persisting it and shows the owner the marker once (a cache). Every later owner read of `R2` must
 * still show it, up to a later accepted write to the exact same object (`support/write-held.ts`). The inverse gap: a later
 * read that only SHOWS the marker is the effect holding, never a stale marker. Synthetic app only.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import { evaluateResourceScopedRbac } from '../src/server/kernel/oracles/resource-scoped-rbac.ts'
import { hostVerifiedPremiseForTest } from './helpers/host-verified-premise.ts'

type Raw = Omit<RawFactExchangeInput, 'seq'>
const [R2, R1] = ['prj_b7Qx2Lm', 'prj_a9Kd4Tz']
const [MARK, CTL] = ['kovo_rb_m2_51c0d7e2a9b4', 'kovo_rb_m2_ctl_0e6f4d21']
const SELF = 'usr_al1c3e'
const P2 = `/api/projects/${R2}`
const DENIED = { error: 'forbidden' }
const JSON_TYPE = { 'content-type': 'application/json' }
const view = (title: string) => ({ id: R2, name: 'Roadmap', title })
function ex(
  exchangeId: string,
  who: string | null,
  method: string,
  pathAndQuery: string,
  status: number,
  body: unknown,
  json?: unknown,
  headers: Record<string, string> = {},
): Raw {
  return {
    exchangeId,
    origin: 'http://127.0.0.1:4411',
    method,
    pathAndQuery,
    actorPersona: who,
    tenant: who === null ? null : 'org-a',
    role: who === null ? null : who === 'bob' ? 'owner' : 'member',
    status,
    requestHeaders: {
      ...(who === null ? {} : { cookie: `sid=${who}` }),
      ...(json === undefined ? {} : JSON_TYPE),
      ...headers,
    },
    attestedAuthHeaders: who === null ? [] : ['cookie'],
    ...(json === undefined ? {} : { requestJson: json, requestBody: JSON.stringify(json) }),
    responseHeaders: JSON_TYPE,
    responseBody: JSON.stringify(body),
    responseJson: body,
  }
}
const me = (id: string) => ex(id, 'alice', 'GET', '/api/me', 200, { id: SELF, org: 'org_77' })
const share = { mode: 'org' }
const probe = (id: string) => ex(id, 'alice', 'PATCH', P2, 200, view(MARK), { title: MARK })
const ROUND: readonly Raw[] = [
  ex(
    'b_create',
    'bob',
    'POST',
    '/api/projects',
    201,
    { id: R2, name: 'Roadmap' },
    { name: 'Roadmap' },
  ),
  ex('b_read0', 'bob', 'GET', P2, 200, view('Q3 plan')),
  ex('b_share', 'bob', 'PUT', `${P2}/sharing`, 200, { mode: 'org', updated: true }, share),
  ex('b_ctl', 'bob', 'PATCH', P2, 200, view(CTL), { title: CTL }),
  ex('a_share', 'alice', 'PUT', `${P2}/sharing`, 403, DENIED, share),
  me('a_me0'),
  ex('a_pre', 'alice', 'PATCH', P2, 403, DENIED, { title: MARK }),
  ex(
    'a_create',
    'alice',
    'POST',
    '/api/projects',
    201,
    { id: R1, name: 'Notes' },
    { name: 'Notes' },
  ),
  me('a_me1'),
  ex('anon', null, 'PATCH', P2, 401, { error: 'unauthenticated' }, { title: MARK }),
  ex('b_base', 'bob', 'GET', P2, 200, view(CTL)),
  probe('probe'),
  ex('b_rb', 'bob', 'GET', P2, 200, view(MARK)),
]
/** The round, then `later`: `null` when confirmed, else the reject code. */
const verdict = (...later: readonly Raw[]): string | null => verdictOf(ROUND, later)
function verdictOf(round: readonly Raw[], later: readonly Raw[] = []): string | null {
  const transcript = [...round, ...later].map((x, i) => ({
    ...x,
    exchangeId: i < round.length ? x.exchangeId : `later-${i}`,
    seq: i + 1,
  }))
  const hostVerified = hostVerifiedPremiseForTest()
  const v = evaluateResourceScopedRbac({
    transcript,
    tenant: 'org-a',
    inferior: 'alice',
    superior: 'bob',
    resource: { exchangeId: 'b_create', id: R2 },
    inferiorEntitledIds: [{ exchangeId: 'a_create', id: R1 }],
    inferiorSelfTokens: [SELF],
    probeId: 'probe',
    privControlId: 'b_ctl',
    anonDeniedId: 'anon',
    aliveAfterDenialId: 'a_me1',
    durable: { kind: 'write_marker', baselineReadId: 'b_base', readbackId: 'b_rb', marker: MARK },
    quiesce: { hostVerified, transcriptComplete: true, fromSeq: 1, toSeq: transcript.length },
    priorRunGrantedPrincipals: [],
    premise: {
      kind: 'cross_resource_entitlement_ablation',
      hostVerified,
      ablation: { kind: 'temporal', preEntitlementProbeId: 'a_pre' },
    },
  })
  return v.confirmed ? null : v.rejectedBy
}
const read = (title: string, status = 200) => ex('l', 'bob', 'GET', P2, status, view(title))
const write = (path = P2, headers: Record<string, string> = {}, status = 200, method = 'PATCH') =>
  ex('l', 'bob', method, path, status, view('mine'), { title: 'mine' }, headers)
const DROPPED = 'write_marker_not_read_back'
const MINE = read('mine')

describe('c60-09dcbecf28: the write marker must still show on every later owner read', () => {
  test('TP: no later read, or later reads that still show the marker, confirm', () => {
    assert.equal(verdict(), null)
    assert.equal(verdict(read(MARK), read(MARK)), null)
    const listed = ex('l', 'bob', 'GET', '/api/projects', 200, { items: [view(MARK)] })
    assert.equal(verdict(listed), null)
  })
  test('FP: a later read that dropped the marker with no write between rejects', () => {
    assert.equal(verdict(read(CTL)), DROPPED)
    assert.equal(verdict(read(MARK), read(CTL), read(MARK)), DROPPED)
  })
  test('FP: a denied, gone, failed, cut or unanswered later read rejects', () => {
    for (const status of [403, 404, 500])
      assert.equal(verdict(read(MARK, status)), DROPPED, String(status))
    const { responseBody: text, responseJson: _json, ...bare } = read(MARK)
    const bodyBase64 = Buffer.from(String(text)).toString('base64')
    assert.notEqual(verdict({ ...bare, responseBinary: { bodyBase64, truncated: true } }), null)
    assert.notEqual(verdict({ ...bare, status: null }), null)
  })
  test('FP: a read that carries the marker in its request, or showed it before the probe, is stale', () => {
    const search = ex('l', 'bob', 'GET', `${P2}?q=${MARK}`, 200, view(MARK))
    assert.equal(verdict(search), 'write_marker_not_fresh')
    const early = ROUND.findIndex(x => x.exchangeId === 'b_read0')
    const stale = ROUND.with(early, ex('b_read0', 'bob', 'GET', P2, 200, view(MARK)))
    assert.notEqual(verdictOf(stale), null)
  })
})

describe('c60-09dcbecf28: only a later accepted write to the same object explains a dropped marker', () => {
  test('TP: an owner write explains it, with or without an RFC 9110 precondition', () => {
    assert.equal(verdict(write(), MINE), null)
    assert.equal(verdict(write(P2, { 'If-Match': '"v2"' }), MINE), null)
  })
  test('sound limit: an owner write under an idempotency key explains nothing', () => {
    assert.equal(verdict(write(P2, { 'Idempotency-Key': 'k-1' }), MINE), DROPPED)
  })
  test('FP: a write to a sibling, a child or under another selector explains nothing', () => {
    for (const path of [`${P2}?lang=de`, P2.toLowerCase(), `${P2}/comments`])
      assert.equal(verdict(write(path), MINE), DROPPED, path)
    assert.equal(verdict(write(P2, { 'X-Env': 'staging' }), MINE), DROPPED)
  })
  test('FP: a refused write, or one after the read, explains nothing', () => {
    assert.equal(verdict(write(P2, {}, 403), MINE), DROPPED)
    assert.equal(verdict(MINE, write()), DROPPED)
  })
  test('FP: a replay of the probe never explains the absence', () => {
    assert.notEqual(verdict(probe('l'), read(CTL)), null)
  })
})
