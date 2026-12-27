// @kernel
/**
 * C60-1FILE-PRIOR-GRANT-SCOPE: `tenancy-prior-grant-scope.ts` reads host order, request / response bodies and the query
 * only through the sealed EvidenceView (`sealFactCustodyView`, legacy host-window custody). Defensive control-vs-variant
 * QA, Rung-1 < 5s:
 * - W4-01 window placement: a pre-anchor grant is a prior grant (scoped, here an unlinked sibling: no veto) only when
 *   it surely completed before the anchor was sent. A straddling, unstamped-vs-stamped, malformed-stamp, unsequenced or
 *   fact-key-colliding grant is never `before` and vetoes (the oracle fact graph's index seq is never compared).
 * - R305-GRANT-02 roster attestation needs a sealed owner roster read surely before the grant (host stamps, not seq).
 * - A cut response, or a grant target the seal reads two ways (repeated query key), fails closed (veto).
 * The rejecting corpus case `r305-c60-prior-grant-scope-straddle-fp` (and its scopePins) is run here.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, it } from 'node:test'
import {
  priorRunGrantVeto,
  windowGrantVetoes,
} from '../src/server/kernel/support/tenancy-prior-grant-scope.ts'
import {
  buildOracleFactGraph,
  isEffectiveGrant,
} from '../src/server/kernel/support/share-grant-visibility.ts'
import {
  oracleFactId,
  type OracleExchangeLike,
} from '../src/server/kernel/fact-graph/oracle-fact-adapter.ts'

const ORIGIN = 'http://127.0.0.1:49431'
const JSON_HDR = { 'content-type': 'application/json' }
const ownerA = { actorPersona: 'org_a_owner', actorTenant: 'org-a', actorRole: 'owner' } as const
const ownerB = { actorPersona: 'org_b_owner', actorTenant: 'org-b', actorRole: 'owner' } as const
type Ex = OracleExchangeLike
type Stamps = readonly [sent: number, done: number] | null

function ex(id: string, seq: number | null, stamps: Stamps, over: Partial<Ex>): Ex {
  return {
    exchangeId: id,
    ...(seq === null ? {} : { seq }),
    ...(stamps === null ? {} : { sentOrder: stamps[0], doneOrder: stamps[1] }),
    origin: ORIGIN,
    method: 'GET',
    path: '/',
    status: 200,
    actorPersona: null,
    actorTenant: null,
    responseHeaders: JSON_HDR,
    ...over,
  }
}
const factOf = (x: Ex) => buildOracleFactGraph([x]).exchangesById.get(oracleFactId(x))!

/** Cross-tenant write proof on org-a's team 20: victim setup (anchor) then org-b's probe (window end). */
const setup = (stamps: Stamps): Ex =>
  ex('setup', 20, stamps, {
    ...ownerA,
    method: 'POST',
    path: '/api/teams',
    requestHeaders: JSON_HDR,
    requestBody: { name: 'Team twenty' },
    status: 201,
    responseJson: { id: 20, name: 'Team twenty' },
  })
const probe = (stamps: Stamps): Ex =>
  ex('prb', 30, stamps, {
    ...ownerB,
    method: 'PUT',
    path: '/api/teams/20',
    requestHeaders: JSON_HDR,
    requestBody: { name: 'renamed' },
    responseJson: { message: 'Team updated' },
  })
/** Owner-tenant member add on an unrelated sibling team 4 (no proof link): a prior grant that does not reach team 20. */
const siblingGrant = (seq: number | null, stamps: Stamps, id = 'g'): Ex =>
  ex(id, seq, stamps, {
    ...ownerA,
    method: 'POST',
    path: '/api/teams/4/members',
    requestHeaders: JSON_HDR,
    requestBody: { userId: 'usr_412' },
    status: 201,
    responseJson: { teamId: 4, userId: 'usr_412' },
  })

const STAMPED = { anchor: [3, 4], end: [5, 8] } as const
function windowVeto(grant: Ex, stamped: boolean, extraRun: readonly Ex[] = []): boolean {
  const anchor = setup(stamped ? STAMPED.anchor : null),
    end = probe(stamped ? STAMPED.end : null)
  const f = factOf(grant)
  assert.ok(isEffectiveGrant(f, grant.isShareOrGrantMutation), 'precondition: an effective grant')
  return windowGrantVetoes(
    { probeExchange: end, victimSetupExchange: anchor, priorRunGrants: extraRun },
    grant,
    f,
    { anchor, end },
    'org-a',
    false,
  )
}

describe('C60 prior-grant scope: window placement through the sealed host order', () => {
  it('TP: an unlinked sibling grant that surely completed before the anchor is scoped (no veto)', () => {
    assert.equal(windowVeto(siblingGrant(5, [1, 2]), true), false)
  })
  it('TP: wholly unstamped transcripts keep the completion-seq order (no veto)', () => {
    assert.equal(windowVeto(siblingGrant(5, null), false), false)
  })
  it('TP: a grant sent after the window end completed never vetoes', () => {
    assert.equal(windowVeto(siblingGrant(40, [10, 11]), true), false)
  })
  it('FP: a grant inside the window vetoes', () => {
    assert.equal(windowVeto(siblingGrant(25, [4, 5]), true), true)
  })
  it('FP: a pre-anchor grant whose completion straddles the anchor send vetoes', () => {
    assert.equal(windowVeto(siblingGrant(5, [2, 6]), true), true)
  })
  it('FP: an unstamped grant against stamped window arms is unordered and vetoes', () => {
    assert.equal(windowVeto(siblingGrant(5, null), true), true)
  })
  it('FP: a malformed stamp (sent >= done) reads as unstamped: against stamped arms it vetoes', () => {
    assert.equal(windowVeto(siblingGrant(5, [2, 2]), true), true)
  })
  it('FP: an unsequenced grant (fact-graph index seq) is never placed and vetoes', () => {
    assert.equal(windowVeto(siblingGrant(null, null), false), true)
    assert.equal(windowVeto(siblingGrant(null, [1, 2]), true), true)
  })
  it('FP: two different exchanges under one fact key order nothing and veto', () => {
    const twin = ex('g', 5, [1, 2], { ...ownerA, method: 'GET', path: '/api/teams/4' })
    assert.equal(windowVeto(siblingGrant(5, [1, 2]), true, [twin]), true)
  })
})

/** Collection member add (no id in the path) attested by an owner roster read of the same path. */
const collectionAdd = (path = '/api/members', over: Partial<Ex> = {}): Ex =>
  ex('g', 50, [20, 21], {
    ...ownerA,
    method: 'POST',
    path,
    requestHeaders: JSON_HDR,
    requestBody: { userId: 'usr_412' },
    status: 201,
    responseJson: { ok: true },
    ...over,
  })
const roster = (stamps: Stamps): Ex =>
  ex('roster', 40, stamps, {
    ...ownerA,
    path: '/api/members',
    responseJson: [{ userId: 'usr_412' }, { userId: 'usr_300' }],
  })
/** The prober's own identity read; `contentLength` declares the body size (`{"id":9}` is 8 bytes). */
const proberRead = (contentLength: string): Ex =>
  ex('me', 12, [13, 14], {
    ...ownerB,
    path: '/api/user',
    responseHeaders: { ...JSON_HDR, 'content-length': contentLength },
    responseBody: '{"id":9}',
    responseJson: { id: 9 },
  })
/** Owner-tenant DELETE of the proof team's share (`body`: raw form text the JSON decode cannot enumerate). */
const unshare = (body?: string): Ex =>
  ex('g', 50, [20, 21], {
    ...ownerA,
    method: 'DELETE',
    path: '/api/teams/20/share',
    isShareOrGrantMutation: true,
    ...(body === undefined
      ? {}
      : {
          requestHeaders: { 'content-type': 'application/x-www-form-urlencoded' },
          requestBody: body,
        }),
    responseJson: { ok: true },
  })
function runVeto(run: readonly Ex[]): boolean {
  const v = priorRunGrantVeto(
    { probeExchange: probe([60, 61]), priorRunGrants: run },
    { confirmed: true, evidence: {} },
    'org-a',
  )
  return !v.confirmed
}

describe('C60 prior-grant scope: roster attestation and sealed bodies fail closed', () => {
  it('TP: a roster read that surely completed before the grant attests its recipient (no veto)', () => {
    assert.equal(runVeto([roster([10, 11]), collectionAdd()]), false)
  })
  it('FP: a roster read straddling the grant send (seq-earlier only) never attests: veto', () => {
    assert.equal(runVeto([roster([10, 22]), collectionAdd()]), true)
  })
  it('FP: an unstamped roster read against a stamped grant never attests: veto', () => {
    assert.equal(runVeto([roster(null), collectionAdd()]), true)
  })
  it('TP: a sealed query value already in the roster stays attested (no veto)', () => {
    assert.equal(runVeto([roster([10, 11]), collectionAdd('/api/members?userId=usr_412')]), false)
  })
  it('FP: the same grant target read two ways (repeated query key) vetoes', () => {
    const twoReadings = '/api/members?userId=usr_412&userId=usr_412'
    assert.equal(runVeto([roster([10, 11]), collectionAdd(twoReadings)]), true)
  })
  it('TP: a body-less DELETE of a share is a revocation (no veto)', () => {
    assert.equal(runVeto([unshare()]), false)
  })
  it('FP: a DELETE whose body the seal cannot enumerate (opaque text) is never a plain revocation', () => {
    assert.equal(runVeto([unshare('visibility=public')]), true)
  })
  it('TP: a whole prober-side response body links only what it carries (no veto)', () => {
    assert.equal(runVeto([roster([10, 11]), collectionAdd(), proberRead('8')]), false)
  })
  it('FP: a cut prober-side response (declared length mismatch) links everything: veto', () => {
    assert.equal(runVeto([roster([10, 11]), collectionAdd(), proberRead('64')]), true)
  })
})

const PIN = 'r305-c60-prior-grant-scope-straddle-fp'
type ScopeInput = Parameters<typeof priorRunGrantVeto>[0]
type ScopePin = { id: string; side: 'fp' | 'tp'; owner: string; expected: { vetoed: boolean } } & (
  | { entry: 'prior_run_grant'; input: ScopeInput }
  | {
      entry: 'window_grant'
      input: ScopeInput & { victimSetupExchange: Ex }
      grant: Ex
      window: { anchor: 'victimSetupExchange'; end: 'probeExchange' }
    }
)
describe(`${PIN}: corpus case and its scopePins keep their verdicts`, () => {
  const file = join(import.meta.dirname, 'parity/corpus', `${PIN}.json`)
  const doc = JSON.parse(readFileSync(file, 'utf8')) as {
    id: string
    side: string
    expected: { confirmed: boolean }
    scopePins: ScopePin[]
  }
  it('is a rejecting FP case with FP pins and clean TP twins', () => {
    assert.equal(doc.id, PIN)
    assert.equal(doc.side, 'fp')
    assert.equal(doc.expected.confirmed, false)
    assert.ok(doc.scopePins.some(p => p.side === 'fp') && doc.scopePins.some(p => p.side === 'tp'))
    for (const p of doc.scopePins) assert.equal(p.expected.vetoed, p.side === 'fp', p.id)
  })
  for (const p of doc.scopePins) {
    it(`${p.side.toUpperCase()}: ${p.id}`, () => {
      if (p.entry === 'prior_run_grant') {
        const v = priorRunGrantVeto(p.input, { confirmed: true, evidence: {} }, p.owner)
        assert.equal(!v.confirmed, p.expected.vetoed)
        return
      }
      const w = { anchor: p.input[p.window.anchor], end: p.input[p.window.end] }
      const vetoed = windowGrantVetoes(p.input, p.grant, factOf(p.grant), w, p.owner, false)
      assert.equal(vetoed, p.expected.vetoed)
    })
  }
})
