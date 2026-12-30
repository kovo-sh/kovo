/**
 * What ties the actor's own safe read to the probe when its answer sets a cookie (rung 1, `<5s`, `$0`, SYNTHETIC app).
 *   TP     the probe ran under the very credentials the read sent, so the cookie gave it nothing: weighed as a cookieless read;
 *   CLEAN  a redirect, a cookie the probe picked up, credentials nobody recorded and an issued value stay tied.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { grantCandidatesOf } from '../src/server/verify/policy-corroboration/grant-candidates.ts'
import { NO_OWN_STATE } from '../src/server/verify/policy-corroboration/fork-universe-scope.ts'
import { NO_RUN_AUTHORITY } from '../src/server/verify/policy-corroboration/state-pollution.ts'
import type { KisFact } from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { exportSnapshotOf } from './fixtures/c111-open-by-design/timestamped-export-twin.ts'

const SESSION = 'sid=k7Qm2Xv9Rp4LtB8sWn3Z'
const OTHER = 'sid=h5Dc1Yg6Ja0VuE2qMx7F'
const HTML = { 'content-type': 'text/html' }
const sending = (cookie: string): Partial<KisFact> => ({
  requestHeaders: { cookie },
  attestedAuthHeaders: ['cookie'],
})

const fact = (exchangeId: string, seq: number, path: string, over: Partial<KisFact>): KisFact => ({
  ...{ exchangeId, seq, origin: 'http://app-a.test', method: 'GET', path, status: 200 },
  ...{ stateUniverse: { kind: 'canonical' }, actorPersona: 'member', actorTenant: 'team-a' },
  ...{ responseHeaders: HTML, responseBody: '<p>Invitation</p>', ...sending(SESSION) },
  ...over,
})

/** How the actor's read of `path`, answered with `headers`, is tied to a probe that sent `probed`. */
function tieOf(
  headers: Record<string, string>,
  {
    path = '/invitations/3/accept',
    read = {},
    probed = {},
  }: {
    path?: string
    read?: Partial<KisFact>
    probed?: Partial<KisFact>
  } = {},
): string {
  const g = fact('g', 1, path, { responseHeaders: { ...HTML, ...headers }, ...read })
  const snapshot = exportSnapshotOf([g, fact('p', 2, '/api/docs/7', probed)], 'p')
  const s = {
    ...snapshot,
    claims: { ...snapshot.claims, transcript: ['g', 'p'], priorRunGrants: [] },
  }
  const found = grantCandidatesOf(s, NO_RUN_AUTHORITY.declaredRoute, () => false, NO_OWN_STATE)
  return found.find(c => c.grant.exchangeId === 'g')?.tie ?? 'none'
}
const rolled = { 'set-cookie': `${SESSION}; Path=/; HttpOnly` }

describe('a safe read whose answer sets a cookie', () => {
  test('TP: a rolled session is weighed as the same read without a cookie', () => {
    assert.equal(tieOf({}), 'inert_safe_read')
    assert.equal(tieOf(rolled), 'inert_safe_read')
    assert.equal(tieOf({}, { path: '/pages/3' }), 'none')
    assert.equal(tieOf(rolled, { path: '/pages/3' }), 'none')
  })

  test('CLEAN: a redirect beside the rolled session stays tied', () => {
    for (const [name, to] of [
      ['location', '/home'],
      ['refresh', '0; url=/home'],
    ] as const)
      assert.equal(tieOf({ ...rolled, [name]: to }), 'tied')
  })

  test('CLEAN: a cookie the probe picked up stays tied', () => {
    const installed = { 'set-cookie': `${OTHER}; Path=/` }
    assert.equal(tieOf(installed, { probed: sending(OTHER) }), 'tied')
    const added = { 'set-cookie': 'grant=g_2Mx7Vb9Qa3Ne; Path=/' }
    assert.equal(tieOf(added, { probed: sending(`${SESSION}; grant=g_2Mx7Vb9Qa3Ne`) }), 'tied')
    assert.equal(tieOf(rolled, { read: { requestHeaders: {} } }), 'tied', 'a first session')
  })

  test('CLEAN: credentials nobody recorded may have changed, so the read stays tied', () => {
    for (const hidden of [{ requestHeaders: {} }, sending('[redacted]')])
      assert.equal(tieOf(rolled, { read: hidden, probed: hidden }), 'tied')
  })

  test('CLEAN: an issued value under a grant name stays tied', () => {
    assert.equal(tieOf(rolled, { path: '/join?invite=Rk7mQ2xLp9Wz4Tb8' }), 'tied')
  })
})

describe('a credential in the query of a read on a grant route', () => {
  const KEY = 'Rk7mQ2xLp9Wz4Tb8'
  const path = `/invitations/3?access_token=${KEY}`
  const probing = (token: string): Partial<KisFact> => ({
    path: `/api/docs/7?access_token=${token}`,
  })

  test('TP: the one the probe sends too conferred nothing, so the read is weighed', () => {
    assert.equal(tieOf({}, { path, probed: probing(KEY) }), 'inert_safe_read')
    const beside = { query: { access_token: KEY } }
    assert.equal(tieOf({}, { path, probed: beside }), 'inert_safe_read')
    const read = { path: '/invitations/3', ...beside }
    assert.equal(tieOf({}, { read, probed: probing(KEY) }), 'inert_safe_read')
  })

  test('CLEAN: one the probe did not send, or that cannot be compared, stays tied', () => {
    assert.equal(tieOf({}, { path }), 'tied', 'not sent')
    assert.equal(tieOf({}, { path, probed: probing('h5Dc1Yg6Ja0VuE2q') }), 'tied', 'another value')
    const renamed = { path: `/api/docs/7?api_key=${KEY}` }
    assert.equal(tieOf({}, { path, probed: renamed }), 'tied', 'another name')
    const invited = `/invitations/3?access_token=${KEY}&token=h5Dc1Yg6Ja0VuE2q`
    assert.equal(tieOf({}, { path: invited, probed: probing(KEY) }), 'tied', 'an invite beside it')
    const hidden = '/invitations/3?access_token=[redacted]'
    assert.equal(tieOf({}, { path: hidden, probed: probing('[redacted]') }), 'tied', 'redacted')
  })
})
