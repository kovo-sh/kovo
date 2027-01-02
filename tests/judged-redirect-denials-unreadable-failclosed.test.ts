/**
 * Rung-1 (<5s, $0, no network): a `302` counts as a refusal only when it differs from where the route sends anonymous
 * callers. When one of those anonymous redirects cannot be read back, that comparison is impossible, so no refusal of the
 * route is stated.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { CANONICAL_UNIVERSE } from '../src/server/core/ids/exchange-universe.ts'
import { redirectDenialIndexOf } from '../src/server/orchestration/judged-redirect-denials.ts'
import { decodedWireOf, type RunWireSummary } from '../src/server/verify/leads/run-wire-rows.ts'
import { authorityFlipReader } from '../src/server/verify/policy-corroboration/authority-flips.ts'
import type { KisFact } from '../src/server/verify/replay/kernel-input-snapshot.ts'

const ORIGIN = 'https://app-a.test'
const ACTOR = 'principal_b'
const OWNER = 'principal_a'

interface Hit {
  readonly who: string | null
  readonly path: string
  readonly status: number
  readonly location?: string
  /** The row is recorded, but its exchange cannot be read back. */
  readonly unreadable?: true
}

/** The refused path and target of every redirect refusal the index states for a lead on another route. */
function denialsOf(hits: readonly Hit[]): readonly (readonly [string, string])[] {
  const facts = new Map<string, KisFact | null>()
  const rows = hits.map((h, wireSeq): RunWireSummary => {
    const id = `x${wireSeq}`
    const responseHeaders: Readonly<Record<string, string>> =
      h.location === undefined ? {} : { location: h.location }
    const responseBody = h.status === 200 ? '{"id":5,"title":"Quarterly plan"}' : ''
    const fact: KisFact = {
      ...{ exchangeId: id, seq: null, origin: ORIGIN, method: 'GET', path: h.path },
      ...{ status: h.status, actorPersona: h.who, actorTenant: h.who === null ? null : 'tenant-a' },
      ...{ responseHeaders, responseBody, stateUniverse: { kind: 'canonical' } },
    }
    facts.set(id, h.unreadable ? null : fact)
    const row = {
      ...{ origin: ORIGIN, method: 'GET', pathAndQuery: h.path, status: h.status },
      ...{ personaHandle: h.who, requestHeaders: {}, requestBody: undefined },
    }
    const wire = decodedWireOf({ ...row, responseHeaders, responseBody })
    assert.ok(wire !== null)
    return { ...wire, id, wireSeq, forkId: CANONICAL_UNIVERSE, finalOrigin: null, ...row }
  })
  const read = redirectDenialIndexOf({
    rows,
    routes: ['/records/{id}', '/notes/{id}', '/other'].map(pathTemplate => ({
      ...{ origin: ORIGIN, method: 'GET', pathTemplate },
    })),
    personas: new Map([ACTOR, OWNER].map(handle => [handle, { tenantRef: 'tenant-a' }])),
    flips: authorityFlipReader(rows),
    readExchange: id => {
      const fact = facts.get(id)
      assert.ok(fact !== undefined, `unknown exchange ${id}`)
      return fact
    },
  })
  return read({ origin: ORIGIN, method: 'GET', pathTemplate: '/other' }).map(d => [
    d.refused.path,
    d.location,
  ])
}

const redirect = (who: string | null, location: string, path = '/records/5'): Hit => ({
  ...{ who, path, status: 302, location },
})
const served = (path = '/records/5'): Hit => ({ who: OWNER, path, status: 200 })
const lost = (hit: Hit): Hit => ({ ...hit, unreadable: true })

// `/welcome` is no login page by any wire fact of its own: only the anonymous redirect tells that it means "signed out".
const BOUNCED = [redirect(ACTOR, '/welcome'), served()]
const REFUSED = [redirect(ACTOR, '/dashboard'), served()]

describe('an anonymous redirect that cannot be read', () => {
  test('CLEAN: a sign-in redirect is never stated as a refusal because its anonymous twin was lost', () => {
    assert.deepEqual(denialsOf([lost(redirect(null, '/welcome')), ...BOUNCED]), [])
  })

  test('CLEAN: one lost redirect among readable ones is enough, in any order', () => {
    const readable = redirect(null, '/elsewhere')
    const gone = lost(redirect(null, '/welcome'))
    assert.deepEqual(denialsOf([readable, gone, ...BOUNCED]), [])
    assert.deepEqual(denialsOf([gone, readable, ...BOUNCED]), [])
  })

  test('TP: it silences its own route only', () => {
    const notes = [redirect(ACTOR, '/dashboard', '/notes/7'), served('/notes/7')]
    assert.deepEqual(denialsOf([lost(redirect(null, '/welcome')), ...REFUSED, ...notes]), [
      ['/notes/7', '/dashboard'],
    ])
  })
})

describe('every anonymous redirect readable', () => {
  test('TP: a refusal is stated beside anonymous redirects to another page, or none', () => {
    const stated = [['/records/5', '/dashboard']]
    assert.deepEqual(denialsOf(REFUSED), stated)
    assert.deepEqual(denialsOf([redirect(null, '/welcome'), ...REFUSED]), stated)
  })

  test('CLEAN: a redirect to where an anonymous caller is sent too is no refusal', () => {
    assert.deepEqual(denialsOf([redirect(null, '/welcome'), ...BOUNCED]), [])
    assert.deepEqual(denialsOf([redirect(null, `${ORIGIN}/welcome`), ...BOUNCED]), [])
  })
})
