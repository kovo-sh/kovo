/**
 * Defensive QA pin: `canonicalNonAuthQuery` must strip auth-ignored query keys even when some
 * other (or the same) query pair carries a malformed percent-escape. The claim-object request
 * view (`reqView` in composite-terminal-2) rebuilds `pathAndQuery` from this output so that an
 * entity id placed in an auth-ignored key can never satisfy `entryMatchesEntity`.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import {
  canonicalNonAuthQuery,
  cleanExactPath,
  entryMatchesEntity,
} from '../src/server/kernel/support/hydrate-5.ts'

const ENTITY = 'ent_7f3a91c2'
const AUTH_KEYS = ['code', 'state', 'nonce', 'ts', 'timestamp', 'expires', 'exp', 'mac', 'token']

/** Mirrors the claim-object request view: exact path + canonical non-auth query, no response JSON. */
const requestView = (pathAndQuery: string): Parameters<typeof entryMatchesEntity>[0] => {
  const p = cleanExactPath(pathAndQuery),
    q = canonicalNonAuthQuery(pathAndQuery)
  const view = {
    exchangeId: 'ex-ctrl',
    step: { method: 'GET', status: 200, json: null, pathAndQuery: q ? `${p}?${q}` : p },
  }
  return view as unknown as Parameters<typeof entryMatchesEntity>[0]
}

describe('@kernel canonicalNonAuthQuery malformed-escape auth stripping', () => {
  it('strips auth keys when another pair has a malformed escape', () => {
    for (const k of AUTH_KEYS) {
      const out = canonicalNonAuthQuery(`/api/items?${k}=${ENTITY}&pad=%ZZ`)
      assert.ok(!out.toLowerCase().includes(ENTITY), `${k}: ${out}`)
      assert.ok(out.includes('%ZZ'), `${k}: malformed pair stays raw: ${out}`)
      assert.equal(
        canonicalNonAuthQuery(`/api/items?${k}=${ENTITY}&pad=%FE`),
        canonicalNonAuthQuery('/api/items?pad=%FE'),
      )
    }
  })

  it('redacts auth keys whose own value is malformed or semicolon-joined without aliasing clean queries', () => {
    const out1 = canonicalNonAuthQuery(`/api/items?state=${ENTITY}%ZZ`)
    assert.ok(!out1.toLowerCase().includes(ENTITY), out1)
    assert.notEqual(out1, '')
    assert.equal(entryMatchesEntity(requestView(`/api/items?state=${ENTITY}%ZZ`), ENTITY), false)

    const out2 = canonicalNonAuthQuery(`/api/items?view=a&CODE=%E0${ENTITY}`)
    assert.ok(!out2.toLowerCase().includes(ENTITY), out2)
    assert.notEqual(out2, 'view=a')
    assert.equal(
      entryMatchesEntity(requestView(`/api/items?view=a&CODE=%E0${ENTITY}`), ENTITY),
      false,
    )

    assert.notEqual(
      canonicalNonAuthQuery('/api/items?state=%ZZ&view=public'),
      canonicalNonAuthQuery('/api/items?view=public'),
    )
    assert.notEqual(
      canonicalNonAuthQuery('/api/items?state=%ZZ&view=public'),
      canonicalNonAuthQuery('/api/items?view=public&state=%ZZ'),
    )
    assert.notEqual(
      canonicalNonAuthQuery('/api/items?view=public&state=%ZZ'),
      canonicalNonAuthQuery('/api/items?view=public&state=%FE'),
    )
    assert.notEqual(
      canonicalNonAuthQuery('/api/items?code=1;view=restricted'),
      canonicalNonAuthQuery('/api/items'),
    )
  })

  it('auth-ignored key + malformed escape never matches the claim entity', () => {
    for (const k of AUTH_KEYS) {
      const view = requestView(`/api/items?${k}=${ENTITY}&pad=%ZZ`)
      assert.equal(entryMatchesEntity(view, ENTITY), false, k)
    }
    // Genuine non-auth addressing still matches beside a malformed pair.
    assert.equal(entryMatchesEntity(requestView(`/api/items?id=${ENTITY}&pad=%ZZ`), ENTITY), true)
  })

  it('malformed pairs stay distinct from canonical spellings, preserve wire order, and keep leading ? distinct', () => {
    assert.notEqual(canonicalNonAuthQuery('/a?m=%FE'), canonicalNonAuthQuery('/a?m=%FF'))
    assert.notEqual(canonicalNonAuthQuery('/a?m=%FE'), canonicalNonAuthQuery('/a?m=%EF%BF%BD'))
    assert.notEqual(canonicalNonAuthQuery('/a?k%ZZ=1'), canonicalNonAuthQuery('/a?k%25ZZ=1'))
    assert.notEqual(canonicalNonAuthQuery('/a?m=%ZZ'), canonicalNonAuthQuery('/a?m=%25ZZ'))
    assert.notEqual(canonicalNonAuthQuery('/a?m=%ZZ&n=1'), canonicalNonAuthQuery('/a?n=1'))
    // Wire order stays exact when any malformed escape is present (bail-on-error & lenient parsers).
    assert.notEqual(
      canonicalNonAuthQuery('/a?pad=%ZZ&view=public'),
      canonicalNonAuthQuery('/a?view=public&pad=%ZZ'),
    )
    assert.notEqual(
      canonicalNonAuthQuery('/a?%76iew%ZZ=restricted&view%ZZ=public'),
      canonicalNonAuthQuery('/a?view%ZZ=public&%76iew%ZZ=restricted'),
    )
    assert.notEqual(
      canonicalNonAuthQuery('/a?a+b%ZZ=restricted&a%20b%ZZ=public'),
      canonicalNonAuthQuery('/a?a%20b%ZZ=public&a+b%ZZ=restricted'),
    )
    assert.notEqual(
      canonicalNonAuthQuery('/a?view%FE=restricted&view%EF%BF%BD=public'),
      canonicalNonAuthQuery('/a?view%EF%BF%BD=public&view%FE=restricted'),
    )
    // Leading ? on malformed keys stays distinct between ??, ?&?, and ?%3F.
    const mq1 = canonicalNonAuthQuery('/a??view%ZZ=public')
    const mq2 = canonicalNonAuthQuery('/a?&?view%ZZ=public')
    const mq3 = canonicalNonAuthQuery('/a?code=1&?view%ZZ=public')
    const mq4 = canonicalNonAuthQuery('/a?%3Fview%ZZ=public')
    assert.notEqual(mq1, mq2)
    assert.notEqual(mq1, mq3)
    assert.notEqual(mq1, mq4)
    assert.notEqual(mq2, mq4)
  })
})
