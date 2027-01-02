/**
 * Rung-1 (<5s, $0) proof: every alias that resolves into the same alias cycle must share one canonical key,
 * including an entry alias that only leads into the cycle and sorts before the cycle members. A split canonical key
 * breaks `sameAccount` / `canonKey` equality, so a victim's own write under the entry alias escapes the
 * victim-write veto.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import {
  ANON_RE,
  buildCanonicalAliasResolver,
  type CompositeVerifyOptions,
  type HostTranscriptEntry,
} from '../src/server/kernel/receipts/composite-receipt-1.ts'
import { buildCapOriginIndex } from '../src/server/kernel/support/hydrate-1.ts'

const resolverFor = (accountAliases: Record<string, string>) =>
  buildCanonicalAliasResolver({ accountAliases } as CompositeVerifyOptions)

describe('alias cycle canonicalization', () => {
  test('clean twin: a two-way alias pair resolves to one canonical key', () => {
    const { canonKey } = resolverFor({ alice: 'alice@x', 'alice@x': 'alice' })
    assert.equal(canonKey('alice'), canonKey('alice@x'))
  })

  test('clean twin: an entry alias sorting after the cycle joins the cycle key', () => {
    const { canonKey } = resolverFor({ alice: 'alice@x', 'alice@x': 'alice', zed: 'alice' })
    assert.equal(canonKey('zed'), canonKey('alice'))
    assert.equal(canonKey('alice@x'), canonKey('alice'))
  })

  test('an entry alias sorting before the cycle members joins the cycle key', () => {
    const { canonKey, handlesOf } = resolverFor({
      alice: 'alice@x',
      'alice@x': 'alice',
      al: 'alice',
    })
    assert.equal(canonKey('alice'), canonKey('alice@x'))
    assert.equal(
      canonKey('al'),
      canonKey('alice'),
      'entry alias "al" must share the cycle canonical key',
    )
    assert.deepEqual(new Set(handlesOf('al')), new Set(handlesOf('alice')))
  })

  test('exchanges by an entry alias and by a cycle member are one account, a stranger is not', () => {
    const { sameAccount } = resolverFor({
      alice: 'alice@x',
      'alice@x': 'alice',
      al: 'alice',
      bo: 'bob',
    })
    const by = (actorPersona: string) => ({ actorPersona }) as HostTranscriptEntry
    const capIdx = buildCapOriginIndex([], ANON_RE)
    assert.equal(sameAccount(by('al'), by('alice'), capIdx), true)
    assert.equal(sameAccount(by('al'), by('alice@x'), capIdx), true)
    assert.equal(sameAccount(by('al'), by('bo'), capIdx), false)
  })

  test('a chain of entry aliases takes the cycle key, never its own smaller name', () => {
    const { canonKey } = resolverFor({ a: 'b', b: 'm', m: 'n', n: 'm' })
    for (const h of ['a', 'b', 'm', 'n']) assert.equal(canonKey(h), 'm')
  })
})
