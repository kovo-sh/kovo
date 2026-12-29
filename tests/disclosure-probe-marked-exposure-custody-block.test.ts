/**
 * Every arm the `sensitive_disclosure` registry reads as an exposure (`exposure`, or the marked `probe`) owes a refused
 * anonymous send before an unarmed round is a reviewable custody block. The live loopback half of both marks is
 * `boost-tier2-exposure-probe-and-admit.test.ts`.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { unarmedRejectCodeOf } from '../src/server/verify/coding-prove/projector/disclosure-settlement.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'

const CARD = '/fixture-a/notes/n-1/card'
const OTHER = '/fixture-a/notes/n-2/card'
const hop = (actorPersona: string, status: number, pathAndQuery: string, roleTag?: string) =>
  ({
    ...{ exchangeId: `${actorPersona}-${pathAndQuery}-${roleTag}`, origin: 'http://a.test' },
    ...{ method: 'GET', pathAndQuery, actorPersona, status },
    ...(roleTag ? { roleTag } : {}),
  }) as RecordedProveExchange
const codeOf = (...exchanges: RecordedProveExchange[]) =>
  unarmedRejectCodeOf({ kind: 'secret_mint_unbound' }, { exchanges })

const BLOCKED = 'causal_disclosure_custody_blocked'
const UNARMED = 'causal_disclosure_unarmed'

describe('unarmed disclosure custody block over a probe-marked exposure', () => {
  it('TP: a marked probe refused to anonymous callers is reviewable', () => {
    assert.equal(codeOf(hop('viewer', 200, CARD, 'probe'), hop('anonymous', 401, CARD)), BLOCKED)
  })

  it('clean twin: a public, unreplayed or elsewhere-replayed probe is not', () => {
    const probe = hop('viewer', 200, CARD, 'probe')
    assert.equal(codeOf(probe, hop('anonymous', 200, CARD)), UNARMED)
    assert.equal(codeOf(probe), UNARMED)
    assert.equal(codeOf(probe, hop('anonymous', 401, OTHER)), UNARMED)
  })

  it('a round marking both owes both a refused anonymous send', () => {
    const both = [hop('viewer', 200, CARD, 'exposure'), hop('viewer', 200, OTHER, 'probe')]
    const refused = hop('anonymous', 401, CARD)
    assert.equal(codeOf(...both, refused), UNARMED)
    assert.equal(codeOf(...both, refused, hop('anonymous', 200, OTHER)), UNARMED)
    assert.equal(codeOf(...both, refused, hop('anonymous', 401, OTHER)), BLOCKED)
  })

  it('an arm of another role is no exposure', () => {
    assert.equal(
      codeOf(hop('viewer', 200, CARD, 'lowBefore'), hop('anonymous', 401, CARD)),
      UNARMED,
    )
  })
})
