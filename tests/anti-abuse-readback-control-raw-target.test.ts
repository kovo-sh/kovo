// @kernel
/**
 * Readback brackets whose negative control or liveness replay addresses a sibling target of the readback (a trailing
 * slash, another method spelling). No Tier-1 evaluator judges the bracket any more: every `provenancePins` entry of
 * `tests/parity/corpus/r305-anti-abuse-readback-raw-target-fade39d30646-fp.json` is left open for Tier 2.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  attestPrincipalValue,
  freezeObservedAuthCustodyFacts,
} from '../src/server/core/http/auth-custody-facts.ts'
import type { AntiAbuseParityInput } from '../src/server/verify/coding-prove/oracles/anti-abuse-parity.variant.ts'
import { assertAntiAbuseUnconfirmable } from './helpers/anti-abuse-negative-control.ts'

const CASE = JSON.parse(
  readFileSync(
    join(
      resolve(dirname(fileURLToPath(import.meta.url)), '..'),
      'tests/parity/corpus/r305-anti-abuse-readback-raw-target-fade39d30646-fp.json',
    ),
    'utf8',
  ),
) as {
  id: string
  side: string
  provenancePins: {
    id: string
    side: 'fp' | 'tp'
    input: Omit<AntiAbuseParityInput, 'authCustody'>
    expected: { confirmed: boolean; rejectedBy: string | null }
  }[]
}
const ORIGIN = 'https://auth.example.test'
const authCustody = freezeObservedAuthCustodyFacts({
  verifiedLoginTargets: [{ origin: ORIGIN, method: 'POST', path: '/api/v1/auth/login' }],
  attestedPrincipalValues: [attestPrincipalValue('alice@example.test')],
  authLifecycleNamespaces: ['cookie:sid', 'header:authorization'],
  idpOrigins: [],
  publicRoutes: [],
})

describe('a readback bracket on a sibling target is unconfirmable (@kernel)', () => {
  it('keeps a pin per grouped P0 beside the twin that used to confirm', () => {
    assert.equal(CASE.side, 'fp')
    assert.ok(CASE.provenancePins.some(p => p.side === 'tp'))
    for (const p0 of ['38abb6944b', 'a451583a40', '45eaea6e83', '591722f7da'])
      assert.ok(
        CASE.provenancePins.some(p => p.side === 'fp' && p.id.includes(p0)),
        p0,
      )
  })

  for (const p of CASE.provenancePins)
    it(`${p.side.toUpperCase()} ${p.id}`, () => {
      assert.equal(p.expected.confirmed, false)
      assertAntiAbuseUnconfirmable({ ...p.input, authCustody }, p.id)
    })
})
