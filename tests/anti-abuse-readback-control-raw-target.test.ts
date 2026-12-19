// @kernel
/**
 * R3-05 fix-forward `fade39d30646` (`kernel/support/anti-abuse-readback-control.ts`, post-merge P0 `38abb6944b`): the
 * host negative control and liveness replay must be the readback's exact addressed request, judged on the raw request
 * line as recorded (method and target verbatim), never on the canonical route (`normalizeCleanPath` drops a trailing
 * slash, the method is upper-cased). A control answered by a sibling target's handler proves nothing about the token.
 * Also pins the stale spelling findings (`a451583a40`, `45eaea6e83`, `591722f7da`) as token-ignoring readbacks the
 * slot-only control refutes. Replays the `provenancePins` of
 * `tests/parity/corpus/r305-anti-abuse-readback-raw-target-fade39d30646-fp.json`.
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
import { evaluateAntiAbuseParity, type AntiAbuseParityInput } from '../src/server/kernel/index.ts'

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
const pinOf = (id: string) => {
  const p = CASE.provenancePins.find(x => x.id === id)
  assert.ok(p, id)
  return p
}

describe('anti_abuse_parity readback bracket compares the raw request line (@kernel)', () => {
  it('is a rejecting FP case with a pin per grouped P0 beside a confirming twin', () => {
    assert.equal(CASE.side, 'fp')
    assert.ok(CASE.provenancePins.some(p => p.side === 'tp' && p.expected.confirmed))
    for (const p0 of ['38abb6944b', 'a451583a40', '45eaea6e83', '591722f7da'])
      assert.ok(
        CASE.provenancePins.some(
          p => p.side === 'fp' && p.id.includes(p0) && !p.expected.confirmed,
        ),
        p0,
      )
  })

  for (const p of CASE.provenancePins)
    it(`${p.side.toUpperCase()} ${p.id}`, () => {
      const v = evaluateAntiAbuseParity({ ...p.input, authCustody })
      assert.equal(v.confirmed, p.expected.confirmed, `${p.id}: ${v.rejectedBy} (${v.reason})`)
      assert.equal(v.rejectedBy, p.expected.rejectedBy, `${p.id}: ${v.reason}`)
    })

  it('the sibling-target control isolates the slash: the same control on the readback target confirms', () => {
    const { input } = pinOf('38abb6944b-control-trailing-slash-sibling')
    const tr = input.tokenReadback!
    const v = evaluateAntiAbuseParity({
      ...input,
      authCustody,
      tokenReadback: {
        ...tr,
        negativeControl: { ...tr.negativeControl!, pathAndQuery: tr.readback.pathAndQuery },
      },
    })
    assert.equal(v.confirmed, true, `${v.rejectedBy} (${v.reason})`)
  })
})
