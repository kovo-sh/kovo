/**
 * Post-merge P0 `kernel-r305-c107-w0-anti-abu-7bc37d4ea5c3-p0-af23b007e6` (R3-05, `anti-abuse-envelope.ts`
 * `bodyTokenLive`): body-token liveness must never credit on a readback alone. The reviewed landing credited any
 * later non-login, non-public readback carrying the control's body token whose `ok` named the principal, with no
 * control readback that lacks the token. Current main closes it causally (`anti-abuse-readback-control.ts`): credit
 * needs the host negative control (only the token slot swapped) to be refused with a typed credential denial AND the
 * byte-identical liveness replay to name the principal again. This pins every missing or failing bracket arm.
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
import {
  evaluateAntiAbuseParity,
  type AntiAbuseExchange,
  type AntiAbuseParityInput,
} from '../src/server/kernel/index.ts'
import { withLivenessReplay } from './helpers/anti-abuse-negative-control.ts'

const ORIGIN = 'https://auth.example.test'
const authCustody = freezeObservedAuthCustodyFacts({
  verifiedLoginTargets: [{ origin: ORIGIN, method: 'POST', path: '/api/v1/auth/login' }],
  attestedPrincipalValues: [attestPrincipalValue('alice@example.test')],
  authLifecycleNamespaces: ['cookie:sid', 'header:authorization'],
  idpOrigins: [],
  publicRoutes: [],
})

type PinInput = Omit<AntiAbuseParityInput, 'authCustody'>
const corpus = JSON.parse(
  readFileSync(
    join(
      resolve(dirname(fileURLToPath(import.meta.url)), '..'),
      'tests/parity/corpus/r305-anti-abuse-provenance-token-ignoring-readback-fp.json',
    ),
    'utf8',
  ),
) as { provenancePins: { id: string; input: PinInput }[] }
const twinPin = corpus.provenancePins.find(
  p => p.id === 'provenance-me-readback-negative-control-refused',
)
assert.ok(twinPin, 'confirming token-bound twin pin is present')
const twin = withLivenessReplay(twinPin.input)
const bracket = twin.tokenReadback!
assert.ok(bracket.negativeControl && bracket.livenessReplay)

const run = (tokenReadback: NonNullable<PinInput['tokenReadback']>) =>
  evaluateAntiAbuseParity({ ...twin, authCustody, tokenReadback })
const answeredLike = (arm: AntiAbuseExchange, as: AntiAbuseExchange): AntiAbuseExchange => ({
  ...arm,
  status: as.status,
  responseHeaders: as.responseHeaders,
  responseBody: as.responseBody,
})

describe('anti_abuse_parity body-token liveness needs a refused negative control (@kernel)', () => {
  it('the token-bound twin with its full host bracket confirms', () => {
    const v = run(bracket)
    assert.equal(v.confirmed, true, `${v.rejectedBy} (${v.reason})`)
  })

  it('a readback with no negative control (no control without the token) never credits', () => {
    const v = run({ ...bracket, negativeControl: null })
    assert.equal(v.confirmed, false, v.reason)
  })

  it('a token-ignoring route (the control answers like the readback) never credits', () => {
    const v = run({
      ...bracket,
      negativeControl: answeredLike(bracket.negativeControl!, bracket.readback),
    })
    assert.equal(v.confirmed, false, v.reason)
  })

  it('a missing or refused liveness replay (a per-client block) never credits', () => {
    for (const livenessReplay of [
      null,
      answeredLike(bracket.livenessReplay!, bracket.negativeControl!),
    ]) {
      const v = run({ ...bracket, livenessReplay })
      assert.equal(v.confirmed, false, v.reason)
    }
  })
})
