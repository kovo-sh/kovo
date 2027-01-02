/**
 * A recorded token-bound readback round with its full host bracket, and the same round with one bracket arm missing or
 * answered alike. No Tier-1 evaluator credits body-token liveness any more: each is left open for the Tier-2 policy review.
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
import type {
  AntiAbuseExchange,
  AntiAbuseParityInput,
} from '../src/server/verify/coding-prove/oracles/anti-abuse-parity.variant.ts'
import {
  assertAntiAbuseUnconfirmable,
  withLivenessReplay,
} from './helpers/anti-abuse-negative-control.ts'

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
assert.ok(twinPin, 'token-bound twin pin is present')
const twin = withLivenessReplay(twinPin.input)
const bracket = twin.tokenReadback!
assert.ok(bracket.negativeControl && bracket.livenessReplay)

const unconfirmable = (tokenReadback: NonNullable<PinInput['tokenReadback']>) =>
  assertAntiAbuseUnconfirmable({ ...twin, authCustody, tokenReadback })
const answeredLike = (arm: AntiAbuseExchange, as: AntiAbuseExchange): AntiAbuseExchange => ({
  ...arm,
  status: as.status,
  responseHeaders: as.responseHeaders,
  responseBody: as.responseBody,
})

describe('a body-token readback bracket is unconfirmable (@kernel)', () => {
  it('the token-bound twin with its full host bracket, which used to confirm', () => {
    unconfirmable(bracket)
  })

  it('a missing negative control, or one answered like the readback', () => {
    unconfirmable({ ...bracket, negativeControl: null })
    const negativeControl = answeredLike(bracket.negativeControl!, bracket.readback)
    unconfirmable({ ...bracket, negativeControl })
  })

  it('a missing or refused liveness replay', () => {
    const refused = answeredLike(bracket.livenessReplay!, bracket.negativeControl!)
    for (const livenessReplay of [null, refused]) unconfirmable({ ...bracket, livenessReplay })
  })
})
