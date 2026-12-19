/**
 * kernel-r305 P0 (R3-05) canonical refusal: a REST `302` to a login page carries a code-basis `auth_redirect` denied
 * reading but no typed structured denial error. It stays a refusal (an anonymous replay redirected to login was not
 * served), yet reads `untyped_denial`, never `auth_denied`, so a benign session-rotating form login whose baseline B or
 * negative control N is a login-page redirect no longer confirms `denied_transition_readback`; wire-denied twins confirm.
 * Rejecting FP corpus pin: `tests/parity/corpus/kr305-auth-state-machine-login-redirect-not-authz-denial-76deb9a5cfcb-fp.json`.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
import { buildEvidenceFactGraph, type RawFactExchangeInput } from '../src/server/kernel/index.ts'
import {
  type AuthStateMachineClaim,
  evaluateAuthStateMachineOracle,
} from '../src/server/kernel/oracles/auth-state-machine.ts'
import {
  exchangeRefusal,
  isRefusedExchange,
} from '../src/server/kernel/support/canonical-refusal.ts'

interface PinCase {
  readonly id: string
  readonly expected: { readonly confirmed: boolean; readonly rejectedBy?: string }
  readonly exchanges: readonly RawFactExchangeInput[]
  readonly claim: AuthStateMachineClaim
}
const CASE = JSON.parse(
  readFileSync(
    new URL(
      './parity/corpus/kr305-auth-state-machine-login-redirect-not-authz-denial-76deb9a5cfcb-fp.json',
      import.meta.url,
    ),
    'utf8',
  ),
) as {
  readonly side: string
  readonly expected: { readonly confirmed: boolean }
  readonly canonicalRefusalPins: readonly PinCase[]
}
const graphOf = (c: PinCase) =>
  buildEvidenceFactGraph({ exchanges: c.exchanges, mintedCanaries: [] })
const pin = (id: string): PinCase => {
  const c = CASE.canonicalRefusalPins.find(p => p.id === id)
  assert.ok(c, id)
  return c
}

test('@kernel kernel-r305 corpus: login-page redirect B / N arms reject, wire-denied twin confirms', () => {
  assert.equal(CASE.side, 'fp')
  assert.equal(CASE.expected.confirmed, false)
  const pins = CASE.canonicalRefusalPins
  assert.ok(pins.some(c => c.expected.confirmed) && pins.some(c => !c.expected.confirmed))
  for (const c of pins) {
    const res = evaluateAuthStateMachineOracle({ graph: graphOf(c), claim: c.claim })
    assert.equal(res.confirmed, c.expected.confirmed, `${c.id}: ${res.rejectedBy} ${res.reason}`)
    if (c.expected.rejectedBy) assert.equal(res.rejectedBy, c.expected.rejectedBy, c.id)
  }
})

test('@kernel kernel-r305: an untyped 302 login redirect is a refusal but never an attested authz denial', () => {
  const g = graphOf(pin('form-login-redirect-baseline-and-control'))
  for (const id of ['base', 'ctl']) {
    const f = g.exchanges.find(x => x.exchangeId === id)
    assert.ok(f, id)
    assert.equal(f.status, 302)
    assert.equal(f.hasTypedDenialError, false)
    assert.equal(exchangeRefusal(f), 'untyped_denial', id)
    assert.equal(isRefusedExchange(f), true, id)
  }
  const wire = graphOf(pin('wire-denied-baseline-and-control-tp-twin')).exchanges
  assert.ok(wire.filter(x => x.status === 403).every(x => exchangeRefusal(x) === 'auth_denied'))
})

// R3-05 review pin: a Server Action login bounce (no-JS 303 Location, fetch-mode x-action-redirect on 303 / 200) carries
// the next-action typed structured denial flag, yet is a login / IdP bounce: never an attested authz denial of N.
const SA = JSON.parse(
  readFileSync(
    new URL(
      './parity/corpus/kr305-auth-state-machine-server-action-login-bounce-not-authz-denial-fp.json',
      import.meta.url,
    ),
    'utf8',
  ),
) as typeof CASE

test('@kernel kernel-r305 review: a Server Action login-bounce control rejects, wire-denied twin confirms', () => {
  assert.equal(SA.side, 'fp')
  assert.equal(SA.expected.confirmed, false)
  assert.ok(SA.canonicalRefusalPins.some(c => c.expected.confirmed))
  for (const c of SA.canonicalRefusalPins) {
    const g = graphOf(c)
    const res = evaluateAuthStateMachineOracle({ graph: g, claim: c.claim })
    assert.equal(res.confirmed, c.expected.confirmed, `${c.id}: ${res.rejectedBy} ${res.reason}`)
    if (c.expected.rejectedBy) assert.equal(res.rejectedBy, c.expected.rejectedBy, c.id)
    if (c.expected.confirmed) continue
    const ctl = g.exchanges.find(x => x.exchangeId === 'ctl')
    assert.ok(ctl, c.id)
    assert.equal(ctl.transport, 'next-action', c.id)
    assert.equal(ctl.hasTypedDenialError, true, c.id)
    assert.equal(exchangeRefusal(ctl), 'untyped_denial', c.id)
    assert.equal(isRefusedExchange(ctl), true, c.id)
  }
})
