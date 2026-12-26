// @kernel
/**
 * Scrubbed live credential headers never prove principal sameness or distinctness in `kernel/oracles/`.
 *
 * A live broker capture scrubs the credential header plane (`authorization: [redacted]`, or one normalized value shared
 * by every principal), so a raw `credKey` / `credParity(...) !== 'same'` reads two principals as one session, or an
 * unkeyed plane (`none` / `unknown`) as a distinct one. Principal identity is the sealed broker custody atoms
 * (`principalCredParity`) or the host-recorded broker fingerprint; nothing else isolates or binds a session.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import type { WireBindingHmac } from '../src/server/core/ports/kernel-host-ports.ts'
import { buildEvidenceFactGraph } from '../src/server/kernel/fact-graph/builder.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import {
  evaluateAuthStateMachineOracle,
  type AuthStateMachineClaim,
} from '../src/server/kernel/oracles/auth-state-machine.ts'

type Raw = RawFactExchangeInput
/** Sealed broker custody of one persona's injected session credential (run-scoped HMAC atoms). */
const custody = (persona: string, session = persona): Raw['wireAuthCustody'] => {
  const valueHmac = `hmac-${session}` as WireBindingHmac
  return {
    kind: 'projected',
    custody: {
      wireCredentialAtoms: [{ carrier: 'header', name: 'authorization', valueHmac }],
      setCookieTransitions: [],
      livenessAblatedAtomHmac: null,
      hostPersonaBinding: { kind: 'persona', personaHandle: persona, atomHmacs: [valueHmac] },
    },
  }
}
const raw = (id: string, seq: number, over: Partial<Raw> = {}): Raw => ({
  exchangeId: id,
  seq,
  origin: 'https://app.test',
  method: 'GET',
  pathAndQuery: '/api/me',
  status: 200,
  responseBody: '{}',
  ...over,
})

// ------------------------------------------------------------------------------------------------
// auth-state-machine: one scrubbed header plane over distinct sealed custody principals
// ------------------------------------------------------------------------------------------------
/** Synthetic fill: a broker-normalized credential plane, identical bytes for every principal on the wire record. */
const NORMALIZED = { authorization: 'Bearer broker-normalized-session' }
const asm = (
  id: string,
  seq: number,
  method: string,
  path: string,
  status: number,
  session: string,
  req?: unknown,
  res?: unknown,
): Raw =>
  raw(id, seq, {
    method,
    pathAndQuery: path,
    status,
    actorPersona: 'mallory',
    requestHeaders: NORMALIZED,
    wireAuthCustody: custody('mallory', session),
    ...(req === undefined ? {} : { requestBody: JSON.stringify(req), requestJson: req }),
    responseBody: JSON.stringify(res ?? {}),
    responseJson: res ?? {},
  })
const claim: AuthStateMachineClaim = {
  attackerPrincipal: 'mallory',
  baselineExchangeId: 'base',
  transitionExchangeId: 'step',
  controlExchangeId: 'ctl',
  readbackExchangeId: 'read',
  flawedParameter: 'role',
}
/** The attacker persona's sealed session credential per step (`s1` / `s2`: two distinct sessions). */
const stateMachine = (who: { base: string; ctl: string; step: string; read: string }) =>
  evaluateAuthStateMachineOracle({
    graph: buildEvidenceFactGraph({
      exchanges: [
        asm('base', 1, 'GET', '/admin/settings', 403, who.base, undefined, { error: 'forbidden' }),
        asm(
          'ctl',
          2,
          'POST',
          '/invitations/accept',
          403,
          who.ctl,
          { code: 'inv-1' },
          { error: 'forbidden' },
        ),
        asm(
          'step',
          3,
          'POST',
          '/invitations/accept',
          200,
          who.step,
          { code: 'inv-1', role: 'admin' },
          { ok: true },
        ),
        asm('read', 4, 'GET', '/admin/settings', 200, who.read, undefined, { plan: 'enterprise' }),
      ],
      mintedCanaries: [],
    }),
    claim,
  })

test('auth-state-machine TP: one sealed custody principal across a normalized plane confirms', () => {
  const r = stateMachine({ base: 's1', ctl: 's1', step: 's1', read: 's1' })
  assert.equal(r.confirmed, true, `${r.rejectedBy}: ${r.reason}`)
  assert.equal(r.evidence.credentialRotated, false)
})

test('auth-state-machine FP: identical scrubbed header bytes never make distinct custody principals one session', () => {
  // The readback ran under another sealed session credential: an unattested swap, never "same credential".
  const swapped = stateMachine({ base: 's1', ctl: 's1', step: 's1', read: 's2' })
  assert.equal(swapped.confirmed, false)
  assert.equal(swapped.rejectedBy, 'credential_swap_unattested', swapped.reason)
  // The negative control ran under another session credential: it never pairs with the transition.
  const control = stateMachine({ base: 's1', ctl: 's2', step: 's1', read: 's1' })
  assert.equal(control.confirmed, false)
  assert.equal(control.rejectedBy, 'control_not_paired', control.reason)
  // The transition ran under another session credential than the denied baseline.
  const baseline = stateMachine({ base: 's2', ctl: 's1', step: 's1', read: 's1' })
  assert.equal(baseline.confirmed, false)
  assert.equal(baseline.rejectedBy, 'credential_swap_unattested', baseline.reason)
})
