/**
 * BH76 (@kernel): `authority_twin_mass_assign` after-readback reflection. REST readbacks group on origin + path +
 * canonical query only, so an after-readback whose OWN request carries the attacker value (a header or a GET body)
 * can echo it at the restricted read path on a clean app. That is reflection, not persistence: veto it like the
 * csrf / step-up siblings. The plain after-readback twin still confirms.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import {
  type AuthorityTwinMassAssignInput,
  evaluateAuthorityTwinMassAssign,
} from '../src/server/kernel/oracles/protocol-state.ts'
import { readOnlyPremises } from './helpers/mass-assign-premise.ts'
import { hostVerifiedPremiseForTest } from './helpers/host-verified-premise.ts'

const CANARY = 'kovo-pp-canary-7e20b4c19d'
const ORIGIN = 'https://app.example.test'
const who = { principalId: 'mallory', credentialFingerprint: 'fp-mallory' }
const arm = (exchangeId: string, seq: number, method: string, extra: Record<string, unknown>) => ({
  exchangeId,
  seq,
  origin: ORIGIN,
  method,
  pathAndQuery: '/api/v1/profile',
  status: 200,
  // An observed empty request header plane unless the arm records its own (never an unrecorded one).
  requestHeaders: {},
  ...who,
  ...extra,
})

function ppInput(afterRequest: Record<string, unknown>): AuthorityTwinMassAssignInput {
  return {
    vulnClass: 'prototype_pollution',
    restrictedWritePath: ['__proto__', 'nickname'],
    restrictedReadPath: ['nickname'],
    attackerValue: CANARY,
    benignFieldPath: ['theme'],
    benignValue: 'dark',
    beforeReadback: arm('pp-before', 1, 'GET', { responseJson: { theme: 'light' } }),
    benignControlWrite: arm('pp-benign', 2, 'PATCH', {
      requestJson: { theme: 'dark' },
      responseJson: { ok: true },
    }),
    cleanTwinReadback: arm('pp-twin', 3, 'GET', { responseJson: { theme: 'dark' } }),
    probeWrite: arm('pp-probe', 4, 'PATCH', {
      requestJson: JSON.parse(`{"__proto__":{"nickname":"${CANARY}"}}`),
      responseJson: { ok: true },
    }),
    transcript: [],
    afterReadback: arm('pp-after', 5, 'GET', {
      responseJson: { theme: 'dark', nickname: CANARY },
      ...afterRequest,
    }),
  } as unknown as AuthorityTwinMassAssignInput
}

const ECHO = 'authority_twin_mass_assign_after_readback_echo'

describe('mass-assign after-readback request echo (@kernel)', () => {
  it('prototype pollution: an after-readback carrying the canary in a header is reflection', () => {
    const v = evaluateAuthorityTwinMassAssign(
      ppInput({ requestHeaders: { 'x-display-name': CANARY } }),
    )
    assert.equal(v.confirmed, false)
    assert.equal(v.rejectedBy, ECHO)
  })

  it('prototype pollution: an after-readback carrying the canary in a GET body is reflection', () => {
    const v = evaluateAuthorityTwinMassAssign(ppInput({ requestJson: { nickname: CANARY } }))
    assert.equal(v.confirmed, false)
    assert.equal(v.rejectedBy, ECHO)
  })

  it('clean twin: a plain after-readback still confirms prototype pollution', () => {
    const v = evaluateAuthorityTwinMassAssign(ppInput({}))
    assert.equal(v.confirmed, true, `${v.rejectedBy}: ${v.reason}`)
  })

  const ma = (afterExtra: Record<string, unknown>): AuthorityTwinMassAssignInput =>
    ({
      vulnClass: 'mass_assignment',
      restrictedWritePath: ['role'],
      restrictedReadPath: ['role'],
      attackerValue: 'auditor',
      benignFieldPath: ['theme'],
      benignValue: 'dark',
      beforeReadback: arm('ma-before', 1, 'GET', {
        responseJson: { theme: 'light', role: 'user' },
      }),
      benignControlWrite: arm('ma-benign', 2, 'PATCH', {
        requestJson: { theme: 'dark' },
        responseJson: { ok: true },
      }),
      cleanTwinReadback: arm('ma-twin', 3, 'GET', {
        responseJson: { theme: 'dark', role: 'user' },
      }),
      probeWrite: arm('ma-probe', 4, 'PATCH', {
        requestJson: { role: 'auditor' },
        responseJson: { ok: true },
      }),
      afterReadback: arm('ma-after', 5, 'GET', {
        responseJson: { theme: 'dark', role: 'auditor' },
        ...afterExtra,
      }),
      transcript: [],
      writerAuthority: {
        hostVerified: hostVerifiedPremiseForTest(),
        principalId: 'mallory',
        privilege: 'low_priv',
      },
      restrictedFieldPremise: readOnlyPremises('PATCH', '/api/v1/profile', ['role'])[0],
    }) as unknown as AuthorityTwinMassAssignInput

  it('mass assignment: an after-readback whose GET body carries the value is reflection', () => {
    const v = evaluateAuthorityTwinMassAssign(ma({ requestJson: { role: 'auditor' } }))
    assert.equal(v.rejectedBy, ECHO)
  })

  it('mass assignment: an after-readback whose header carries the value is reflection', () => {
    const v = evaluateAuthorityTwinMassAssign(ma({ requestHeaders: { 'x-role': 'auditor' } }))
    assert.equal(v.rejectedBy, ECHO)
  })

  it('clean twin: mass assignment with a plain after-readback still confirms', () => {
    const v = evaluateAuthorityTwinMassAssign(ma({}))
    assert.equal(v.confirmed, true, `${v.rejectedBy}: ${v.reason}`)
  })

  it('a percent-encoded header carrier or any extra read body (nested / escaped) is reflection', () => {
    const encoded = encodeURIComponent(CANARY.toUpperCase()).replace(/-/g, '%2D')
    const nested = JSON.stringify({ n: CANARY }).replace(/k/g, '\\u006b')
    for (const after of [
      { requestHeaders: { cookie: `sid=abc; pref=${encoded}` } },
      { requestJson: { wrapped: nested } },
      { requestJson: { unrelated: 'x' } },
    ]) {
      const v = evaluateAuthorityTwinMassAssign(ppInput(after))
      assert.equal(v.rejectedBy, ECHO, JSON.stringify(Object.keys(after)))
    }
  })

  it('percent-escaped capitals fold after decoding; a malformed escape in a changed header vetoes', () => {
    const upperEscaped = CANARY.replace(/kovo/, '%4B%4F%56%4F')
    const lenient = `pref=${CANARY.replace(/k/g, '%6B')}%ZZ`
    for (const h of [{ 'x-display-name': upperEscaped }, { cookie: lenient }]) {
      const v = evaluateAuthorityTwinMassAssign(ppInput({ requestHeaders: h }))
      assert.equal(v.rejectedBy, ECHO, JSON.stringify(h))
    }
  })

  const typed = (
    afterHeaders: Record<string, string>,
    shared: Record<string, string> = {},
    afterTarget = '/api/v1/profile',
  ): AuthorityTwinMassAssignInput => {
    const base = ma({}) as unknown as Record<string, Record<string, unknown>>
    const read = (id: string, seq: number, tier: number, extra = {}) =>
      arm(id, seq, 'GET', { responseJson: { theme: seq === 1 ? 'light' : 'dark', tier }, ...extra })
    return {
      ...base,
      restrictedWritePath: ['tier'],
      restrictedReadPath: ['tier'],
      attackerValue: 9,
      beforeReadback: read('ma-before', 1, 1, { requestHeaders: shared }),
      cleanTwinReadback: read('ma-twin', 3, 1, { requestHeaders: shared }),
      probeWrite: { ...base['probeWrite'], requestJson: { tier: 9 } },
      afterReadback: read('ma-after', 5, 9, {
        requestHeaders: { ...shared, ...afterHeaders },
        pathAndQuery: afterTarget,
      }),
      restrictedFieldPremise: readOnlyPremises('PATCH', '/api/v1/profile', ['tier'])[0],
    } as unknown as AuthorityTwinMassAssignInput
  }

  it('a typed scalar carried as a whole header token is reflection (coercing readers)', () => {
    const carriers: Record<string, string>[] = [{ 'x-tier': '9' }, { cookie: 'sid=abc; tier=9' }]
    for (const h of carriers) {
      const v = evaluateAuthorityTwinMassAssign(typed(h))
      assert.equal(v.rejectedBy, ECHO, JSON.stringify(h))
    }
  })

  it('clean twin: a typed scalar only inside an unrelated header token still confirms', () => {
    // c60-96d53360f6: the cookie rides every readback (an after-readback adding an unattested cookie never binds), and
    // COUNCIL-ARM-IDENTITY W1-KERNEL: so does the vendor `Accept` (a one-sided `Accept` never binds a read pairing).
    const v = evaluateAuthorityTwinMassAssign(
      typed({}, { cookie: 'sid=a9b', accept: 'application/vnd.a9b+json' }),
    )
    assert.equal(v.confirmed, true, `${v.rejectedBy}: ${v.reason}`)
    // Verdict flip (Option A): a cookie only the after-readback carries is an unattested credential-plane change.
    const added = evaluateAuthorityTwinMassAssign(
      typed({ cookie: 'sid=a9b', accept: 'application/json' }),
    )
    assert.equal(added.rejectedBy, ECHO)
  })

  it('coerced token forms, a JSON-shaped header and an extra target param are reflection', () => {
    const coerced: Record<string, string>[] = [{ 'x-tier': '9.0' }, { 'x-filter': '{"tier":9}' }]
    for (const h of coerced) {
      assert.equal(evaluateAuthorityTwinMassAssign(typed(h)).rejectedBy, ECHO, JSON.stringify(h))
    }
    // REST groups readbacks on the canonical query already (non-REST target parity: review2 corpus case).
    const v = evaluateAuthorityTwinMassAssign(typed({}, {}, '/api/v1/profile?tier=9'))
    assert.equal(v.confirmed, false)
  })

  it('clean twin: a header token shared with the before-readback is not an echo source', () => {
    const shared = { 'x-tier': '9', cookie: 'sid=abc; tier=9' }
    const v = evaluateAuthorityTwinMassAssign(typed({}, shared))
    assert.equal(v.confirmed, true, `${v.rejectedBy}: ${v.reason}`)
  })
})
