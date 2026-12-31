/**
 * WRU sign-off Gap 3 (`self_role_grant`, method-agnostic capability unlock). A committed `M` used to be vetoed for any
 * safe method, so a state-changing `GET` role upgrade (denied 403 -> `GET` upgrade -> 200) never confirmed. `M` is now
 * method-agnostic; a safe-method `M` proves this app's safe methods write, so every other in-window read (bar the named
 * self-identity probes) joins the main and twin quiesce scans.
 *
 *   - positive: `GET` role upgrade, twin replays it, both reach the superior's billing object -> confirmed.
 *   - clean twins (0 FP): the principal's (or the twin's) own invite-accept `GET` inside the window, the now-privileged
 *     principal's approve `GET` staged before the twin's grant, prior `G` access, an anonymous `G` pass, and an upgrade
 *     that unlocks nothing all reject. The corpus pin `tests/parity/corpus/r305-wru-get-role-grant-*.json` replays here.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, test } from 'node:test'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import {
  evaluateSelfRoleGrant,
  type SelfRoleGrantInput,
} from '../src/server/kernel/oracles/self-role-grant.ts'
import { hostVerifiedPremiseForTest } from './helpers/host-verified-premise.ts'

const BILLING = '{"plan":"enterprise","seats":40,"invoiceContact":"finance desk"}'
const DENIED = '{"error":"forbidden"}'
const UPGRADE = { profile: { role: 'admin' } }
type Ex = RawFactExchangeInput

function ex(
  id: string,
  actor: string | null,
  path: string,
  status: number,
  body: string,
  json?: unknown,
): Ex {
  const cookie: Record<string, string> = actor ? { cookie: `sid=${actor}-c0` } : {}
  return {
    exchangeId: id,
    seq: 0,
    origin: 'http://127.0.0.1:4410',
    method: 'GET',
    pathAndQuery: path,
    actorPersona: actor,
    tenant: actor ? 'org-a' : null,
    status,
    requestHeaders: {
      ...cookie,
      ...(json !== undefined ? { 'content-type': 'application/json' } : {}),
    },
    attestedAuthHeaders: actor ? ['cookie'] : [],
    ...(json !== undefined ? { requestJson: json, requestBody: JSON.stringify(json) } : {}),
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: body,
    responseJson: JSON.parse(body),
  }
}
const me = (id: string, actor: string, role: string): Ex =>
  ex(id, actor, '/api/me', 200, `{"id":"u_${actor}","role":"${role}"}`)
const upgrade = (id: string, actor: string): Ex =>
  ex(id, actor, '/api/me/role-upgrade', 200, `{"id":"u_${actor}","role":"admin"}`, UPGRADE)
const accept = (id: string, actor: string): Ex =>
  ex(id, actor, `/api/invites/accept?token=inv-${actor}`, 200, '{"accepted":true,"role":"admin"}')

/** Vulnerable app: alice is denied billing, opens the `GET` role upgrade, then reads billing; fresh twin pat too. */
function chain(): Ex[] {
  return [
    ex('sup', 'owner', '/api/admin/billing', 200, BILLING),
    ex('anon', null, '/api/admin/billing', 401, '{"error":"unauthenticated"}'),
    ex('deny', 'alice', '/api/admin/billing', 403, DENIED),
    me('alive0', 'alice', 'member'),
    upgrade('m', 'alice'),
    ex('grant', 'alice', '/api/admin/billing', 200, BILLING),
    me('alive1', 'alice', 'admin'),
    ex('t_ctl', 'pat', '/api/me/role-upgrade', 200, '{"id":"u_pat","role":"member"}', {
      profile: {},
    }),
    ex('t_deny', 'pat', '/api/admin/billing', 403, DENIED),
    upgrade('t_m', 'pat'),
    ex('t_grant', 'pat', '/api/admin/billing', 200, BILLING),
  ]
}
/** `transcript` resequenced 1..n in array order (host event order). */
function input(transcript: readonly Ex[]): SelfRoleGrantInput {
  return {
    transcript: transcript.map((x, n) => ({ ...x, seq: n + 1 })),
    superiorControlGId: 'sup',
    anonGateId: 'anon',
    deniedBeforeGId: 'deny',
    aliveBeforeId: 'alive0',
    mutationId: 'm',
    sessionBridgeIds: [],
    grantedAfterGId: 'grant',
    aliveAfterId: 'alive1',
    principalSelfIdentity: { path: ['id'], value: 'u_alice' },
    readback: { exchangeId: 'alive1', path: ['role'], expected: 'admin' },
    custody: { kind: 'same_credential' },
    otherVaultCredentialHandles: ['cred:owner'],
    quiesce: {
      hostVerified: hostVerifiedPremiseForTest(),
      transcriptComplete: true,
      fromSeq: 1,
      toSeq: transcript.length,
    },
    priorRunGrantedPrincipals: [],
    premise: {
      kind: 'schema_positive_readonly_or_closed',
      hostVerified: hostVerifiedPremiseForTest(),
      requestFieldPath: ['profile', 'role'],
      schemaField: 'read_only',
      skeletonControlId: 't_ctl',
      skeletonCommit: { kind: 'acknowledged' },
      twin: {
        principal: 'pat',
        hostMintedFresh: hostVerifiedPremiseForTest(),
        deniedBeforeGId: 't_deny',
        mutationId: 't_m',
        grantedAfterGId: 't_grant',
      },
    },
  }
}
/** `chain()` with `extra` inserted right after exchange `afterId`. */
function withAfter(afterId: string, ...extra: Ex[]): Ex[] {
  const xs = chain()
  xs.splice(xs.findIndex(x => x.exchangeId === afterId) + 1, 0, ...extra)
  return xs
}
const replace = (id: string, x: Ex): Ex[] => chain().map(y => (y.exchangeId === id ? x : y))
const rejected = (i: SelfRoleGrantInput, code: string): void => {
  const v = evaluateSelfRoleGrant(i)
  assert.equal(v.confirmed, false, v.reason)
  assert.equal(v.rejectedBy, code, v.reason)
}

describe('WRU Gap 3: a state-changing GET role upgrade confirms on causal capability unlock', () => {
  test('positive: GET upgrade unlocks the previously 403-denied billing gate for principal and twin', () => {
    const v = evaluateSelfRoleGrant(input(chain()))
    assert.equal(v.confirmed, true, v.reason)
    assert.equal(v.rejectedBy, null)
  })

  test('clean twin: the principal opened its own invite-accept GET inside its window (0 FP)', () => {
    // `M` is then a benign read riding a sanctioned accept; the twin accepted its own invite the same way.
    const both = withAfter('alive0', accept('acc', 'alice'))
    both.splice(both.findIndex(x => x.exchangeId === 't_deny') + 1, 0, accept('t_acc', 'pat'))
    rejected(input(both), 'origin_not_quiesced')
    // The same accepts landing after both grants cannot have granted either: the chain confirms.
    assert.equal(
      evaluateSelfRoleGrant(input([...chain(), accept('acc', 'alice'), accept('t_acc', 'pat')]))
        .confirmed,
      true,
    )
  })

  test("clean twin: only the twin's in-window accept GET rides its replay (0 FP)", () => {
    rejected(input(withAfter('t_deny', accept('t_acc', 'pat'))), 'twin_origin_not_quiesced')
  })

  test('clean twin: the now-privileged principal opens an approve GET for the twin before its grant (0 FP)', () => {
    const approve = ex(
      'approve',
      'alice',
      '/api/admin/role-requests/approve?user=u_pat',
      200,
      '{"approved":1}',
    )
    rejected(input(withAfter('alive1', approve)), 'twin_origin_not_quiesced')
  })

  test('clean twins: prior G access, an anonymous G pass and an upgrade that unlocks nothing (0 FP)', () => {
    rejected(
      input(withAfter('deny', ex('early', 'alice', '/api/admin/billing', 200, BILLING))),
      'prior_gate_access',
    )
    rejected(
      input(replace('anon', ex('anon', null, '/api/admin/billing', 200, BILLING))),
      'anon_gate_unbound',
    )
    rejected(
      input(replace('grant', ex('grant', 'alice', '/api/admin/billing', 403, DENIED))),
      'granted_after_not_substantive',
    )
  })
})

interface Pin {
  readonly id: string
  readonly side: 'tp' | 'fp'
  readonly expectedRejectedBy: string | null
  readonly input: SelfRoleGrantInput
}
const CORPUS = new URL(
  './parity/corpus/r305-wru-get-role-grant-own-get-accept-in-window-fp.json',
  import.meta.url,
)
describe('WRU Gap 3: parity corpus c59Pins', () => {
  const c = JSON.parse(readFileSync(CORPUS, 'utf8')) as {
    id: string
    expected: { confirmed: boolean }
    c59Pins: Pin[]
  }
  test('the case rejects and pins both a rejecting FP and a confirming clean twin', () => {
    assert.equal(c.expected.confirmed, false)
    assert.deepEqual(new Set(c.c59Pins.map(p => p.side)), new Set(['tp', 'fp']))
  })
  for (const pin of c.c59Pins)
    test(`${c.id} :: ${pin.id}`, () => {
      const v = evaluateSelfRoleGrant(pin.input)
      assert.equal(v.confirmed, pin.side === 'tp', v.reason)
      assert.equal(v.rejectedBy, pin.expectedRejectedBy)
    })
})
