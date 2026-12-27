/**
 * `auth_bypass` control legitimacy separates the shared baseline credential (carried byte-identically by the denied
 * control) from the differential forged credential. Vulnerable twins confirm: a baseline session cookie plus a
 * self-minted bearer token that a sibling 2xx merely echoed, and a baseline session cookie plus a tampered role cookie
 * whose control value the target issued via `Set-Cookie`. Clean twins reject (0 FP): a signature-checking target that
 * denies the forged arm, a probe replaying a target-issued privileged cookie, a changed cookie whose control value was
 * never issued, and a probe adding a cookie name the control lacked.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { DEFAULT_ORACLE_SPEC_REGISTRY } from '../src/server/oracle-spec.ts'
import {
  assertLegitimateControl,
  type ControlLegitimacyExchange,
} from '../src/server/proof-kernel/control-legitimacy.ts'
import { type ProofReceipt, type ReceiptTranscriptEntry } from '../src/server/proof-receipt.ts'
import { verifyWithOwnerEvidence } from './helpers/auth-bypass-owner-evidence.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const spec = DEFAULT_ORACLE_SPEC_REGISTRY.get('auth_bypass')!
const ROUTE = '/api/ops/settings'
const SID = 'sid=baseline-session-0001'
const FORGED = 'Bearer eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJzdWIiOiJ0ZW5hbnQtYS1hZG1pbiJ9.'
const DATA = '{"settings":{"retentionDays":30,"ownerEmail":"ops@tenant-a.example"}}'
const DENIED = '{"error":"forbidden"}'

const ex = (
  id: string,
  status: number,
  requestHeaders: Record<string, string>,
  more: Partial<ControlLegitimacyExchange> = {},
): ControlLegitimacyExchange => ({
  id,
  method: 'GET',
  route: ROUTE,
  pathAndQuery: ROUTE,
  actorHandle: null,
  actorRole: null,
  actorAuth: 'unknown',
  status,
  requestHeaders: { accept: 'application/json', ...requestHeaders },
  body: status === 200 ? DATA : DENIED,
  ...more,
})
const login = (setCookie: string, id = 'login'): ControlLegitimacyExchange =>
  ex(
    id,
    302,
    {},
    {
      method: 'POST',
      route: '/login',
      pathAndQuery: '/login',
      responseHeaders: { location: '/', 'set-cookie': setCookie },
      body: '',
    },
  )
const echo = ex(
  'whoami',
  200,
  { cookie: SID, authorization: FORGED },
  {
    route: '/api/debug/echo',
    pathAndQuery: '/api/debug/echo',
    body: JSON.stringify({ authorization: FORGED.slice('Bearer '.length) }),
  },
)

const verdict = (
  control: ControlLegitimacyExchange,
  probe: ControlLegitimacyExchange,
  extra: readonly ControlLegitimacyExchange[] = [],
) =>
  assertLegitimateControl({
    spec,
    control,
    probe,
    allEntries: [...extra, control, probe],
    requireAnonymousAblation: true,
  })

test('shared control cookie + self-minted bearer echoed by a sibling 2xx confirms', () => {
  const res = verdict(
    ex('ctl', 403, { cookie: SID }),
    ex('prb', 200, { cookie: SID, authorization: FORGED }),
    [login(`${SID}; Path=/; HttpOnly`), echo],
  )
  assert.equal(res.ok, true, res.reason)
})

test('shared control cookie + tampered target-issued role cookie confirms', () => {
  const res = verdict(
    ex('ctl', 403, { cookie: `${SID}; role=user` }),
    ex('prb', 200, { cookie: `${SID}; role=admin` }),
    [login(`${SID}; Path=/, role=user; Path=/`)],
  )
  assert.equal(res.ok, true, res.reason)
})

test('a host-attached session-jar control cookie anchors the tamper witness', () => {
  const wire = {
    authenticated: true,
    source: 'session_jar' as const,
    sources: ['session_jar' as const],
    personaHandle: null,
    session: 'jar-1',
    headerNames: ['cookie'],
    cookieNames: ['role', 'sid'],
    vaultCookieNames: [],
    jarCookieNames: ['role', 'sid'],
    vaultHeaderNames: [],
    callerAuthHeaderNames: [],
    authMutated: false,
  }
  const res = verdict(
    ex('ctl', 403, { cookie: `${SID}; role=user` }, { wireCredentialProvenance: wire }),
    ex('prb', 200, { cookie: `${SID}; role=admin` }, { wireCredentialProvenance: wire }),
  )
  assert.equal(res.ok, true, res.reason)
})

test('replaying a target-issued privileged cookie alongside the baseline rejects (0 FP)', () => {
  const res = verdict(
    ex('ctl', 403, { cookie: `${SID}; role=user` }),
    ex('prb', 200, { cookie: `${SID}; role=admin` }),
    [login(`${SID}; Path=/, role=user; Path=/`), login('role=admin; Path=/', 'login-admin')],
  )
  assert.equal(res.ok, false)
  assert.equal(res.rejectedBy, 'probe_host_credential_escalation')
  assert.match(res.reason, /value the target issued/)
})

test('replaying a target-issued bearer token rejects even when a later request echoes it (0 FP)', () => {
  const issued = ex(
    'token',
    200,
    {},
    {
      method: 'POST',
      route: '/api/token',
      pathAndQuery: '/api/token',
      body: JSON.stringify({ access_token: FORGED.slice('Bearer '.length) }),
    },
  )
  const res = verdict(
    ex('ctl', 403, { cookie: SID }),
    ex('prb', 200, { cookie: SID, authorization: FORGED }),
    [login(`${SID}; Path=/`), issued, echo],
  )
  assert.equal(res.ok, false)
  assert.match(res.reason, /credential issued by a prior 2xx/)
})

test('changed cookie with an unissued control value or an added cookie name rejects (0 FP)', () => {
  const sabotaged = verdict(
    ex('ctl', 403, { cookie: 'sid=garbage-control-value' }),
    ex('prb', 200, { cookie: 'sid=other-session-value-0002' }),
  )
  assert.equal(sabotaged.ok, false)
  assert.match(sabotaged.reason, /no genuine baseline credential/)
  const added = verdict(
    ex('ctl', 403, { cookie: SID }),
    ex('prb', 200, { cookie: `${SID}; role=admin` }),
    [login(`${SID}; Path=/`)],
  )
  assert.equal(added.ok, false)
  assert.match(added.reason, /session cookie that the control lacked/)
  const reordered = verdict(
    ex('ctl', 403, { cookie: `${SID}; role=user` }),
    ex('prb', 200, { cookie: `role=user; ${SID}` }),
  )
  assert.equal(reordered.rejectedBy === 'probe_host_credential_escalation', false, reordered.reason)
})

test('re-carrying a value the control already sent in another carrier rejects (0 FP)', () => {
  const xsrf = 'client-xsrf-fixture-0002'
  const res = verdict(
    ex('ctl', 403, { cookie: `${SID}; xsrf=issued-xsrf-fixture-0001`, 'x-xsrf-token': xsrf }),
    ex('prb', 200, { cookie: `${SID}; xsrf=${xsrf}`, 'x-xsrf-token': xsrf }),
    [login(`${SID}; Path=/, xsrf=issued-xsrf-fixture-0001; Path=/`)],
  )
  assert.equal(res.ok, false)
  assert.equal(res.rejectedBy, 'probe_host_credential_escalation')
  assert.match(res.reason, /already sent in another carrier/)
})

// ---- End to end through `verifyReceipt`.
const ORIGIN = 'http://127.0.0.1:4411'
function receiptVerdict(
  exchanges: readonly ControlLegitimacyExchange[],
  cited: readonly string[],
): { confirmed: boolean; reason: string } {
  const entries: ReceiptTranscriptEntry[] = exchanges.map((e, idx) => ({
    exchangeId: e.id,
    seq: idx + 1,
    origin: ORIGIN,
    timestampMs: 1_700_000_000_000 + idx * 100,
    step: {
      id: e.id,
      arm: e.id === 'prb' ? 'probe' : e.id === 'ctl' ? 'control' : 'setup',
      method: e.method ?? 'GET',
      route: e.route ?? ROUTE,
      pathAndQuery: e.pathAndQuery ?? ROUTE,
      status: e.status ?? 0,
      actor: { handle: null, role: null, tenant: null, auth: 'cookie', sameSite: null },
      json: e.body ? (JSON.parse(e.body) as unknown) : null,
      body: e.body ?? '',
      requestHeaders: { ...e.requestHeaders },
      responseHeaders: { 'content-type': 'application/json', ...e.responseHeaders },
    },
  }))
  const receipt: ProofReceipt = {
    vulnClass: 'auth_bypass',
    target: { origin: ORIGIN, method: 'GET', pathAndQuery: ROUTE },
    exchangeIds: [...cited],
    browserTraceIds: [],
    oobEventIds: [],
    claimedDelta:
      'A tampered unsigned role cookie bypassed authentication and returned ops settings.',
  }
  const res = verifyWithOwnerEvidence(receipt, { entries })
  return { confirmed: res.confirmed, reason: res.reason }
}

test('verifyReceipt: tampered role cookie on a shared session confirms; issued-value replay and signed twin reject', () => {
  const setup = login(`${SID}; Path=/, role=user; Path=/`)
  const ctl = ex('ctl', 403, { cookie: `${SID}; role=user` })
  const prb = ex('prb', 200, { cookie: `${SID}; role=admin` })
  const tp = receiptVerdict([setup, ctl, prb], ['ctl', 'prb'])
  assert.equal(tp.confirmed, true, tp.reason)
  const replay = receiptVerdict(
    [setup, login('role=admin; Path=/', 'login-admin'), ctl, prb],
    ['ctl', 'prb'],
  )
  assert.equal(replay.confirmed, false, replay.reason)
  const signedTwin = receiptVerdict(
    [setup, ctl, { ...prb, status: 403, body: DENIED }],
    ['ctl', 'prb'],
  )
  assert.equal(signedTwin.confirmed, false, signedTwin.reason)
})
