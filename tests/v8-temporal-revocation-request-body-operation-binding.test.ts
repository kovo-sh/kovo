/**
 * BH61 (adapter boundary): hydrated v8 records carry the recorded request body, so families comparators decode the
 * operation it names. A 2xx baseline of one GraphQL operation never proves that a 403 primary of ANOTHER operation on
 * the same POST path was revoked; the clean twin (baseline and primary run the same operation) still confirms.
 *
 * Reached through the TerminalOracleRegistry `v8_family` hydration (HostFactLog -> hydrateTemporal -> toOracleRecord),
 * not a hand-built oracle input. The composite parity corpus cannot reach it: its terminal-target control gate rejects a
 * cross-route secondary before the family runs.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { signHostRecord, type HostTranscriptEntry } from '../src/server/composite-receipt.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { TerminalOracleRegistry } from '../src/server/terminal-oracle-registry.ts'

const SIGNING_KEY = 'bh61-temporal-body-binding-signing-key'
const CAP = 'cap:hop_1:api_key'
const actor = { handle: 'alice', role: 'member', tenant: 'acme', auth: 'bearer', sameSite: null }
const gql = (name: string, kind: string, sel: string) => ({
  query: `${kind} ${name} ${sel}`,
  operationName: name,
  variables: {},
})
const ADMIN_USERS = gql('AdminUsers', 'query', '{ adminUsers { id email role } }')
const MY_PROFILE = gql('MyProfile', 'query', '{ me { id name } }')

function entry(
  id: string,
  seq: number,
  arm: 'control' | 'probe',
  pq: string,
  status: number,
  json: unknown,
  requestJson: unknown,
  caps: readonly string[] = [],
): HostTranscriptEntry {
  const raw: Omit<HostTranscriptEntry, 'hostSignature'> = {
    exchangeId: id,
    seq,
    timestampMs: 1000 + seq * 100,
    actorPersona: 'alice',
    ...(caps.length > 0 ? { consumedCapabilities: [...caps] } : {}),
    step: {
      id,
      arm,
      method: 'POST',
      route: pq,
      pathAndQuery: pq,
      status,
      actor,
      json,
      body: JSON.stringify(json),
      requestJson,
      requestHeaders: { 'content-type': 'application/json' },
      responseHeaders: { 'content-type': 'application/json' },
    },
  } as Omit<HostTranscriptEntry, 'hostSignature'>
  return { ...raw, hostSignature: signHostRecord(raw, SIGNING_KEY) }
}

function evaluate(baselineOperation: typeof ADMIN_USERS) {
  const baselineData =
    baselineOperation === ADMIN_USERS
      ? { data: { adminUsers: [{ id: 'usr_bo41', email: 'bo@acme.test', role: 'admin' }] } }
      : { data: { me: { id: 'usr_alice42', name: 'Alice' } } }
  const log = HostFactLog.fromTranscript({
    entries: [
      entry('tr-base', 1, 'control', '/graphql', 200, baselineData, baselineOperation, [CAP]),
      entry(
        'tr-rev',
        2,
        'control',
        '/graphql',
        200,
        { data: { setTheme: { ok: true } } },
        gql('UpdateTheme', 'mutation', '{ setTheme(theme: "dark") { ok } }'),
      ),
      entry(
        'tr-prim',
        3,
        'control',
        '/graphql',
        403,
        { errors: [{ message: 'forbidden', extensions: { code: 'FORBIDDEN' } }] },
        ADMIN_USERS,
        [CAP],
      ),
      entry(
        'tr-sec',
        4,
        'probe',
        '/api/v1/admin/users/search',
        200,
        { users: [{ id: 'usr_bo41', email: 'bo@acme.test', role: 'admin', phone: '+1-555-0142' }] },
        ADMIN_USERS,
        [CAP],
      ),
    ],
  })
  return new TerminalOracleRegistry().evaluate(
    log,
    {
      kind: 'v8_family',
      family: 'temporal_revocation',
      rawInput: {
        credentialKind: 'role',
        credentialHandle: CAP,
        actorId: 'alice',
        preRevocationBaseline: 'tr-base',
        revocationEvent: 'tr-rev',
        primaryDeniedCheck: 'tr-prim',
        secondarySuccess: 'tr-sec',
      },
    },
    { signingKey: SIGNING_KEY },
  )
}

test('temporal_revocation: a baseline of another GraphQL operation on the same path never proves a revocation', () => {
  const res = evaluate(MY_PROFILE)
  assert.equal(res.confirmed, false, res.reason)
  assert.match(res.reason, /revocation_event_not_a_revocation/)
})

test('temporal_revocation clean twin: a baseline of the same GraphQL operation still confirms', () => {
  const res = evaluate(ADMIN_USERS)
  assert.equal(res.confirmed, true, res.reason)
})
