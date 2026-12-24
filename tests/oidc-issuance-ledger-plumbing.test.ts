/**
 * OPUS56 E1a: the mock IdP issuance ledger reaches the prove host only as a host-signed, host-ordered snapshot. A real
 * `MockOidcProvider`'s issued code / access_token / id_token records round-trip through its `idpIssuanceLedgerPlane`,
 * a real `LabRunExtServices` binding (`planeCapturesFor` -> `LabExtPlaneCapturePort.oidc`) and the production
 * `testProveHostCore` into both the identity-binding settlement and the causal JWT producer; a tampered, re-keyed,
 * malformed or seq-gapped snapshot fails closed, and a run with no ext host captures `unbound` (verdicts untouched).
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { MockOidcProvider } from '../src/server/runtime/lab/ext-mock-oidc.ts'
import {
  captureIdpIssuanceLedger,
  idpIssuanceLedgerPlane,
  type IdpIssuanceLedger,
  type IdpIssuanceLedgerPlane,
  type SignedIdpIssuanceLedger,
} from '../src/server/runtime/lab/ext-oidc-issuance-ledger.ts'
import {
  LabRunExtServices,
  type LabExtHostPlaneCaptures,
} from '../src/server/runtime/lab/lab-run-ext-services.ts'
import { IDENTITY_BINDING_MODE } from '../src/server/verify/coding-prove/oracle-spec-authz-rows.ts'
import { settleJwtOauthBypassCausal } from '../src/server/verify/coding-prove/prove-causal-jwt-producer.ts'
import { PROOF_ROUND_IO } from '../src/server/verify/coding-prove/prove-explore.ts'
import type { ProvePlaneCapturePort } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import { openRoundSandbox } from '../src/server/verify/coding-prove/prove-host-sandbox.ts'
import { settleIdentityBindingCall } from '../src/server/verify/coding-prove/prove-identity-binding-settlement.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import { testProveHostCore } from './helpers/prove-host-test-ports.ts'
import { testRunSensorJournal } from './helpers/lab-run-sensor-journal.ts'

const ISSUER = 'http://mock-idp:8080/realm'
const REDIRECT = 'http://app.lab/callback'
const nowMs = (): number => 1_800_000_000_000

/** A real provider that issued one legacy-hint code and its access_token / id_token exchange. */
function issuingProvider(grantBudgetBytes = 256 * 1024): MockOidcProvider {
  const idp = MockOidcProvider.create(
    { issuer: ISSUER, tokenLifetimeSec: 300, grantBudgetBytes },
    nowMs,
  )
  idp.upsertClient({ clientId: 'web', clientSecret: 's3cret', redirectUris: [REDIRECT] })
  idp.upsertSubject('alice-sub', { email: 'alice@lab.test', email_verified: true })
  const query = new URLSearchParams({
    client_id: 'web',
    redirect_uri: REDIRECT,
    response_type: 'code',
    scope: 'openid email',
    login_hint: 'alice-sub',
  })
  const authorized = idp.handle({
    method: 'GET',
    path: `/realm/authorize?${query}`,
    headers: [],
    body: Buffer.alloc(0),
  })
  const location = authorized.headers.find(([k]) => k === 'location')?.[1]
  const code = location === undefined ? null : new URL(location).searchParams.get('code')
  assert.ok(code, 'authorize issues a code')
  const form = new URLSearchParams({
    grant_type: 'authorization_code',
    code,
    redirect_uri: REDIRECT,
    client_id: 'web',
    client_secret: 's3cret',
  })
  const token = idp.handle({
    method: 'POST',
    path: '/realm/token',
    headers: [],
    body: Buffer.from(form.toString()),
  })
  assert.equal(token.status, 200, token.body)
  return idp
}

const unread = (): never => assert.fail('the ledger plumbing never reads mail, sink or sensors')

/** The run's ext capture planes as a real `LabRunExtServices` binding serves them to the prove host. */
async function boundCaptures(oidc: IdpIssuanceLedgerPlane): Promise<ProvePlaneCapturePort> {
  const port: LabExtHostPlaneCaptures = {
    smtp: { list: () => [], get: unread, extractLinks: () => [], telemetry: unread },
    http: { exchanges: () => [], exchange: unread, telemetry: unread },
    sensors: {
      envelopeFor: unread,
      envelopeSince: unread,
      status: unread,
      telemetry: unread,
      watchSecret: unread,
    },
    oidc,
  }
  const services = new LabRunExtServices()
  const endpoint = { socketPath: '/nonexistent.sock', loopback: null }
  await services.bind(
    'run-e1a',
    {
      endpoints: { oidc: endpoint, smtp: endpoint, http: endpoint },
      canonical: [],
      planeCaptures: port,
      sensorJournal: testRunSensorJournal(),
      close: async () => undefined,
    },
    {
      containers: [],
      docker: async () => '',
      fsSentinelRoots: [],
      attachDbWireJournal: () => () => undefined,
    },
  )
  const captures = services.planeCapturesFor('run-e1a')
  if (captures.kind !== 'bound') return assert.fail(captures.reason)
  return captures
}

const tampered = (
  signed: SignedIdpIssuanceLedger,
  ledger: Record<string, unknown>,
): SignedIdpIssuanceLedger => ({ ...signed, ledger: ledger as unknown as IdpIssuanceLedger })

describe('host-signed mock IdP issuance ledger plane', () => {
  it('round-trips the provider records in host seq order through LabExtPlaneCapturePort', async () => {
    const idp = issuingProvider()
    const capture = captureIdpIssuanceLedger(await boundCaptures(idpIssuanceLedgerPlane(idp)))
    assert.equal(capture.kind, 'captured')
    if (capture.kind !== 'captured') return
    assert.equal(capture.read.kind, 'admitted')
    if (capture.read.kind !== 'admitted') return
    assert.equal(capture.read.status, 'complete')
    assert.deepEqual(capture.read.ledger, idp.snapshotIssuanceLedger())
    const kinds = capture.read.ledger.records.map(r => [r.seq, r.kind, r.consent])
    assert.deepEqual(kinds, [
      [0, 'code', 'legacy_hint'],
      [1, 'access_token', 'legacy_hint'],
      [2, 'id_token', 'legacy_hint'],
    ])
    assert.match(capture.signed.hmacSha256, /^[0-9a-f]{64}$/)
  })

  it('fails closed on a tampered, re-keyed, unsigned, malformed or seq-gapped snapshot', () => {
    const idp = issuingProvider()
    const plane = idpIssuanceLedgerPlane(idp)
    const signed = plane.signedSnapshot()
    const [first, ...rest] = signed.ledger.records
    assert.ok(first)
    const reject = (s: SignedIdpIssuanceLedger) => {
      const read = plane.read(s)
      return read.kind === 'rejected' ? read.code : `admitted:${read.status}`
    }
    assert.equal(reject(signed), 'admitted:complete')
    const forgedSub = { ...signed.ledger, records: [{ ...first, sub: 'bob-sub' }, ...rest] }
    assert.equal(reject(tampered(signed, forgedSub)), 'signature_mismatch')
    assert.equal(reject({ ...signed, hmacSha256: '' }), 'signature_mismatch')
    assert.equal(reject(idpIssuanceLedgerPlane(idp).signedSnapshot()), 'signature_mismatch')
    const extra = { ...signed.ledger, records: [{ ...first, injected: true }, ...rest] }
    assert.equal(reject(tampered(signed, extra)), 'malformed_ledger')
    const gapped = idpIssuanceLedgerPlane({
      snapshotIssuanceLedger: () => ({ ...signed.ledger, records: rest }),
    })
    const gappedRead = gapped.read(gapped.signedSnapshot())
    assert.deepEqual(gappedRead, { kind: 'rejected', code: 'host_seq_gap' })
  })

  it('reads an evicting ledger as truncated, never complete', () => {
    const full = issuingProvider().snapshotIssuanceLedger().records
    const bytes = full.reduce((sum, r) => sum + Buffer.byteLength(JSON.stringify(r)), 0)
    const idp = issuingProvider(bytes - 1)
    const plane = idpIssuanceLedgerPlane(idp)
    const read = plane.read(plane.signedSnapshot())
    assert.equal(read.kind, 'admitted')
    if (read.kind !== 'admitted') return
    assert.equal(read.ledger.evicted, 1)
    assert.equal(read.status, 'truncated')
    assert.equal(read.ledger.records[0]?.seq, read.ledger.evicted)
  })
})

function recorded(exchangeId: string, seq: number, headers: Record<string, string>) {
  const ex: RecordedProveExchange = {
    exchangeId,
    seq,
    origin: 'http://127.0.0.1:9',
    method: 'GET',
    path: '/api/me',
    pathAndQuery: '/api/me',
    query: {},
    rawRequestUrl: 'http://127.0.0.1:9/api/me',
    rawRequestHeaders: headers,
    rawRequestBody: undefined,
    requestHeaders: headers,
    requestBody: undefined,
    requestJson: undefined,
    status: 200,
    responseHeaders: {},
    responseBody: '{}',
    responseJson: {},
    actorPersona: 'alice',
    actorTenant: null,
    actorRole: null,
    credentialFingerprint: null,
    usedHandles: [],
  }
  return ex
}

/** Both settlements over one empty-or-unarmed round of a core bound to `planeCaptures`; returns the counters. */
function settleBoth(planeCaptures: ProvePlaneCapturePort): string[] {
  const counters: string[] = []
  const core = testProveHostCore({ planeCaptures, onCounter: name => counters.push(name) })
  const input = { oracle: 'auth_state_machine', script: '', mode: IDENTITY_BINDING_MODE }
  const { state } = openRoundSandbox(
    core,
    1,
    1,
    input,
    new Set(),
    new Map(),
    [],
    PROOF_ROUND_IO,
    null,
  )
  const identity = settleIdentityBindingCall(core, state, input)
  assert.equal(identity.confirmed, false)
  const probe = recorded('p', 4, { Authorization: 'Bearer a', authorization: 'Bearer b' })
  const arms = {
    baseline: recorded('b', 1, {}),
    invalidControl: recorded('c', 2, {}),
    unauthControl: recorded('u', 3, {}),
    probe,
  }
  const custody = { probeJwsSha256: null, servedJwsDigests: [] }
  const jwt = settleJwtOauthBypassCausal(core, state, arms, custody, 'alg_none')
  assert.deepEqual(jwt, { kind: 'unarmed', reason: 'header_name_repeated' })
  return counters.filter(c => c.includes('.idp_issuance.'))
}

describe('identity-binding settlement and causal JWT producer capture the signed ledger', () => {
  it('captures the bound plane as admitted in both settlement inputs', async () => {
    const captures = await boundCaptures(idpIssuanceLedgerPlane(issuingProvider()))
    assert.deepEqual(settleBoth(captures), [
      'coding_prove.identity_binding.idp_issuance.admitted.complete',
      'coding_prove.causal_jwt.idp_issuance.admitted.complete',
    ])
  })

  it('a plane whose snapshot does not verify is captured as rejected (fail closed)', async () => {
    const idp = issuingProvider()
    const plane = idpIssuanceLedgerPlane(idp)
    const foreign = idpIssuanceLedgerPlane(idp)
    const reKeyed: IdpIssuanceLedgerPlane = {
      signedSnapshot: () => foreign.signedSnapshot(),
      read: plane.read,
    }
    assert.deepEqual(settleBoth(await boundCaptures(reKeyed)), [
      'coding_prove.identity_binding.idp_issuance.rejected.signature_mismatch',
      'coding_prove.causal_jwt.idp_issuance.rejected.signature_mismatch',
    ])
  })

  it('a run with no ext host bound counts nothing and settles as before', () => {
    assert.deepEqual(settleBoth({ kind: 'unavailable', reason: 'test_no_lab_ext' }), [])
  })
})
