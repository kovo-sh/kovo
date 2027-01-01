import { custodyHeaderMap } from '../src/server/boundary/custody/vault-bundle.ts'
import assert from 'node:assert/strict'
import test from 'node:test'

import { createSecretNeedleBuilder } from '../src/server/boundary/custody/vault-secret-needles.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault-types.ts'
import type { Grant } from '../src/server/boundary/transport/broker.ts'
import { redactExactValues } from '../src/server/redact.ts'
import { selectWireLeads } from '../src/server/verify/leads/lead-admission.ts'
import { hostDrawOf } from '../src/server/verify/policy-corroboration/host-draw.ts'
import { NO_RUN_AUTHORITY } from '../src/server/verify/policy-corroboration/state-pollution.ts'
import { selectUnifiedReviewCandidates } from '../src/server/verify/policy-corroboration/unified-intake.ts'
import {
  sanitizeKernelInputSnapshot,
  type KernelInputSnapshotV1,
  type KisFact,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { storedLeadOf } from '../src/server/verify/leads/stored-lead-projection.ts'
import { leadWitness, leadWitnessesOf } from './helpers/lead-witness.ts'
import { NO_SOURCE_FACTS, SENSOR_SAW_MUTATION } from './helpers/review-offer.ts'
import { SealedRunBroker } from './helpers/sealed-run-broker.ts'

// Synthetic benign fixture values only.
const BEARER = 'kovo-test-bearer-3f9a7c21d4e8'
const COOKIE_SID = 'kovo-test-sid-91be47c0aa52'

function persona(overrides: Partial<ResolvedPersona>): ResolvedPersona {
  return {
    id: `p-${overrides.handle ?? 'x'}`,
    handle: 'principal_a',
    roleLabel: 'admin',
    originAllowlist: ['http://127.0.0.1:1'],
    authKind: 'bearer',
    headerName: null,
    secret: BEARER,
    canaryMarkers: [],
    ...overrides,
  }
}

function needlesFor(...personas: ResolvedPersona[]) {
  const builder = createSecretNeedleBuilder()
  for (const p of personas) builder.addPersona(p, { refreshFromDisk: false })
  return builder.build()
}

test('persona role labels stay readable while real credentials are scrubbed', () => {
  const secrets = needlesFor(
    persona({
      extraHeaders: custodyHeaderMap({ 'X-Role': 'admin', 'x-api-key': 'kovo-test-key-55d1e0' }),
    }),
    persona({
      handle: 'principal_b',
      roleLabel: 'viewer',
      authKind: 'cookie',
      secret: `role=viewer; sid=${COOKIE_SID}`,
    }),
  )
  const values = secrets.map(s => s.value)
  for (const label of ['admin', 'viewer', 'principal_a', 'principal_b']) {
    assert.ok(!values.includes(label), `identity label ${label} must not be an exact needle`)
  }

  const text = `principal_a has role admin (Bearer ${BEARER}); principal_b role viewer sid=${COOKIE_SID}; key kovo-test-key-55d1e0`
  const once = redactExactValues(text, secrets)
  assert.match(once, /principal_a has role admin/)
  assert.match(once, /principal_b role viewer/)
  for (const secret of [BEARER, COOKIE_SID, 'kovo-test-key-55d1e0']) {
    assert.ok(!once.includes(secret), 'credential value leaked')
  }
  assert.ok(once.includes('[persona:principal_a:secret]'))
  assert.ok(once.includes('[persona:principal_b:secret]'))
  assert.equal(redactExactValues(once, secrets), once)
})

test('redaction never re-wraps an emitted persona placeholder', () => {
  // Primary credentials that are substrings of the default placeholder grammar.
  for (const secret of ['principal', 'secret', 'persona', 'cipal_a:s']) {
    const secrets = needlesFor(persona({ secret, roleLabel: 'member' }))
    const text = `login used ${secret} then echoed ${secret} back`
    const once = redactExactValues(text, secrets)
    const twice = redactExactValues(once, secrets)
    assert.equal(twice, once, `not idempotent for needle ${secret}`)
    assert.ok(!/\[persona:\[persona:/.test(twice), 'nested persona placeholder')
    assert.ok(!once.includes(secret), 'credential must still be scrubbed (fail closed)')
    for (const { placeholder } of secrets) {
      assert.ok(
        !placeholder.includes(secret),
        `placeholder ${placeholder} discloses the credential`,
      )
    }
  }
})

test('a credential equal to the persona handle never re-wraps a literal placeholder', () => {
  const secrets = needlesFor(persona({ secret: 'principal_a', roleLabel: 'admin' }))
  const text = 'Cookie: [persona:principal_a:secret] for principal_a (admin)'
  const once = redactExactValues(text, secrets)
  assert.equal(once, text)
  assert.equal(redactExactValues(once, secrets), once)
})

test('non-colliding personas keep the handle-bearing placeholder', () => {
  const secrets = needlesFor(persona({}))
  assert.deepEqual([...new Set(secrets.map(s => s.placeholder))], ['[persona:principal_a:secret]'])
})

test('a credential of any auth-scheme scrubs its bare token, never only Bearer', () => {
  const token = 'kovo-test-token-8c2e51f0b7a4'
  const apiKey = 'kovo-test-apikey-d93a06e1c5f2'
  const param = 'kovo-test-param-47b1e9a0c3d6'
  const secrets = needlesFor(
    persona({
      authKind: 'header',
      headerName: 'Authorization',
      secret: `Token ${token}`,
      extraHeaders: custodyHeaderMap({
        'X-Upstream-Auth': `ApiKey ${apiKey}`,
        'X-Proxy-Auth': `Token token="${param}"`,
      }),
    }),
  )
  const echoed = JSON.stringify({ token, apiKey, param })
  const out = redactExactValues(echoed, secrets)
  for (const bare of [token, apiKey, param])
    assert.ok(!out.includes(bare), `bare credential ${bare} leaked: ${out}`)
})

test('a credential with surrounding whitespace scrubs the OWS-trimmed wire form', () => {
  const secret = 'kovo-test-padded-6e0d2a9b41f7'
  const secrets = needlesFor(
    persona({ authKind: 'header', headerName: 'X-Api-Key', secret: `  ${secret}  ` }),
  )
  assert.ok(!redactExactValues(`key=${secret};`, secrets).includes(secret))
})

const LOGIN_PASSWORD = 'kovo-test-password-7b20d9e4'
const LOGIN_API_KEY = 'kovo-test-client-key-c41f86a0'
const LOGIN_TOKEN = 'kovo-test-session-5ad83e1b97f0'
const LOGIN_SEED = 'JBSWY3DPEHPK3PXP'
const LOGIN_SECRETS = [LOGIN_PASSWORD, LOGIN_API_KEY, LOGIN_TOKEN, LOGIN_SEED]

function loginPersona(email: string, over: Partial<ResolvedPersona> = {}): ResolvedPersona {
  return persona({
    roleLabel: 'member',
    authKind: 'login',
    secret: LOGIN_PASSWORD,
    loginConfig: { adapter: 'json', email, apiKey: LOGIN_API_KEY, totpSeed: LOGIN_SEED },
    session: { headerType: 'bearer', value: LOGIN_TOKEN } as ResolvedPersona['session'],
    ...over,
  })
}

test('a bare login identifier is never a needle; every secret beside it still is', () => {
  for (const login of ['admin', 'manager', 'owner', 'user', '@admin', 'admin@']) {
    const secrets = needlesFor(loginPersona(login))
    const values = secrets.map(s => s.value)
    assert.ok(!values.includes(login), `${login} must not be a needle`)
    for (const secret of LOGIN_SECRETS) assert.ok(values.includes(secret), `${secret} is a needle`)
    const line = `PUT /manager/passport/user/${login}/edit`
    assert.equal(redactExactValues(line, secrets), line)
  }
})

test('a password equal to the bare login identifier still redacts (fail closed)', () => {
  const secrets = needlesFor(loginPersona('admin', { secret: 'admin' }))
  assert.ok(!redactExactValues('password=admin', secrets).includes('admin'))
})

test('full email addresses and real secrets redact in URLs, headers and bodies', () => {
  const email = 'alice@example.com'
  const secrets = needlesFor(loginPersona(email))
  for (const raw of [email, ...LOGIN_SECRETS]) {
    for (const text of [
      `GET /users/${raw}/edit?q=${encodeURIComponent(raw)}`,
      `X-Echo: ${raw}`,
      JSON.stringify({ echoed: raw }),
    ]) {
      const out = redactExactValues(text, secrets)
      assert.ok(!out.includes(raw) && !out.includes(encodeURIComponent(raw)), `leaked: ${out}`)
      assert.ok(out.includes('[persona:principal_a:secret]'), out)
    }
  }
})

test('a bare login identifier in a path survives the broker, the sealed capsule and the review intake', async t => {
  const origin = 'https://app-a.example'
  const path = '/manager/passport/user/admin/edit'
  const actor = loginPersona('admin', { originAllowlist: [origin] })
  const echoed = { login: 'admin', password: LOGIN_PASSWORD, token: LOGIN_TOKEN }
  const wirePaths: string[] = []
  const broker = new SealedRunBroker({
    resolve: async () => [{ address: '93.184.216.34', family: 4 }],
    transport: async url => {
      wirePaths.push(url.pathname)
      const headers = { 'content-type': 'application/json', 'x-echo': LOGIN_API_KEY }
      return { status: 200, headers, body: JSON.stringify(echoed) }
    },
  })
  t.after(() => broker.closeTransport())
  const grant: Grant = {
    origin,
    tier: 3,
    allowLocalLab: false,
    maxRpsPerOrigin: 100,
    canRead: o => o === origin,
    isStateChangeApproved: () => ({ kind: 'approved' as const }),
    audit: () => {},
    personas: new Map([[actor.handle, actor]]),
  }
  const sent = await broker.executeHttp(
    {
      hopCustody: 'host_choreography',
      egress: { plane: 'script_http', roundId: null },
      origin,
      method: 'PUT',
      pathAndQuery: path,
      runId: 'run-bare-login',
      personaHandle: actor.handle,
      headers: { 'content-type': 'application/json' },
      body: '{"title":"renamed"}',
    },
    grant,
    AbortSignal.timeout(5_000),
  )
  assert.deepEqual(wirePaths, [path])
  assert.equal(sent.pathAndQuery, path)
  assert.equal(sent.finalPathAndQuery, path)
  const projected = JSON.stringify([sent.body, sent.respHeaders, sent.reqHeaders])
  for (const secret of LOGIN_SECRETS) assert.ok(!projected.includes(secret), 'secret leaked')

  const probe: KisFact = {
    exchangeId: 'probe',
    seq: 1,
    origin,
    method: 'PUT',
    path: sent.pathAndQuery,
    requestHeaders: { 'content-type': 'application/json' },
    requestBody: { title: 'renamed' },
    status: sent.status,
    responseBody: sent.body,
    responseJson: JSON.parse(sent.body),
    actorPersona: actor.handle,
    actorTenant: 'tenant-b',
    isAnonymous: false,
  }
  const reason = 'missing_role_restriction_premise'
  const recorded: KernelInputSnapshotV1 = {
    ...{ schemaVersion: 1, oracle: 'tenancy_canary', opId: null, outcome: 'rejected' },
    ...{ reasonCode: reason, failedStage: null, facts: [probe], personas: [], canaries: [] },
    claims: { probe: 'probe', anonControls: [], controls: [], transcript: ['probe'] },
    policyPremise: null,
    verdict: { confirmed: false, reasonCode: reason, rejectedBy: reason, reason },
  }
  const snapshot = sanitizeKernelInputSnapshot(recorded)
  assert.equal(snapshot.facts[0]?.path, path)

  const { leads } = selectWireLeads({ rows: [{ id: 'kis-1', snapshot }], confirmed: [] })
  assert.ok(leads[0])
  const lead = storedLeadOf('run-bare-login', leads[0])
  const [entry] = selectUnifiedReviewCandidates(
    {
      leads: [lead],
      witnessesOf: () => leadWitnessesOf([leadWitness(lead, snapshot)]),
      settledChoices: new Map(),
      observedDenialsOf: () => [],
      authority: NO_RUN_AUTHORITY,
      effects: SENSOR_SAW_MUTATION,
      secrets: needlesFor(actor),
      source: NO_SOURCE_FACTS,
    },
    hostDrawOf({ kind: 'seeded', seed: 1 }),
  )
  assert.ok(entry?.kind === 'review', JSON.stringify(entry))
  assert.equal(entry.case.doc.operation, `PUT ${path}`)
  const doc = JSON.stringify(entry.case.doc)
  assert.ok(!doc.includes('[persona:redacted]'))
  for (const secret of LOGIN_SECRETS) assert.ok(!doc.includes(secret), 'secret leaked')
})
