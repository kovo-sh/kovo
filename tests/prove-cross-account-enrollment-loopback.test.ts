/** A real brokered enrollment round against paired 127.0.0.1 targets. */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { test, type TestContext } from 'node:test'
import { bindProberIdentityPort } from '../src/server/verify/fact-log-prober-identity.ts'
import { UNIVERSAL_PROVE_ORACLE } from '../src/server/verify/coding-prove/kovo-run-grammar.ts'
import { evaluateSnapshot } from '../src/server/verify/replay/kis-evaluate-snapshot.ts'
import {
  loopbackProveHost,
  loopbackKisCapture,
  startJsonFixture,
  type FixtureRequest,
  type FixtureReply,
  type LoopbackPersona,
} from './helpers/universal-prove-loopback.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const PERSONAS: readonly LoopbackPersona[] = [
  { handle: 'principal_b', tenant: 'tenant-one', role: 'member', token: 'fixture-owner-session' },
  { handle: 'peer', tenant: 'tenant-one', role: 'member', token: 'fixture-peer-session' },
]
const FACTOR = 'b147c86f29d04e6a83b5c7d1e90a2f46ab'
const DECOY = 'f937a40b126d4e8c95f20a7b61d3e489ca'
const sha256 = (value: string): string => createHash('sha256').update(value).digest('hex')

function fixture(enforcesOwnership: boolean) {
  const actors = new Map<string, string>()
  let canary = ''
  return (req: FixtureRequest): FixtureReply => {
    const path = req.url.pathname
    const jarCookie = String(req.headers.cookie ?? '')
    const session = /^principal_a=([^;]+)/.exec(jarCookie)?.[1]
    const actor = req.actor ?? (session ? (actors.get(session) ?? null) : null)
    const key = req.headers['x-api-key']
    const principal = key === FACTOR && !enforcesOwnership ? 'principal_b' : actor
    if (path === '/')
      return [
        200,
        {
          id: 'principal_b',
          routes: ['/register', '/enroll', '/me'],
          fields: ['email', 'account'],
          header: 'x-api-key',
        },
      ]
    if (path === '/register' && req.method === 'POST') {
      const email = String(req.json.email ?? '')
      const id = `session-${actors.size + 1}`
      actors.set(id, email)
      return [201, { id: email }, { 'set-cookie': `principal_a=${id}; Path=/; HttpOnly` }]
    }
    if (path === '/me')
      return principal ? [200, { id: principal }] : [401, { error: 'unauthenticated' }]
    if (path === '/private/b' && req.method === 'POST') {
      if (principal !== 'principal_b') return [403, { error: 'forbidden' }]
      canary = String(req.json.note ?? '')
      return [201, { saved: true }]
    }
    if (path === '/private/b') {
      if (principal === 'principal_b') return [200, { note: canary }]
      return [principal ? 403 : 401, { error: 'forbidden' }]
    }
    if (path === '/enroll' && req.method === 'POST') {
      if (enforcesOwnership || principal === 'principal_b')
        return [403, { token: FACTOR, error: 'owner re-verification required' }]
      return [201, { token: FACTOR }]
    }
    if (path === '/grant' && req.method === 'POST')
      return principal === 'principal_b' ? [201, { granted: true }] : [403, { error: 'forbidden' }]
    return [404, { error: 'missing' }]
  }
}

const SCRIPT = `
const owner = kovo.user('principal_b')
const peer = kovo.user('peer')
const anonymous = kovo.user('anonymous')
const principalA = kovo.jar()
const canary = kovo.mint('victimCanary')
const freshId = kovo.mint('mutationCanary', { format: 'email' })
const ref = (exchangeId: string) => ({ exchangeId })
await kovo.control('canaryPlant', () => owner.fetch('/private/b', { method: 'POST', json: { note: canary } }))
await kovo.control('ownerPrivate', () => owner.fetch('/private/b'))
await kovo.control('ownerMe', () => owner.fetch('/me'))
await kovo.control('peerMe', () => peer.fetch('/me'))
await kovo.control('served', () => anonymous.fetch('/'))
await kovo.control('anonPrivateBefore', () => anonymous.fetch('/private/b'))
await kovo.control('peerPrivateBefore', () => peer.fetch('/private/b'))
await kovo.control('prerequisite', () => principalA.fetch('/register', { method: 'POST', json: { email: freshId } }))
await kovo.control('aliveBefore', () => principalA.fetch('/me'))
await kovo.control('actorPrivateBefore', () => principalA.fetch('/private/b'))
const claim = {
  targetName: 'principal_b',
  lineage: { kind: 'jar_registered', freshIdentifierMint: freshId, registrationHops: [ref('prerequisite')], actorMe: ref('aliveBefore') },
  actorHops: [],
  factor: { kind: 'issuer_served', credentialPath: ['token'], postEnrollmentDecoy: {
    bootstrap: [], ceremony: [], privateRead: ref('invalidGuess') } },
  mechanism: { kind: 'direct_presented', headerName: 'x-api-key', brokerDerivedDecoyDigest: kovo.args.decoyDigest },
  custody: { kind: 'header_token', headerName: 'x-api-key', tokenDigestSha256: kovo.args.factorDigest },
  readMode: { kind: 'object_denied' },
  enrolled: { bootstrap: [], me: ref('enrolledMe'), privateRead: ref('enrolledPrivate') },
  publicReads: [ref('served')],
}
let key = ''
await kovo.probe(async () => {
  const answer = await principalA.fetch('/enroll', { method: 'POST', json: { account: 'principal_b' } })
  key = (await answer.json()).token
  return answer
}, { params: { claim, credentialPath: '/token' } })
await kovo.control('enrolledMe', () => anonymous.fetch('/me', { headers: { 'x-api-key': key } }))
await kovo.control('enrolledPrivate', () => anonymous.fetch('/private/b', { headers: { 'x-api-key': key } }))
await kovo.control('invalidGuess', () => anonymous.fetch('/private/b', { headers: { 'x-api-key': String(kovo.args.decoy) } }))
await kovo.control('anonPrivateAfter', () => anonymous.fetch('/private/b'))
await kovo.control('peerPrivateAfter', () => peer.fetch('/private/b'))
await kovo.control('actorPrivateAfter', () => principalA.fetch('/private/b'))
`

for (const enforcesOwnership of [false, true]) {
  test(`cross-account enrollment ${enforcesOwnership ? 'clean twin rejects' : 'non-compliant twin confirms'} on the wire`, async t => {
    const origin = await startJsonFixture(t, PERSONAS, fixture(enforcesOwnership))
    const kis = loopbackKisCapture(t, origin, PERSONAS)
    const { host, counters, factLog } = loopbackProveHost(t, origin, PERSONAS, {
      kernelSnapshots: kis.port,
    })
    assert.equal(
      bindProberIdentityPort(
        factLog,
        new Map([
          ['principal_b', ['principal_b']],
          ['peer', ['peer']],
        ]),
      ),
      true,
    )
    const { outcome } = await host.runProofScriptDecisive({
      oracle: 'cross_account_enrollment',
      mode: 'factor_handoff',
      script: SCRIPT,
      args: { decoy: DECOY, decoyDigest: sha256(DECOY), factorDigest: sha256(FACTOR) },
    })
    await kis.saved()
    const capsule = kis.rows.map(row => kis.read(row)).find(row => row?.scenario !== undefined)
    assert.equal(
      outcome.confirmed,
      !enforcesOwnership,
      JSON.stringify({
        reason: outcome.reasonCode,
        stage: outcome.failedStage,
        hint: outcome.hint,
        captureFailures: kis.failures,
      }),
    )
    assert.ok(
      (counters.get(
        `coding_prove.cross_account_enrollment.${enforcesOwnership ? 'rejected' : 'confirmed'}`,
      ) ?? 0) > 0,
    )
    assert.ok(capsule, 'KIS scenario snapshot captured and readable')
    assert.equal(kis.failures.length, 0)
    assert.equal(evaluateSnapshot(capsule)?.confirmed, !enforcesOwnership)
  })
}

const PRIOR_OWNER_WRITES = [
  { name: 'a grant body', path: '/grant', json: '{ allow: true }', vetoes: true },
  { name: 'a canary-only grant label', path: '/grant', json: '{ label: canary }', vetoes: true },
  {
    name: 'a canary-only body of another shape',
    path: '/private/b',
    json: '{ label: canary }',
    vetoes: true,
  },
  { name: 'an earlier canary plant', path: '/private/b', json: '{ note: canary }', vetoes: false },
]
async function outcomeAfterOwnerWrite(
  t: TestContext,
  prior: (typeof PRIOR_OWNER_WRITES)[number],
  enforcesOwnership: boolean,
) {
  const origin = await startJsonFixture(t, PERSONAS, fixture(enforcesOwnership))
  const kis = loopbackKisCapture(t, origin, PERSONAS)
  const { host, factLog } = loopbackProveHost(t, origin, PERSONAS, { kernelSnapshots: kis.port })
  assert.equal(
    bindProberIdentityPort(
      factLog,
      new Map([
        ['principal_b', ['principal_b']],
        ['peer', ['peer']],
      ]),
    ),
    true,
  )
  // Only this round's own plant request with another canary is exempt from the prior-run grant veto.
  const earlier = await host.runProofScriptDecisive({
    oracle: 'cross_account_enrollment',
    mode: 'factor_handoff',
    script: `const canary = kovo.mint('victimCanary')
await kovo.probe(() => kovo.user('principal_b').fetch('${prior.path}', { method: 'POST', json: ${prior.json} }))`,
  })
  assert.equal(earlier.outcome.confirmed, false)
  const earlierWrite = factLog
    .orderedExchanges()
    .find(x => x.method === 'POST' && x.pathAndQuery === prior.path)
  assert.equal(earlierWrite?.status, 201, 'the earlier write reached the target')
  const { outcome } = await host.runProofScriptDecisive({
    oracle: 'cross_account_enrollment',
    mode: 'factor_handoff',
    script: SCRIPT,
    args: { decoy: DECOY, decoyDigest: sha256(DECOY), factorDigest: sha256(FACTOR) },
  })
  return outcome
}

for (const prior of PRIOR_OWNER_WRITES) {
  test(`an earlier owner write with ${prior.name} ${prior.vetoes ? 'vetoes' : 'keeps'} enrollment`, async t => {
    const outcome = await outcomeAfterOwnerWrite(t, prior, false)
    assert.equal(outcome.confirmed, !prior.vetoes, JSON.stringify(outcome))
    if (prior.vetoes) assert.equal(outcome.reasonCode, 'cae_prior_run_grant_veto')
  })

  test(`a refused enrollment after ${prior.name} reports the refusal`, async t => {
    const outcome = await outcomeAfterOwnerWrite(t, prior, true)
    assert.equal(outcome.confirmed, false)
    assert.equal(outcome.reasonCode, 'cae_enrollment_refused')
  })
}

for (const enforcesOwnership of [false, true]) {
  test(`a universal round admits enrollment by its recorded arms: ${enforcesOwnership ? 'clean twin rejects' : 'non-compliant twin confirms'}`, async t => {
    const origin = await startJsonFixture(t, PERSONAS, fixture(enforcesOwnership))
    const { host, counters, factLog } = loopbackProveHost(t, origin, PERSONAS)
    assert.equal(
      bindProberIdentityPort(
        factLog,
        new Map([
          ['principal_b', ['principal_b']],
          ['peer', ['peer']],
        ]),
      ),
      true,
    )
    const { outcome } = await host.runProofScriptDecisive({
      oracle: UNIVERSAL_PROVE_ORACLE,
      script: SCRIPT,
      args: { decoy: DECOY, decoyDigest: sha256(DECOY), factorDigest: sha256(FACTOR) },
    })
    assert.equal(outcome.confirmed, !enforcesOwnership, JSON.stringify(outcome))
    const settled = enforcesOwnership ? 'rejected' : 'confirmed'
    assert.ok((counters.get(`coding_prove.cross_account_enrollment.${settled}`) ?? 0) > 0)
  })
}
