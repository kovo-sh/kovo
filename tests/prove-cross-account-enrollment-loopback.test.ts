/** A real brokered enrollment round against paired 127.0.0.1 targets. */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { test } from 'node:test'
import { bindProberIdentityPort } from '../src/server/verify/fact-log-prober-identity.ts'
import { extractWireLeafSet } from '../src/server/kernel/wire-leaves.ts'
import { isMaskedWireValue } from '../src/server/kernel/support/request-credentials.ts'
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
    const actor = req.actor ?? (session ? actors.get(session) ?? null : null)
    const key = req.headers['x-api-key']
    const principal = key === FACTOR && !enforcesOwnership ? 'principal_b' : actor
    if (path === '/directory') return [200, { id: 'principal_b' }]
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
await kovo.control('served', () => anonymous.fetch('/directory'))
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
    const { host, counters, factLog } = loopbackProveHost(t, origin, PERSONAS, { kernelSnapshots: kis.port })
    assert.equal(bindProberIdentityPort(factLog, new Map([
      ['principal_b', ['principal_b']],
      ['peer', ['peer']],
    ])), true)
    const { outcome } = await host.runProofScriptDecisive({
      oracle: 'cross_account_enrollment',
      mode: 'factor_handoff',
      script: SCRIPT,
      args: { decoy: DECOY, decoyDigest: sha256(DECOY), factorDigest: sha256(FACTOR) },
    })
    await kis.saved()
    const readResult = kis.rows[0] ? kis.readResult(kis.rows[0]) : null
    const rawCapsule = kis.rows[0] ? JSON.parse(kis.rows[0].snapshotJson) as Record<string, any> : null
    const capsule = kis.rows.map(row => kis.read(row)).find(row => row && 'scenario' in row)
    assert.equal(outcome.confirmed, !enforcesOwnership, JSON.stringify({
      reason: outcome.reasonCode, stage: outcome.failedStage, hint: outcome.hint,
      rows: kis.rows.map(row => ({ oracle: row.oracle, outcome: row.outcome, kind: kis.read(row)?.kind })),
      readResult: readResult === null ? null : readResult.ok ? 'ok' : readResult.reason,
      raw: rawCapsule?.scenario ? { keys: Object.keys(rawCapsule.scenario), inputKeys: Object.keys(rawCapsule.scenario.input ?? {}), transcriptKeys: Object.keys(rawCapsule.scenario.input?.transcript ?? {}) } : null,
      captureFailures: kis.failures,
      capsule: capsule && 'scenario' in capsule && capsule.scenario.family === 'cross_account_enrollment'
        ? capsule.scenario.input.transcript.map(x => { const leaves = extractWireLeafSet({ body: x.responseBody ?? null, headers: x.responseHeaders ?? null }); return { id: x.exchangeId, kind: leaves.kind, masked: leaves.leaves.filter(l => isMaskedWireValue(l.value)).length } })
        : null,
      wireSummary: { total: factLog.orderedExchanges().length, nullBodies: factLog.orderedExchanges().filter(x => x.rawResponseBody === null).length, cutHeaders: factLog.orderedExchanges().filter(x => x.responseSetCookieHeaderTruncated).length },
    }))
    assert.ok((counters.get(`coding_prove.cross_account_enrollment.${enforcesOwnership ? 'rejected' : 'confirmed'}`) ?? 0) > 0)
  })
}
