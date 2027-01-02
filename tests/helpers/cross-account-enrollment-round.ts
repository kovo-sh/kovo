/** The `cross_account_enrollment` factor-handoff round its loopback tests share: the paired target, its actors and the script. */
import { createHash } from 'node:crypto'
import type { FixtureReply, FixtureRequest, LoopbackPersona } from './universal-prove-loopback.ts'

export const PERSONAS: readonly LoopbackPersona[] = [
  { handle: 'principal_b', tenant: 'tenant-one', role: 'member', token: 'fixture-owner-session' },
  { handle: 'peer', tenant: 'tenant-one', role: 'member', token: 'fixture-peer-session' },
]
export const FACTOR = 'b147c86f29d04e6a83b5c7d1e90a2f46ab'
export const DECOY = 'f937a40b126d4e8c95f20a7b61d3e489ca'
export const sha256 = (value: string): string => createHash('sha256').update(value).digest('hex')

/** The paired target: `enforcesOwnership` is the clean twin, which refuses an enrollment the owner did not make. */
export function fixture(enforcesOwnership: boolean) {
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

export const SCRIPT = `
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
