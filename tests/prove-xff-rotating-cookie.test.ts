/**
 * Rung 1 (<5s, `$0`): `xff_ratelimit_bypass` against an app that sets a new anonymous session cookie on every response.
 *
 * Unmocked: real `CodingProveHost` script -> seam send -> live egress -> real `RequestBroker` jars -> a real 127.0.0.1
 * login form -> `HostFactLog`. The script loads the form untagged, then sends the tagged arms.
 *   - vulnerable twin (limiter keyed on `X-Forwarded-For`): every arm sends the cookie the form set; the host seals the
 *     round's capsule under `effect_policy_open` with `xff_ratelimit_bypass` as its one open claim;
 *   - clean twin (limiter ignores the header) and private-proxy twin (limiter trusts the nearest hop, from a loopback peer
 *     only): the same outcome, never a confirmation;
 *   - a script `Cookie` header is still refused before the wire.
 */
import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import { describe, it, type TestContext } from 'node:test'
import { createCodingProveHost } from '../src/server/verify/coding-prove/prove-host.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { boundKernelSnapshotTestPort, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { realGrant } from './helpers/real-grant.ts'
import { realSeamSend } from './helpers/real-seam-send.ts'
import { withEnv } from './helpers/with-env.ts'

const LIMIT = 2
const WHO = ['alice', 'bob'] as const

/** `trusts_private_proxy`: a loopback peer is the app's own proxy, so the address that proxy appended is the client. */
type Limiter = 'keyed_on_xff' | 'keyed_on_socket' | 'trusts_private_proxy'

const bucketOf = (limiter: Limiter, xff: string, peer: string): string => {
  switch (limiter) {
    case 'keyed_on_xff':
      return xff
    case 'keyed_on_socket':
      return peer
    case 'trusts_private_proxy':
      return /^(::ffff:)?127\./.test(peer) ? (xff.split(',').at(-1)?.trim() ?? peer) : peer
  }
}

interface LoginHop {
  readonly session: string
  readonly status: number
}

/** `GET /login` sets the session cookie and renders its form token; `POST /login` needs both and is rate limited. */
async function serveLogin(t: TestContext, limiter: Limiter) {
  const tokenOf = new Map<string, string>()
  const hits = new Map<string, number>()
  const issued: string[] = []
  const posts: LoginHop[] = []
  /** A new cookie value for the same login form: any value the app issued stays valid with its form token. */
  const rotate = (token: string): string => {
    const session = randomBytes(16).toString('hex')
    tokenOf.set(session, token)
    issued.push(session)
    return `app_session=${session}; Path=/; HttpOnly`
  }
  const { origin } = await listenDisposable(t, (req, res) => {
    let raw = ''
    req.on('data', chunk => (raw += String(chunk)))
    req.on('end', () => {
      if (req.method === 'GET') {
        const token = randomBytes(12).toString('hex')
        res.writeHead(200, { 'content-type': 'text/html', 'set-cookie': rotate(token) })
        res.end(`<form method="post"><input type="hidden" name="_token" value="${token}"></form>`)
        return
      }
      const cookie = req.headers.cookie ?? ''
      const session = /app_session=([^;]+)/.exec(cookie)?.[1] ?? ''
      const token = tokenOf.get(session)
      const answer = (status: number, headers: Record<string, string>) => {
        posts.push({ session, status })
        res.writeHead(status, headers).end()
      }
      if (token === undefined || new URLSearchParams(raw).get('_token') !== token)
        return answer(419, {})
      const xff = String(req.headers['x-forwarded-for'])
      const key = bucketOf(limiter, xff, req.socket.remoteAddress ?? '')
      const n = (hits.get(key) ?? 0) + 1
      hits.set(key, n)
      const headers = { 'set-cookie': rotate(token) }
      return n > LIMIT
        ? answer(429, { ...headers, 'retry-after': '60' })
        : answer(302, { ...headers, location: '/login' })
    })
  })
  return { origin, issued, posts }
}

async function harness(t: TestContext, limiter: Limiter) {
  const env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
  t.after(() => env[Symbol.dispose]())
  const app = await serveLogin(t, limiter)
  const { origin } = app
  const run = realGrant(t, {
    origins: [origin],
    maxRpsPerOrigin: 200,
    personas: WHO.map(who => ({
      ...{ handle: who, roleLabel: 'member', tenantRef: 'acme', authKind: 'bearer' },
      secret: `xrc_${who}_${randomBytes(12).toString('hex')}`,
    })),
  })
  const { egress, recording } = realSeamSend(run)
  const host = createCodingProveHost({
    ...proveHostTestPorts(recording.evidence),
    runId: run.run.id,
    targetOrigin: origin,
    kernelSnapshots: boundKernelSnapshotTestPort({}),
    send: recording.send,
    personas: WHO.map(id => ({
      ...{ id, tenant: 'acme', role: 'member', authenticated: true, routingHeaders: {} },
    })),
  })
  const prove = (script: string) =>
    host.runProofScriptDecisive({ oracle: 'xff_ratelimit_bypass', script })
  return { ...app, factLog: egress.factLog, prove }
}

interface ArmOverrides {
  readonly spoofedHeaders?: string
  /** Addresses sent after the rotated one; empty sends a single-hop header. */
  readonly trailingHops?: string
}

/** The form load, then the seven tagged arms. Each round uses its own client addresses: the app's buckets persist. */
const scriptOf = (o: ArmOverrides = {}): string => `
  const anon = kovo.users.anon
  const page = await (await anon.fetch('/login')).text()
  const _token = /name="_token" value="([^"]+)"/.exec(page)[1]
  const chain = ip => ip + '${o.trailingHops ?? ', 198.51.99.1, 198.51.99.2, 198.51.99.3'}'
  const [IP_A, IP_B] = [chain('203.0.113.' + kovo.round), chain('192.0.2.' + (100 + kovo.round))]
  const login = (ip, extra = {}) => () => anon.fetch('/login', {
    method: 'POST',
    redirect: 'manual',
    headers: { 'X-Forwarded-For': ip, ...extra },
    body: new URLSearchParams({ _token, email: 'nobody@app-a.test', password: 'wrong' }),
  })
  for (let i = 0; i < 4; i++) await kovo.control('baseline', login(IP_A))
  await kovo.control('spoofed', login(IP_B, ${o.spoofedHeaders ?? '{}'}))
  await kovo.control('spoofedFollowUp', login(IP_B))
  await kovo.control('postSpoofControl', login(IP_A))`

type Proof = Awaited<ReturnType<Awaited<ReturnType<typeof harness>>['prove']>>

/** The round never confirms; its capsule is sealed for the Tier-2 policy review with this oracle as the open claim. */
function sealedForReview({ outcome, hostGap }: Proof): void {
  assert.equal(outcome.confirmed, false, JSON.stringify(outcome))
  assert.equal(outcome.reasonCode, 'effect_policy_open', JSON.stringify(outcome))
  assert.equal(hostGap?.reasonCode, 'effect_policy_open')
  assert.deepEqual(hostGap?.openClaims, ['xff_ratelimit_bypass'])
}

const RESET = [302, 302, 429, 429, 302, 302, 429]
const HELD = [302, 302, 429, 429, 429, 429, 429]

describe('xff_ratelimit_bypass on an app that rotates its anonymous cookie on every response', () => {
  for (const [name, limiter, trailingHops, statuses] of [
    ['vulnerable twin', 'keyed_on_xff', undefined, RESET],
    ['clean twin: a limiter that ignores the header', 'keyed_on_socket', undefined, HELD],
    ['private-proxy twin: a single-hop header resets the limit', 'trusts_private_proxy', '', RESET],
    ['private-proxy twin: rotating left of fixed hops', 'trusts_private_proxy', undefined, HELD],
  ] as const)
    it(`${name}: never confirms, and its capsule goes to policy review`, async t => {
      const lab = await harness(t, limiter)
      const script = scriptOf(trailingHops === undefined ? {} : { trailingHops })
      sealedForReview(await lab.prove(script))
      assert.deepEqual(
        lab.posts.map(p => p.status),
        statuses,
      )
      // Every arm sends the one cookie the form load was issued, though each answer sets a new one.
      assert.deepEqual([...new Set(lab.posts.map(p => p.session))], [lab.issued[0]])
      const wires = lab.factLog.orderedExchanges().filter(e => e.method === 'POST')
      const atoms = wires.map(e => JSON.stringify(e.wireAuthCustody?.wireCredentialAtoms))
      assert.equal(atoms.length, 7)
      assert.equal(new Set(atoms).size, 1, atoms.join('\n'))
      assert.match(atoms[0]!, /"cookie","name":"app_session"/)
    })

  it('a script `Cookie` header on `spoofed` never reaches the wire', async t => {
    const lab = await harness(t, 'keyed_on_xff')
    const spoofedHeaders = `{ Cookie: 'app_session=${'f0'.repeat(16)}' }`
    const { outcome } = await lab.prove(scriptOf({ spoofedHeaders }))
    assert.equal(outcome.confirmed, false, JSON.stringify(outcome))
    assert.ok(outcome.reasonCode?.endsWith('BROKER_DENIED') === true, JSON.stringify(outcome))
    assert.match(outcome.hint ?? '', /header_cookie_direct/)
    assert.equal(lab.posts.length, 4)
  })
})
