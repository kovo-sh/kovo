/**
 * A target attached under any loopback spelling the lab fork routers publish forks on (`forkOriginBase` / `forkOriginAt`:
 * `127.0.0.1`, `localhost`, `[::1]`, plain or TLS) proves on its forks: the vulnerable twin confirms, the clean twin is
 * refused by the kernel on hops its forks really served, and the live target sees no proof hop. The browser proxy and
 * the login egress dial the same forks. Real sockets, a scripted fork checkout.
 */
import assert from 'node:assert/strict'
import { once } from 'node:events'
import { connect } from 'node:net'
import { describe, it, type TestContext } from 'node:test'
import { connect as tlsConnect } from 'node:tls'
import { forkLoginEgress } from '../src/server/boundary/auth/persona-auth.ts'
import { createLoopbackProxy } from '../src/server/boundary/egress/gateway.ts'
import { defaultEgressBoundary } from '../src/server/boundary/egress/spi.ts'
import { exactOriginProxyPolicy } from '../src/server/boundary/egress/wire-target.ts'
import { createLoopbackTargetDial } from '../src/server/core/ports/universe-dial.ts'
import { forkOriginBase } from '../src/server/runtime/lab/lab-fork-origin.ts'
import {
  couponApp,
  couponForkPort,
  type CouponBind,
  listen,
  MEMBER,
  RACE_TWINS,
} from './helpers/coupon-fork-lab.ts'
import { boundForkUniverse } from './helpers/fork-db-ports.ts'
import { trustedLoopbackCert } from './helpers/loopback-tls-cert.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

const HOSTS = [
  { host: '127.0.0.1', subjectAltName: 'IP:127.0.0.1' },
  { host: 'localhost', subjectAltName: 'DNS:localhost' },
  { host: '[::1]', subjectAltName: 'IP:::1' },
] as const
const SPELLINGS = (['http', 'https'] as const).flatMap(scheme =>
  HOSTS.map(({ host, subjectAltName }) => ({
    base: `${scheme}://${host}`,
    scheme,
    subjectAltName,
  })),
)
type Spelling = (typeof SPELLINGS)[number]

/** The certificate names the attached host alone, so a hop dialed under any other name fails its TLS check. */
const bindOf = (t: TestContext, { base, scheme, subjectAltName }: Spelling): CouponBind => ({
  base: forkOriginBase(`${base}:1`),
  tls: scheme === 'https' ? trustedLoopbackCert(t, subjectAltName) : null,
})

describe('fork-backed proofs on every loopback spelling of the target', () => {
  for (const spelling of SPELLINGS)
    for (const twin of ['vulnerable', 'clean'] as const)
      it(`${spelling.base}: the ${twin} twin ${twin === 'clean' ? 'never confirms' : 'confirms'}`, async t => {
        const bind = bindOf(t, spelling)
        const liveLog: string[] = []
        let canonical = ''
        const live = await listen(
          t,
          couponApp(twin, () => canonical, liveLog),
          bind,
        )
        assert.ok(live.origin.startsWith(`${spelling.base}:`))
        canonical = new URL(live.origin).host
        const forks = couponForkPort(t, twin, () => canonical, bind)
        const rt = await createSeamScanRuntime({
          target: live.origin,
          personas: MEMBER,
          forkUniverse: boundForkUniverse(forks.port),
        })
        t.after(() => rt.dispose())
        const out = await rt.kernel.runProofScript({
          oracle: 'serial_twin_race',
          script: RACE_TWINS,
        })
        assert.equal(out.confirmed, twin === 'vulnerable', JSON.stringify(out))
        if (twin === 'clean')
          assert.match(out.reasonCode ?? '', /serial_twin_race_parallel_within_limit/)
        const { checkouts, logs } = forks.ledger
        assert.ok(checkouts.length >= 2)
        for (const id of checkouts) assert.ok(logs.get(id)!.includes('POST /redeem'))
        assert.deepEqual(
          liveLog.filter(l => l !== 'GET /'),
          [],
        )
      })
})

describe('the other planes dial the same forks', () => {
  for (const spelling of SPELLINGS)
    it(`${spelling.base}: login egress and browser tunnel reach the fork alone`, async t => {
      const bind = bindOf(t, spelling)
      let canonical = ''
      const [liveLog, forkLog]: [string[], string[]] = [[], []]
      const live = await listen(
        t,
        couponApp('clean', () => canonical, liveLog),
        bind,
      )
      const fork = await listen(
        t,
        couponApp('clean', () => canonical, forkLog),
        bind,
      )
      canonical = new URL(live.origin).host
      const wire = {
        forkId: 'f',
        loopbackOrigin: fork.origin,
        canonicalOrigin: live.origin,
        s0Epoch: null,
        templateId: null,
      }
      const login = forkLoginEgress(defaultEgressBoundary, wire)
      const minted = await login.fetch(`${live.origin}/coupons`, { method: 'POST' })
      assert.equal(minted.status, 201)
      assert.deepEqual([liveLog, forkLog], [[], ['POST /coupons']])

      const targetDial = createLoopbackTargetDial(wire)
      assert.ok(targetDial)
      const proxy = await createLoopbackProxy({
        ...exactOriginProxyPolicy(new URL(live.origin), async () => undefined),
        targetDial,
      })
      t.after(() => proxy.close())
      const auth = `Host: ${canonical}\r\nProxy-Authorization: ${proxy.authorizationHeader}\r\n`
      const socket = connect({ host: proxy.host, port: proxy.port })
      t.after(() => socket.destroy())
      const get = `Connection: close\r\n\r\n`
      if (spelling.scheme === 'http') {
        socket.write(`GET ${live.origin}/coupon HTTP/1.1\r\n${auth}${get}`)
        assert.match(String((await once(socket, 'data'))[0]), /^HTTP\/1\.1 404 /)
      } else {
        socket.write(`CONNECT ${canonical} HTTP/1.1\r\n${auth}\r\n`)
        assert.match(String((await once(socket, 'data'))[0]), /^HTTP\/1\.1 200 /)
        const { hostname } = new URL(live.origin)
        const host = hostname.replace(/^\[|\]$/g, '')
        const tls = tlsConnect({
          socket,
          host,
          ...(hostname === 'localhost' ? { servername: host } : {}),
        })
        t.after(() => tls.destroy())
        tls.write(`GET /coupon HTTP/1.1\r\nHost: ${canonical}\r\n${get}`)
        assert.match(String((await once(tls, 'data'))[0]), /^HTTP\/1\.1 404 /)
      }
      assert.deepEqual([liveLog, forkLog], [[], ['POST /coupons', 'GET /coupon']])
    })
})
