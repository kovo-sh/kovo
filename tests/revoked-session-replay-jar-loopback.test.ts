/**
 * Replaying a session after its logout, over a real 127.0.0.1 target, broker and kernel:
 *   - a `kovo.jar()` keeps one identity through a proof phase: the read that proves it signed in, and the `401` a target
 *     answers after a logout, are recorded as the jar's account, so neither phase is refused for mixing two users;
 *   - such a jar session never confirms `temporal_revocation`, whatever the target does;
 *   - the shipped example, which replays as a configured user, confirms on the vulnerable target and not on its clean twin.
 */
import assert from 'node:assert/strict'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { describe, it, type TestContext } from 'node:test'
import { KOVO_SDK_DOCS } from '../src/server/engine/coding-swarm/kovo-run-render.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/index.ts'
import { ORACLE_SPEC_REGISTRY } from '../src/server/verify/coding-prove/oracle-spec-registry.ts'
import {
  JAR_ACCOUNT_ATTESTED_COUNTER,
  JAR_ACCOUNT_ENDED_COUNTER,
  JAR_ACCOUNT_HOP_COUNTER,
} from '../src/server/verify/coding-prove/prove-auth-jar-account.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { postRevocationHops, revocableSessionRun } from './helpers/real-never-casts.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const MODE = { oracle: 'temporal_revocation', mode: 'same_surface_reuse' }
const LOGOUT = { revocationKind: 'logout' }

type Target = 'vulnerable' | 'hardened'

/** `POST /logout` ends the session on the server and leaves the cookie alone; the vulnerable `/me` still serves it. */
async function startCookieApp(t: Pick<TestContext, 'after'>, target: Target) {
  const wire: string[] = []
  const issued = new Set<string>()
  const live = new Set<string>()
  const { origin } = await listenDisposable(t, (req: IncomingMessage, res: ServerResponse) => {
    req.resume().on('end', () => {
      const path = req.url ?? '/'
      const sid = /(?:^|;\s*)sid=([^;]+)/.exec(req.headers.cookie ?? '')?.[1]
      const send = (status: number, body: unknown, cookies: string[] = []) => {
        wire.push(`${sid === undefined ? 'bare' : 'session'} ${path} ${status}`)
        res.writeHead(status, { 'content-type': 'application/json', 'set-cookie': cookies })
        res.end(JSON.stringify(body))
      }
      if (path === '/signup') {
        const value = `session-value-${issued.size + 1}-${origin.split(':').at(-1)}`
        issued.add(value)
        live.add(value)
        return send(201, { ok: true }, [`sid=${value}; Path=/; HttpOnly`])
      }
      if (path === '/logout') {
        live.delete(sid ?? '')
        return send(200, { ok: true })
      }
      const accepted = path === '/me' && target === 'vulnerable' ? issued : live
      if (sid === undefined || !accepted.has(sid)) return send(401, { error: 'unauthenticated' })
      return send(200, { email: 'jar.private@fixture-a.test', path })
    })
  })
  return { origin, wire }
}

async function proveOnJar(t: TestContext, target: Target, script: string) {
  const app = await startCookieApp(t, target)
  const rt = await createSeamScanRuntime({
    target: app.origin,
    personas: { owner: { headers: { authorization: 'Bearer owner-vault-credential-91c4' } } },
  })
  t.after(() => rt.dispose())
  const out = await rt.kernel.runProofScript({ ...MODE, args: LOGOUT, script })
  return { ...app, out, counters: rt.counters(), brief: JSON.stringify(out).slice(0, 2000) }
}

const SIGN_UP = `
const jar = kovo.jar()
await jar.fetch('/me')
await jar.fetch('/signup', { method: 'POST', json: kovo.users.disposable() })`

describe('a kovo.jar() is one user through a proof phase', () => {
  it('the first signed-in read and the read after it are the same account', async t => {
    const r = await proveOnJar(
      t,
      'hardened',
      `${SIGN_UP}
await kovo.control(async () => {
  await jar.fetch('/me')
  return jar.fetch('/settings')
})
console.log('phase settled')`,
    )
    assert.notEqual(r.out.reasonCode, 'sandbox_api_misuse', r.brief)
    assert.ok((r.out.console?.round1 ?? []).join('\n').includes('phase settled'), r.brief)
    assert.equal(r.out.confirmed, false, r.brief)
    assert.equal(r.counters[JAR_ACCOUNT_ATTESTED_COUNTER], 1)
    assert.equal(r.counters[JAR_ACCOUNT_HOP_COUNTER], 2, 'both reads of the phase')
  })

  it('the 401 after an enforced logout stays the account, and so does the replay after it', async t => {
    const r = await proveOnJar(
      t,
      'hardened',
      `${SIGN_UP}
await jar.fetch('/me')
await jar.fetch('/settings')
await kovo.control(async () => {
  await jar.fetch('/logout', { method: 'POST', json: {} })
  await jar.fetch('/settings')
  await jar.fetch('/me')
})
console.log('phase settled')`,
    )
    assert.deepEqual(r.wire.slice(-3), [
      'session /logout 200',
      'session /settings 401',
      'session /me 401',
    ])
    assert.notEqual(r.out.reasonCode, 'sandbox_api_misuse', r.brief)
    assert.ok((r.out.console?.round1 ?? []).join('\n').includes('phase settled'), r.brief)
    assert.equal(r.out.confirmed, false, r.brief)
    assert.equal(r.counters[JAR_ACCOUNT_HOP_COUNTER], 5)
    assert.equal(r.counters[JAR_ACCOUNT_ENDED_COUNTER], 1, 'only when its round ends')
  })

  for (const target of ['vulnerable', 'hardened'] as const)
    it(`a jar session replayed after its logout never confirms (${target})`, async t => {
      const r = await proveOnJar(
        t,
        target,
        `${SIGN_UP}
await kovo.control('baselineAuthRead', () => jar.fetch('/me'))
await kovo.control('effectBefore', () => jar.fetch('/settings'))
await kovo.control('revocationEvent', () => jar.fetch('/logout', { method: 'POST', json: {} }))
await kovo.control('effectAfter', () => jar.fetch('/settings'))
await kovo.control('anonControl', () => kovo.users.anon.fetch('/me'))
await kovo.control('postRevokeReplay', () => jar.fetch('/me'))`,
      )
      assert.equal(r.out.confirmed, false, r.brief)
      assert.notEqual(r.out.reasonCode, 'sandbox_api_misuse', r.brief)
      if (target === 'vulnerable')
        assert.match(r.brief, /revoked_credential_not_host_issued/, r.brief)
      assert.equal(r.wire.at(-1), `session /me ${target === 'vulnerable' ? 200 : 401}`)
    })
})

const sdkExample = (): string | undefined =>
  KOVO_SDK_DOCS['examples/a07-revoked-session-replay.ts']?.()
const registryExample = (): string | undefined =>
  ORACLE_SPEC_REGISTRY.flatMap(s => s.modes).find(m => m.mode === MODE.mode)?.exampleScript

/** A shipped example, its placeholder routes replaced by the session app's own. */
function exampleScript(shipped: () => string | undefined): string {
  let script = shipped()
  assert.ok(script)
  for (const [from, to] of [
    ["'/fixture-a/me'", "'/api/me'"],
    ["'/fixture-a/settings'", "'/api/settings'"],
    ["'/fixture-a/logout'", "'/logout'"],
  ] as const) {
    assert.ok(script.includes(from), from)
    script = script.replaceAll(from, to)
  }
  return script
}

for (const [where, shipped] of [
  ['/kovo-sdk/examples', sdkExample],
  ['/kovo-sdk/oracles', registryExample],
] as const)
  describe(`the ${where} example replays as a configured user`, () => {
    const prove = async (t: TestContext, target: Target) => {
      const live = await revocableSessionRun(t, 'alice', target === 'vulnerable')
      const host = createCodingProveHost({
        ...proveHostTestPorts(live.recording.evidence),
        ...{ runId: live.run.run.id, targetOrigin: live.origin, send: live.recording.send },
        personas: [
          {
            id: 'alice',
            tenant: 'tenant-a',
            role: 'member',
            authenticated: true,
            routingHeaders: {},
          },
        ],
      })
      const call = { ...MODE, script: exampleScript(shipped) }
      const dry = await host.runProofScript(call, { dryRun: true })
      assert.equal(live.wire.length, 0, 'a dry run sends nothing')
      assert.equal(dry.reasonCode, 'dry_run_ready', JSON.stringify(dry))
      const out = await host.runProofScript(call)
      return { ...live, out, brief: JSON.stringify(out).slice(0, 2000) }
    }

    it('TP twin: confirms when the target still serves the logged-out session', async t => {
      const r = await prove(t, 'vulnerable')
      assert.equal(r.out.confirmed, true, r.brief)
      assert.equal(r.out.oracle, 'temporal_revocation')
      assert.deepEqual(r.reauthAfterRevocation, [], 'no new sign-in hid the logout')
    })

    it('clean twin: a target that ends the session on logout is not reported', async t => {
      const r = await prove(t, 'hardened')
      assert.equal(r.out.confirmed, false, r.brief)
      assert.match(r.out.hint ?? '', /primitive:probe_not_served\)/, r.brief)
      const after = postRevocationHops(r.wire)
      assert.ok(after.length >= 2)
      assert.ok(after.every(h => h.status === 401))
    })
  })
