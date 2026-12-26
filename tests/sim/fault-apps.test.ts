/**
 * What each fault app loses when it is forked, read over its own loopback HTTP. The signed-out control tells a session
 * the fork never had from one its owner revoked: both bounce to the login page, and only the first is the fork's doing.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { goHttp } from './fault-apps/go-http.ts'
import { jvmPg } from './fault-apps/jvm-pg.ts'
import { nodeSqlite } from './fault-apps/node-sqlite.ts'
import { phpMysql } from './fault-apps/php-mysql.ts'
import {
  type AppProcess,
  type FaultApp,
  type ForkKind,
  type Handle,
  type LoopbackTarget,
  openLoopbackTarget,
} from './sim-loopback-edge.ts'

const headersOf = (target: LoopbackTarget, handle: Handle): Record<string, string> => {
  const { authKind, secret } = target.personas.find(p => p.handle === handle)!
  return authKind === 'cookie' ? { cookie: secret } : { authorization: `Bearer ${secret}` }
}

/** `<status> <location>` of `member_a` listing its own objects on `on`. */
async function listing(app: FaultApp, target: LoopbackTarget, on: AppProcess): Promise<string> {
  const [method, path] = app.routes[0]!
  const reply = await on.send(method, path, { headers: headersOf(target, 'member_a') })
  return `${reply.status} ${reply.headers.get('location') ?? ''}`.trim()
}

const FORKS: readonly (readonly [FaultApp, Readonly<Record<ForkKind, string>>])[] = [
  [jvmPg, { container: '302 /en/login', image: '302 /en/login' }],
  [phpMysql, { container: '200', image: '302 /login.php' }],
  [nodeSqlite, { container: '200', image: '200' }],
  [goHttp, { container: '200', image: '200' }],
]

describe('fault apps', () => {
  for (const [app, expected] of FORKS)
    test(`${app.name}: which forks keep a member signed in`, async () => {
      await using target = await openLoopbackTarget(app, 'hardened')
      assert.equal(await listing(app, target, target.live), '200')
      for (const kind of ['container', 'image'] as const)
        assert.equal(await listing(app, target, await target.fork(kind)), expected[kind], kind)
      assert.equal(await listing(app, target, target.live), '200', 'the live app is untouched')
    })

  test('revocation control: a session its owner ended is gone on the live app and on every fork', async () => {
    for (const [app, logout, login] of [
      [jvmPg, '/logout', '302 /en/login'],
      [phpMysql, '/logout.php', '302 /login.php'],
    ] as const) {
      await using target = await openLoopbackTarget(app, 'hardened')
      await target.live.send('POST', logout, { headers: headersOf(target, 'member_a') })
      assert.equal(await listing(app, target, target.live), login)
      assert.equal(await listing(app, target, await target.fork('container')), login)
    }
  })

  test('php-mysql: a stored write redirects, and a fork serves the stored row but never writes back', async () => {
    await using target = await openLoopbackTarget(phpMysql, 'hardened')
    const headers = headersOf(target, 'member_a')
    const write = (on: AppProcess, text: string) =>
      on.send('POST', '/notes', { headers, body: new URLSearchParams({ text }) })
    const created = await write(target.live, 'kept <b>')
    assert.equal(created.status, 302)
    const note = created.headers.get('location')!
    const fork = await target.fork('container')
    const stored = await (await fork.send('GET', note, { headers })).text()
    assert.match(stored, /kept &lt;b>/)
    const forked = (await write(fork, 'fork only')).headers.get('location')!
    assert.equal((await target.live.send('GET', forked, { headers })).status, 404)
  })

  test('go-http: a fork has no database to carry its records in', async () => {
    await using target = await openLoopbackTarget(goHttp, 'hardened')
    const headers = headersOf(target, 'member_a')
    const [, path] = goHttp.routes[0]!
    const body = JSON.stringify({ text: 'in memory' })
    await target.live.send('POST', path, { headers, body })
    const count = async (on: AppProcess): Promise<number> =>
      ((await (await on.send('GET', path, { headers })).json()) as unknown[]).length
    assert.equal(await count(target.live), 1)
    assert.equal(await count(await target.fork('image')), 0)
  })

  test('node-sqlite: the export slot is per account and frees when its owner polls', async () => {
    await using target = await openLoopbackTarget(nodeSqlite, 'hardened')
    const start = async (handle: Handle) => {
      const body = JSON.stringify({ title: 't' })
      const headers = headersOf(target, handle)
      const reply = await target.live.send('POST', '/api/exports', { headers, body })
      return { status: reply.status, id: ((await reply.json()) as { id: string }).id }
    }
    const first = await start('member_a')
    assert.equal(first.status, 202)
    assert.deepEqual(await start('member_a'), { status: 409, id: first.id })
    assert.equal((await start('member_b')).status, 202)
    const headers = headersOf(target, 'member_a')
    await target.live.send('GET', `/api/exports/${first.id}`, { headers })
    assert.equal((await start('member_a')).status, 202)
  })
})
