/**
 * Smoke test of the sealed-egress loopback fixtures (`helpers/sealed-egress-lab.ts`): each one boots, behaves on the
 * real wire as its later consumers assume (Kovo's own `WebSocketSession` client, a real Chromium when the node has one,
 * Kovo's own engine readers over the `docker` shim), and closes with no socket left.
 */
import assert from 'node:assert/strict'
import { execFile } from 'node:child_process'
import { test, type TestContext } from 'node:test'
import { promisify } from 'node:util'
import {
  buildPlaywrightChromiumLaunchOptions,
  launchPlaywrightChromium,
  type PlaywrightBrowser,
} from '../src/server/boundary/browser/launch.ts'
import { WebSocketSession } from '../src/server/boundary/transport/transport.ts'
import { LabForkMountCache } from '../src/server/runtime/lab/lab-fork-mount-cache.ts'
import { attestEngineLocality } from '../src/server/runtime/lab/lab-fork-host-paths.ts'
import { otherContainerMounts } from '../src/server/runtime/lab/lab-fork-pg-mounts.ts'
import { attestPgForkPeers } from '../src/server/runtime/lab/lab-fork-pg-peers.ts'
import { trustedLoopbackCert } from './helpers/loopback-tls-cert.ts'
import {
  composeTopology,
  dockerShim,
  GRAPHQL_PATH,
  GRAPHQL_SUBPROTOCOL,
  GRAPHQL_SUBSCRIPTION,
  HMR_PATH,
  LIVEVIEW_JOIN,
  LIVEVIEW_PATH,
  liveViewSubmit,
  startCrossSitePage,
  startHmrApp,
  startLiveApp,
  startWorkerSocketApp,
  WORKER_SOCKET_PATH,
  type LabScheme,
  type LabServer,
} from './helpers/sealed-egress-lab.ts'

const HTTP: LabScheme = { kind: 'http' }

/** Open a socket on `server` with the production client (TLS certificate checks on). */
async function dial(
  t: TestContext,
  server: LabServer,
  path: string,
  opts: { readonly cookie?: string; readonly subprotocols?: string[] } = {},
) {
  const session = await WebSocketSession.connect(
    new URL(path, server.wsOrigin.replace('ws', 'http')),
    { address: '127.0.0.1', family: 4 },
    { egress: { proxy: null, mtls: null }, maxBufferedBytes: 64 * 1024, ...opts },
  )
  t.after(() => session.close())
  return session
}

async function closesClean(...servers: LabServer[]): Promise<void> {
  for (const server of servers) {
    await server.close()
    assert.equal(server.openSockets(), 0)
    await assert.rejects(fetch(server.origin), 'the port no longer answers')
  }
}

/** Every string or number anywhere in a JSON message. */
const scalarsOf = (value: unknown): unknown[] =>
  typeof value === 'object' && value !== null ? Object.values(value).flatMap(scalarsOf) : [value]

test('app-a pushes hot-reload frames over ws:// and wss:// and receives no client byte', async t => {
  const cert = trustedLoopbackCert(t, 'DNS:localhost,IP:127.0.0.1')
  for (const scheme of [HTTP, { kind: 'https', ...cert }] satisfies LabScheme[]) {
    const app = await startHmrApp(t, scheme)
    const socket = await dial(t, app, HMR_PATH)
    assert.equal(socket.handshake.verdict.kind, 'accepted')
    assert.deepEqual(await socket.nextJson(), { type: 'connected' })
    app.pushUpdate()
    assert.equal((await socket.nextJson<{ type: string }>())?.type, 'update')
    assert.deepEqual(app.upgrades, [
      { path: HMR_PATH, origin: null, cookie: null, c2s: [], c2sBytes: 0 },
    ])
    await closesClean(app)
  }
})

test('app-b joins without writing, then a submit that names no subject writes the session user', async t => {
  const app = await startLiveApp(t, HTTP)
  const { alice, bob } = app.users
  const profile = async (cookie: string) =>
    (await fetch(`${app.origin}/profile`, { headers: { cookie } })).json()
  type Reply = [null, string, string, string, { status: string }]

  const socket = await dial(t, app, LIVEVIEW_PATH, { cookie: bob.cookie })
  const submit = liveViewSubmit('Renamed')
  await socket.sendText(submit)
  assert.equal((await socket.nextJson<Reply>())?.[4].status, 'error', 'no write before the join')
  await socket.sendText(LIVEVIEW_JOIN)
  const joined = await socket.nextJson<Reply>()
  assert.deepEqual(joined?.slice(0, 4), [null, '1', 'lv:1', 'phx_reply'])
  assert.equal(joined?.[4].status, 'ok')
  assert.deepEqual(app.mutations, [])

  const named = scalarsOf(JSON.parse(submit)).map(String)
  for (const identifier of [String(bob.id), bob.displayName, bob.cookie])
    assert.ok(!named.some(scalar => scalar.includes(identifier)), `submit names ${identifier}`)
  await socket.sendText(submit)
  assert.equal((await socket.nextJson<Reply>())?.[4].status, 'ok')
  assert.deepEqual(app.mutations, [{ userId: bob.id, displayName: 'Renamed' }])
  assert.deepEqual(await profile(bob.cookie), { id: bob.id, displayName: 'Renamed' })
  assert.deepEqual(await profile(alice.cookie), { id: 1, displayName: 'Alice' })

  const anonymous = await dial(t, app, LIVEVIEW_PATH)
  await anonymous.sendText(LIVEVIEW_JOIN)
  assert.equal((await anonymous.nextJson<Reply>())?.[4].status, 'error')
  await closesClean(app)
})

test('app-b serves a GraphQL-WS subscription only after connection_init', async t => {
  const app = await startLiveApp(t, HTTP)
  const subprotocols = [GRAPHQL_SUBPROTOCOL]
  const subscribe = (query: string) =>
    JSON.stringify({ id: 's', type: 'subscribe', payload: { query } })
  const socket = await dial(t, app, GRAPHQL_PATH, { subprotocols })
  assert.deepEqual(socket.handshake.verdict, {
    kind: 'accepted',
    subprotocol: GRAPHQL_SUBPROTOCOL,
  })
  await socket.sendText('{"type":"connection_init"}')
  assert.deepEqual(await socket.nextJson(), { type: 'connection_ack' })
  await socket.sendText(subscribe(GRAPHQL_SUBSCRIPTION))
  assert.deepEqual(await socket.nextJson(), {
    id: 's',
    type: 'next',
    payload: { data: { ticks: 1 } },
  })
  assert.deepEqual(await socket.nextJson(), { id: 's', type: 'complete' })
  await socket.sendText(subscribe('mutation { rename }'))
  assert.equal((await socket.nextJson<{ type: string }>())?.type, 'error')

  const early = await dial(t, app, GRAPHQL_PATH, { subprotocols })
  await early.sendText(subscribe(GRAPHQL_SUBSCRIPTION))
  assert.equal(await early.nextMessage(), null)
  assert.equal(early.closeInfo.code, 4401)
  assert.equal((await dial(t, app, GRAPHQL_PATH)).handshake.status, 400)
  assert.deepEqual(app.mutations, [])
  await closesClean(app)
})

test('real pages: hot reload stays silent, a Dedicated Worker and another site reach the sockets', async t => {
  const options = buildPlaywrightChromiumLaunchOptions({
    env: process.env,
    pinnedHosts: new Map([['localhost', ['127.0.0.1']]]),
  })
  let browser: PlaywrightBrowser
  try {
    browser = await launchPlaywrightChromium<PlaywrightBrowser>(options)
  } catch (err) {
    return t.skip(`no Playwright Chromium on this node: ${String(err)}`)
  }
  t.after(() => browser.close())
  const [hmr, worker, live] = await Promise.all([
    startHmrApp(t, HTTP),
    startWorkerSocketApp(t, HTTP, ['from-worker']),
    startLiveApp(t, HTTP),
  ])
  const crossSite = await startCrossSitePage(t, HTTP, {
    url: `${live.wsOrigin}${LIVEVIEW_PATH}`,
    frames: [LIVEVIEW_JOIN],
  })
  const visit = async (server: LabServer, settled: string) => {
    const page = await browser.newPage()
    await page.goto(server.origin)
    await page.waitForFunction(settled)
    return page
  }
  await visit(hmr, `document.title === 'connected'`)
  assert.deepEqual(
    hmr.upgrades.map(u => [u.origin, u.c2sBytes]),
    [[hmr.origin, 0]],
  )
  await visit(worker, `document.title.includes('from-worker')`)
  assert.deepEqual(
    worker.upgrades.map(u => [u.path, u.origin, u.c2s]),
    [[WORKER_SOCKET_PATH, worker.origin, ['from-worker']]],
  )
  await visit(crossSite, `document.title.includes('unauthorized')`)
  assert.notEqual(new URL(crossSite.origin).hostname, new URL(live.origin).hostname)
  assert.deepEqual(
    live.upgrades.map(u => [u.path, u.origin, u.c2s]),
    [[LIVEVIEW_PATH, crossSite.origin, [LIVEVIEW_JOIN]]],
  )

  const context = await browser.newContext()
  const [name = '', value = ''] = live.users.bob.cookie.split('=')
  await context.addCookies([{ name, value, url: live.origin }])
  const page = await context.newPage()
  await page.goto(live.origin)
  await page.waitForFunction(
    `document.body.dataset.live === 'ok' && document.body.dataset.graphql === 'complete'`,
  )
  assert.deepEqual(live.mutations, [])
  await page.fill('input', 'Renamed')
  await page.click('button')
  await page.waitForFunction(
    `fetch('/profile').then(r => r.json()).then(p => p.displayName === 'Renamed')`,
  )
  assert.deepEqual(live.mutations, [{ userId: live.users.bob.id, displayName: 'Renamed' }])
  await browser.close()
  await closesClean(hmr, worker, crossSite, live)
})

test('the docker shim answers a standing topology and a one-off `compose run` container', async t => {
  const input = { project: 'app-a', hostPort: 3000 }
  const standing = composeTopology({ ...input, oneOff: 'absent' })
  const withOneOff = composeTopology({ ...input, oneOff: 'present' })
  const oneOff = withOneOff.containers.find(c => c.lifecycle.kind === 'one_off')
  const [web, ...siblings] = standing.containers
  assert.ok(oneOff && web)
  const shim = dockerShim(t, withOneOff)
  const { signal } = t
  const ps = async (...filters: string[]) => {
    const flags = filters.flatMap(filter => ['--filter', filter])
    return (await shim.run(['ps', '-q', '--no-trunc', ...flags], signal))
      .split('\n')
      .filter(Boolean)
  }
  const peers = () =>
    attestPgForkPeers(shim, {
      runId: 'run-w0',
      networkName: withOneOff.network,
      primary: web,
      servers: [],
      siblings: new Set<string>(),
      externalBridgePeerIds: new Set(),
      mountCache: new LabForkMountCache(),
      signal,
    })
  const refusedNames = async () => {
    const { bridgeable, freezable, unreachable, unattested } = await peers()
    assert.deepEqual(bridgeable, [])
    return [...[...freezable, ...unreachable].map(peer => peer.name), ...unattested]
  }

  // `docker` resolves to the shim through PATH, as a production spawn would find it.
  const viaPath = await promisify(execFile)('docker', ['ps', '-q'], { env: shim.env, signal })
  assert.equal(viaPath.stdout.split('\n')[0], web.id.slice(0, 12))
  assert.deepEqual(await attestEngineLocality(shim, signal), { kind: 'local' })
  assert.deepEqual(await ps('publish=3000'), [web.id])
  assert.deepEqual(await ps('label=com.docker.compose.oneoff=True'), [oneOff.id])
  assert.deepEqual(
    await ps('label=com.docker.compose.oneoff=False'),
    standing.containers.map(c => c.id),
  )
  const format = '{{json .NetworkSettings.Networks}}'
  const networks = JSON.parse(await shim.run(['inspect', '--format', format, oneOff.id], signal))
  assert.deepEqual(networks[withOneOff.network].Aliases, [oneOff.name], 'no service alias')
  const mounts = await otherContainerMounts(shim, {
    runId: 'run-w0',
    primary: web,
    ownForkRoles: new Set(),
    mountCache: new LabForkMountCache(),
    read: 'cached',
    protectedIds: new Set([web.id]),
    signal,
  })
  assert.equal(mounts.kind, 'attested')
  // Kovo's own peer reader settles every member; how it ranks the one-off is the forkability stream's to decide.
  assert.ok((await refusedNames()).some(name => name.startsWith(oneOff.name)))

  // The one-off exits: only the standing siblings are left.
  shim.setTopology(standing)
  await assert.rejects(shim.run(['inspect', oneOff.id], signal), /No such container/)
  assert.deepEqual((await refusedNames()).sort(), siblings.map(c => c.name).sort())
})

test('the docker shim injects a failure or a hang on the matching call only, and refuses writes', async t => {
  const topology = composeTopology({ project: 'app-a', hostPort: 3000, oneOff: 'absent' })
  const shim = dockerShim(t, topology)
  const { signal } = t
  const [web, worker] = topology.containers
  assert.ok(web && worker)

  shim.setFault({ kind: 'exit', argvHas: ['info'], code: 1, stderr: 'Cannot connect to daemon' })
  const locality = await attestEngineLocality(shim, signal)
  assert.equal(locality.kind, 'unsettled')
  assert.match(locality.kind === 'unsettled' ? locality.detail : '', /Cannot connect to daemon/)
  await shim.run(['ps', '-q'], signal)

  shim.setFault({ kind: 'exit', argvHas: ['inspect', web.id], code: 1, stderr: 'i/o timeout' })
  await assert.rejects(shim.run(['inspect', web.id], signal), /i\/o timeout/)
  await shim.run(['inspect', worker.id], signal)

  shim.setFault({ kind: 'hang', argvHas: ['info'] })
  const hung = promisify(execFile)('docker', ['info'], { env: shim.env, timeout: 500 })
  await assert.rejects(hung, { killed: true, signal: 'SIGTERM' })

  shim.setFault({ kind: 'none' })
  assert.deepEqual(await attestEngineLocality(shim, signal), { kind: 'local' })
  await assert.rejects(shim.run(['run', '-d', 'app-a-web'], signal), /unsupported command run/)
  assert.deepEqual(shim.calls().at(-1), ['run', '-d', 'app-a-web'])
})
