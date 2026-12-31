/**
 * Rung-1 (<5s): a round page whose approved asset origin is down for good still loads: a subresource of an origin that
 * never answered fails at once, instead of holding the page's `load` for the whole restart grace. The twin: an asset
 * origin that answered before and is restarting is still waited out.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { once } from 'node:events'
import { createServer, type RequestListener } from 'node:http'
import type { AddressInfo } from 'node:net'
import { after, test, type TestContext } from 'node:test'
import {
  buildPlaywrightChromiumLaunchOptions,
  launchPlaywrightChromium,
} from '../src/server/boundary/browser/launch.ts'
import { ScopedBrowser } from '../src/server/boundary/browser/scoped-browser.ts'
import type { Grant } from '../src/server/boundary/transport/broker.ts'
import { createSeamRoundCustody } from '../src/server/engine/coding-swarm/seam-kernel-port.ts'
import { bindLiveSeamBrowser } from '../src/server/engine/live-seam-browser.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/prove-host.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { SealedRunBroker } from './helpers/sealed-run-broker.ts'
import { realRunStore } from './helpers/real-run-store.ts'
import { createTestExecutionSeam, createTestSeamBridgeState } from './helpers/seam-test-factory.ts'
import { makeLabGrant } from './v4-tier-helpers.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

/** A loopback origin that can go down and come back on its own port. */
async function loopbackOrigin(t: TestContext, onRequest: RequestListener) {
  const server = createServer(onRequest)
  const listen = async (port: number) => {
    server.listen(port, '127.0.0.1')
    await once(server, 'listening')
    return (server.address() as AddressInfo).port
  }
  const stop = () =>
    new Promise<void>(resolve => {
      server.close(() => resolve())
      server.closeAllConnections()
    })
  const port = await listen(0)
  t.after(stop)
  return { origin: `http://127.0.0.1:${port}`, stop, start: () => listen(port) }
}

/** The app and its asset origin, both approved targets, behind the real prove host, broker and Chromium. */
async function appWithAssets(
  t: TestContext,
  circuitCooldownMs: number,
  onCircuitOpen: (origin: string) => void,
) {
  try {
    const options = buildPlaywrightChromiumLaunchOptions({ env: process.env })
    await (await launchPlaywrightChromium<{ close(): Promise<void> }>(options)).close()
  } catch (err) {
    t.skip(`no Playwright Chromium: ${err instanceof Error ? err.message : String(err)}`)
    return null
  }
  const served: string[] = []
  const assets = await loopbackOrigin(t, (req, res) => {
    served.push(req.url ?? '')
    res.writeHead(200, { 'content-type': 'text/javascript' }).end('document.title = "assets ran"')
  })
  const app = await loopbackOrigin(t, (req, res) => {
    const tags =
      req.url === '/framed'
        ? `<iframe src="${assets.origin}/frame"></iframe>`
        : `<script src="${assets.origin}${req.url}.js"></script>`
    res
      .writeHead(200, { 'content-type': 'text/html' })
      .end(`<title>app only</title><body>${tags}</body>`)
  })
  const runId = `run-${randomUUID()}`
  // One refusal opens the breaker, so a waiting hop meets the refusal, then the open circuit.
  const broker = new SealedRunBroker({ circuit5xxThreshold: 1, circuitCooldownMs })
  const scoped = new ScopedBrowser(broker)
  t.after(async () => {
    await scoped.close()
    broker.closeTransport()
  })
  const targetOrigins = [app.origin, assets.origin]
  const grant = {
    ...makeLabGrant(app.origin, { tier: 3 }),
    canRead: (origin: string) => targetOrigins.includes(origin),
    audit: (outcome: string, origin: string) => {
      if (outcome === 'circuit_open') onCircuitOpen(origin)
    },
    scopePolicy: { mode: 'staging_isolated', targetOrigins, runId },
  } as unknown as Grant
  const browser = bindLiveSeamBrowser(scoped, grant, targetOrigins, () => 'ex')
  const seam = createTestExecutionSeam({
    storage: realRunStore(after, { runs: [runId] }).store,
    v9ProveRoundBroker: { workerId: 'w1', broker },
    browser,
  })
  const custody = createSeamRoundCustody(createTestSeamBridgeState(runId, seam), async () =>
    assert.fail('the script sends no user.fetch'),
  )
  const host = createCodingProveHost({
    ...proveHostTestPorts(),
    runId,
    targetOrigin: app.origin,
    send: custody.send,
    personas: attestedPersonas([]),
    originQuiesce: custody.originQuiesce,
    browserPort: custody.browser,
  })
  /** Load `path` in a fresh page and report its title once the page's `load` fired. */
  const titleOf = async (path: string) => {
    const script = `
      const page = await kovo.users.anon.newPage()
      await page.goto('${path}', { timeout: 6000 })
      throw new Error('loaded: ' + await page.title())`
    const out = await host.runProofScript({ oracle: 'xss_stored', script })
    return out.hint ?? JSON.stringify(out)
  }
  return { assets, served, titleOf }
}

test('a page loads without the assets of an approved origin that never answered', async t => {
  const refused: string[] = []
  // The breaker stays open for the whole test, so the second page's script meets the open circuit.
  const lab = await appWithAssets(t, 60_000, origin => refused.push(origin))
  if (lab === null) return
  await lab.assets.stop()
  assert.match(await lab.titleOf('/framed'), /loaded: app only/)
  assert.match(await lab.titleOf('/scripted'), /loaded: app only/)
  // The page did ask for the assets: the dead origin refused them, nothing else did.
  assert.deepEqual(refused, [lab.assets.origin])
  assert.deepEqual(lab.served, [])
})

test('an asset origin that answered before is waited out while it restarts', async t => {
  let outages = 0
  const lab = await appWithAssets(t, 200, () => {
    // Back up only once the page has met the outage.
    if (outages++ === 0) void lab?.assets.start()
  })
  if (lab === null) return
  assert.match(await lab.titleOf('/scripted'), /loaded: assets ran/)
  await lab.assets.stop()
  assert.match(await lab.titleOf('/framed'), /loaded: app only/)
  assert.equal(outages, 1)
  assert.deepEqual(lab.served, ['/scripted.js', '/frame'])
})
