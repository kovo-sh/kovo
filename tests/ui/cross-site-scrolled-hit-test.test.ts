/**
 * Mode 2 hit test on scrolled pages (real Chromium, loopback app): the point a click is dispatched at is a viewport point,
 * read in each frame's own scrolled document.
 */
import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { after, before, describe, test } from 'node:test'

import { chromium, type Browser } from 'playwright-core'

import {
  attachCdpWitnessBus,
  requiredHostCdpSession,
} from '../../src/server/boundary/browser/browser-witness-cdp.ts'
import {
  attachCrossSiteCdpWitness,
  viewportPoint,
} from '../../src/server/boundary/browser/cross-site-cdp-witness.ts'
import { assertLayoutGates } from './_gates.ts'

const doc = (body: string) => `<!doctype html><html><body>${body}</body></html>`

describe('a framed control is hit where it is clicked, on scrolled pages too (N-B3-1)', () => {
  const button = '<button id="go" style="display:block;width:200px;height:40px">go</button>'
  const tall = '<div style="height:1500px"></div>'
  const cover = '<div style="position:fixed;inset:0;background:#fff"></div>'
  const server = createServer((req, res) => {
    const { port } = server.address() as AddressInfo
    const frame = `<iframe style="border:0;width:300px;height:200px;margin-left:30px" src="http://localhost:${port}/framed"></iframe>`
    res.writeHead(200, { 'content-type': 'text/html' })
    if (req.url === '/shadow-framed')
      return void res.end(
        doc(
          `<div id="host" style="opacity:0.5"></div><script>host.attachShadow({ mode: 'open' }).innerHTML = '${button}'</script>`,
        ),
      )
    if (req.url === '/shadow') return void res.end(doc(frame.replace('/framed', '/shadow-framed')))
    if (req.url === '/framed')
      return void res.end(doc(`${tall}${button}${tall}<script>scrollTo(0, 1450)</script>`))
    res.end(doc(tall + frame + tall + (req.url === '/covered' ? cover : '')))
  })
  const listen = async (): Promise<string> => {
    await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
    return `http://127.0.0.1:${(server.address() as AddressInfo).port}`
  }
  let browser: Browser | null = null
  let gap: string | null = null
  before(async () => {
    try {
      // No resolver rules: the frame is `localhost`, another site than its `127.0.0.1` embedder.
      browser = await chromium.launch({ args: ['--site-per-process'] })
    } catch (err) {
      gap = `no Playwright Chromium on this node: ${err instanceof Error ? err.message : String(err)}`
    }
  })
  after(async () => {
    await browser?.close()
    server.closeAllConnections()
    if (server.listening) await new Promise<void>(resolve => server.close(() => resolve()))
  })

  const hitTest = async (path: string) => {
    const origin = server.listening
      ? `http://127.0.0.1:${(server.address() as AddressInfo).port}`
      : await listen()
    const context = await browser!.newContext()
    const page = await context.newPage()
    const session = await requiredHostCdpSession(context, page)
    const bus = await attachCdpWitnessBus(session, 'ctx-1', v => v, [])
    const witness = await attachCrossSiteCdpWitness(bus, { kind: 'unarmed' })
    await page.goto(`${origin}${path}`)
    await page.locator('iframe').scrollIntoViewIfNeeded()
    const box = await page.frames()[1]?.locator('#go').boundingBox()
    assert.ok(box)
    await assertLayoutGates(page, { label: `framed control fixture ${path}` })
    const hit = await witness.hitTest(viewportPoint(box.x + 50, box.y + 20))
    await context.close()
    return hit
  }

  test('TP: the button of a scrolled frame on a scrolled page', async t => {
    if (gap !== null) return t.skip(gap)
    const hit = await hitTest('/')
    assert.equal(hit.kind, 'hit', JSON.stringify(hit))
    if (hit.kind === 'hit')
      assert.deepEqual(hit.iframeComputed, { nodeName: 'BUTTON', elementId: 'go' })
  })

  test('TP: a control inside an open shadow root renders at its host`s opacity', async t => {
    if (gap !== null) return t.skip(gap)
    const hit = await hitTest('/shadow')
    assert.ok(hit.kind === 'hit', JSON.stringify(hit))
    assert.deepEqual(hit.iframeComputed, { nodeName: 'BUTTON', elementId: 'go' })
    assert.deepEqual(hit.controlRendering, { kind: 'computed', opacity: 0.5 })
  })

  test('0 FP: the same point under an opaque overlay of the page is a miss', async t => {
    if (gap !== null) return t.skip(gap)
    const hit = await hitTest('/covered')
    assert.deepEqual([hit.kind, hit.kind === 'miss' && hit.stage], ['miss', 'control'])
  })
})
