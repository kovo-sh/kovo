/**
 * header_contract open_redirect through the real prove seam (`runProofScript` -> settlement -> kernel): a clean
 * link-redirect app stores one redirect target per object and ignores `next`. A canary stored earlier in the round is
 * never an input-controlled redirect, whether the control addresses another object or ran before the store. Clean twin:
 * an app that redirects to `next` still confirms when the round holds only the control and the variant.
 */
import assert from 'node:assert/strict'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { after, describe, it } from 'node:test'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

const disposers: Array<() => unknown> = []
after(async () => {
  for (const dispose of disposers.splice(0).reverse()) await dispose()
})

async function startLoopback(
  handler: (req: IncomingMessage, body: string, res: ServerResponse) => void,
): Promise<string> {
  const srv = createServer((req, res) => {
    let body = ''
    req.on('data', (chunk: Buffer) => (body += chunk.toString('utf8')))
    req.on('end', () => handler(req, body, res))
  })
  await new Promise<void>(r => srv.listen(0, '127.0.0.1', r))
  disposers.push(() => {
    srv.closeAllConnections()
    return new Promise<void>(r => srv.close(() => r()))
  })
  return `http://127.0.0.1:${(srv.address() as AddressInfo).port}`
}

/** Clean app: PATCH /api/links/:id (or GET /api/links/:id/set?target=) stores a target; GET /r?id= redirects to it. */
async function linkApp(echoNext: boolean): Promise<string> {
  const targets = new Map<string, string>([
    ['A', '/links/a'],
    ['B', '/links/b'],
  ])
  return startLoopback((req, body, res) => {
    const url = new URL(req.url ?? '/', 'http://localhost')
    const set = /^\/api\/links\/([AB])\/set$/.exec(url.pathname)
    if (set) targets.set(set[1]!, url.searchParams.get('target') ?? '/home')
    const m = /^\/api\/links\/([AB])$/.exec(url.pathname)
    if (req.method === 'PATCH' && m) {
      const parsed = JSON.parse(body || '{}') as { target?: unknown }
      if (typeof parsed.target === 'string') targets.set(m[1]!, parsed.target)
      res.writeHead(200, { 'content-type': 'application/json' })
      res.end(JSON.stringify({ id: m[1], ok: true }))
      return
    }
    const next = url.searchParams.get('next') ?? '/home'
    const loc =
      url.pathname === '/go' && echoNext
        ? next
        : (targets.get(url.searchParams.get('id') ?? '') ?? '/home')
    res.writeHead(302, { location: loc })
    res.end()
  })
}

/** Clean app: the first request carrying a `state` (base64 JSON `{url}`) stores its url and redirects to /login; later
 * requests with that state redirect to the stored url. `next` is ignored. */
async function stateApp(): Promise<string> {
  const stored = new Map<string, string>()
  return startLoopback((req, _body, res) => {
    const state = new URL(req.url ?? '/', 'http://localhost').searchParams.get('state') ?? ''
    const known = stored.get(state)
    if (known === undefined && state)
      stored.set(state, (JSON.parse(atob(state)) as { url: string }).url)
    res.writeHead(302, { location: known ?? '/login' })
    res.end()
  })
}

const run = async (origin: string, body: string) => {
  const rt = await createSeamScanRuntime({ target: origin })
  disposers.push(() => rt.dispose())
  const script = `const canary = kovo.mint('redirectCanary')\n${body}`
  return rt.kernel.runProofScript({ oracle: 'header_contract', mode: 'open_redirect', script })
}
const STORE = `await kovo.http('anonymous', '/api/links/A', { method: 'PATCH', json: { target: canary + '/landing' } })`
const VARIANT = `kovo.bind({ variant: await kovo.http('anonymous', '/r?id=A&next=' + encodeURIComponent(canary + '/landing')) })`

describe('header_contract open_redirect: stored redirect target is not input-controlled', () => {
  it('rejects a control that addresses another object (query is part of the object address)', async () => {
    const out = await run(
      await linkApp(false),
      `${STORE}\nkovo.bind({ control: await kovo.http('anonymous', '/r?id=B') })\n${VARIANT}`,
    )
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.equal(out.reasonCode, 'redirect_control_object_mismatch')
  })

  it('rejects any other exchange in the round: a write may store the target in any encoding', async () => {
    const out = await run(
      await linkApp(false),
      `kovo.bind({ control: await kovo.http('anonymous', '/r?id=A&next=%2Fhome') })\n${STORE}\n${VARIANT}`,
    )
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.equal(out.reasonCode, 'redirect_round_exchange_outside_arms')
  })

  it('rejects any other exchange in the round: a state-changing GET may store it too', async () => {
    const out = await run(
      await linkApp(false),
      [
        `kovo.bind({ control: await kovo.http('anonymous', '/r?id=A&next=%2Fhome') })`,
        `await kovo.http('anonymous', '/api/links/A/set?target=' + encodeURIComponent(canary + '/landing'))`,
        VARIANT,
      ].join('\n'),
    )
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.equal(out.reasonCode, 'redirect_round_exchange_outside_arms')
  })

  it('rejects a control sent before the variant: its shared state pair may store the target', async () => {
    const out = await run(
      await stateApp(),
      [
        `const state = encodeURIComponent(btoa('{"url":"' + canary.replace('.invalid', '\\\\u002einvalid') + '/x"}'))`,
        `kovo.bind({ control: await kovo.http('anonymous', '/s?state=' + state) })`,
        `kovo.bind({ variant: await kovo.http('anonymous', '/s?state=' + state + '&next=' + encodeURIComponent(canary + '/x')) })`,
      ].join('\n'),
    )
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.equal(out.reasonCode, 'redirect_control_before_variant')
  })

  it('clean twin: a next-echoing redirect confirms with the variant first, then a same-object control', async () => {
    const out = await run(
      await linkApp(true),
      [
        `kovo.bind({ variant: await kovo.http('anonymous', '/go?id=A&next=' + encodeURIComponent(canary + '/x')) })`,
        `kovo.bind({ control: await kovo.http('anonymous', '/go?id=A&next=%2Fhome') })`,
      ].join('\n'),
    )
    assert.equal(out.confirmed, true, JSON.stringify(out))
  })
})
