/**
 * A generic `<meta name="api-token">` never displaces a double-submit cookie (or any other header carrier), yet is
 * still sent when the app offers nothing else. Real broker against a real 127.0.0.1 app (<5s, $0).
 *
 * Failure class: the page's unrelated meta overwrote the cookie's header slot, so a legitimate persona write went out
 * with the wrong anti-forgery value and the app refused it.
 */
import assert from 'node:assert/strict'
import { after, before, describe, it, type TestContext } from 'node:test'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import type { Grant } from '../src/server/boundary/transport/broker.ts'
import type { BrokerHttpRequest } from '../src/server/boundary/transport/broker-types.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { SealedRunBroker } from './helpers/sealed-run-broker.ts'
import { withEnv } from './helpers/with-env.ts'

let env: Disposable | undefined
before(() => {
  env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
})
after(() => env?.[Symbol.dispose]())

const COOKIE = 'ds-cookie-7c19e2'
const META = 'map-key-41fe88ab'
const GENERIC_META = `<meta name="api-token" content="${META}">`

interface Page {
  readonly headers?: Record<string, string>
  readonly html: string
}

/** Serves `pages`; `visit` reads one and `write` returns the anti-forgery headers a POST reached the app with. */
async function lab(t: TestContext, pages: Record<string, Page>, vaultCookies = 'sid=alice') {
  let sent: Record<string, unknown> = {}
  const { origin } = await listenDisposable(t, (req, res) => {
    if (req.method === 'POST') {
      const { 'x-csrf-token': csrf, 'x-xsrf-token': xsrf } = req.headers
      sent = { ...(csrf ? { csrf } : {}), ...(xsrf ? { xsrf } : {}) }
      req.resume()
      return void res.end('{}')
    }
    const page = pages[req.url ?? '/']
    res.writeHead(200, { 'content-type': 'text/html', ...page?.headers })
    res.end(`<html><head>${page?.html ?? ''}</head></html>`)
  })
  const alice: ResolvedPersona = {
    ...{ id: 'alice', handle: 'alice', roleLabel: 'alice', originAllowlist: [origin] },
    ...{ authKind: 'cookie', headerName: null, secret: vaultCookies, canaryMarkers: [] },
  }
  const grant: Grant = {
    ...{ origin, tier: 3, allowLocalLab: true, maxRpsPerOrigin: 1_000 },
    canRead: o => o === origin,
    isStateChangeApproved: () => ({ kind: 'approved' }),
    audit: () => undefined,
    personas: new Map([['alice', alice]]),
  }
  const broker = new SealedRunBroker({ rejectUnauthorized: false })
  const send = (method: 'GET' | 'POST', path: string) => {
    const req: BrokerHttpRequest = {
      ...{ hopCustody: 'isolated_prove', egress: { plane: 'script_http', roundId: null } },
      ...{ origin, method, pathAndQuery: path, persona: 'alice', session: 'round-1' },
      ...{ csrfBind: true, runId: 'run-meta', assignmentId: 'w1', followRedirects: false },
      headers: method === 'POST' ? { 'content-type': 'application/json' } : {},
      ...(method === 'POST' ? { body: '{"n":1}' } : {}),
    }
    return broker.executeHttp(req, grant, AbortSignal.timeout(4_000))
  }
  const write = async (path: string) => {
    await send('POST', path)
    return sent
  }
  return { visit: (path: string) => send('GET', path), write }
}

describe('a generic <meta> token beside another carrier', () => {
  const setCookie = { 'set-cookie': `XSRF-TOKEN=${COOKIE}; Path=/` }

  it('set on the same page as the double-submit cookie: the cookie value is mirrored', async t => {
    const app = await lab(t, { '/app': { headers: setCookie, html: GENERIC_META } })
    await app.visit('/app')
    assert.deepEqual(await app.write('/app'), { xsrf: COOKIE })
  })

  it('on a later or deeper page than the cookie: the cookie value is mirrored', async t => {
    const app = await lab(t, {
      '/': { headers: setCookie, html: '' },
      '/app/map': { html: GENERIC_META },
    })
    await app.visit('/')
    await app.visit('/app/map')
    assert.deepEqual(await app.write('/app/map'), { xsrf: COOKIE })
  })

  it('beside a double-submit cookie held only in the persona vault: the cookie value is mirrored', async t => {
    const app = await lab(t, { '/app': { html: GENERIC_META } }, `sid=alice; XSRF-TOKEN=${COOKIE}`)
    await app.visit('/app')
    assert.deepEqual(await app.write('/app'), { xsrf: COOKIE })
  })

  it('beside an anti-forgery response header: the header token is echoed', async t => {
    const app = await lab(t, {
      '/app': { headers: { 'x-csrf-token': 'hdr-tok-5d' }, html: GENERIC_META },
    })
    await app.visit('/app')
    assert.deepEqual(await app.write('/app'), { csrf: 'hdr-tok-5d' })
  })

  it('after a page with a canonical <meta>: the canonical token stays', async t => {
    const app = await lab(t, {
      '/a': { html: '<meta name="csrf-token" content="canon-9a">' },
      '/b': { html: GENERIC_META },
    })
    await app.visit('/a')
    await app.visit('/b')
    assert.deepEqual(await app.write('/b'), { csrf: 'canon-9a' })
  })
})

describe('a generic <meta> token as the only live carrier (TP twin)', () => {
  it('rides x-csrf-token', async t => {
    const app = await lab(t, { '/app': { html: '<meta name="token" content="only-3f7a">' } })
    await app.visit('/app')
    assert.deepEqual(await app.write('/save'), { csrf: 'only-3f7a' })
  })

  it('replaces the hidden field of an earlier login page', async t => {
    const app = await lab(t, {
      '/login': { html: '<input type="hidden" name="_token" value="login-form-1b">' },
      '/app': { html: '<meta name="token" content="only-3f7a">' },
    })
    await app.visit('/login')
    await app.visit('/app')
    assert.deepEqual(await app.write('/save'), { csrf: 'only-3f7a' })
  })
})
