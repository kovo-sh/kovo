/**
 * SDK option parity (Rung 1, `$0`, loopback): what `kovo.d.ts` declares for `user.fetch`, `kovo.ws`, `kovo.jar`,
 * `kovo.fetchPageBundles` and canary mints is what the round runtime accepts, and the retired spellings stay refused.
 */
import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { describe, it } from 'node:test'
import { createCodingProveHost } from '../src/server/verify/coding-prove/index.ts'
import { renderKovoSdkDts } from '../src/server/verify/coding-prove/kovo-sdk-dts.ts'
import {
  KOVO_HTTP_OPTION_KEYS,
  KOVO_HTTP_USAGE,
} from '../src/server/verify/coding-prove/prove-fetch-init.ts'
import { buildMultipartParts } from '../src/server/verify/coding-prove/prove-http-body.ts'
import { ProveSandboxApiMisuseError } from '../src/server/verify/coding-prove/prove-sandbox-api.ts'
import { REDIRECT_FOLLOW_RULE } from '../src/server/verify/coding-prove/sdk-web-platform-spec.ts'
import { normalizeProveWsCall } from '../src/server/verify/coding-prove/prove-ws-external.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { failureOf } from './helpers/result-arms.ts'

const dts = renderKovoSdkDts()

/** Run one explore script over a real loopback server; `dials` are the `kovo.ws` upgrades the broker port received. */
async function explore(script: string) {
  const sent: string[] = []
  const dials: { persona: string | null; path: string }[] = []
  const server = createServer((req, res) => {
    sent.push(`${req.method} ${req.url}`)
    res.writeHead(200, { 'content-type': 'text/html' }).end('<script src="/app.js"></script>')
  })
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  const origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
  const persona = { tenant: 't-a', role: 'member', authenticated: true, routingHeaders: {} }
  const host = createCodingProveHost({
    ...proveHostTestPorts(),
    runId: 'sdk-option-parity',
    targetOrigin: origin,
    personas: attestedPersonas([{ id: 'alice', ...persona }]),
    send: async (_persona, req) => {
      const res = await fetch(req.url, { method: req.method })
      return {
        status: res.status,
        headers: Object.fromEntries(res.headers),
        body: await res.text(),
      }
    },
    sendWebsocket: {
      kind: 'bound',
      send: async (wirePersona, req) => {
        dials.push({ persona: wirePersona, path: req.pathAndQuery })
        throw new Error('loopback port: dial recorded')
      },
    },
  })
  try {
    const out = await host.runExploreScript({ script })
    assert.equal(out.ok, true, JSON.stringify(out.error))
    return { value: out.returnValue, sent, dials }
  } finally {
    server.closeAllConnections()
    await new Promise(resolve => server.close(resolve))
  }
}

describe('user.fetch RequestInit', () => {
  it('accepts every RequestMode / RequestCache and explicit undefined keys; refuses unknown keys and values', async () => {
    const { value, sent } = await explore(`
      const alice = kovo.user('alice')
      const ok = [
        ...['cors', 'no-cors', 'same-origin', 'navigate'].map(mode => ({ mode })),
        ...['default', 'no-store', 'reload', 'no-cache', 'force-cache', 'only-if-cached'].map(cache => ({ cache })),
        { method: undefined, body: undefined, headers: undefined, signal: undefined, redirect: undefined },
      ]
      for (const init of ok) await alice.fetch('/ok', init)
      const refused = []
      const bad = [{ data: {} }, { mode: 'websocket' }, { cache: 'never' }, { skipOrigin: true }, { signal: {} }]
      for (const init of bad)
        try { await alice.fetch('/bad', init); refused.push('sent') } catch (e) { refused.push(e.reasonCode) }
      return refused
    `)
    assert.deepEqual(value, [
      'misuse_unknown_fetch_option',
      'sandbox_api_misuse',
      'sandbox_api_misuse',
      'misuse_unknown_fetch_option',
      'misuse_unknown_fetch_option',
    ])
    assert.deepEqual(
      sent,
      Array.from({ length: 11 }, () => 'GET /ok'),
    )
  })

  it('the one usage line names every option key, and the redirect rule is the documented one', () => {
    for (const key of KOVO_HTTP_OPTION_KEYS) assert.ok(KOVO_HTTP_USAGE.includes(key), key)
    assert.ok(KOVO_HTTP_USAGE.includes("csrf?: 'auto' | 'omit' | { from, to }"))
    assert.ok(dts.includes(REDIRECT_FOLLOW_RULE))
  })
})

describe('kovo.ws(user, req) and kovo.fetchPageBundles(user, path)', () => {
  it('a KovoUser, a persona id and a slot name all dial as that persona; query primitives are coerced', async () => {
    const { value, sent, dials } = await explore(`
      const alice = kovo.user('alice')
      for (const who of [alice, 'alice', 'owner', kovo.users.anon, 'anon'])
        await kovo.ws(who, { url: '/ws', query: { n: 1, on: true, s: 'x' } }).catch(() => null)
      const byUser = await kovo.fetchPageBundles(alice, '/page')
      const byId = await kovo.fetchPageBundles('alice', '/page')
      return [byUser.status, byUser.bundleUrls, byUser.truncatedBundles, byUser.bundleFiles, byId.status]
    `)
    const path = '/ws?n=1&on=true&s=x'
    assert.deepEqual(
      dials,
      ['alice', 'alice', 'alice', null, null].map(persona => ({ persona, path })),
    )
    assert.deepEqual(value, [200, ['/app.js'], [], [], 200])
    assert.deepEqual(sent, ['GET /page', 'GET /app.js', 'GET /page', 'GET /app.js'])
  })

  it('refuses every retired kovo.ws shape', () => {
    for (const call of [['alice', '/ws'], ['alice', '/ws', {}], [{ persona: 'alice', url: '/ws' }]])
      assert.throws(() => normalizeProveWsCall(...call), ProveSandboxApiMisuseError)
  })
})

describe('declarations carry no retired alias', () => {
  it('kovo.d.ts names none, and a multipart part takes value | base64 only', () => {
    for (const gone of ['skipOrigin', 'KovoMintedTokenJar', 'contentBase64'])
      assert.equal(dts.includes(gone), false, gone)
    assert.match(dts, /readonly jar: \(opts\?: KovoAuthJarOptions\) => KovoAuthJar\n/)
    assert.match(dts, /interface KovoPersona \{\n  readonly id: KovoPersonaId;/)
    for (const alias of [{ content: 'x' }, { contentBase64: 'eA==' }])
      assert.match(
        failureOf(buildMultipartParts([{ name: 'f', ...alias }])).message,
        /is not supported/,
      )
  })

  it('canary formats: no url alias; uuid is a victimCanary format only', () => {
    const optsOf = (kind: string) =>
      new RegExp(`^  ${kind}: \\{ opts: (.*?); returns`, 'm').exec(dts)?.[1]
    const shared = '"default" | "slug" | "email" | "httpsUrl"'
    assert.equal(optsOf('mutationCanary'), `{ format?: ${shared} }`)
    assert.equal(optsOf('victimCanary'), `{ format?: ${shared} | "uuid" }`)
  })
})
