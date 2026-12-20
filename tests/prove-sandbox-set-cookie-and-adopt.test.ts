/**
 * Prove-sandbox custody at the script boundary: script-forged `__KOVO_MINT_*__` placeholders never reach the wire
 * (`kovo.http` and `kovo.browser`), a broker refusal of a browser drive names its denial reason and origin, and a
 * minted plaintext reflected in a custom-named `Set-Cookie` stays scrubbed from every script-facing view.
 *
 * Defensive QA only: in-process fake transports and a fake browser port, benign fixture canaries.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'

import { BrokerDenied } from '../src/server/boundary/transport/broker-types.ts'
import type { ScopedBrowserRuntime } from '../src/server/boundary/browser/scoped-browser-grant.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/index.ts'
import { createProveBrowserApi } from '../src/server/verify/coding-prove/prove-browser.ts'
import {
  assertNoForgedMintHandle,
  ProveSandboxApiMisuseError,
} from '../src/server/verify/coding-prove/prove-sandbox-api.ts'
import { testBrowserCustody } from './helpers/prove-browser-custody.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { unexpectedRuntimeLivePage } from './helpers/live-page-test-fakes.ts'
import { consoleTextOf } from './helpers/console-notes.ts'

const ORIGIN = 'http://127.0.0.1:9'
const PERSONAS = [
  { id: 'alice', tenant: 't-a', role: 'member', authenticated: true, routingHeaders: {} },
] as const

interface Sent {
  readonly url: string
  readonly headers: Record<string, string>
  readonly body: string | undefined
}

function hostWith(sent: Sent[], respond?: (body: string) => Record<string, string>) {
  return createCodingProveHost({
    ...proveHostTestPorts(),
    runId: 'forged-handle',
    targetOrigin: ORIGIN,
    personas: attestedPersonas([...PERSONAS]),
    send: async (persona, req) => {
      // Script hops only: an unsafe hop first warms the anonymous control jar (a root GET).
      if (persona !== 'anonymous')
        sent.push({ url: req.url, headers: { ...req.headers }, body: req.body })
      return { status: 200, headers: respond?.(String(req.body ?? '')) ?? {}, body: 'ok' }
    },
  })
}

describe('unminted __KOVO_MINT_ placeholders fail closed', () => {
  for (const [label, call] of [
    ['url', `kovo.http('alice', '/api/items/__KOVO_MINT_x__')`],
    [
      'json leaf',
      `kovo.http('alice', '/api/items', { method: 'POST', json: { note: '__KOVO_MINT_x__' } })`,
    ],
    [
      'json key',
      `kovo.http('alice', '/api/items', { method: 'POST', json: { __KOVO_MINT_victim__: 1 } })`,
    ],
    [
      'header',
      `kovo.http('alice', '/api/items', { headers: { 'x-note': '__KOVO_MINT_victimCanary__' } })`,
    ],
    [
      'form body',
      `kovo.http('alice', '/api/items', { method: 'POST', form: { n: '__KOVO_MINT_1__' } })`,
    ],
    [
      'edited handle',
      `kovo.http('alice', '/api/items?q=' + kovo.mint('victimCanary').toUpperCase())`,
    ],
  ] as const) {
    it(`kovo.http refuses a forged handle in the ${label} before any send`, async () => {
      const sent: Sent[] = []
      const out = await hostWith(sent).runProofScript({
        oracle: 'tenancy_canary',
        script: `await ${call}`,
      })
      assert.equal(out.confirmed, false)
      assert.equal(out.reasonCode, 'sandbox_api_misuse')
      assert.match(out.hint ?? '', /token kovo\.mint never returned/)
      assert.equal(sent.length, 0, 'nothing reached the wire')
    })
  }

  it('a verbatim minted handle still substitutes to its plaintext on the wire', async () => {
    const sent: Sent[] = []
    await hostWith(sent).runProofScript({
      oracle: 'tenancy_canary',
      script: `const c = kovo.mint('victimCanary')
        await kovo.http('alice', '/api/items', { method: 'POST', json: { note: c }, headers: { 'x-n': c } })`,
    })
    assert.equal(sent.length, 1)
    const wire = `${sent[0]!.url} ${sent[0]!.body ?? ''} ${JSON.stringify(sent[0]!.headers)}`
    assert.ok(!wire.includes('__KOVO_MINT_'), `handle resolved on the wire: ${wire}`)
  })

  it('the guard accepts only the exact host grammar at every occurrence', () => {
    const ok = '__KOVO_MINT_0123456789abcdef__'
    assert.doesNotThrow(() => assertNoForgedMintHandle(`a=${ok}&b=${ok}`, 'url'))
    assert.doesNotThrow(
      () => assertNoForgedMintHandle(ok.toLowerCase(), 'url'),
      'case-folded server echo',
    )
    for (const bad of [
      `${ok}&x=__KOVO_MINT_x__`,
      ok.slice(0, -2),
      `__KOVO_MINT_${'0'.repeat(15)}__`,
    ]) {
      assert.throws(() => assertNoForgedMintHandle(bad, 'url'), ProveSandboxApiMisuseError, bad)
    }
  })
})

function fakeBrowser(fail: () => never): {
  port: ScopedBrowserRuntime
  calls: string[]
} {
  const calls: string[] = []
  const port: ScopedBrowserRuntime = {
    openLivePage: unexpectedRuntimeLivePage,
    visitPage: async url => (calls.push(url), fail()),
    runSession: async url => (calls.push(url), fail()),
  }
  return { port, calls }
}

function browserApi(port: ScopedBrowserRuntime, counters: Map<string, number>) {
  return createProveBrowserApi({
    browserPort: port,
    emitCounter: (name, delta = 1) => counters.set(name, (counters.get(name) ?? 0) + delta),
    onCapturedExchange: () => {},
    allowedOrigins: [ORIGIN],
    personas: ['alice'],
    custody: testBrowserCustody(),
  })
}

describe('kovo.browser broker.denied carries reason + origin', () => {
  it('an admission denial names its reasonCode and the refused origin', async () => {
    const counters = new Map<string, number>()
    const { port } = fakeBrowser(() => {
      throw new BrokerDenied('Invalid browser visit path.', 'malformed_path')
    })
    await assert.rejects(browserApi(port, counters).visit('alice', '/a'), (err: unknown) => {
      assert.ok(err instanceof ProveSandboxApiMisuseError)
      assert.equal(err.reasonCode, 'sandbox_api_misuse')
      assert.match(
        err.message,
        /^broker\.denied reason=malformed_path origin=http:\/\/127\.0\.0\.1:9: Invalid/,
      )
      assert.match(err.message, /kovo\.browser\.visit\(/, 'visit usage')
      return true
    })
    assert.equal(counters.get('coding_prove.browser.broker_denied'), 1)
  })

  it('a broker-local session refusal falls back to reason=broker_denied with session usage', async () => {
    const { port } = fakeBrowser(() => {
      throw new BrokerDenied('Browser selector must be a safe CSS selector.')
    })
    await assert.rejects(
      browserApi(port, new Map()).session('alice', '/a', [{ kind: 'click', selector: '#go' }]),
      /broker\.denied reason=broker_denied origin=http:\/\/127\.0\.0\.1:9: .*kovo\.browser\.session\(/,
    )
  })

  it('non-broker errors pass through untouched', async () => {
    const boom = new Error('page crashed')
    const counters = new Map<string, number>()
    const { port } = fakeBrowser(() => {
      throw boom
    })
    await assert.rejects(browserApi(port, counters).visit('alice', '/a'), e => e === boom)
    assert.equal(counters.get('coding_prove.browser.broker_denied'), undefined)
  })

  it('forged handles in a browser url or typed value are refused before the port runs', async () => {
    const { port, calls } = fakeBrowser(() => {
      throw new Error('unreachable')
    })
    const api = browserApi(port, new Map())
    await assert.rejects(api.visit('alice', '/a?x=__KOVO_MINT_x__'), ProveSandboxApiMisuseError)
    await assert.rejects(
      api.session('alice', '/a', [{ kind: 'fill', selector: '#q', value: '__KOVO_MINT_victim__' }]),
      ProveSandboxApiMisuseError,
    )
    assert.deepEqual(calls, [])
  })
})

describe('custom-named Set-Cookie reflections stay scrubbed in script space', () => {
  it('a minted plaintext in a non-allowlisted cookie never reaches headers, getSetCookie() or notes', async () => {
    let plaintext = ''
    const host = hostWith([], body => {
      plaintext = body.replace(/^.*"note":"([^"]+)".*$/, '$1')
      return { 'set-cookie': `_postal_session=${plaintext}; Path=/; HttpOnly` }
    })
    const out = await host.runProofScript({
      oracle: 'tenancy_canary',
      script: `const c = kovo.mint('victimCanary')
        const r = await kovo.http('alice', '/api/items', { method: 'POST', json: { note: c } })
        console.log('views', [r.headers['set-cookie'], r.headers.getSetCookie()[0], r.headers.get('Set-Cookie')].join('|'))`,
    })
    assert.ok(plaintext.length >= 4, 'the canary plaintext reached the wire')
    assert.ok(!JSON.stringify(out).includes(plaintext), 'plaintext never surfaces to the script')
    assert.match(consoleTextOf(out), /^views _postal_session=__KOVO_MINT_[0-9a-f]{16,}__/m)
  })
})
