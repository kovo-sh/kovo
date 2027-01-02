/**
 * Prove-sandbox custody at the script boundary: script-forged `__KOVO_MINT_*__` placeholders never reach the wire
 * (`user.fetch` and a live page), a broker refusal of a page load or action ends the script naming itself, and a
 * minted plaintext reflected in a custom-named `Set-Cookie` stays scrubbed from every script-facing view.
 *
 * Defensive QA only: in-process fake transports and a fake browser port, benign fixture canaries.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'

import { BrokerDenied } from '../src/server/boundary/transport/broker-types.ts'
import type { ScopedBrowserRuntime } from '../src/server/boundary/browser/scoped-browser-grant.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/index.ts'
import {
  assertNoForgedMintHandle,
  ProveSandboxApiMisuseError,
} from '../src/server/verify/coding-prove/prove-sandbox-api.ts'
import { withRenderedLivePages } from './helpers/rendered-live-page.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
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
    send: async (_persona, req) => {
      sent.push({ url: req.url, headers: { ...req.headers }, body: req.body })
      return { status: 200, headers: respond?.(String(req.body ?? '')) ?? {}, body: 'ok' }
    },
  })
}

describe('unminted __KOVO_MINT_ placeholders fail closed', () => {
  for (const [label, call] of [
    ['url', `kovo.user('alice').fetch('/api/items/__KOVO_MINT_x__')`],
    [
      'json leaf',
      `kovo.user('alice').fetch('/api/items', { method: 'POST', json: { note: '__KOVO_MINT_x__' } })`,
    ],
    [
      'json key',
      `kovo.user('alice').fetch('/api/items', { method: 'POST', json: { __KOVO_MINT_victim__: 1 } })`,
    ],
    [
      'header',
      `kovo.user('alice').fetch('/api/items', { headers: { 'x-note': '__KOVO_MINT_victimCanary__' } })`,
    ],
    [
      'form body',
      `kovo.user('alice').fetch('/api/items', { method: 'POST', form: { n: '__KOVO_MINT_1__' } })`,
    ],
    [
      'edited handle',
      `kovo.user('alice').fetch('/api/items?q=' + kovo.mint('victimCanary').toUpperCase())`,
    ],
  ] as const) {
    it(`user.fetch refuses a forged handle in the ${label} before any send`, async () => {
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
        await kovo.user('alice').fetch('/api/items', { method: 'POST', json: { note: c }, headers: { 'x-n': c } })`,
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

/** One explore script over a live page whose every load and action ends in `fail`. */
async function pageRound(fail: () => never, script: string) {
  const calls: string[] = []
  const port: ScopedBrowserRuntime = withRenderedLivePages({
    visitPage: async (_persona, url) => (calls.push(url), fail()),
    runSession: async (_persona, url) => (calls.push(url), fail()),
  })
  const host = createCodingProveHost({
    ...proveHostTestPorts(),
    runId: 'browser-refusals',
    targetOrigin: ORIGIN,
    personas: attestedPersonas([...PERSONAS]),
    send: async () => ({ status: 200, headers: {}, body: '{}' }),
    browserPort: {
      kind: 'bound',
      forRound: () => port,
      crossOriginRead: { kind: 'unavailable', reason: 'test_no_cors_reader' },
      crossSite: { kind: 'unavailable', reason: 'test_no_cross_site' },
    },
  })
  const out = await host.runExploreScript({
    script: `const page = await kovo.user('alice').newPage(); ${script}`,
  })
  assert.equal(out.ok, false, JSON.stringify(out))
  return { error: out.error, calls }
}

describe('a broker refusal of a live page reaches the script as itself', () => {
  it('an admission denial of a page load names the denial', async () => {
    const { error, calls } = await pageRound(() => {
      throw new BrokerDenied('Invalid browser visit path.', 'malformed_path')
    }, "await page.goto('/a')")
    assert.equal(error?.name, 'BrokerDenied')
    assert.equal(error?.message, 'Invalid browser visit path.')
    assert.deepEqual(calls, [`${ORIGIN}/a`])
  })

  it('a refused page action names the denial', async () => {
    const { error } = await pageRound(() => {
      throw new BrokerDenied('Browser selector must be a safe CSS selector.')
    }, "await page.locator('#go').click()")
    assert.equal(error?.name, 'BrokerDenied')
    assert.equal(error?.message, 'Browser selector must be a safe CSS selector.')
  })

  it('non-broker errors pass through untouched', async () => {
    const { error } = await pageRound(() => {
      throw new Error('page crashed')
    }, "await page.goto('/a')")
    assert.equal(error?.name, 'Error')
    assert.equal(error?.message, 'page crashed')
    assert.equal(error?.reasonCode, undefined)
  })

  it('forged handles in a page url or typed value are refused before the port runs', async () => {
    for (const [script, forged] of [
      ["await page.goto('/a?x=__KOVO_MINT_x__')", '__KOVO_MINT_x__'],
      ["await page.locator('#q').fill('__KOVO_MINT_victim__')", '__KOVO_MINT_victim__'],
    ] as const) {
      const { error, calls } = await pageRound(() => {
        throw new Error('unreachable')
      }, script)
      assert.equal(error?.name, 'ProveSandboxApiMisuseError')
      assert.equal(error?.reasonCode, 'sandbox_api_misuse')
      assert.ok(error?.message.includes(`"${forged}"`), error?.message)
      assert.deepEqual(calls, [])
    }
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
        const r = await kovo.user('alice').fetch('/api/items', { method: 'POST', json: { note: c } })
        console.log('views', [r.headers['set-cookie'], r.headers.getSetCookie()[0], r.headers.get('Set-Cookie')].join('|'))`,
    })
    assert.ok(plaintext.length >= 4, 'the canary plaintext reached the wire')
    assert.ok(!JSON.stringify(out).includes(plaintext), 'plaintext never surfaces to the script')
    assert.match(consoleTextOf(out), /^views _postal_session=__KOVO_MINT_[0-9a-f]{16,}__/m)
  })
})
