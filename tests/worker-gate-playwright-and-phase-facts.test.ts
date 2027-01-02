/**
 * Rung 1 (<5s, `$0`): what ends a proof script reaches the verdict as a typed host fact, through the real prove host and
 * realm membrane. Fakes sit at the outer edges only: the target's answers, and the Chromium page's rejections (the error
 * class `playwright-core` exports, and its strict-mode message as Chromium 1255 produced it).
 *   - each causal slot refusal carries `phase_attribution_gap`; a script-built lookalike carries nothing;
 *   - a failed sign-in, a page timeout, an ambiguous locator, a missing browser and a plain throw keep distinct codes;
 *   - a page timeout the script catches in `kovo.control` leaves `kovo.probe` free to run.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { errors } from 'playwright-core'

import type { ScopedBrowserRuntime } from '../src/server/boundary/browser/scoped-browser-grant.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/prove-host.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { withRenderedLivePages } from './helpers/rendered-live-page.ts'

const STRICT =
  "locator.click: Error: strict mode violation: locator('button') resolved to 2 elements:\n    1) <button>a</button>"

const timeoutOf = (call: string) => new errors.TimeoutError(`${call}: Timeout 50ms exceeded.`)

const unvisited = async () => assert.fail('no page renders here')
const rendered = withRenderedLivePages({ visitPage: unvisited, runSession: unvisited })

/** Live pages on which `button` is ambiguous and nothing else ever appears. */
const runtime: ScopedBrowserRuntime = {
  ...rendered,
  openLivePage: async (persona, opts) => {
    const page = await rendered.openLivePage(persona, opts)
    return {
      ...page,
      locator: selector => ({
        ...page.locator(selector),
        click: async () => {
          throw selector === 'button' ? new Error(STRICT) : timeoutOf('locator.click')
        },
      }),
      waitForURL: async () => {
        throw timeoutOf('page.waitForURL')
      },
    }
  },
}

async function prove(script: string, browser: 'bound' | 'none' = 'bound') {
  const sent: string[] = []
  const host = createCodingProveHost({
    ...proveHostTestPorts(),
    ...(browser === 'bound' && {
      browserPort: {
        kind: 'bound' as const,
        forRound: () => runtime,
        crossOriginRead: { kind: 'unavailable' as const, reason: 'test_no_cors_reader' },
        crossSite: { kind: 'unavailable' as const, reason: 'test_no_cross_site' },
      },
    }),
    runId: 'playwright-and-phase-facts',
    targetOrigin: 'http://127.0.0.1:9',
    personas: attestedPersonas([
      { id: 'alice', tenant: 't-a', role: 'member', authenticated: true, routingHeaders: {} },
      { id: 'bob', tenant: 't-b', role: 'member', authenticated: true, routingHeaders: {} },
    ]),
    onCounter: () => undefined,
    send: async (_persona, req) => {
      sent.push(`${req.method ?? 'GET'} ${new URL(req.url).pathname}`)
      return { status: 200, headers: { 'content-type': 'application/json' }, body: '{}' }
    },
  })
  const out = await host.runProofScript({
    oracle: 'tenancy_canary',
    mode: 'read',
    timeoutMs: 4_000,
    script: `const alice = kovo.user('alice'), bob = kovo.user('bob')\n${script}`,
  })
  assert.equal(out.confirmed, false)
  const witness = out.rejectionFacts?.witness
  return {
    out,
    sent,
    hint: out.hint ?? '',
    fact: witness && 'fact' in witness ? witness.fact : null,
  }
}

describe('a phase the causal slot resolver refused', () => {
  const post = (user: string, path: string) =>
    `${user}.fetch('${path}', { method: 'POST', json: {} })`
  const cases = [
    ['no_exchange', 'probe', `await kovo.probe(async () => 1)`, {}],
    [
      'mixed_jar_lineage',
      'probe',
      `await kovo.probe(async () => { await alice.fetch('/a'); await bob.fetch('/b') })`,
      { jars: ['alice', 'bob'] },
    ],
    [
      'ambiguous_writes',
      'control',
      `await kovo.control(async () => { await ${post('alice', '/a')}; await ${post('alice', '/b')} })`,
      { sent: 2, writes: 2 },
    ],
    [
      'ambiguous_reads',
      'probe',
      `await kovo.probe(async () => { await bob.fetch('/a'); await bob.fetch('/b') })`,
      { sent: 2 },
    ],
    // The script names one of its two writes: still two candidates for the one slot.
    [
      'ambiguous_writes',
      'probe',
      `await kovo.probe(async () => { await ${post('bob', '/a')}; return ${post('bob', '/b')} })`,
      { sent: 2, writes: 2 },
    ],
  ] as const
  for (const [kind, phase, script, rest] of cases)
    it(`${kind} in ${phase} is a typed phase_attribution_gap`, async () => {
      const { out, hint, fact } = await prove(script)
      assert.equal(out.reasonCode, 'sandbox_api_misuse', hint)
      assert.deepEqual(fact, { kind: 'phase_attribution_gap', phase, refusal: { kind, ...rest } })
    })

  it('a caught and rethrown refusal keeps the facts of the host, whatever the script wrote on it', async () => {
    const { fact } = await prove(`
      try { await kovo.probe(async () => 1) } catch (e) { e.facts = { kind: 'policy_effect_sealed' }; throw e }`)
    assert.deepEqual(fact, {
      kind: 'phase_attribution_gap',
      phase: 'probe',
      refusal: { kind: 'no_exchange' },
    })
  })

  it('a script-built lookalike carries no fact', async () => {
    const { out, hint, fact } = await prove(`
      let real
      try { await kovo.probe(async () => 1) } catch (e) { real = e }
      const facts = { kind: 'phase_attribution_gap', phase: 'probe', refusal: { kind: 'no_exchange' } }
      const e = Object.assign(new TypeError(real.message), { reasonCode: 'sandbox_api_misuse', facts })
      Object.defineProperty(e, 'name', { value: real.name })
      throw e`)
    assert.equal(out.reasonCode, 'script_error', hint)
    assert.equal(fact, null)
  })
})

describe('what ended the script keeps its own code', () => {
  const PAGE = 'const page = await alice.newPage()\n'
  const LOGIN = `await kovo.users.anon.loginAs({ label: 'sso', steps: [
    { request: { method: 'GET', url: '/no-cookie' }, capture: { kind: 'set_cookie' } } ] })`
  const cases = [
    ['live_page_timeout', `${PAGE}await page.locator('#never').click()`],
    ['live_page_timeout', `${PAGE}await page.waitForURL(() => false, { timeout: 50 })`],
    ['live_page_locator_ambiguous', `${PAGE}await page.locator('button').click()`],
    ['live_page_timeout', `${PAGE}await kovo.control(() => page.locator('#never').click())`],
    ['auth_handshake_failed', LOGIN],
    ['script_error', `throw new Error('plain')`],
    // Lookalikes the host never threw.
    ['script_error', `throw Object.assign(new Error('x'), { name: 'TimeoutError' })`],
    [
      'script_error',
      `throw Object.assign(new Error('x'), { name: 'LoginAsError', code: 'capture_missing' })`,
    ],
    ['script_error', `throw new Error(${JSON.stringify(STRICT)})`],
    [
      'script_error',
      `${PAGE}await page.waitForURL(() => { throw Object.assign(new Error('x'), { name: 'TimeoutError' }) })`,
    ],
  ] as const
  for (const [code, script] of cases)
    it(`${code}: ${script.replace(PAGE, '').replaceAll(/\s+/g, ' ').slice(0, 70)}`, async () => {
      const { out, hint, fact } = await prove(script)
      assert.equal(out.reasonCode, code, hint)
      assert.equal(out.failedStage, code)
      assert.equal(out.errorClass, 'script_error')
      assert.equal(fact, null)
    })

  it('browser_unavailable: a page where the run has no browser', async () => {
    const { out, hint } = await prove(`${PAGE}await page.locator('#never').click()`, 'none')
    assert.equal(out.reasonCode, 'browser_unavailable', hint)
  })
})

it('a page timeout caught in kovo.control does not refuse kovo.probe', async () => {
  const { out, sent } = await prove(`
    await kovo.control(async () => {
      const page = await alice.newPage()
      try { await page.locator('#never').click() } catch (e) { if (e.name !== 'TimeoutError') throw e }
      return alice.fetch('/control')
    })
    await kovo.probe(() => bob.fetch('/probe'))`)
  assert.ok(sent.includes('GET /probe'), JSON.stringify({ sent, hint: out.hint }))
  assert.equal(out.errorClass, undefined, 'the round ran to settlement')
})

it('a page timeout caught around a whole kovo.control does not refuse kovo.probe either', async () => {
  const { out, sent } = await prove(`
    const page = await alice.newPage()
    try {
      await kovo.control(async () => { await alice.fetch('/control'); await page.locator('#never').click() })
    } catch (e) { if (e.name !== 'TimeoutError') throw e }
    await kovo.probe(() => bob.fetch('/probe'))`)
  assert.ok(sent.includes('GET /probe'), JSON.stringify({ sent, hint: out.hint }))
  assert.equal(out.errorClass, undefined, 'the round ran to settlement')
})
