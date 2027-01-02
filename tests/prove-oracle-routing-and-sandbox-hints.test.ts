/**
 * Prove-loop sandbox friction (the kernel's rejection stands): a script reading a member the `user.fetch` response view
 * lacks fails fast as `sandbox_api_misuse` naming the real fields / methods, while presence tests, JSON, promise
 * resolution, `console.log` and `kovo.probe` still work.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { createCodingProveHost } from '../src/server/verify/coding-prove/index.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { consoleTextOf } from './helpers/console-notes.ts'

describe('user.fetch response view fails fast on missing members', () => {
  const host = createCodingProveHost({
    ...proveHostTestPorts(),
    runId: 'view-guard',
    targetOrigin: 'http://127.0.0.1:9',
    personas: attestedPersonas([
      { id: 'alice', tenant: 't-a', role: 'member', authenticated: true, routingHeaders: {} },
    ]),
    send: async () => ({
      status: 200,
      headers: { 'content-type': 'application/json' },
      body: '{"items":[1]}',
    }),
  })
  const run = (script: string) => host.runProofScript({ oracle: 'tenancy_canary', script })

  it('an absent helper is sandbox_api_misuse naming the real fields and methods', async () => {
    const out = await run(`const r = await kovo.user('alice').fetch('/api/x')\nr['header']('x-a')`)
    assert.equal(out.reasonCode, 'sandbox_api_misuse')
    assert.match(out.hint ?? '', /no member "header"/)
    assert.match(out.hint ?? '', /r\.status, r\.ok, r\.url, r\.headers, r\.trailers/)
    assert.match(out.hint ?? '', /r\.text\(\), r\.json\(\), r\.bytes\(\), r\.arrayBuffer\(\)/)
  })

  it('present members, presence tests, JSON, promise resolution and console.log stay untouched', async () => {
    const out = await run(`
      const { probe } = await kovo.probe(() => kovo.user('alice').fetch('/api/x'))
      const r = await Promise.resolve(probe)
      console.log(r)
      console.log('shape', [r.status, (await r.text()).length, (await r.json()).items.length, 'data' in r, JSON.stringify(r).length > 0].join('|'))
    `)
    assert.notEqual(out.reasonCode, 'sandbox_api_misuse', out.hint ?? '')
    assert.match(consoleTextOf(out), /^shape 200\|13\|1\|false\|true$/m)
  })

  it('an invalid kovo.probe call shape is sandbox_api_misuse with the phase signatures', async () => {
    const out = await run(
      `const r = await kovo.user('alice').fetch('/api/x')\nawait kovo.probe([r][0])`,
    )
    assert.equal(out.reasonCode, 'sandbox_api_misuse')
    assert.match(out.hint ?? '', /kovo\.probe: expected a function\. Usage: .*await kovo\.probe\(/)
  })
})
