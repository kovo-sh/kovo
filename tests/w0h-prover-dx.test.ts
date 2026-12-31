import assert from 'node:assert/strict'
import { test } from 'node:test'

import { type HeaderBag, headerCI } from '../src/server/core/http/header-read.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/prove-host.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'

test('Fetch omits an undefined header and refuses unsupported options before dispatch', async () => {
  const sent: HeaderBag[] = []
  const host = createCodingProveHost({
    ...proveHostTestPorts(),
    runId: 'w0h-fetch-diagnostics',
    targetOrigin: 'http://127.0.0.1:9',
    personas: attestedPersonas([
      { id: 'member', tenant: 'tenant-a', role: 'member', authenticated: true, routingHeaders: {} },
    ]),
    send: async (_persona, req) => {
      sent.push(req.headers)
      return { status: 200, headers: {}, body: '{}' }
    },
  })
  const prove = (init: string) =>
    host.runProofScript({
      oracle: 'tenancy_canary',
      mode: 'read',
      script: `await kovo.user('member').fetch('/health', ${init})`,
    })

  const valid = await prove("{ headers: { 'X-Extra': undefined, 'X-Present': 'kept' } }")
  assert.equal(sent.length, 1)
  assert.equal(headerCI(sent[0], 'X-Present'), 'kept')
  assert.ok(!Object.keys(sent[0] ?? {}).some(key => key.toLowerCase() === 'x-extra'))
  assert.equal(valid.confirmed, false)

  // Supply malformed options dynamically so the sandbox receives them after TypeScript preflight.
  for (const [init, hint] of [
    ['{"role":"probe"}', 'no role option: send the request inside kovo.probe(fn)'],
    ['{"methd":"GET"}', 'unknown option key(s): methd'],
  ] as const) {
    const result = await prove(`JSON.parse(${JSON.stringify(init)})`)
    assert.equal(result.confirmed, false)
    assert.equal(result.failedStage, 'sandbox_api_misuse')
    assert.equal(result.errorClass, 'script_error')
    assert.equal(result.reasonCode, 'sandbox_api_misuse')
    assert.ok(result.hint?.includes(hint))
  }
  assert.equal(sent.length, 1)
})
