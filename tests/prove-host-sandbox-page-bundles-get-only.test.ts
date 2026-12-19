/**
 * Rung-1 (<1s, $0): `kovo.fetchPageBundles` in a REAL proof round realm (`openRoundSandbox`) is GET-only. A
 * method-prefixed pagePath (`'DELETE /path'` url-string sugar) fails closed as sandbox misuse and never reaches the
 * wire; a plain path and an explicit `'GET /path'` still fetch with GET.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import {
  compileProveScript,
  PROOF_ROUND_IO,
} from '../src/server/verify/coding-prove/prove-explore.ts'
import { buildProveHostCore } from '../src/server/verify/coding-prove/prove-host-core.ts'
import { openRoundSandbox } from '../src/server/verify/coding-prove/prove-host-sandbox.ts'
import { settleFromRealm } from '../src/server/verify/coding-prove/prove-realm-microtasks.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'

const ORIGIN = 'https://app.page-bundles-get.example'

function round(wire: string[]) {
  const core = buildProveHostCore({
    ...proveHostTestPorts(),
    runId: 'run-page-bundles-get-only',
    targetOrigin: ORIGIN,
    personas: attestedPersonas([
      { id: 'alice', tenant: 't1', role: 'member', authenticated: true, routingHeaders: {} },
    ]),
    send: async (_persona, req) => {
      wire.push(`${req.method ?? 'GET'} ${new URL(req.url, ORIGIN).pathname}`)
      return { status: 200, headers: { 'content-type': 'text/html' }, body: '<html></html>' }
    },
  })
  const { state, vmContext } = openRoundSandbox(
    core,
    1,
    1,
    { args: {} },
    new Set(),
    new Map(),
    [],
    PROOF_ROUND_IO,
    null,
  )
  state.clock.arm(60_000, () => {})
  const drive = async (body: string): Promise<string> => {
    const { script } = compileProveScript(body, 'page-bundles-get.js', false)
    try {
      return await settleFromRealm(vmContext, script.runInContext(vmContext) as Promise<string>)
    } finally {
      state.clock.end()
    }
  }
  return drive
}

const outcomeOf = (pagePath: string) => `
  try {
    await kovo.fetchPageBundles('alice', ${JSON.stringify(pagePath)})
    return 'ok'
  } catch (e) {
    return 'threw: ' + String(e && e.message)
  }
`

describe('kovo.fetchPageBundles is pinned to GET', () => {
  for (const method of ['DELETE', 'POST', 'PUT', 'PATCH']) {
    test(`a '${method} /path' pagePath fails closed and sends nothing`, async () => {
      const wire: string[] = []
      const out = await round(wire)(outcomeOf(`${method} /items/1`))
      assert.match(out, /^threw: .*method given twice/)
      assert.deepEqual(wire, [], 'no request reached the wire')
    })
  }

  test('a plain path and an explicit GET prefix fetch with GET', async () => {
    const wire: string[] = []
    assert.equal(await round(wire)(outcomeOf('/dash')), 'ok')
    assert.equal(await round(wire)(outcomeOf('GET /home')), 'ok')
    assert.deepEqual(wire, ['GET /dash', 'GET /home'])
  })
})
