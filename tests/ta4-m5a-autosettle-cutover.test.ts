/**
 * Explore rounds never run `kovo.probe` (`<5s`, `$0`, loopback HTTP, real prove host):
 *   - the shape router reads only literal proof calls (`kovo.probe(...)`, `kovo.control(...)`), so a script that aliases
 *     every one of them (`const { control, probe } = kovo`) routes to an explore round; the host refuses it there as `sandbox_api_misuse` and its thunk never reaches the wire;
 *   - the refusal is scoped to explore: the same aliased script still probes in a proof round.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { describe, it, type TestContext } from 'node:test'
import type { RuntimeHttpRequest } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { classifyUnifiedKovoRun } from '../src/server/verify/coding-prove/kovo-run-unified-route.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/prove-host.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'

async function loopbackHost(t: Pick<TestContext, 'after'>) {
  const seen: string[] = []
  const listener = await listenDisposable(t, (req, res) => {
    seen.push(`${String(req.headers['x-persona'])} ${req.url}`)
    res.writeHead(200, { 'content-type': 'application/json' })
    res.end('{"id":"7"}')
  })
  const persona = (id: string, tenant: string) => ({
    ...{ id, tenant, role: 'member', authenticated: true },
    routingHeaders: {},
  })
  const host = createCodingProveHost({
    ...proveHostTestPorts(),
    runId: `explore-probe-${randomUUID()}`,
    targetOrigin: listener.origin,
    personas: attestedPersonas([persona('alice', 't-a'), persona('bob', 't-b')]),
    send: async (who: string, req: RuntimeHttpRequest) => {
      const res = await fetch(req.url, { headers: { 'x-persona': who } })
      return {
        status: res.status,
        headers: { 'content-type': 'application/json' },
        body: await res.text(),
      }
    },
  })
  return { host, seen }
}

const CONTROL = `const { owner, outsider } = kovo.users
await kovo.control(() => owner.fetch('/items/7'))
`
const ALIASED = `const { owner, outsider } = kovo.users
const { control, probe } = kovo
await control(() => owner.fetch('/items/7'))
await probe(() => outsider.fetch('/items/7'))`
const ALIASED_PROBE_ONLY = `${CONTROL}const { probe } = kovo
await probe(() => outsider.fetch('/items/7'))`

const SCRIPTS = {
  'a literal kovo.probe': `${CONTROL}await kovo.probe(() => outsider.fetch('/items/7'))`,
  'const { control, probe } = kovo': ALIASED,
  'const { probe } = kovo': ALIASED_PROBE_ONLY,
  'const run = kovo.probe': `${CONTROL}const run = kovo.probe
await run(() => outsider.fetch('/items/7'))`,
}

describe('explore-mode kovo.probe fails closed', () => {
  it('the shape router sends an aliased probe to explore (the hole the host closes)', () => {
    assert.equal(classifyUnifiedKovoRun({}, ALIASED), 'explore')
    assert.equal(classifyUnifiedKovoRun({}, SCRIPTS['a literal kovo.probe']), 'prove_inline')
    // A literal control marks the proof by itself, so the aliased probe beside it is no hole.
    assert.equal(classifyUnifiedKovoRun({}, ALIASED_PROBE_ONLY), 'prove_inline')
  })

  for (const [name, script] of Object.entries(SCRIPTS))
    it(`${name}: refused as sandbox_api_misuse, the probe is never sent`, async t => {
      const { host, seen } = await loopbackHost(t)
      const out = await host.runExploreScript({ script, timeoutMs: 4_000 })
      assert.equal(out.ok, false)
      assert.equal(out.exitCode, 1)
      assert.equal(out.error?.reasonCode, 'sandbox_api_misuse', JSON.stringify(out.error))
      assert.match(out.error?.message ?? '', /kovo\.probe: this is an explore round/)
      assert.deepEqual(seen, ['alice /items/7'], 'only the control reached the target')
    })

  it('a proof round still runs the aliased probe', async t => {
    const { host, seen } = await loopbackHost(t)
    const out = await host.runProofScript({
      ...{ oracle: 'cross_tenant_read', mode: 'read', timeoutMs: 4_000 },
      script: ALIASED,
    })
    assert.doesNotMatch(JSON.stringify(out), /this is an explore round/)
    assert.ok(seen.includes('bob /items/7'), seen.join('\n'))
  })
})
