import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { join } from 'node:path'
import { describe, it } from 'node:test'
import { pathToFileURL } from 'node:url'
import { createCodingProveHost } from '../src/server/verify/coding-prove/index.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { consoleTextOf } from './helpers/console-notes.ts'

// Async `kovo.*` capabilities run on the host queue (`VmRejectionScope.run`), outside the round's V8 watchdog. The realm
// membrane therefore snapshots every script argument synchronously, inside the realm call frame: a script getter,
// Proxy trap or class accessor on a `kovo.http` argument spins under the watchdog (the round ends `sandbox_timeout`)
// instead of wedging the whole host process past `timeoutMs`.

const REPO_ROOT = join(import.meta.dirname, '..')
// Hang guard only: without the in-realm snapshot the child never exits (the spin runs on the host queue).
const CHILD_TIMEOUT_MS = 60_000
const moduleUrl = (rel: string) => JSON.stringify(pathToFileURL(join(REPO_ROOT, rel)).href)

const SPINNING_ARGUMENTS = {
  getter: `await kovo.http('alice', { get method() { for (;;) {} }, path: '/x' })`,
  proxy: `await kovo.http('alice', '/x', new Proxy({}, { ownKeys() { for (;;) {} } }))`,
  nested: `await kovo.http('alice', '/x', { method: 'POST', json: { get a() { for (;;) {} } } })`,
  accessor: `class Init { get method() { for (;;) {} } }
    const init = new Init(); Object.defineProperty(init, 'json', { enumerable: true, get() { for (;;) {} } })
    await kovo.http('alice', '/x', init)`,
} as const

const spinningChild = `
  const { createCodingProveHost } = await import(${moduleUrl('src/server/verify/coding-prove/index.ts')})
  const { attestedPersonas, proveHostTestPorts } = await import(${moduleUrl('tests/helpers/prove-host-test-ports.ts')})
  let sends = 0
  const host = createCodingProveHost({
    ...proveHostTestPorts(),
    runId: 'watchdog-getters',
    targetOrigin: 'http://127.0.0.1:9',
    personas: attestedPersonas([{ id: 'alice', tenant: 't-a', role: 'member', authenticated: true }]),
    send: async () => { sends++; return { status: 200, headers: {}, body: '{}' } },
  })
  const out = {}
  for (const [name, script] of Object.entries(${JSON.stringify(SPINNING_ARGUMENTS)})) {
    const started = Date.now()
    const res = await host.runProofScript({ oracle: 'tenancy_canary', timeoutMs: 200, script })
    out[name] = { code: res.reasonCode, elapsedMs: Date.now() - started }
  }
  console.log(JSON.stringify({ out, sends }))
`

interface Sent {
  readonly method: string
  readonly url: string
  readonly body: unknown
}

function hostWith(sent: Sent[]) {
  return createCodingProveHost({
    ...proveHostTestPorts(),
    runId: 'watchdog-getters-in-process',
    targetOrigin: 'http://127.0.0.1:9',
    personas: attestedPersonas([
      { id: 'alice', tenant: 't-a', role: 'member', authenticated: true, routingHeaders: {} },
    ]),
    send: async (persona, req) => {
      // Host CSRF warm-up `GET /` (anonymous, control jar): not a script hop, never recorded.
      if (persona === 'anonymous' && req.method === 'GET' && new URL(req.url).pathname === '/')
        return { status: 200, headers: { 'content-type': 'application/json' }, body: '{}' }
      sent.push({ method: req.method, url: req.url, body: req.body })
      return { status: 200, headers: { 'content-type': 'application/json' }, body: '{"ok":1}' }
    },
  })
}

describe('prove realm snapshots kovo.* arguments under the V8 watchdog', () => {
  it('a spinning getter / Proxy trap / accessor in kovo.http arguments ends the round sandbox_timeout', () => {
    const env = Object.fromEntries(
      Object.entries(process.env).filter(
        ([k]) => k !== 'NODE_TEST_CONTEXT' && k !== 'NODE_OPTIONS',
      ),
    )
    const run = spawnSync(process.execPath, ['--input-type=module', '-e', spinningChild], {
      cwd: REPO_ROOT,
      env,
      encoding: 'utf8',
      timeout: CHILD_TIMEOUT_MS,
    })
    assert.equal(run.status, 0, `child wedged or crashed (signal=${run.signal}): ${run.stderr}`)
    const { out, sends } = JSON.parse(run.stdout.trim().split('\n').at(-1) ?? 'null') as {
      out: Record<string, { code: string; elapsedMs: number }>
      sends: number
    }
    assert.equal(sends, 0)
    for (const name of Object.keys(SPINNING_ARGUMENTS)) {
      assert.equal(out[name]?.code, 'sandbox_timeout', `${name}: ${JSON.stringify(out[name])}`)
    }
  })

  it('normal kovo.http calls still send, from a snapshot a later script mutation cannot change', async () => {
    const sent: Sent[] = []
    const host = hostWith(sent)
    const res = await host.runProofScript({
      oracle: 'tenancy_canary',
      timeoutMs: 5_000,
      script: `
        const plain = await kovo.http('alice', '/api/items', { method: 'POST', json: { a: 1 } })
        console.log('plain', String(plain.status))
        let reads = 0
        const init = { method: 'POST', json: { get b() { reads++; return 2 } } }
        const pending = kovo.http('alice', '/api/other', init)
        init.method = 'DELETE'
        init.json = { b: 'mutated' }
        const r = await pending
        console.log('snap', r.status + ':' + reads)
      `,
    })
    assert.deepEqual(
      sent.map(s => [s.method, new URL(s.url).pathname]),
      [
        ['POST', '/api/items'],
        ['POST', '/api/other'],
      ],
    )
    assert.deepEqual(JSON.parse(String(sent[1]!.body)), { b: 2 })
    assert.match(consoleTextOf(res), /^plain 200$/m)
    assert.match(
      consoleTextOf(res),
      /^snap 200:1$/m,
      'the getter is read exactly once, inside the realm call',
    )
  })
})
