/**
 * C96 M2: synchronous `kovo.*` call-site attribution. A `kovo.http` / verb / `kovo.sync` entry captures its V8 caller
 * frames before the call gate queues work; the recorded exchange resolves to the author's `script:<line>:<col>`. An
 * exchange no entry stamped (host-recorded) answers `unstamped`; a stamped call with no script frame names its callee.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { Script, createContext } from 'node:vm'
import { KovoRunRecipeCards } from '../src/server/engine/coding-swarm/kovo-run-prove-render.ts'
import { renderProveRun } from '../src/server/engine/coding-swarm/kovo-run-render.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/index.ts'
import { HostHop, withHostHop } from '../src/server/verify/coding-prove/prove-host-hop.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import {
  captureScriptCall,
  proveScriptFilenameOf,
  scriptFrameOf,
  stampScriptCall,
} from '../src/server/verify/coding-prove/unsat-callsite-table.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { proveReq } from './helpers/prove-render-req.ts'

const exchange = (id: string): RecordedProveExchange =>
  withHostHop(
    { exchangeId: id } as Pick<RecordedProveExchange, 'exchangeId'> as RecordedProveExchange,
    new HostHop({ kind: 'stamped', sentOrder: 1, doneOrder: 2 }, 'can_be_sent'),
  )

describe('unsat call-site table', () => {
  it('resolves a realm call to the script line / column (wrapper line offset applied)', () => {
    const recorded: RecordedProveExchange[] = []
    const file = proveScriptFilenameOf(1)
    function get(): void {
      const ex = exchange(`x${recorded.length + 1}`)
      stampScriptCall(ex, captureScriptCall(get, file, 'kovo.http'))
      recorded.push(ex)
    }
    // One wrapper line before the author's script, as the prove host compiles it.
    const code = '"use strict";\nconst a = 1\n  owner.fetch()\nowner.fetch()\n'
    new Script(code, { filename: file }).runInContext(createContext({ owner: { fetch: get } }))
    assert.deepEqual(scriptFrameOf(recorded[0]!), { kind: 'script_call', line: 2, col: 9 })
    assert.deepEqual(scriptFrameOf(recorded[1]!), { kind: 'script_call', line: 3, col: 7 })
  })

  it('a host-recorded exchange is unstamped; a stamped call outside the script names its callee', () => {
    assert.deepEqual(scriptFrameOf(exchange('host')), { kind: 'unstamped' })
    const ex = exchange('direct')
    const entry = (): void =>
      stampScriptCall(ex, captureScriptCall(entry, 'kovo-prove-r2.js', 'kovo.http'))
    entry()
    assert.deepEqual(scriptFrameOf(ex), { kind: 'unattributed_frame', callee: 'kovo.http' })
  })

  it('live prove host: a rejected round points its caret diagnostic at the probe call site', async () => {
    const host = createCodingProveHost({
      ...proveHostTestPorts(),
      runId: 'unsat-callsite',
      targetOrigin: 'http://127.0.0.1:9',
      personas: attestedPersonas([
        { id: 'alice', tenant: 't1', role: 'user', authenticated: true, routingHeaders: {} },
        { id: 'bob', tenant: 't2', role: 'user', authenticated: true, routingHeaders: {} },
      ]),
      send: async (_persona, req) => ({
        status: req.method === 'GET' && new URL(req.url).pathname === '/notes/7' ? 403 : 200,
        headers: { 'content-type': 'application/json' },
        body: '{"id":7}',
      }),
    })
    const script = [
      "await kovo.setup(() => kovo.user('alice').fetch('/notes', { method: 'POST', json: { t: 1 } }))",
      "const r = (await kovo.probe(() => kovo.user('bob').fetch('/notes/7'))).probe",
    ].join('\n')
    const out = await host.runProofScript({ oracle: 'tenancy_canary', script })
    assert.equal(out.confirmed, false)
    const d = out.unsatDiagnostic
    assert.ok(d, 'a settled rejection carries the caret diagnostic')
    assert.equal(d.span?.line, 2)
    assert.equal(d.span?.col, script.split('\n')[1]!.indexOf('fetch(') + 1)
    // The worker-facing verdict carets the probe's call site in its code frame (never dropped by the renderer).
    const req = proveReq('tenancy_canary', { script })
    const lines = renderProveRun(req, out, new KovoRunRecipeCards()).text.split('\n')
    const at = lines.indexOf('frame:')
    assert.ok(at > 0, lines.join('\n'))
    assert.equal(lines[at + 1], `  2 | ${script.split('\n')[1]}`)
    assert.equal(
      lines[at + 2],
      `    | ${' '.repeat(d.span!.col! - 1)}${'^'.repeat('fetch'.length)}`,
    )
    assert.ok(lines.includes('timeline:'))
  })
})
