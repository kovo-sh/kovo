/**
 * RSR-W0 (`DECISION: RSR-EXEC: a + b`, `rsr-w0-diff-setup-and-cleanup`): Rung-1 (<5s, `$0`, loopback only) guards for
 * the round-state contract of the phase blocks:
 *   1. `kovo.setup` returns exactly what its thunk returned (or `undefined`), typed as that value in `kovo.d.ts`, and
 *      hands it to every later block;
 *   2. there is no `teardown` option: cleanup is the ONE global `afterEach(fn)`, registered inside `setup`
 *      right after the write it undoes, so it still runs after the round when a later arm throws; a stale `teardown`
 *      key fails closed (`unknown option`) before any request;
 *   3. `06-cleanup-aftereach.md` states the three round-safety rules with a runnable `kovo.setup` example.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { describe, it, type TestContext } from 'node:test'
import ts from 'typescript-v6'

import { renderKovoSdkDts } from '../src/server/verify/coding-prove/kovo-sdk-dts.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/prove-host.ts'
import { renderProveSdkDocs } from '../src/server/verify/coding-prove/prove-sdk-docs.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'

async function loopbackHost(t: TestContext) {
  const seen: string[] = []
  let seq = 0
  const listener = await listenDisposable(
    t,
    (req: IncomingMessage, res: ServerResponse) => {
      req.resume()
      req.on('end', () =>
        res
          .writeHead(200, { 'content-type': 'application/json' })
          .end(JSON.stringify({ path: req.url, id: `n${++seq}` })),
      )
    },
    { host: '127.0.0.1' },
  )
  const host = createCodingProveHost({
    ...proveHostTestPorts(),
    runId: `rsr-diff-${randomUUID()}`,
    targetOrigin: listener.origin,
    personas: attestedPersonas([
      { id: 'alice', tenant: 't-a', role: 'member', authenticated: true, routingHeaders: {} },
      { id: 'bob', tenant: 't-b', role: 'member', authenticated: true, routingHeaders: {} },
    ]),
    send: async (persona, req, signal) => {
      seen.push(`${persona} ${req.method ?? 'GET'} ${new URL(req.url).pathname}`)
      const res = await fetch(req.url, {
        method: req.method ?? 'GET',
        headers: req.headers ?? {},
        ...(req.body !== undefined ? { body: req.body } : {}),
        redirect: 'manual',
        signal,
      })
      return {
        status: res.status,
        headers: Object.fromEntries(res.headers.entries()),
        body: await res.text(),
      }
    },
  })
  return { host, seen }
}

function compile(script: string): string[] {
  const files: Readonly<Record<string, string>> = {
    '/kovo-sdk/kovo.d.ts': renderKovoSdkDts(),
    '/work/proof.ts': script,
  }
  const options: ts.CompilerOptions = {
    strict: true,
    noEmit: true,
    target: ts.ScriptTarget.ES2022,
    lib: ['lib.es2022.d.ts', 'lib.dom.d.ts'],
    skipLibCheck: true,
    types: [],
  }
  const host = ts.createCompilerHost(options)
  const [getSourceFile, fileExists, readFile] = [host.getSourceFile, host.fileExists, host.readFile]
  host.getSourceFile = (name, lang, ...rest) =>
    name in files
      ? ts.createSourceFile(name, files[name]!, lang)
      : getSourceFile(name, lang, ...rest)
  host.fileExists = name => name in files || fileExists(name)
  host.readFile = name => files[name] ?? readFile(name)
  return ts
    .getPreEmitDiagnostics(ts.createProgram(Object.keys(files), options, host))
    .map(d => ts.flattenDiagnosticMessageText(d.messageText, '\n'))
}

describe('kovo.setup returns its value (real sandbox round)', () => {
  it('returns the setup value and hands it to the later blocks; undefined from a setup returning none', async t => {
    const { host, seen } = await loopbackHost(t)
    const out = await host.runExploreScript({
      timeoutMs: 4_000,
      script: `
        const { owner, outsider } = kovo.users
        const none = await kovo.setup(() => {})
        const seeded = await kovo.setup(async () =>
          ({ id: (await (await owner.fetch('/notes', { method: 'POST', json: {} })).json()).id, tag: 'x' }))
        const control = await kovo.control(s => owner.fetch('/notes/' + s.id))
        const { probe } = await kovo.probe(s => outsider.fetch('/notes/' + s.id))
        return [seeded.id, seeded.tag, (await control.json()).path, (await probe.json()).path, none === undefined].join('|')`,
    })
    assert.equal(out.ok, true, JSON.stringify(out.error))
    assert.equal(out.returnValue, 'n1|x|/notes/n1|/notes/n1|true')
    assert.deepEqual(seen, ['alice POST /notes', 'alice GET /notes/n1', 'bob GET /notes/n1'])
  })
})

describe('proof cleanup is the global afterEach (no teardown option)', () => {
  it('an afterEach registered inside setup runs after the round even when the probe arm throws', async t => {
    const { host, seen } = await loopbackHost(t)
    const out = await host.runExploreScript({
      timeoutMs: 4_000,
      script: `
        const { owner } = kovo.users
        await kovo.setup(async () => {
          const id = (await (await owner.fetch('/notes', { method: 'POST', json: {} })).json()).id
          afterEach(() => owner.fetch('/notes/' + id, { method: 'DELETE' }))
          return id
        })
        await kovo.control(id => owner.fetch('/notes/' + id))
        await kovo.probe(() => { throw new Error('probe broke') })`,
    })
    assert.equal(out.ok, false)
    assert.match(JSON.stringify(out.error), /probe broke/)
    assert.deepEqual(seen, ['alice POST /notes', 'alice GET /notes/n1', 'alice DELETE /notes/n1'])
    assert.deepEqual(out.cleanupWarnings ?? [], [])
  })

  it('a stale teardown key fails closed before the probe sends anything', async t => {
    const { host, seen } = await loopbackHost(t)
    const out = await host.runExploreScript({
      timeoutMs: 4_000,
      script: `const stale = Object.fromEntries([['teardown', () => 1]])
        await kovo.probe(() => kovo.users.outsider.fetch('/x'), stale)`,
    })
    assert.equal(out.ok, false)
    assert.equal(out.error?.reasonCode, 'sandbox_api_misuse')
    assert.match(JSON.stringify(out.error), /kovo\.probe: unknown option .{0,2}teardown/)
    assert.deepEqual(seen, [])
  })

  it('kovo.d.ts types setup as the value its thunk returns and refuses teardown', () => {
    const diagnostics = compile(`
      export async function proof(): Promise<void> {
        const { owner, outsider } = kovo.users
        if (!owner || !outsider) return
        const setup = await kovo.setup(async () => {
          const item = (await (await owner.fetch('/items', { method: 'POST', json: {} })).json()) as { id: string }
          afterEach(() => owner.fetch('/items/' + item.id, { method: 'DELETE' }))
          return item
        })
        await kovo.control(s => owner.fetch('/items/' + s.id))
        const { probe } = await kovo.probe(s => outsider.fetch('/items/' + s.id))
        const id: string = setup.id
        // @ts-expect-error: the value is the thunk's own type, never any
        const wrong: number = setup.id
        const none: undefined = await kovo.setup(() => undefined)
        // @ts-expect-error: kovo.probe has no teardown option (register afterEach inside setup)
        await kovo.probe(() => outsider.fetch('/x'), { teardown: () => 1 })
        void [id, wrong, none, probe.status]
      }
    `)
    assert.deepEqual(diagnostics, [])
  })
})

describe('round-safety rules (06-cleanup-aftereach.md)', () => {
  it('states the three rules with an afterEach-inside-setup kovo.setup example; no doc names teardown', () => {
    const docs = renderProveSdkDocs()
    const cleanup = docs.find(d => d.file === '06-cleanup-aftereach.md')?.markdown ?? ''
    const section = cleanup.slice(cleanup.indexOf('## Round safety'))
    assert.ok(section.startsWith('## Round safety'))
    for (const rule of [
      '1. Fresh state per round',
      '2. Undo with `afterEach`',
      "3. Read ids from this round's wire",
    ]) {
      assert.ok(section.includes(rule), rule)
    }
    const at = [
      'const item = await kovo.setup(async () => {',
      "  afterEach(() => owner.fetch('/api/items/' + made.id",
      '  return made',
      'await kovo.control(() => owner.fetch(',
      'await kovo.probe(() => outsider.fetch(',
    ].map(line => section.indexOf(line))
    assert.ok(at[0]! > 0, 'the example opens with kovo.setup')
    assert.deepEqual(
      at,
      at.toSorted((a, b) => a - b),
      'the restore is registered inside setup',
    )
    for (const d of docs) assert.doesNotMatch(d.markdown, /\bteardown\b/, d.file)
    assert.doesNotMatch(renderKovoSdkDts(), /\bteardown\b/)
  })
})
