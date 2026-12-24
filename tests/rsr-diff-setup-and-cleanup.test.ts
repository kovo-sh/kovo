/**
 * RSR-W0 (`DECISION: RSR-EXEC: a + b`, `rsr-w0-diff-setup-and-cleanup`): Rung-1 (<5s, `$0`, loopback only) guards for
 * the round-state contract of `kovo.diff`:
 *   1. `kovo.diff` returns `{ setup, control, probe }`: `setup` is exactly what the script's `setup` returned (or
 *      `undefined` without one), typed `Awaited<S>` in `kovo.d.ts`;
 *   2. the per-diff `teardown` option is gone: cleanup is the ONE global `afterEach(fn)`, registered inside `setup`
 *      right after the write it undoes, so it still runs after the round when a later arm throws; a stale `teardown`
 *      key fails closed (`unknown option`) with a usage line naming `afterEach`;
 *   3. `06-cleanup-aftereach.md` states the three round-safety rules with a runnable `kovo.diff` example.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { describe, it, type TestContext } from 'node:test'
import ts from 'typescript-v6'

import { renderKovoSdkDts } from '../src/server/verify/coding-prove/kovo-sdk-dts.ts'
import { kovoDiffApi } from '../src/server/verify/coding-prove/prove-diff.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/prove-host.ts'
import { ProveSandboxApiMisuseError } from '../src/server/verify/coding-prove/prove-sandbox-api.ts'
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

describe('kovo.diff result carries setup (real sandbox round)', () => {
  it("returns setup's value beside the arm responses; undefined without a setup", async t => {
    const { host, seen } = await loopbackHost(t)
    const out = await host.runExploreScript({
      timeoutMs: 4_000,
      script: `
        const { owner, outsider } = kovo.users
        const seeded = await kovo.diff({
          setup: async () => ({ id: (await (await owner.fetch('/notes', { method: 'POST', json: {} })).json()).id, tag: 'x' }),
          control: s => owner.fetch('/notes/' + s.id),
          probe: s => outsider.fetch('/notes/' + s.id),
        })
        const bare = await kovo.diff({
          control: () => owner.fetch('/notes/' + seeded.setup.id),
          probe: () => outsider.fetch('/notes/' + seeded.setup.id),
        })
        return [seeded.setup.id, seeded.setup.tag, (await seeded.probe.json()).path, bare.setup === undefined,
          'setup' in bare].join('|')`,
    })
    assert.equal(out.ok, true, JSON.stringify(out.error))
    assert.equal(out.returnValue, 'n1|x|/notes/n1|true|true')
    assert.deepEqual(seen, [
      'alice POST /notes',
      'alice GET /notes/n1',
      'bob GET /notes/n1',
      'alice GET /notes/n1',
      'bob GET /notes/n1',
    ])
  })
})

describe('kovo.diff cleanup is the global afterEach (no teardown option)', () => {
  it('an afterEach registered inside setup runs after the round even when the probe arm throws', async t => {
    const { host, seen } = await loopbackHost(t)
    const out = await host.runExploreScript({
      timeoutMs: 4_000,
      script: `
        const { owner } = kovo.users
        await kovo.diff({
          setup: async () => {
            const id = (await (await owner.fetch('/notes', { method: 'POST', json: {} })).json()).id
            afterEach(() => owner.fetch('/notes/' + id, { method: 'DELETE' }))
            return id
          },
          control: id => owner.fetch('/notes/' + id),
          probe: () => { throw new Error('probe broke') },
        })`,
    })
    assert.equal(out.ok, false)
    assert.match(JSON.stringify(out.error), /probe broke/)
    assert.deepEqual(seen, ['alice POST /notes', 'alice GET /notes/n1', 'alice DELETE /notes/n1'])
    assert.deepEqual(out.cleanupWarnings ?? [], [])
  })

  it('a stale teardown key fails closed before any phase, its usage naming afterEach', async () => {
    let calls = 0
    const diff = kovoDiffApi({
      gate: op => op(),
      callScript: async () => void calls++,
      onCounter: undefined,
      bind: () => assert.fail('nothing binds'),
      view: () => assert.fail('nothing views'),
      isOwnerCanary: () => false,
      afterControl: async () => {},
      observesBeforeProbe: () => true,
      afterProbe: async () => {},
      record: () => assert.fail('nothing records'),
      crossSite: { kind: 'none' },
    })
    assert.throws(
      () => diff({ control: () => 1, probe: () => 1, teardown: () => 1 }),
      (e: unknown) => {
        assert.ok(e instanceof ProveSandboxApiMisuseError)
        assert.match(e.message, /kovo\.diff: unknown option "teardown"/)
        assert.match(e.message, /Usage: .*afterEach\(\(\) => owner\.fetch/)
        return true
      },
    )
    assert.equal(calls, 0)
  })

  it('kovo.d.ts types setup as Awaited<S> and refuses teardown', () => {
    const diagnostics = compile(`
      export async function proof(): Promise<void> {
        const { owner, outsider } = kovo.users
        if (!owner || !outsider) return
        const { setup, probe } = await kovo.diff({
          setup: async () => {
            const item = (await (await owner.fetch('/items', { method: 'POST', json: {} })).json()) as { id: string }
            afterEach(() => owner.fetch('/items/' + item.id, { method: 'DELETE' }))
            return item
          },
          control: s => owner.fetch('/items/' + s.id),
          probe: s => outsider.fetch('/items/' + s.id),
        })
        const id: string = setup.id
        const bare = await kovo.diff({ control: () => owner.fetch('/x'), probe: () => outsider.fetch('/x') })
        const none: undefined = bare.setup
        // @ts-expect-error: kovo.diff has no teardown option (register afterEach inside setup)
        await kovo.diff({ control: () => owner.fetch('/x'), probe: () => outsider.fetch('/x'), teardown: () => 1 })
        void [id, none, probe.status]
      }
    `)
    assert.deepEqual(diagnostics, [])
  })
})

describe('round-safety rules (06-cleanup-aftereach.md)', () => {
  it('states the three rules with an afterEach-inside-setup kovo.diff example; no doc names teardown', () => {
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
    assert.ok(section.includes('const { setup, control, probe } = await kovo.diff({'))
    const setupAt = section.indexOf('  setup: async () => {')
    const afterEachAt = section.indexOf("    afterEach(() => owner.fetch('/api/items/' + item.id")
    assert.ok(setupAt > 0 && afterEachAt > setupAt, 'the restore is registered inside setup')
    for (const d of docs) assert.doesNotMatch(d.markdown, /\bteardown\b/, d.file)
    assert.doesNotMatch(renderKovoSdkDts(), /\bteardown\b/)
  })
})
