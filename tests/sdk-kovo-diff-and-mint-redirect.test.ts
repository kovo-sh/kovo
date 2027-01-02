/**
 * Rung-1 (<5s, `$0`, loopback only) guards for the SDK v2 differential:
 *   1. the engine behind `kovo.setup` / `kovo.control` / `kovo.probe` (`runDiffArms`) records each phase in its own async context, binds the
 *      attributed exchanges to their slots (a multi-request arm: its one state-changing request), returns
 *      `{ setup, control, probe }` and closes the pages an arm opened when the arm ends (a blank browser context per
 *      arm); cleanup is the global `afterEach` registered inside `setup` (`rsr-diff-setup-and-cleanup.test.ts`);
 *   2. `kovo.mint('redirectCanary')` is one host url whose other spellings come from the Web `URL` API;
 *   3. `afterEach(() => 42)` and async callbacks type-check against the generated `kovo.d.ts`;
 *   4. `user.fetch` takes no `{ role }` (kovo.d.ts + runtime + topic docs), while a straight-line script still runs.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { describe, it, type TestContext } from 'node:test'
import ts from 'typescript-v6'

import { renderKovoSdkDts } from '../src/server/verify/coding-prove/kovo-sdk-dts.ts'
import { kovoUsersApi } from '../src/server/verify/coding-prove/prove-actor-surface.ts'
import {
  recordScopedExchange,
  type ScriptCallback,
} from '../src/server/verify/coding-prove/prove-exchange-scope.ts'
import {
  type DiffArmCallbacks,
  type KovoDiffDeps,
  NO_BROWSER_RECEIPT,
  runDiffArms,
} from '../src/server/verify/coding-prove/prove-diff.ts'
import { newRoundPhaseLedger } from '../src/server/verify/coding-prove/prove-phase-ledger.ts'
import { NO_READBACKS } from '../src/server/verify/coding-prove/prove-phase-runner.ts'
import type { ProveSlotMap } from '../src/server/verify/coding-prove/prove-explicit-binding-keys.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/prove-host.ts'
import type { CodingProveHostOptions } from '../src/server/verify/coding-prove/prove-host-core.ts'
import type { KovoPage } from '../src/server/verify/coding-prove/prove-playwright-page.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import { ProveSandboxApiMisuseError } from '../src/server/verify/coding-prove/prove-sandbox-api.ts'
import { renderProveSdkDocs } from '../src/server/verify/coding-prove/prove-sdk-docs.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { proofRoundScriptRunner } from './helpers/proof-round-script.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'

/** A host-side differential round: every request is recorded on the enclosing exchange scopes, like the round framer. */
function diffRound() {
  const log: string[] = []
  const bound: ProveSlotMap[] = []
  let seq = 0
  const send = async (method: string, path: string): Promise<RecordedProveExchange> => {
    const ex = {
      exchangeId: `ex${++seq}`,
      method,
      path,
      usedHandles: [],
    } as unknown as RecordedProveExchange
    log.push(`${method} ${path}`)
    recordScopedExchange(ex)
    return ex
  }
  const deps: KovoDiffDeps = {
    gate: op => op(),
    callScript: async (fn, args) => fn(...args),
    onCounter: undefined,
    bind: slots => void bound.push(slots),
    view: recorded => ({ view: recorded.exchangeId }),
    isOwnerCanary: () => false,
    isSinkHandle: () => false,
    isBlindExecHandle: () => false,
    readsFsSentinel: () => false,
    onStagedSentinelRead: () => {},
    afterControl: async () => {},
    observesBeforeProbe: () => true,
    afterProbe: async () => {},
    record: () => {},
    crossSite: { kind: 'none' },
  }
  /** One differential on the engine `kovo.probe` runs on (`runDiffArms`); each later arm takes the setup's value. */
  type Arm = (...args: never[]) => unknown
  const diff = (arms: {
    readonly setup?: DiffArmCallbacks['setup']
    readonly observe?: Arm
    readonly control?: Arm
    readonly probe: Arm
  }) =>
    runDiffArms(deps, newRoundPhaseLedger(), {
      setup: arms.setup ?? null,
      control: (arms.control as ScriptCallback | undefined) ?? null,
      readbacks:
        arms.observe === undefined
          ? NO_READBACKS
          : { kind: 'observe', observe: arms.observe as ScriptCallback },
      probe: arms.probe as ScriptCallback,
      browserReceipt: () => NO_BROWSER_RECEIPT,
    })
  return { diff, send, log, bound }
}

function fakePage(name: string, closed: string[]): KovoPage {
  let open = true
  return {
    isClosed: () => !open,
    close: async () => void ((open = false), closed.push(name)),
  } as unknown as KovoPage
}

const EXPLORE_VIEW = { custody: 'shared_any', exploreSendable: true, plantedRowCount: 0 } as const

describe('runDiffArms: AsyncLocalStorage arms, slot attribution, setup result and per-arm pages', () => {
  it('binds each phase to its one state-changing (else only) request and returns { setup, control, probe }', async () => {
    const r = diffRound()
    const out = await r.diff({
      setup: async () => (await r.send('POST', '/items'), { id: 7 }),
      observe: (s: { id: number }) => r.send('GET', `/items/${s.id}`),
      // Multi-request arm: a preparation read, then the write the arm is about.
      control: async (s: { id: number }) => {
        await r.send('GET', `/items/${s.id}/form`)
        return r.send('PATCH', `/items/${s.id}`)
      },
      probe: (s: { id: number }) => r.send('PATCH', `/items/${s.id}?as=outsider`),
    })
    assert.deepEqual(r.log, [
      'POST /items',
      'GET /items/7/form',
      'PATCH /items/7',
      'GET /items/7',
      'PATCH /items/7?as=outsider',
      'GET /items/7',
    ])
    // No dispatcher claims the probe hop here: the staged slots bind with the probe slot, afterRead on its own.
    assert.deepEqual(r.bound, [
      { single: { beforeRead: 'ex4', probe: 'ex5' }, controls: ['ex3'] },
      { single: { afterRead: 'ex6' }, controls: [] },
    ])
    assert.deepEqual(out, { setup: { id: 7 }, control: { view: 'ex3' }, probe: { view: 'ex5' } })
    assert.ok(Object.isFrozen(out))
  })

  it('a probe that throws before its first hop binds nothing', async () => {
    const r = diffRound()
    await assert.rejects(
      r.diff({
        setup: () => 'seed',
        control: () => r.send('GET', '/a'),
        probe: () => {
          throw new Error('probe broke')
        },
      }),
      /probe broke/,
    )
    assert.deepEqual(r.bound, [])
  })

  it('fails closed on ambiguous and empty arms before any bind', async () => {
    const r = diffRound()
    const twoWrites = r.diff({
      control: async () => (await r.send('POST', '/a'), r.send('POST', '/b')),
      probe: () => r.send('POST', '/c'),
    })
    await assert.rejects(twoWrites, (e: unknown) => {
      assert.ok(e instanceof ProveSandboxApiMisuseError)
      assert.match(e.message, /control sent 2 requests \(2 state-changing\)/)
      return true
    })
    const twoReads = r.diff({
      control: () => r.send('GET', '/a'),
      probe: async () => (await r.send('GET', '/b'), r.send('GET', '/c')),
    })
    await assert.rejects(twoReads, /probe sent 2 requests \(0 state-changing\)/)
    await assert.rejects(
      r.diff({ control: () => r.send('GET', '/a'), probe: () => 1 }),
      /probe must await at least one request/,
    )
    assert.deepEqual(r.bound, [])
  })

  it('gives each arm its own pages: user.newPage() inside an arm closes when the arm ends', async () => {
    const r = diffRound()
    const closed: string[] = []
    let opened = 0
    const users = kovoUsersApi({
      personas: [
        {
          id: 'alice',
          tenant: 't-a',
          role: null,
          authenticated: true,
          rank: 1,
          label: null,
          ...EXPLORE_VIEW,
        },
        {
          id: 'bob',
          tenant: 't-b',
          role: null,
          authenticated: true,
          rank: 1,
          label: null,
          ...EXPLORE_VIEW,
        },
        {
          id: 'anonymous',
          tenant: null,
          role: null,
          authenticated: false,
          rank: null,
          label: null,
          ...EXPLORE_VIEW,
        },
      ],
      http: async () => ({ status: 200 }),
      origin: 'http://127.0.0.1:1',
      secret: () => 'kovo-secret-x',
      pages: {
        newPage: async persona => fakePage(`${persona}#${++opened}`, closed),
        pages: () => [],
        waitForPage: async () => assert.fail('unused'),
        replayRequest: () => assert.fail('unused'),
      },
      loginAs: async () => assert.fail('unused'),
      freshSession: async () => assert.fail('unused'),
      disposable: () => assert.fail('unused'),
      disposableUser: () => undefined,
    })
    const outside = await users.owner!.newPage()
    const seenAtProbe: string[] = []
    await r.diff({
      control: async () => (await users.owner!.newPage(), r.send('POST', '/a')),
      probe: async () => {
        seenAtProbe.push(...closed)
        await users.outsider!.newPage()
        return r.send('POST', '/a')
      },
    })
    assert.deepEqual(
      seenAtProbe,
      ['alice#2'],
      "the control arm's page closed before the probe arm ran",
    )
    assert.deepEqual(closed, ['alice#2', 'bob#3'])
    assert.equal(
      outside.isClosed(),
      false,
      'a page opened outside the differential is never closed by it',
    )
  })
})

describe('user.fetch: no { role } (SDK v2 cutover)', () => {
  it('rejects a role init key fail-closed and forwards every other init verbatim', async () => {
    const calls: unknown[][] = []
    const users = kovoUsersApi({
      personas: [
        {
          id: 'alice',
          tenant: 't-a',
          role: null,
          authenticated: true,
          rank: 1,
          label: null,
          ...EXPLORE_VIEW,
        },
        {
          id: 'anonymous',
          tenant: null,
          role: null,
          authenticated: false,
          rank: null,
          label: null,
          ...EXPLORE_VIEW,
        },
      ],
      http: async (...args) => (calls.push(args), { status: 200 }),
      origin: 'http://127.0.0.1:1',
      secret: () => 'kovo-secret-x',
      pages: {
        newPage: async () => assert.fail('unused'),
        pages: () => [],
        waitForPage: async () => assert.fail('unused'),
        replayRequest: () => assert.fail('unused'),
      },
      loginAs: async () => assert.fail('unused'),
      freshSession: async () => assert.fail('unused'),
      disposable: () => assert.fail('unused'),
      disposableUser: () => undefined,
    })
    assert.throws(
      () => users.owner!.fetch('/x', { method: 'POST', role: 'probe' }),
      (e: unknown) => e instanceof ProveSandboxApiMisuseError && /no role option/.test(e.message),
    )
    await users.owner!.fetch('/x', { method: 'POST', json: { a: 1 } })
    await users.owner!.fetch('/y')
    assert.deepEqual(calls, [
      ['alice', '/x', { method: 'POST', json: { a: 1 }, redirect: 'manual' }],
      ['alice', '/y'],
    ])
  })

  it('kovo.d.ts and the topic docs never offer a role on user.fetch', () => {
    const dts = renderKovoSdkDts()
    assert.ok(
      dts.includes('fetch(url: string | URL | KovoPageRequest, init?: KovoFetchInit)') &&
        dts.includes("type KovoFetchInit = Omit<KovoHttpOptions, 'body' | 'headers'>") &&
        !/\brole\?:/.test(/interface KovoHttpOptions \{[\s\S]*?\n\}/.exec(dts)?.[0] ?? 'role?:'),
      'neither KovoUser.fetch (KovoFetchInit) nor kovo.http offers a role',
    )
    const roleOnUserFetch = /\b(?:owner|outsider|peer|admin|anon|user)\.fetch\([^\n]*\brole\s*:/
    for (const doc of renderProveSdkDocs())
      assert.doesNotMatch(doc.markdown, roleOnUserFetch, doc.file)
    assert.doesNotMatch(dts, roleOnUserFetch)
  })
})

function compile(files: Readonly<Record<string, string>>): string[] {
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

describe('kovo.d.ts: the phase blocks, the redirect canary and the widened afterEach type-check', () => {
  it('compiles the SDK v2 surface and refuses user.fetch { role }', () => {
    const script = `
      export async function proof(): Promise<void> {
        const { owner, outsider } = kovo.users
        if (!owner || !outsider) return
        afterEach(() => 42)
        afterEach(async () => 'restored')
        afterEach(() => {})
        const made = await kovo.setup(
          async () => (await (await owner.fetch('/items', { method: 'POST', json: {} })).json()) as { id: string },
        )
        const id: string = made.id
        const control = await kovo.control(s => owner.fetch('/items/' + s.id, { method: 'PATCH', json: {} }))
        const { probe, before } = await kovo.probe(
          s => outsider.fetch('/items/' + s.id, { method: 'PATCH', json: {} }),
          { observe: s => owner.fetch('/items/' + s.id) },
        )
        // @ts-expect-error: a cross-site control resolves to null, so the plain control is nullable
        void control.status
        const statuses: number[] = [control?.status ?? 0, probe.status]
        const urls: string[] = [kovo.mint('redirectCanary'), new URL(kovo.mint('redirectCanary')).host]
        // @ts-expect-error: the redirect canary takes no option
        kovo.mint('redirectCanary', { format: 'path' })
        // @ts-expect-error: user.fetch takes no role (the blocks bind arms)
        await owner.fetch('/x', { method: 'POST', role: 'probe' })
        // @ts-expect-error: the probe thunk is required
        await kovo.probe({ observe: () => owner.fetch('/x') })
        // No control block: host-synthesized negative controls only, so the result's control may be null.
        const hostOnly = await kovo.probe(() => outsider.fetch('/x', { method: 'DELETE' }))
        // @ts-expect-error: a probe without a control block returns no control response
        void hostOnly.control.status
        void [statuses, urls, id, before]
      }
    `
    assert.deepEqual(
      compile({ '/kovo-sdk/kovo.d.ts': renderKovoSdkDts(), '/work/proof.ts': script }),
      [],
    )
  })
})

async function loopbackHost(t: TestContext) {
  const seen: string[] = []
  const listener = await listenDisposable(
    t,
    (req: IncomingMessage, res: ServerResponse) => {
      req.resume()
      req.on('end', () =>
        res
          .writeHead(200, { 'content-type': 'application/json' })
          .end(JSON.stringify({ path: req.url, id: 'n1' })),
      )
    },
    { host: '127.0.0.1' },
  )
  const options: CodingProveHostOptions = {
    ...proveHostTestPorts(),
    runId: `diff-${randomUUID()}`,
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
  }
  return { host: createCodingProveHost(options), proofRound: proofRoundScriptRunner(options), seen }
}

describe('sandbox round: phase blocks beside straight-line canary scripts', () => {
  it('a straight-line owner.fetch script still runs unchanged', async t => {
    const { host, seen } = await loopbackHost(t)
    const out = await host.runExploreScript({
      timeoutMs: 4_000,
      script: `
        const { owner } = kovo.users
        const res = await owner.fetch('/api/items', { method: 'POST', json: { a: 1 } })
        return res.status + ':' + (await res.json()).id`,
    })
    assert.equal(out.ok, true, JSON.stringify(out.error))
    assert.equal(out.returnValue, '200:n1')
    assert.deepEqual(seen, ['alice POST /api/items'])
  })

  it('runs setup, control and probe in the realm, refuses user.fetch { role } and runs a setup afterEach after the script', async t => {
    const { proofRound, seen } = await loopbackHost(t)
    const out = await proofRound(`
        const { owner, outsider } = kovo.users
        afterEach(() => 42)
        let refused = ''
        try { await owner.fetch('/x', JSON.parse('{"role":"probe"}')) } catch (e) { refused = e.message }
        await kovo.setup(async () => {
          const id = (await (await owner.fetch('/notes', { method: 'POST', json: {} })).json()).id
          afterEach(() => owner.fetch('/notes/' + id, { method: 'DELETE' }))
          return id
        })
        const control = await kovo.control(id => owner.fetch('/notes/' + id))
        // The probe is its one request (pre-probe host controls arm on it); preparation belongs in setup.
        const { probe } = await kovo.probe(id => outsider.fetch('/notes/' + id, { method: 'PATCH', json: {} }))
        return [/no role option/.test(refused), control.status, (await probe.json()).path,
          new URL(kovo.mint('redirectCanary')).host.endsWith('.invalid')].join('|')`)
    assert.equal(out.ok, true, JSON.stringify(out.error))
    assert.equal(out.returnValue, 'true|200|/notes/n1|true')
    assert.deepEqual(seen, [
      'alice POST /notes',
      'alice GET /notes/n1',
      'bob PATCH /notes/n1',
      'alice DELETE /notes/n1',
    ])
    assert.deepEqual(out.cleanupWarnings ?? [], [])
  })

  it('refuses an unknown option and a probe that is no function before any request', async t => {
    const { proofRound, seen } = await loopbackHost(t)
    for (const [args, says] of [
      [
        `() => kovo.users.owner.fetch('/x'), JSON.parse('{"role":"x"}')`,
        /unknown option .{0,2}role/,
      ],
      [`JSON.parse('"x"')`, /kovo\.probe: expected a function/],
    ] as const) {
      const out = await proofRound(`await kovo.probe(${args})`)
      assert.equal(out.ok, false, args)
      assert.match(JSON.stringify(out.error), says)
    }
    assert.deepEqual(seen, [])
  })

  it('a multi-read arm returning its user.fetch() response resolves Tier 1 in the realm', async t => {
    const { proofRound, seen } = await loopbackHost(t)
    const run = (ret: string) =>
      proofRound(`
        const { owner, outsider } = kovo.users
        const control = await kovo.control(async () => {
          await owner.fetch('/notes')
          const res = await owner.fetch('/notes/n1')
          await owner.fetch('/notes')
          ${ret}
        })
        await kovo.probe(() => outsider.fetch('/notes/n1', { method: 'PATCH', json: {} }))
        return control.status`)
    const ambiguous = await run('return undefined')
    assert.equal(ambiguous.ok, false)
    assert.match(JSON.stringify(ambiguous.error), /control sent 3 requests/)
    const out = await run('return res')
    assert.equal(out.ok, true, JSON.stringify(out.error))
    assert.equal(out.returnValue, 200)
    assert.deepEqual(seen.slice(-4), [
      'alice GET /notes',
      'alice GET /notes/n1',
      'alice GET /notes',
      'bob PATCH /notes/n1',
    ])
  })
})
