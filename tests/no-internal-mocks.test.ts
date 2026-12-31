/**
 * `scripts/static-invariants/no-internal-mocks.mts`: a change adds no new hand-made copy of our own `src/` / `worker/`
 * code to `tests/`, helpers included, and the outside stays free to script. The cases judge one file, or a tree with a
 * base given as files; the last block runs the real CLI over real git repos.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  createRepoContext,
  loadInvariants,
  runInvariants,
  type FixtureFiles,
} from '../scripts/check-repo-invariants.mts'
import { invariant, scanInternalMockHits } from '../scripts/static-invariants/no-internal-mocks.mts'
import { blRepo, type BlRepo } from './helpers/bl-ratchet-fixture.ts'

const REL = 'tests/sample.test.ts'
const kinds = (src: string): string[] => scanInternalMockHits(src, REL).map(h => h.kind)

describe('scanInternalMockHits: banned internal mocks', () => {
  test('mock.module / vi.mock / jest.doMock of an internal src/ or worker/ module', () => {
    const src =
      "import { mock } from 'node:test'\n" +
      "mock.module('../src/server/engine/live-egress.ts', { namedExports: {} })\n" +
      "vi.mock('../src/server/verify/coding-prove/seal.ts')\n" +
      "jest.doMock('../worker/src/worker-loop.ts')\n"
    assert.deepEqual(kinds(src), ['mock-module', 'mock-module', 'mock-module'])
  })

  test('mock.method on an internal class prototype, an internal instance and an untraceable local', () => {
    const src =
      "import { test } from 'node:test'\n" +
      "import { CodingProveHost } from '../src/server/verify/coding-prove/prove-host.ts'\n" +
      "import { getRouter } from '../src/server/lab/lab-fork-router.ts'\n" +
      "test('x', (t, host: unknown) => {\n" +
      "  t.mock.method(CodingProveHost.prototype, 'runProofScript', async () => null)\n" +
      '  const router = getRouter()\n' +
      "  t.mock.method(router.ledger, 'append')\n" +
      "  t.mock.method(host as object, 'seal')\n" +
      "  vi.spyOn(router, 'fork')\n" +
      '})\n'
    const hits = scanInternalMockHits(src, REL)
    assert.deepEqual(
      hits.map(h => [h.kind, h.line]),
      [
        ['mock-method', 5],
        ['mock-method', 7],
        ['mock-method', 8],
        ['mock-method', 9],
      ],
    )
  })

  test('hand-rolled prototype patch and defineProperty fault swap on internal seams', () => {
    const src =
      "const { Execution } = await import('../src/server/execution.ts')\n" +
      "import { openStore } from '../src/server/storage/store.ts'\n" +
      'Execution.prototype.start = async function () {}\n' +
      'const store = openStore()\n' +
      "Object.defineProperty(store, 'db', { value: null })\n"
    assert.deepEqual(kinds(src), ['prototype-patch', 'define-property'])
  })
})

const BROKER = "import { RequestBroker } from '../src/server/engine/request-broker.ts'\n"
const STORE = "import type { Store } from '../src/server/storage/store.ts'\n"

describe('scanInternalMockHits: an object with behaviour forced into our code', () => {
  const forced: Record<string, string> = {
    'a method': 'const s = { all() { return [] } } as unknown as Store',
    'a function-valued field, one cast': 'const s = { all: () => [] } as Store',
    'an accessor': 'const s = { get db() { return null } } as unknown as Store',
    'a mock function': 'const s = { all: mock.fn() } as unknown as Store',
    'a named function as a field':
      'function all() { return [] }\nconst s = { all } as unknown as Store',
    'a variable': 'const fake = { all: () => [] }\nconst s = fake as unknown as Store',
    'a spread': 'const part = { all: () => [] }\nconst s = { id: 1, ...part } as unknown as Store',
    'a returned object':
      'function make(n: number) {\n  if (n > 1) return { all: () => [n] }\n  return null\n}\nconst s = make(2) as unknown as Store',
    'a field of a returned object':
      'const setup = () => ({ store: { all: () => [] } })\nconst { store } = setup()\nconst s = store as unknown as Store',
    'an object inside plain data':
      'const s = { graph: { storage: { all: () => [] } } } as unknown as Store',
    'a real object with one part replaced':
      'const s = Object.assign(new RequestBroker({}), { executeHttp: async () => null }) as unknown as Store',
    'a local class':
      'class Fake {\n  all() { return [] }\n}\nconst s = new Fake() as unknown as Store',
    'a part of our type': 'const s = { all: () => [] } as unknown as Partial<Store>',
    'an alias of our type':
      "type S = Pick<Store, 'all'>\nconst s = { all: () => [] } as unknown as S",
    'the parameter of our function':
      'const s = { all: () => [] } as unknown as ConstructorParameters<typeof RequestBroker>[0]',
    'as never into our constructor': 'new RequestBroker({ store: { all: () => [] } as never })',
    'as any into our method': 'const b = new RequestBroker({})\nb.attach({ all: () => [] } as any)',
    'as never through a variable':
      'const deps = { store: { all: () => [] } as never }\nnew RequestBroker(deps)',
    'as never behind our declared type':
      'function make(): Store {\n  return { all: () => [] } as never\n}',
    'as any into a field of our object':
      'const b = new RequestBroker({})\nb.store = { all: () => [] } as any',
  }
  for (const [what, src] of Object.entries(forced))
    test(what, () => assert.deepEqual(kinds(BROKER + STORE + src + '\n'), ['forced-fake']))

  test('one object is one fake, however often it is cast, at the line that writes it', () => {
    const src = `${STORE}const fake = { all: () => [] }\nconst a = fake as unknown as Store\nconst b = fake as unknown as Store\n`
    assert.deepEqual(
      scanInternalMockHits(src, REL).map(h => [h.line, h.target]),
      [[2, '{ all } forced by `as Store` (line 3)']],
    )
  })

  const harmless: Record<string, string> = {
    'plain data': "const s = { status: 200, rows: [{ id: 'a' }] } as unknown as Store",
    'a word as never into our code': "new RequestBroker('bad' as never)",
    'a record without functions into our code': 'new RequestBroker({ mode: 1 } as never)',
    'our real object':
      'const s = new RequestBroker({ transport: async () => null }) as unknown as Store',
    'another variable of the same name':
      'function a() {\n  const s = { all: () => [] }\n  return s\n}\nfunction b() {\n  const s = { id: 1 }\n  return s as unknown as Store\n}',
    'a type written in the test': 'const s = { all: () => [] } as unknown as { all(): Store[] }',
    'a fake that needs no cast': 'const s: Store = { all: () => [] }',
  }
  for (const [what, src] of Object.entries(harmless))
    test(`not a fake: ${what}`, () => assert.deepEqual(kinds(BROKER + STORE + src + '\n'), []))

  test('data-shaped casts, external types and casts outside an internal call are not internal forges', () => {
    const src =
      "import type { Server } from 'node:http'\n" +
      "import type { Store } from './helpers/fake-store.ts'\n" +
      "import type { BrokerExchangeResult } from '../src/server/engine/request-broker.ts'\n" +
      "import { evaluateOracle } from '../src/server/kernel/oracle.ts'\n" +
      'const a = {} as unknown as Server\n' +
      'const h = {} as unknown as Store\n' +
      'const r = { status: 200 } as unknown as BrokerExchangeResult\n' +
      "evaluateOracle({ mode: 'x' } as never, 'not_a_family' as never)\n" +
      'const local = (x: unknown) => x\n' +
      'local({ event: () => {} } as never)\n'
    assert.deepEqual(kinds(src), [])
  })
})

describe('scanInternalMockHits: outer edges stay clean beside forced fakes', () => {
  test('a real RequestBroker over a scripted resolve / transport is the network edge, not a double', () => {
    const src =
      "import { RequestBroker } from '../src/server/engine/request-broker.ts'\n" +
      'function recordingBroker(calls: string[]): RequestBroker {\n' +
      '  return new RequestBroker({\n' +
      "    resolve: async () => ['127.0.0.1'],\n" +
      "    transport: async (url: URL) => (calls.push(url.href), { status: 200, headers: {}, body: '' }),\n" +
      '  })\n' +
      '}\n' +
      'const fakeBroker = new RequestBroker({ resolve: async () => [] })\n' +
      'void recordingBroker, fakeBroker\n'
    assert.deepEqual(kinds(src), [])
  })

  test('browser page, Docker exec and installer exec-host fakes touch no internal seam', () => {
    const src =
      "import { FakeCdpBrowserPage } from './helpers/fake-cdp-browser-page.ts'\n" +
      "import { execFile } from 'node:child_process'\n" +
      'const page = new FakeCdpBrowserPage()\n' +
      'const dockerExec = async (argv: string[]) => ({ stdout: argv.join(" "), stderr: "", code: 0 })\n' +
      'function fakeHost(windowsBusy: boolean) {\n' +
      '  return { exec: dockerExec, fs: { readFile: async () => "" }, windowsBusy, execFile }\n' +
      '}\n' +
      'void page, fakeHost\n'
    assert.deepEqual(kinds(src), [])
  })

  test('clock, console silencing and fault injection stay clean beside the widened shapes', () => {
    const src =
      "import { test } from 'node:test'\n" +
      "test('edges', t => {\n" +
      "  t.mock.method(Date, 'now', () => 0)\n" +
      "  t.mock.method(console, 'error', () => undefined)\n" +
      "  const failingFs = { writeFile: async () => { throw Object.assign(new Error('EIO'), { code: 'EIO' }) } }\n" +
      '  void (failingFs as never)\n' +
      '})\n'
    assert.deepEqual(kinds(src), [])
  })
})

describe('scanInternalMockHits: allowed outer-edge fakes', () => {
  test('external LLM provider HTTP / stream fake', () => {
    const src =
      "import { test } from 'node:test'\n" +
      "test('llm', t => {\n" +
      "  t.mock.method(globalThis, 'fetch', async () => new Response('data: {}\\n\\n'))\n" +
      '})\n'
    assert.deepEqual(kinds(src), [])
  })

  test('127.0.0.1 loopback target server and Docker/Podman exec boundary fakes', () => {
    const src =
      "import { createServer } from 'node:http'\n" +
      "import * as cp from 'node:child_process'\n" +
      "import { fakeDockerExec } from './helpers/docker-shim.ts'\n" +
      "mock.module('./helpers/loopback-target.ts', {})\n" +
      'const server = createServer()\n' +
      "server.listen(0, '127.0.0.1')\n" +
      "mock.method(server, 'close')\n" +
      "mock.method(cp, 'execFile', fakeDockerExec)\n" +
      "mock.module('node:child_process', {})\n"
    assert.deepEqual(kinds(src), [])
  })

  test('clocks, timers and transport fault injection', () => {
    const src =
      "import { test, mock } from 'node:test'\n" +
      "import { Socket } from 'node:net'\n" +
      "test('clock', t => {\n" +
      "  t.mock.timers.enable({ apis: ['setTimeout', 'Date'] })\n" +
      "  t.mock.method(Date, 'now', () => 0)\n" +
      "  mock.method(performance, 'now', () => 1)\n" +
      "  t.mock.method(AbortSignal, 'timeout', () => new AbortController().signal)\n" +
      "  t.mock.method(Socket.prototype, 'write', () => { throw new Error('ECONNRESET') })\n" +
      "  Object.defineProperty({}, 'x', { get() { throw new Error('forged') } })\n" +
      '})\n'
    assert.deepEqual(kinds(src), [])
  })

  test('mock text inside a string literal (a preload script body) is not parsed as a call', () => {
    assert.deepEqual(kinds('const s = "mock.module(\'../src/server/seal.ts\')"\n'), [])
  })
})

describe('only what the base does not have is a violation', () => {
  const judge = (t: TestContext, now: FixtureFiles, base: FixtureFiles = {}): readonly string[] => {
    const root = mkdtempSync(join(tmpdir(), 'kovo-no-mocks-'))
    t.after(() => rmSync(root, { recursive: true, force: true }))
    for (const [rel, text] of Object.entries(now)) {
      mkdirSync(dirname(join(root, rel)), { recursive: true })
      writeFileSync(join(root, rel), text)
    }
    return invariant.check(createRepoContext(root, { kind: 'files', files: base }))
  }
  // Assembled, so that no fixture path counts as a suite selector.
  const at = (stem: string) => `tests/${stem}.test.ts`
  const HELPER = 'tests/helpers/fake-store.ts'
  const FAKE = `${STORE}export const s = { all: () => [] } as unknown as Store\n`
  const inHelper = (text: string) => text.replaceAll('../src', '../../src')

  test('a new fake in a test, with file, line and remedy', t => {
    const found = judge(t, { [at('a')]: FAKE })
    assert.equal(found.length, 1)
    assert.ok(found[0]!.startsWith(`${at('a')}:2 new forced-fake: { all } forced by \`as Store\``))
    assert.match(found[0]!, /Use the real part and script only the outside.*real-run-store\.ts/)
  })

  test('a new fake in a helper, of every kind', t => {
    const src =
      "import { Store } from '../../src/server/storage/store.ts'\n" +
      "mock.module('../../src/server/storage/store.ts', {})\nmock.method(Store.prototype, 'all')\n" +
      "Store.prototype.all = () => []\nObject.defineProperty(Store, 'x', {})\n" +
      'export const s = { all: () => [] } as unknown as Store\n'
    assert.deepEqual(
      judge(t, { [HELPER]: src }).map(v => /new ([a-z-]+):/.exec(v)?.[1]),
      ['mock-module', 'mock-method', 'prototype-patch', 'define-property', 'forced-fake'],
    )
  })

  test('an old fake passes, also next to other changes and in another layout', t => {
    const now = FAKE.replace('{ all: () => [] }', '{\n  all: () => [],\n}') + 'export const n = 1\n'
    assert.deepEqual(judge(t, { [at('a')]: now }, { [at('a')]: FAKE }), [])
    assert.deepEqual(judge(t, { [at('a')]: FAKE }, { [at('a')]: FAKE }), [])
  })

  test('a moved file, a renamed file and a fake moved into a helper pass', t => {
    const base = { [at('a')]: FAKE }
    assert.deepEqual(judge(t, { [at('sub/a')]: inHelper(FAKE) }, base), [])
    assert.deepEqual(judge(t, { [at('b')]: FAKE }, base), [])
    const importer = "import { s } from './helpers/fake-store.ts'\nvoid s\n"
    assert.deepEqual(judge(t, { [at('a')]: importer, [HELPER]: inHelper(FAKE) }, base), [])
  })

  test('a second copy fails, in another file and in the same one', t => {
    const base = { [at('a')]: FAKE }
    const other = judge(t, { ...base, [at('b')]: FAKE }, base)
    assert.equal(other.length, 1)
    assert.ok(other[0]!.startsWith(`${at('b')}:2 `))
    const twice = FAKE + 'export const two = { all: () => [] } as unknown as Store\n'
    assert.equal(judge(t, { [at('a')]: twice }, base).length, 1)
  })

  test('an old fake may be edited where it stands or removed, but not joined by another', t => {
    const base = { [at('a')]: FAKE }
    const edited = FAKE.replace('[]', '[1]')
    assert.deepEqual(judge(t, { [at('a')]: edited }, base), [])
    assert.deepEqual(judge(t, { [at('a')]: 'export {}\n' }, base), [])
    const joined = `${edited}export const two = { all: () => [2] } as unknown as Store\n`
    assert.equal(judge(t, { [at('a')]: joined }, base).length, 1)
    assert.equal(judge(t, { [at('b')]: edited }, base).length, 1, 'moved and edited at once is new')
  })

  test('a kernel import excuses no fake of another part; an object made for the kernel is none', t => {
    const kernel = "import { judge, type Fact } from '../src/server/kernel/oracle.ts'\n"
    assert.equal(judge(t, { [at('k')]: kernel + FAKE }).length, 1)
    const facts =
      'judge({ read: () => 1 } as never)\nexport const f = { read: () => 1 } as unknown as Fact\n' +
      "export const g = { read: () => 1 } as unknown as import('../src/server/kernel/fact.ts').Fact\n"
    assert.deepEqual(judge(t, { [at('k')]: kernel + facts }), [])
    const patched = judge(t, { [at('k')]: "mock.module('../src/server/kernel/oracle.ts', {})\n" })
    assert.match(patched.join(), /new mock-module/)
  })
})

describe('the base (real CLI, real git)', () => {
  const RUNNER = join(import.meta.dirname, '../scripts/check-repo-invariants.mts')
  const { KOVO_GATE_BASE_REF: _base, ...inherited } = process.env
  const cli = (r: BlRepo, env: Record<string, string> = {}) =>
    spawnSync(process.execPath, [RUNNER, '--root', r.dir, '--only', invariant.id], {
      ...{ encoding: 'utf8', timeout: 30_000, env: { ...inherited, ...env } },
    })
  const HELPER = 'tests/helpers/fake-store.ts'
  const FAKE =
    "import type { Store } from '../../src/server/storage/store.ts'\n" +
    'export const s = { all: () => [] } as unknown as Store\n'

  test('a moved fake passes, a copy fails, and no readable base is a failure that says so', t => {
    const r = blRepo(t, { [HELPER]: FAKE })
    const root = cli(r) // agents/x = main = the root commit
    assert.equal(root.status, 1)
    assert.match(root.stderr, /could not judge which fakes are new: .*has no parent/)
    r.commit({ [HELPER]: null, 'tests/helpers/moved.ts': FAKE })
    const moved = cli(r)
    assert.equal(moved.status, 0, moved.stderr)
    const unknown = cli(r, { KOVO_GATE_BASE_REF: 'no-such-ref' })
    assert.equal(unknown.status, 1)
    assert.match(unknown.stderr, /could not judge .*no-such-ref/)
    r.write({ [HELPER]: FAKE })
    assert.match(cli(r).stderr, /FAIL \[no-internal-mocks\] tests\/helpers\/\S+:2 new forced-fake/)
  })
})

test('the repo invariants runner discovers no-internal-mocks and it holds on this checkout', async () => {
  const rule = (await loadInvariants()).find(r => r.id === 'no-internal-mocks')
  assert.ok(rule, 'scripts/static-invariants/no-internal-mocks.mts must be auto-discovered')
  const repo = fileURLToPath(new URL('..', import.meta.url))
  const report = runInvariants([rule], createRepoContext(repo))
  assert.deepEqual(
    report.rules.map(r => [r.id, r.violations]),
    [['no-internal-mocks', []]],
  )
})
