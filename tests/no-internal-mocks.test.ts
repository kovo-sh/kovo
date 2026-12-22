/**
 * TEST-MOCK-POLICY TM-1: the `no-internal-mocks` static invariant flags internal `src/` / `worker/` seam mocks in
 * test files, allows the three outer-edge fakes, and holds its per-file baseline shrink-only.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  createRepoContext,
  loadInvariants,
  runInvariants,
} from '../scripts/check-repo-invariants.mts'
import {
  INTERNAL_MOCK_BASELINE,
  internalMockViolations,
  scanInternalMockHits,
  testStem,
  type InternalMockHit,
} from '../scripts/static-invariants/no-internal-mocks.mts'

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

describe('scanInternalMockHits: TM-1b fake doubles and internal-class casts', () => {
  const BROKER = "import { RequestBroker } from '../src/server/engine/request-broker.ts'\n"
  const STORE = "import type { Store } from '../src/server/storage/store.ts'\n"

  test('every named internal fake double is flagged once at its declaration', () => {
    const names = [
      'fakeHost',
      'fakeBroker',
      'brokerDouble',
      'recordingBroker',
      'throwingBroker',
      'stubBroker',
      'rawCaptureBroker',
      'makeFakeBroker',
      'makeMockLabRunner',
      'fakeUniverse',
    ]
    for (const name of names) {
      const fn = `${BROKER}function ${name}(): RequestBroker {\n  return { executeHttp: async () => null } as never\n}\n${name}()\n`
      assert.deepEqual(
        scanInternalMockHits(fn, REL)
          .filter(h => h.kind === 'fake-double')
          .map(h => [h.target, h.line]),
        [[name, 2]],
        `function ${name}`,
      )
      const arrow = `${STORE}const ${name} = (rows: unknown[]) => ({ rows, all: () => rows }) satisfies Partial<Store>\n`
      assert.deepEqual(kinds(arrow), ['fake-double'], `const ${name}`)
    }
  })

  test('a fake double declared as a variable, property or parameter impersonating an internal port', () => {
    const src =
      BROKER +
      'const fakeBroker = { setReauth: () => {} } as unknown as RequestBroker\n' +
      'class H {\n  stubBroker: Pick<RequestBroker, "executeHttp"> = { executeHttp: async () => null as never }\n}\n' +
      'function run(throwingBroker: RequestBroker = fakeBroker) { void throwingBroker }\n' +
      'run({ recordingBroker: fakeBroker } as never)\n'
    assert.deepEqual(
      scanInternalMockHits(src, REL).map(h => [h.kind, h.target.split(' ')[0]]),
      [
        ['fake-double', 'fakeBroker'],
        ['internal-cast', '{'],
        ['fake-double', 'stubBroker'],
        ['fake-double', 'throwingBroker'],
      ],
    )
  })

  test('as unknown as RequestBroker / Store / a *Seam* type, and a forged port handed over as never', () => {
    const src =
      BROKER +
      STORE +
      "import type { V9Option7ExecutionSeam, ProveSeamPort } from '../src/server/runtime/seam.ts'\n" +
      "import { composeExecutionServices } from '../src/server/runtime/compose.ts'\n" +
      'const b = {} as unknown as RequestBroker\n' +
      'const s = { all: () => [] } as unknown as Store\n' +
      'const v = {} as unknown as V9Option7ExecutionSeam\n' +
      'const p = {} as unknown as ProveSeamPort\n' +
      'const storage = { event: () => {} }\n' +
      'composeExecutionServices({ storage: storage as never, broker: { executeHttp: async () => null } as never })\n' +
      'new RequestBroker({ resolve: (async () => []) as never } as never)\n'
    assert.deepEqual(kinds(src), [
      'internal-cast',
      'internal-cast',
      'internal-cast',
      'internal-cast',
      'internal-cast',
      'internal-cast',
      'internal-cast',
    ])
  })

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

describe('scanInternalMockHits: TM-1b allowed outer edges stay clean', () => {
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

describe('internalMockViolations: shrink-only baseline', () => {
  const hit = (line: number): InternalMockHit => ({
    kind: 'mock-method',
    line,
    target: 'X.prototype',
  })
  const baseline = { a: 2 }

  test('holds when every file sits exactly at its pin', () => {
    assert.deepEqual(
      internalMockViolations(new Map([['tests/a.test.ts', [hit(1), hit(2)]]]), baseline),
      [],
    )
  })

  test('fails on a new file absent from the baseline', () => {
    const out = internalMockViolations(
      new Map([
        ['tests/a.test.ts', [hit(1), hit(2)]],
        ['tests/new.test.ts', [hit(9)]],
      ]),
      baseline,
    )
    assert.equal(out.length, 1)
    assert.match(
      out[0]!,
      /^tests\/new\.test\.ts: 1 internal mock\(s\) \(baseline 0\): mock-method L9/,
    )
  })

  test('fails on a count increase', () => {
    const out = internalMockViolations(
      new Map([['tests/a.test.ts', [hit(1), hit(2), hit(3)]]]),
      baseline,
    )
    assert.match(out.join('\n'), /tests\/a\.test\.ts: 3 internal mock\(s\) \(baseline 2\)/)
  })

  test('flags a shrink (count drop or deleted file) until the pin is lowered', () => {
    assert.match(
      internalMockViolations(new Map([['tests/a.test.ts', [hit(1)]]]), baseline).join('\n'),
      /shrank to 1 \(baseline 2\): lower or drop its INTERNAL_MOCK_BASELINE\['a'\] entry/,
    )
    assert.match(
      internalMockViolations(new Map(), baseline).join('\n'),
      /^tests\/a: internal mocks shrank to 0 \(baseline 2\)/,
    )
  })

  test('a .ts / .mts pair under one stem shares one pin, keyed by testStem', () => {
    assert.equal(testStem('tests/sub/a.test.mts'), 'sub/a')
    const live = new Map([
      ['tests/sub/a.test.ts', [hit(1)]],
      ['tests/sub/a.test.mts', [hit(2)]],
    ])
    assert.deepEqual(internalMockViolations(live, { 'sub/a': 2 }), [])
    assert.match(internalMockViolations(live, { 'sub/a': 1 }).join('\n'), /\(baseline 1\)/)
  })

  test('a stale TM-1b pin (fake double / cast fixed, or the file deleted) is rejected', () => {
    const cast = (line: number): InternalMockHit => ({
      kind: 'internal-cast',
      line,
      target: 'x as never',
    })
    const pins = { 'fakes/a': 2, 'fakes/gone': 1 }
    const out = internalMockViolations(new Map([['tests/fakes/a.test.ts', [cast(4)]]]), pins)
    assert.deepEqual(out.length, 2)
    assert.match(out[0]!, /^tests\/fakes\/a\.test\.ts: internal mocks shrank to 1 \(baseline 2\)/)
    assert.match(
      out[1]!,
      /^tests\/fakes\/gone: internal mocks shrank to 0 \(baseline 1\): lower or drop/,
    )
  })

  test('the inline baseline pins only positive counts on bare test stems', () => {
    for (const [stem, n] of Object.entries(INTERNAL_MOCK_BASELINE)) {
      assert.equal(testStem(`tests/${stem}.test.ts`), stem)
      assert.ok(Number.isInteger(n) && n > 0, `${stem}: ${n}`)
    }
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
