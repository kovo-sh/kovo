/**
 * Plain-object wire keys: a sealed entry's header fields named after `Object.prototype` members round-trip
 * byte-exact through `fulfillHeaders`, and the `check-plain-object-wire-keys` ratchet (spawned as a real process for
 * one failing temp root and the live repo; the other temp roots drive the same exported `runCli` in-process) fails a
 * new plain-`{}` runtime-keyed accumulator and passes `Map` / `Object.create(null)`; its one ledger pins each fold
 * exactly and can never pin a confirmation-kernel file.
 * Kernel key folds (`canonicalJson`, `canonicalPayload`, `lowerHeaders`, `canonicalRequestHeaderMap`) keep an own
 * `__proto__` / `constructor` / `toString` key as data instead of re-parenting (dropping) it, and so do the non-kernel
 * query / form decoders (`rbacPremiseQuery`, `parsePathAndQuery`, `formRecordOf`).
 */
import { after, describe, test } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { runCli, type FoldPin } from '../scripts/check-plain-object-wire-keys.mts'
import { openLiveEntryCustody } from '../src/server/boundary/browser/scoped-browser-live-page-entry.ts'
import { NO_LIVE_LEASE } from '../src/server/boundary/browser/scoped-browser-live-attest.ts'
import { bindRootDocumentPage } from '../src/server/boundary/browser/browser-session-hydration.ts'
import type { WireTapRoute } from '../src/server/boundary/browser/wire-tap.ts'
import { buildEvidenceFactGraph } from '../src/server/kernel/fact-graph/builder.ts'
import type { ImpactStep } from '../src/server/kernel/ir/oracle-invariants-types.ts'
import { authBypassRequestDifferential } from '../src/server/kernel/receipts/proof-receipt-2.ts'
import { canonicalJson } from '../src/server/kernel/support/json-leaves.ts'
import { serializedState } from '../src/server/kernel/support/rbac-wire-premise-kit.ts'
import { mergeEditedLoginConfig } from '../src/server/boundary/custody/vault-login-config-merge.ts'
import { loginRequestHeaders } from '../src/server/boundary/custody/vault-login-headers.ts'
import { factRequestHeadersWithDeclaredRouting } from '../src/server/boundary/transport/broker-request-send.ts'
import { h2Headers } from '../src/server/boundary/transport/transport-h2.ts'
import type { PersonaLoginConfig, PersonaLoginConfigPatch } from '../src/domain.ts'
import { formRecordOf } from '../src/server/protocol/request-body-encoder.ts'
import {
  queryRbacPremise,
  type RbacPremiseQueryDeps,
} from '../src/server/verify/coding-prove/prove-rbac-premise-query.ts'
import { parsePathAndQuery } from '../src/server/verify/inline/live-tenancy-baseline-helpers.ts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const SCRIPT = join(REPO_ROOT, 'scripts', 'check-plain-object-wire-keys.mts')
const URL_ = 'http://127.0.0.1:4100/entry'
const tmps: string[] = []
after(() => {
  for (const d of tmps) rmSync(d, { recursive: true, force: true })
})

describe('fulfillHeaders round-trips Object.prototype-named wire headers', () => {
  test('constructor / toString / __proto__ are own fields, byte-exact, repeated names joined', async () => {
    const rootFrame = {}
    bindRootDocumentPage({ mainFrame: () => rootFrame })
    const lease = openLiveEntryCustody(
      'lp_proto',
      {
        kind: 'sealed',
        document: {
          exchangeRef: 'ex-proto',
          url: URL_,
          status: 200,
          headers: [
            ['constructor', 'c1'],
            ['toString', 't1'],
            ['__proto__', '{"polluted":true}'],
            ['constructor', 'c2'],
            ['hasOwnProperty', 'h1'],
            ['content-length', '7'],
          ],
          body: 'payload',
        },
      },
      () => undefined,
      () => [],
      () => NO_LIVE_LEASE,
    )
    let headers: Record<string, string> | undefined
    const route: WireTapRoute = {
      request: () => ({
        url: () => URL_,
        method: () => 'GET',
        headers: () => ({}),
        postData: () => null,
        resourceType: () => 'document',
        isNavigationRequest: () => true,
        frame: () => rootFrame,
      }),
      abort: async () => assert.fail('the sealed entry is never aborted'),
      fulfill: async res => void (headers = res.headers),
    }
    await lease.route(route, () =>
      assert.fail('the sealed entry is served, not handed to the WireTap'),
    )
    assert.ok(headers)
    assert.deepEqual(Object.keys(headers), [
      'constructor',
      'tostring',
      '__proto__',
      'hasownproperty',
    ])
    assert.equal(
      Object.getPrototypeOf(headers),
      Object.prototype,
      'the record prototype is untouched',
    )
    assert.ok(Object.hasOwn(headers, '__proto__'))
    assert.equal(Object.getOwnPropertyDescriptor(headers, '__proto__')?.value, '{"polluted":true}')
    assert.equal(headers.constructor as unknown, 'c1, c2')
    assert.equal(headers.tostring, 't1')
    assert.equal(headers.hasownproperty, 'h1')
    assert.equal(({} as Record<string, unknown>).polluted, undefined)
  })
})

type PinBody = Omit<FoldPin, 'file'>
const BASELINE = join('scripts', 'plain-object-wire-keys-baseline.json')

function fixture(files: Record<string, string>, folds: Record<string, PinBody[]> | null): string {
  const root = mkdtempSync(join(tmpdir(), 'kovo-plain-object-keys-'))
  tmps.push(root)
  for (const [rel, text] of Object.entries(files)) {
    const abs = join(root, 'src', 'server', rel)
    mkdirSync(dirname(abs), { recursive: true })
    writeFileSync(abs, text)
  }
  mkdirSync(join(root, 'scripts'), { recursive: true })
  if (folds)
    writeFileSync(
      join(root, BASELINE),
      JSON.stringify({ version: 2, generator: 'test', description: 'test', folds }),
    )
  return root
}

/** The check's `runCli` in-process, its streams captured (a cold spawn reloads the TypeScript parser). */
const run = (root: string, ...extra: string[]) => {
  let stdout = ''
  let stderr = ''
  const status = runCli(['--root', root, ...extra], {
    stdout: text => void (stdout += text),
    stderr: text => void (stderr += text),
  })
  return { status, stdout, stderr }
}

/** The real check process (exit code and streams across the process boundary). */
const spawnRun = (root: string, ...extra: string[]) =>
  spawnSync(process.execPath, [SCRIPT, '--root', root, ...extra], {
    encoding: 'utf8',
    timeout: 20_000,
  })

const PLAIN = `export function h(fields: [string, string][]): Record<string, string> {
  const out: Record<string, string> = {}
  for (const [k, v] of fields) out[k] = k in out ? out[k] + ', ' + v : v
  return out
}
`
const foldsIn = (root: string) =>
  (JSON.parse(readFileSync(join(root, BASELINE), 'utf8')) as { folds: Record<string, PinBody[]> })
    .folds
const PLAIN_PIN: PinBody = {
  symbol: 'h',
  binding: 'out',
  uses: ['k in out', 'out[k]', 'out[k] ='],
}
const SAFE = `export function m(fields: [string, string][]): Record<string, string> {
  const out = new Map<string, string>()
  for (const [k, v] of fields) out.set(k, v)
  return Object.fromEntries(out)
}
export function n(fields: [string, string][]): Record<string, string> {
  const out: Record<string, string> = Object.create(null)
  for (const [k, v] of fields) out[k] = Object.hasOwn(out, k) ? out[k] + ', ' + v : v
  return out
}
export function lit(): Record<string, string> {
  const fixed: Record<string, string> = {}
  fixed['content-type'] = 'text/html'
  return fixed
}
`

const PROTO_NAMES = ['__proto__', 'constructor', 'toString'] as const
/** `rest` plus `name` as an own data key (assignment / an object literal would re-parent on `__proto__`). */
const withOwn = (name: string, value: string, rest: Record<string, string> = {}) => {
  const o = JSON.parse(JSON.stringify(rest)) as Record<string, string>
  Object.defineProperty(o, name, { value, enumerable: true, writable: true, configurable: true })
  return o
}

describe('kernel key folds keep own Object.prototype-named keys', () => {
  test('canonicalJson: an own key survives, splits the twin and pollutes nothing', () => {
    for (const k of PROTO_NAMES) {
      const text = `{"op":"redeem","${k}":1}`
      const sorted = k === 'toString' ? `{"op":"redeem","${k}":1}` : `{"${k}":1,"op":"redeem"}`
      assert.equal(canonicalJson(text), sorted, k)
      assert.notEqual(canonicalJson(text), canonicalJson('{"op":"redeem"}'), k)
      assert.equal(canonicalJson(text), canonicalJson(JSON.parse(text)), k)
      assert.equal(canonicalJson(`{"a":{"${k}":{"b":2}}}`), `{"a":{"${k}":{"b":2}}}`, k)
    }
    assert.equal(canonicalJson('{"__proto__":{"polluted":1}}'), '{"__proto__":{"polluted":1}}')
    assert.equal(Object.hasOwn(Object.prototype, 'polluted'), false)
    assert.equal(({} as Record<string, unknown>).polluted, undefined)
  })

  test('canonicalPayload (serializedState): an own key is part of the serialized state', () => {
    const fact = (responseJson: unknown) =>
      buildEvidenceFactGraph({
        exchanges: [
          { exchangeId: 'x', seq: 0, method: 'GET', pathAndQuery: '/s', status: 200, responseJson },
        ],
      }).exchanges[0]!
    for (const k of PROTO_NAMES) {
      const state = serializedState(fact(JSON.parse(`{"a":1,"${k}":{"role":"admin"}}`)))
      assert.ok(state.includes(`"${k}":{"role":"admin"}`), `${k}: ${state}`)
      assert.notEqual(state, serializedState(fact({ a: 1 })), k)
    }
  })

  test('lowerHeaders (fact graph): own header names stay own, byte-exact, repeats still fail closed', () => {
    const graph = (requestHeaders: Record<string, string>) =>
      buildEvidenceFactGraph({
        exchanges: [
          {
            exchangeId: 'x',
            seq: 0,
            method: 'GET',
            pathAndQuery: '/h',
            status: 200,
            requestHeaders,
          },
        ],
      })
    const g = graph(JSON.parse('{"__proto__":"p","Constructor":"c","toString":"t","Accept":"a"}'))
    const h = g.exchanges[0]!.requestHeaders
    assert.deepEqual(Object.keys(h).sort(), ['__proto__', 'accept', 'constructor', 'tostring'])
    for (const [k, v] of [
      ['__proto__', 'p'],
      ['constructor', 'c'],
      ['tostring', 't'],
    ] as const) {
      assert.equal(Object.hasOwn(h, k), true, k)
      assert.equal(h[k], v, k)
    }
    assert.deepEqual(g.integrity.repeatedHeaderExchangeIds, [])
    const twice = graph(JSON.parse('{"__proto__":"p","__PROTO__":"q"}'))
    assert.deepEqual(twice.integrity.repeatedHeaderExchangeIds, ['x'])
  })

  test('canonicalRequestHeaderMap (auth_bypass differential): a probe-added own header counts', () => {
    const step = (
      arm: 'control' | 'probe',
      requestHeaders: Record<string, string>,
    ): ImpactStep => ({
      id: arm,
      arm,
      method: 'GET',
      status: arm === 'control' ? 401 : 200,
      actor: { handle: null } as ImpactStep['actor'],
      pathAndQuery: '/api/doc',
      requestHeaders,
    })
    for (const k of PROTO_NAMES) {
      const added = withOwn(k, '1', { accept: 'a' })
      assert.equal(
        authBypassRequestDifferential(step('control', { accept: 'a' }), step('probe', added)),
        'header',
        k,
      )
      assert.equal(
        authBypassRequestDifferential(
          step('control', added),
          step('probe', withOwn(k, '1', { accept: 'a' })),
        ),
        null,
        k,
      )
      assert.equal(
        authBypassRequestDifferential(step('control', added), step('probe', { accept: 'a' })),
        null,
        k,
      )
    }
  })
})

describe('non-kernel query / form decoders keep Object.prototype-named keys', () => {
  test('formRecordOf: every value of every key is own data, an unsent name reads absent', () => {
    for (const k of PROTO_NAMES) {
      assert.deepEqual(Object.entries(formRecordOf(`${k}=1&n=x`)), [
        [k, '1'],
        ['n', 'x'],
      ])
      assert.deepEqual(Object.entries(formRecordOf(`${k}=1&${k}=2&${k}=3`)), [[k, ['1', '2', '3']]])
      assert.equal(formRecordOf('n=x')[k], undefined, k)
    }
    assert.equal(Object.getPrototypeOf(formRecordOf('')), null)
  })

  test('parsePathAndQuery: a single key is kept, a repeated one is a duplicate, an unsent one is absent', () => {
    for (const k of PROTO_NAMES) {
      const { path, query, hasDuplicateQueryKey } = parsePathAndQuery(`/p?${k}=1&n=x`)
      assert.equal(path, '/p')
      assert.equal(hasDuplicateQueryKey, undefined, k)
      assert.deepEqual(Object.entries(query ?? {}), [
        [k, '1'],
        ['n', 'x'],
      ])
      assert.equal(parsePathAndQuery(`/p?${k}=1&${k}=2`).hasDuplicateQueryKey, true, k)
      assert.equal(parsePathAndQuery('/p?n=x').query?.[k], undefined, k)
    }
  })

  test('queryRbacPremise: a single key is accepted, a repeated one fails closed by name', () => {
    const origin = 'http://127.0.0.1:9'
    const member = { id: 'member', tenant: 'tenant-a', role: 'member' }
    const deps: RbacPremiseQueryDeps = {
      personas: [member],
      personaInfoOf: () => member,
      credentialFingerprintOf: () => 'fp-member',
      roleWitnesses: { kind: 'unavailable', reason: 'no ledger in this test' },
      onCounter: () => undefined,
      factLogSeqOf: () => null,
    }
    const ask = (target: string) =>
      queryRbacPremise(
        deps,
        { targetOrigin: origin, allowedOrigins: new Set([origin]) },
        { kind: 'operation', method: 'GET', target, persona: 'member' },
      )
    for (const k of PROTO_NAMES) {
      const once = ask(`/p?${k}=1`)
      assert.ok(once.ok, k)
      const twice = ask(`/p?${k}=1&${k}=2`)
      assert.ok(!twice.ok, k)
      assert.equal(twice.error, 'invalid_target')
      assert.ok(twice.hint.includes(`'${k}' repeats`), twice.hint)
    }
  })

  test('header and login-config merges carry an own __proto__ key', () => {
    const own = withOwn('__proto__', 'p', { accept: 'a' })
    const expected = [
      ['accept', 'a'],
      ['__proto__', 'p'],
    ]
    const login = { headers: own } as unknown as PersonaLoginConfig
    assert.deepEqual(Object.entries(loginRequestHeaders(login, {})), expected)
    const patch = own as unknown as PersonaLoginConfigPatch
    assert.deepEqual(Object.entries(mergeEditedLoginConfig(null, patch)), expected)
    const h2 = h2Headers(new URL('http://127.0.0.1/p'), 'GET', own)
    assert.deepEqual(Object.entries(h2).slice(-2), expected)
    const sent = factRequestHeadersWithDeclaredRouting(own, {}, {})
    assert.deepEqual(Object.entries(sent), expected)
  })
})

describe('check-plain-object-wire-keys ratchet', () => {
  test('a planted plain-{} runtime-keyed accumulator fails closed (real process)', () => {
    const r = spawnRun(fixture({ 'a/plain.ts': PLAIN }, {}), '--json')
    assert.equal(r.status, 1, r.stdout + r.stderr)
    const report = JSON.parse(r.stdout) as { grown: unknown[] }
    assert.deepEqual(report.grown, [
      { file: 'src/server/a/plain.ts', line: 2, pos: PLAIN.indexOf('out:'), ...PLAIN_PIN },
    ])
  })

  test('Map / Object.create(null) / literal-key objects pass', () => {
    const r = run(fixture({ 'a/safe.ts': SAFE }, {}), '--json')
    assert.equal(r.status, 0, r.stdout + r.stderr)
    assert.equal((JSON.parse(r.stdout) as { current: number }).current, 0)
  })

  test('a pinned site passes; --write-baseline only drops pins', () => {
    const root = fixture(
      { 'a/plain.ts': PLAIN },
      { 'src/server/a/plain.ts': [PLAIN_PIN], 'src/server/gone.ts': [PLAIN_PIN] },
    )
    assert.equal(run(root).status, 0)
    assert.equal(run(root, '--write-baseline').status, 0)
    assert.deepEqual(foldsIn(root), { 'src/server/a/plain.ts': [PLAIN_PIN] })
  })

  test('a new fold cannot hide behind the fix of an older one in the same file', () => {
    const pins = { 'src/server/a/plain.ts': [PLAIN_PIN] }
    const elsewhere = PLAIN.replace('function h(', 'function other(')
    const otherKey = PLAIN.replace(
      '  return out',
      '  for (const [n] of fields) out[n] = n\n  return out',
    )
    const sameKey = PLAIN.replace(
      '  return out',
      '  for (const [k] of fields) out[k] = k\n  return out',
    )
    for (const text of [elsewhere, otherKey, sameKey]) {
      const root = fixture({ 'a/plain.ts': text }, pins)
      const r = run(root, '--write-baseline')
      assert.equal(r.status, 1, text)
      assert.match(r.stderr, /held by no exact pin/)
      assert.deepEqual(foldsIn(root), pins, 'a refused write leaves the ledger alone')
    }
  })

  test('unrelated edits keep a pin; a removed use narrows it', () => {
    const moved = `// a new first line\n${PLAIN.replace("k in out ? out[k] + ', ' + v : v", 'v')}`
    const root = fixture({ 'a/plain.ts': moved }, { 'src/server/a/plain.ts': [PLAIN_PIN] })
    assert.equal(run(root).status, 0)
    assert.equal(run(root, '--write-baseline').status, 0)
    assert.deepEqual(foldsIn(root), {
      'src/server/a/plain.ts': [{ ...PLAIN_PIN, uses: ['out[k] ='] }],
    })
  })

  test('kernel folds are never pinned: a pin fails, holds nothing and is never initialised', () => {
    // The last one is kernel by manifest membership only (the fixture root inherits this checkout's manifest).
    for (const rel of ['kernel/x.ts', 'proof-kernel/x.ts', 'oracle-spec.ts']) {
      const pins = { [`src/server/${rel}`]: [PLAIN_PIN] }
      const stale = fixture({ 'a/safe.ts': SAFE }, pins)
      const r = run(stale)
      assert.equal(r.status, 1, rel)
      assert.match(r.stderr, /pins kernel file/)
      assert.equal(run(stale, '--write-baseline').status, 0, 'a dead kernel pin can be dropped')
      assert.deepEqual(foldsIn(stale), {})

      const live = run(fixture({ [rel]: PLAIN }, pins))
      assert.equal(live.status, 1, rel)
      assert.match(live.stderr, /held by no exact pin/)
      const init = fixture({ [rel]: PLAIN }, null)
      assert.equal(run(init, '--write-baseline').status, 1, rel)
      assert.equal(existsSync(join(init, BASELINE)), false)
    }
  })

  test('a per-file count ledger is malformed (fail closed)', () => {
    const root = fixture({ 'a/plain.ts': PLAIN }, {})
    writeFileSync(
      join(root, BASELINE),
      JSON.stringify({ version: 1, sites: { 'src/server/a/plain.ts': 1 } }),
    )
    const r = run(root)
    assert.equal(r.status, 1)
    assert.match(r.stderr, /malformed baseline/)
  })

  test('a missing baseline exits 2', () => {
    assert.equal(run(fixture({ 'a/safe.ts': SAFE }, null)).status, 2)
  })

  test('the live repo is at or below its pins, none on a kernel file (real process)', () => {
    const r = spawnSync(process.execPath, [SCRIPT, '--json'], {
      cwd: REPO_ROOT,
      encoding: 'utf8',
      timeout: 20_000,
    })
    assert.equal(r.status, 0, r.stdout + r.stderr)
    const report = JSON.parse(r.stdout) as { grown: unknown[]; kernelPins: unknown[] }
    assert.deepEqual([report.grown, report.kernelPins], [[], []])
  })
})
