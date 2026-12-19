/**
 * Plain-object wire keys: a sealed entry's header fields named after `Object.prototype` members round-trip
 * byte-exact through `fulfillHeaders`, and the `check-plain-object-wire-keys` ratchet (spawned as a real process
 * against temp fixture roots) fails a new plain-`{}` runtime-keyed accumulator and passes `Map` /
 * `Object.create(null)`.
 */
import { after, describe, test } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { openLiveEntryCustody } from '../src/server/boundary/browser/scoped-browser-live-page-entry.ts'
import { bindRootDocumentPage } from '../src/server/boundary/browser/wire-tap-document-load.ts'
import type { WireTapRoute } from '../src/server/boundary/browser/wire-tap.ts'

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

function fixture(files: Record<string, string>, sites: Record<string, number> | null): string {
  const root = mkdtempSync(join(tmpdir(), 'kovo-plain-object-keys-'))
  tmps.push(root)
  for (const [rel, text] of Object.entries(files)) {
    const abs = join(root, 'src', 'server', rel)
    mkdirSync(dirname(abs), { recursive: true })
    writeFileSync(abs, text)
  }
  mkdirSync(join(root, 'scripts'), { recursive: true })
  if (sites)
    writeFileSync(
      join(root, 'scripts', 'plain-object-wire-keys-baseline.json'),
      JSON.stringify({ version: 1, generator: 'test', description: 'test', sites }),
    )
  return root
}

const run = (root: string, ...extra: string[]) =>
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

describe('check-plain-object-wire-keys ratchet (real process)', () => {
  test('a planted plain-{} runtime-keyed accumulator fails closed', () => {
    const r = run(fixture({ 'a/plain.ts': PLAIN }, {}), '--json')
    assert.equal(r.status, 1, r.stdout + r.stderr)
    const report = JSON.parse(r.stdout) as {
      grown: { sites: { file: string; line: number; binding: string }[] }[]
    }
    assert.deepEqual(
      report.grown.flatMap(g => g.sites),
      [{ file: 'src/server/a/plain.ts', line: 2, binding: 'out' }],
    )
  })

  test('Map / Object.create(null) / literal-key objects pass', () => {
    const r = run(fixture({ 'a/safe.ts': SAFE }, {}), '--json')
    assert.equal(r.status, 0, r.stdout + r.stderr)
    assert.equal((JSON.parse(r.stdout) as { current: number }).current, 0)
  })

  test('a pinned site passes; --write-baseline only lowers pins', () => {
    const root = fixture(
      { 'a/plain.ts': PLAIN },
      { 'src/server/a/plain.ts': 1, 'src/server/gone.ts': 2 },
    )
    assert.equal(run(root).status, 0)
    assert.equal(run(root, '--write-baseline').status, 0)
    const doc = JSON.parse(
      readFileSync(join(root, 'scripts', 'plain-object-wire-keys-baseline.json'), 'utf8'),
    )
    assert.deepEqual(doc.sites, { 'src/server/a/plain.ts': 1 })
  })

  test('a missing baseline exits 2', () => {
    assert.equal(run(fixture({ 'a/safe.ts': SAFE }, null)).status, 2)
  })

  test('the live repo is at or below its pins', () => {
    const r = spawnSync(process.execPath, [SCRIPT], {
      cwd: REPO_ROOT,
      encoding: 'utf8',
      timeout: 20_000,
    })
    assert.equal(r.status, 0, r.stdout + r.stderr)
  })
})
