/**
 * Rung-1 (<5s, $0) pins for the lossless-binding class (QA 0b992cab0, 4th recurrence of last-wins duplicate keys):
 * the coding-prove prior-run grant view (n7) hands the kernel every occurrence of a repeated query key, CSRF carrier
 * custody (n8) reads every repeated query key / JSON key / form field off the wire (never a last-wins fold), and the
 * `scripts/check-lossless-binding-firewall.ts` `main` (in process) fails a synthetic lossy fixture, keeps its per-file pending
 * list shrink-only, distinguishes overwriting header folds from lossless collectors, and is a registered worker-gate check
 * (the gate owns the real-tree scan; this file only pins that the adapter / n7 / n8 files carry no pending debt).
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { randomUUID } from 'node:crypto'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { after, describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { csrfTokenStateOf } from '../src/server/verify/coding-prove/prove-csrf-token-carrier.ts'
import { main } from '../scripts/check-lossless-binding-firewall.ts'
import { runCliInProcess } from './helpers/run-cli-in-process.ts'
import { cacheDelta } from './helpers/static-check-cache-delta.ts'
import { provePriorRunGrantsWithCustody } from './helpers/prior-grant-custody.ts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const ORIGIN = 'http://127.0.0.1:49517'

describe('n7: prior-run grants keep every repeated query key', () => {
  const grantOf = (pathAndQuery: string) => {
    const factLog = new HostFactLog({})
    factLog.recordExchange({
      exchangeId: 'earlier',
      method: 'GET',
      origin: ORIGIN,
      pathAndQuery,
      status: 200,
      actor: 'org_b_owner',
      actorTenant: 'org-b',
      requestHeaders: {},
      responseHeaders: { 'content-type': 'application/json' },
      rawResponseBody: '{"ok":true}',
    })
    const { priorRunGrants } = provePriorRunGrantsWithCustody(
      { kind: 'recorded', factLog, recordedIds: new Set<string>() },
      [],
      {
        personaInfoOf: () => ({ tenant: 'org-b', role: 'owner' }),
        credentialFingerprintOf: p => `fp-${p}`,
      },
    )
    assert.equal(priorRunGrants.length, 1)
    return priorRunGrants[0]!
  }

  it('a repeated key rides the raw wire query on the kernel path (the folded record alone hid the first value)', () => {
    const g = grantOf('/api/share?grant=h_first&grant=h_second')
    assert.equal(g.path, '/api/share?grant=h_first&grant=h_second')
    assert.deepEqual(g.query, { grant: 'h_second' })
  })

  it('without a repeated key the path stays the bare pathname', () => {
    const g = grantOf('/api/share?grant=h_only&page=2')
    assert.equal(g.path, '/api/share')
    assert.deepEqual(g.query, { grant: 'h_only', page: '2' })
  })
})

describe('n8: CSRF carriers read every repeated key off the wire', () => {
  const [TOKEN, BOGUS, CANARY] = ['csrf_8d21f0a7c3e94b56', 'csrf_never_issued_00', 'cnry_4f1c9e']
  const ex = (seq: number, o: { path?: string; wire?: string; responseJson?: unknown }) => {
    const path = o.path ?? '/api/notes'
    const q = path.indexOf('?')
    return {
      exchangeId: `ex-${seq}`,
      seq,
      method: o.wire === undefined ? 'GET' : 'POST',
      pathAndQuery: path,
      // The recorder's legacy single-value folds (last wins): carrier custody must never read them.
      query: q < 0 ? {} : Object.fromEntries(new URLSearchParams(path.slice(q + 1))),
      requestHeaders: { cookie: 'sid=s1', 'content-type': 'application/json' },
      requestBody: o.wire,
      requestJson: o.wire === undefined ? undefined : (JSON.parse(o.wire) as unknown),
      status: 200,
      responseHeaders: {},
      responseBody: JSON.stringify(o.responseJson ?? {}),
      responseJson: o.responseJson ?? {},
      actorPersona: 'alice',
      wireRequest: { hostAddedHeaders: [], csrf: 'not_bound' },
    }
  }
  const stateOf = (
    probe: ReturnType<typeof ex>,
    controlWire = `{"text":"hello","_csrf":"${TOKEN}"}`,
  ) => {
    const me = ex(1, { path: '/api/me', responseJson: { csrfToken: TOKEN } })
    const control = ex(2, { wire: controlWire })
    const read = ex(3, { responseJson: { notes: [{ text: 'hello' }] } })
    const done = ex(5, { responseJson: { notes: [{ text: 'hello' }, { text: CANARY }] } })
    return csrfTokenStateOf({
      armOf: ex => ex as never,
      state: { exchanges: [me, control, read, probe, done] } as never,
      control: control as never,
      probe: probe as never,
      canary: CANARY,
      resourceData: [read, done] as never,
    })
  }

  it('a token sent first under a repeated JSON key is valid, never mismatched (0 FP)', () => {
    const wire = `{"text":"${CANARY}","_csrf":"${TOKEN}","_csrf":"${BOGUS}"}`
    assert.equal(stateOf(ex(4, { wire })), 'valid')
  })

  it('a token sent first under a repeated query key is valid, never missing (0 FP)', () => {
    const path = `/api/notes?_csrf=${TOKEN}&_csrf=${BOGUS}`
    assert.equal(stateOf(ex(4, { path, wire: `{"text":"${CANARY}"}` })), 'valid')
  })

  it('a control presenting its token twice under a repeated JSON key is a custody gap, not a candidate', () => {
    const control = `{"text":"hello","_csrf":"${TOKEN}","_csrf":"${TOKEN}"}`
    assert.equal(stateOf(ex(4, { wire: `{"text":"${CANARY}"}` }), control), null)
  })

  it('still labels a probe that drops or corrupts every occurrence missing / mismatched (recall)', () => {
    assert.equal(stateOf(ex(4, { wire: `{"text":"${CANARY}"}` })), 'missing')
    const wire = `{"text":"${CANARY}","_csrf":"${BOGUS}","_csrf":"${BOGUS}x"}`
    assert.equal(stateOf(ex(4, { wire })), 'mismatched')
  })
})

describe('scripts/check-lossless-binding-firewall.ts (in-process main)', () => {
  const roots: string[] = []
  after(() => {
    for (const r of roots) rmSync(r, { recursive: true, force: true })
  })
  const LOSSY_REL = 'src/server/verify/coding-prove/lossy-fixture.ts'
  const HEADER_FOLDS = [
    'export function recordFold(headers: Record<string, string>) {',
    '  const out: Record<string, string> = {}',
    '  for (const [k, v] of Object.entries(headers)) out[k.toLowerCase()] = v',
    '  return out',
    '}',
    'export function mapFold(input: { requestHeaders?: Record<string, string> }) {',
    '  const out = new Map<string, string>()',
    '  const entries = Object.entries(input.requestHeaders ?? {})',
    '  for (const [k, v] of entries) {',
    '    const name = k.trim().toLowerCase()',
    '    if (out.has(name) && v === "") return null',
    '    out.set(name, v)',
    '  }',
    '  return out',
    '}',
    'export const projectedMap = (headers: Record<string, string>) =>',
    '  new Map(Object.entries(headers).map(([k, v]) => [k.toLowerCase(), v]))',
    'export const projectedObject = (headers: Record<string, string>) =>',
    '  Object.fromEntries(Object.entries(headers).map(([k, v]) => [k.toLowerCase(), v]))',
    'export function ignoresDuplicate(headers: Record<string, string>) {',
    '  const out = new Map<string, string[]>()',
    '  Object.entries(headers).forEach(([k, v]) => {',
    '    const name = k.toLowerCase()',
    '    if (out.has(name)) return null',
    '    out.set(name, [v])',
    '  })',
    '  return out',
    '}',
  ]
  const HEADER_COLLECTORS = [
    'export function collect(headers: Record<string, string>) {',
    '  const out = new Map<string, string[]>()',
    '  for (const [k, v] of Object.entries(headers)) {',
    '    const name = k.toLowerCase()',
    '    out.set(name, [...(out.get(name) ?? []), v])',
    '  }',
    '  return out',
    '}',
    'export function collectRecord(headers: Record<string, string>) {',
    '  const out: Record<string, string[]> = {}',
    '  for (const [k, v] of Object.entries(headers)) {',
    '    const name = k.toLowerCase()',
    '    out[name] = [...(out[name] ?? []), v]',
    '  }',
    '  return out',
    '}',
    'export function rejectDuplicate(headers: Record<string, string>) {',
    '  const out: Record<string, string> = Object.create(null)',
    '  for (const [k, v] of Object.entries(headers)) {',
    '    const name = k.toLowerCase()',
    '    if (Object.hasOwn(out, name)) return null',
    '    out[name] = v',
    '  }',
    '  return out',
    '}',
    'export function rejectMapDuplicate(headers: Record<string, string>) {',
    '  const out = new Map<string, string>()',
    '  for (const [k, v] of Object.entries(headers)) {',
    '    if (out.has(k.toLowerCase())) throw new Error("duplicate header")',
    '    out.set(k.toLowerCase(), v)',
    '  }',
    '  return out',
    '}',
    'export function unrelated(headers: Record<string, string>, labels: Record<string, string>) {',
    '  const out: Record<string, string> = {}',
    '  for (const [k, v] of Object.entries(headers)) out[k] = v.toLowerCase()',
    '  for (const [k, v] of Object.entries(labels)) out[k.toLowerCase()] = v',
    '  return out',
    '}',
  ]
  const LOSSY = [
    'export const a = (ex: any) => ex.requestJson',
    'export const b = (u: URL) => Object.fromEntries(u.searchParams)',
    "export const c = (u: URL) => u.searchParams.get('id')",
    'export const d = (ex: any) => Object.entries(ex.query)',
    'export const e = (res: any) => Object.fromEntries(res.headers)',
    'export const f = (u: URL) => ({ path: u.pathname, query: queryRecordOf(u) })',
    'declare function queryRecordOf(u: URL): Record<string, string>',
    'export const g = (p: string, q: Record<string, string>) => { const sp = new URLSearchParams(p); for (const [k, v] of Object.entries(q)) sp.set(k, v); return sp }',
    ...HEADER_FOLDS,
  ].join('\n')
  const LOSSLESS = [
    'export const a = (ex: any) => ex.requestBody ?? ex.requestJson',
    'export const b = (u: URL) => [...u.searchParams]',
    'export const f = (u: URL, raw: string) => ({ path: lossless(u, raw), query: queryRecordOf(u) })',
    'declare function queryRecordOf(u: URL): Record<string, string>',
    'declare function lossless(u: URL, raw: string): string',
    "export const g = (p: string) => { const sp = new URLSearchParams(p); sp.append('k', 'v'); new Map<string, string>().set('k', 'v'); return sp }",
    ...HEADER_COLLECTORS,
  ].join('\n')
  const fixture = (
    src: string,
    pending: Record<string, number> | null,
    rel = LOSSY_REL,
    manifest: readonly string[] | null = [],
  ): string => {
    const root = mkdtempSync(join(tmpdir(), 'llb-firewall-'))
    roots.push(root)
    mkdirSync(join(root, dirname(rel)), { recursive: true })
    mkdirSync(join(root, 'scripts'), { recursive: true })
    writeFileSync(join(root, rel), `${src}\n`)
    if (manifest !== null)
      writeFileSync(
        join(root, 'scripts/kernel-manifest.json'),
        JSON.stringify({ version: 1, files: manifest }),
      )
    if (pending !== null)
      writeFileSync(
        join(root, 'scripts/lossless-binding-pending.json'),
        JSON.stringify({ version: 1, description: 'fixture', pending }),
      )
    return root
  }
  const run = (...args: string[]) => runCliInProcess(main, args, { cwd: REPO_ROOT })

  it('fails a synthetic lossy fixture outside the ratchet, naming every rule', async () => {
    const r = await run('--root', fixture(LOSSY, {}))
    assert.equal(r.status, 1, r.stderr)
    for (const rule of [
      'request-json-read',
      'folded-query-entries',
      'single-query-get',
      'folded-query-record',
      'folded-header-entries',
      'case-folded-header-map',
      'overwritten-query-param',
    ])
      assert.ok(r.stderr.includes(rule), `${rule} missing from: ${r.stderr}`)
    assert.equal(r.stderr.match(/:case-folded-header-map\b/g)?.length, 5, r.stderr)
  })

  it('reports a violation from the findings cache too, and scans only a changed file again', async () => {
    const root = fixture(`${LOSSY}\n// ${randomUUID()}`, {})
    const other = join(root, dirname(LOSSY_REL), 'cached-clean.ts')
    writeFileSync(other, `export const x = 1 // ${randomUUID()}\n`)
    const check = () => cacheDelta(() => run('--root', root))
    const first = await check()
    assert.deepEqual([first.hits, first.misses], [0, 2])
    assert.equal(first.result.status, 1)
    const second = await check()
    assert.deepEqual([second.hits, second.misses], [2, 0])
    assert.deepEqual(second.result, first.result)

    writeFileSync(other, `export const p = JSON.parse('1') // ${randomUUID()}\n`)
    const edited = await check()
    assert.deepEqual([edited.hits, edited.misses], [1, 1])
    assert.match(edited.result.stderr, /cached-clean\.ts: 1 raw JSON\.parse reference/)
  })

  it('passes wire-first reads and header collectors that preserve or reject duplicates', async () => {
    const r = await run('--root', fixture(LOSSLESS, {}))
    assert.equal(r.status, 0, r.stderr)
  })

  it('keeps the pending list shrink-only: growth and stale shrinkage fail; --write-pending only lowers', async () => {
    assert.equal((await run('--root', fixture(LOSSY, { [LOSSY_REL]: 12 }))).status, 0)
    const grown = fixture(LOSSY, { [LOSSY_REL]: 11 })
    const grew = await run('--root', grown, '--write-pending')
    assert.equal(grew.status, 1)
    assert.ok(grew.stderr.includes('grew 11 -> 12'), grew.stderr)
    const grownPending = JSON.parse(
      readFileSync(join(grown, 'scripts/lossless-binding-pending.json'), 'utf8'),
    )
    assert.deepEqual(grownPending.pending, { [LOSSY_REL]: 11 })
    const root = fixture(LOSSY, { [LOSSY_REL]: 14 })
    const stale = await run('--root', root)
    assert.equal(stale.status, 1)
    assert.ok(stale.stderr.includes('shrank 14 -> 12'), stale.stderr)
    assert.equal((await run('--root', root, '--write-pending')).status, 0)
    const written = JSON.parse(
      readFileSync(join(root, 'scripts/lossless-binding-pending.json'), 'utf8'),
    )
    assert.deepEqual(written.pending, { [LOSSY_REL]: 12 })
    const clean = fixture(LOSSLESS, { [LOSSY_REL]: 2 })
    assert.equal((await run('--root', clean, '--write-pending')).status, 0)
    const pruned = JSON.parse(
      readFileSync(join(clean, 'scripts/lossless-binding-pending.json'), 'utf8'),
    )
    assert.deepEqual(pruned.pending, {})
  })

  it('rule 7: flags keyed reads off TypeChecker-confirmed single-value wire maps, never pair lists or collectors', async () => {
    const keyed = [
      'interface Ex {',
      '  readonly query: Readonly<Record<string, string>>',
      '  readonly requestHeaders?: Record<string, string> | null',
      '  readonly headers: readonly (readonly [string, string])[]',
      '  readonly reqHeaders: Record<string, string[]>',
      '}',
      "export const q = (ex: Ex) => ex.query['grant']",
      'export const qd = (ex: Ex) => ex.query.grant',
      "export const h = (ex: Ex, n: string) => ex.requestHeaders?.[n] ?? ex.requestHeaders?.['x-tenant']",
      'export const u = (ex: any) => ex.headers.authorization',
      'export const pairs = (ex: Ex) => ex.headers[0]',
      "export const collected = (ex: Ex) => ex.reqHeaders['cookie']",
      'export const write = (ex: { query: Record<string, string> }) => { ex.query.k = "v" }',
      'export const call = (ex: Ex) => ex.headers.map(([n]) => n)',
    ].join('\n')
    const r = await run('--root', fixture(keyed, {}))
    assert.equal(r.status, 1, r.stderr)
    const lines = [...r.stderr.matchAll(/(\d+):single-value-map-read/g)].map(m => Number(m[1]))
    assert.deepEqual(lines, [7, 8, 9, 9, 10], r.stderr)
    assert.equal((await run('--root', fixture(keyed, { [LOSSY_REL]: 5 }))).status, 0)
  })

  it('fails closed (exit 2) without a pending file', async () => {
    assert.equal((await run('--root', fixture(LOSSY, null))).status, 2)
  })

  it('scans every kernel-manifest file by default (a new kernel adapter outside the scanned dirs)', async () => {
    const rel = 'src/server/new-kernel-adapter/adapter.ts'
    const listed = await run('--root', fixture(LOSSY, {}, rel, [rel]))
    assert.equal(listed.status, 1, listed.stderr)
    assert.ok(listed.stderr.includes(`${rel}:`), listed.stderr)
    assert.equal((await run('--root', fixture(LOSSY, {}, rel, []))).status, 0)
    assert.equal((await run('--root', fixture(LOSSY, {}, rel, null))).status, 2)
  })

  // The full real-tree scan runs once as the registered worker-gate static check (pinned below); here we only pin
  // that these files carry no pending debt, so that gate scan must find zero findings in them (shrink-only ledger).
  it('the C60-FINAL fact adapter and the n7 / n8 coding-prove files carry no pending lossy-read debt', () => {
    const { pending } = JSON.parse(
      readFileSync(join(REPO_ROOT, 'scripts/lossless-binding-pending.json'), 'utf8'),
    ) as { pending: Record<string, number> }
    for (const file of [
      'src/server/kernel/fact-graph/oracle-fact-adapter.ts',
      'src/server/verify/coding-prove/prove-prior-run-grants.ts',
      'src/server/verify/coding-prove/prove-csrf-token-carrier.ts',
      'src/server/verify/coding-prove/prove-csrf-request-view.ts',
    ])
      assert.equal(pending[file], undefined, file)
  })

  it('is registered as a worker-gate static check', () => {
    const r = spawnSync(
      'bash',
      [join(REPO_ROOT, 'scripts/worker-gate.sh'), '--print-static-checks'],
      {
        cwd: REPO_ROOT,
        encoding: 'utf8',
        timeout: 30_000,
      },
    )
    assert.equal(r.status, 0, r.stderr)
    assert.ok(
      r.stdout.includes('scripts/check-lossless-binding-firewall.ts'),
      r.stdout.slice(0, 400),
    )
  })
})
