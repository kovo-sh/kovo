/**
 * Rung-1 (<5s, $0) pins for QA d4b5d17c7 (`n4 = n8`): the kernel's oracle fact adapter merges the single-value
 * `query` record into the fact target without overwriting any repeated pair the path carries, and the
 * `scripts/check-lossless-binding-firewall.ts` `main` (in process) rejects a last-wins `.set` on `URLSearchParams` / `Headers` in
 * any new file under the kernel tree (fact-graph and adapters included) by default, with no per-file registration.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { after, describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  buildOracleFactGraphWith,
  type OracleExchangeLike,
} from '../src/server/kernel/fact-graph/oracle-fact-adapter.ts'
import { main } from '../scripts/check-lossless-binding-firewall.ts'
import { runCliInProcess } from './helpers/run-cli-in-process.ts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')

describe('oracle fact adapter: the fact target keeps every repeated query pair', () => {
  const targetOf = (path: string, query?: Readonly<Record<string, string>>): string => {
    const ex: OracleExchangeLike = {
      exchangeId: 'ex',
      seq: 1,
      origin: 'http://127.0.0.1:49518',
      method: 'GET',
      path,
      ...(query ? { query } : {}),
      status: 200,
      actorPersona: 'member_b',
      actorTenant: 'tenant-b',
    }
    const graph = buildOracleFactGraphWith([ex], { isAnon: () => false, headerKey: h => h ?? null })
    assert.equal(graph.exchanges.length, 1)
    return graph.exchanges[0]!.pathAndQuery
  }

  it('a repeated key on the path survives its last-value query projection, in wire order', () => {
    const t = targetOf('/api/items?id=obj_first&id=obj_last', { id: 'obj_last' })
    assert.equal(t, '/api/items?id=obj_first&id=obj_last')
    assert.deepEqual(new URLSearchParams(t.split('?')[1]).getAll('id'), ['obj_first', 'obj_last'])
  })

  it('a query value the path disagrees with is appended beside it, never over it', () => {
    assert.equal(
      targetOf('/api/items?id=obj_path', { id: 'obj_rec' }),
      '/api/items?id=obj_path&id=obj_rec',
    )
  })

  it('single-key queries keep their prior targets', () => {
    assert.equal(targetOf('/api/items', { id: 'obj_1' }), '/api/items?id=obj_1')
    assert.equal(targetOf('/api/items?id=obj_1', { id: 'obj_1' }), '/api/items?id=obj_1')
    assert.equal(
      targetOf('/api/items?page=2', { page: '2', id: 'obj_1' }),
      '/api/items?page=2&id=obj_1',
    )
    assert.equal(targetOf('/api/items?id=obj_1'), '/api/items?id=obj_1')
    assert.equal(targetOf('/api/items', {}), '/api/items')
  })

  it('keeps the raw path byte-for-byte: encoding, bare `?k` flags, empty values and encoded keys', () => {
    for (const [path, query] of [
      ['/api/items?k&q=a%20b&id=x&id=y', { k: '', q: 'a b', id: 'y' }],
      ['/api/items?k=&id=a+b', { k: '', id: 'a b' }],
      ['/api/items?%69d=obj_1&x=%7e', { id: 'obj_1', x: '~' }],
    ] as const)
      assert.equal(targetOf(path, query), path)
  })

  it('treats case-distinct keys as distinct pairs and never reorders the carried ones', () => {
    assert.equal(
      targetOf('/api/items?ID=a&b=1&ID=c', { id: 'a', ID: 'c' }),
      '/api/items?ID=a&b=1&ID=c&id=a',
    )
  })

  it('splices missing pairs before a `#fragment` and keeps the fragment verbatim', () => {
    assert.equal(targetOf('/api/items?id=a#f?x=1', { page: '2' }), '/api/items?id=a&page=2#f?x=1')
    assert.equal(targetOf('/api/items#frag', { id: 'a' }), '/api/items?id=a#frag')
    assert.equal(targetOf('/api/items?', { id: 'a' }), '/api/items?id=a')
    assert.equal(targetOf('/api/items?id=a&', { id: 'b' }), '/api/items?id=a&id=b')
  })
})

describe('scripts/check-lossless-binding-firewall.ts covers new kernel files by default (in-process main)', () => {
  const roots: string[] = []
  after(() => {
    for (const r of roots) rmSync(r, { recursive: true, force: true })
  })
  const fixture = (files: Readonly<Record<string, string>>): string => {
    const root = mkdtempSync(join(tmpdir(), 'llb-kernel-adapter-'))
    roots.push(root)
    for (const [rel, src] of Object.entries(files)) {
      mkdirSync(join(root, dirname(rel)), { recursive: true })
      writeFileSync(join(root, rel), `${src}\n`)
    }
    mkdirSync(join(root, 'scripts'), { recursive: true })
    writeFileSync(
      join(root, 'scripts/kernel-manifest.json'),
      JSON.stringify({ version: 1, files: Object.keys(files) }),
    )
    writeFileSync(
      join(root, 'scripts/lossless-binding-pending.json'),
      JSON.stringify({ version: 1, description: 'fixture', pending: {} }),
    )
    return root
  }
  const run = (root: string) =>
    runCliInProcess(main, ['--root', root, '--json'], { cwd: REPO_ROOT })
  const findingsOf = async (root: string) => {
    const r = await run(root)
    const report = JSON.parse(r.stdout) as {
      findings: { file: string; line: number; rule: string }[]
    }
    return { status: r.status, findings: report.findings.map(f => `${f.file}:${f.line}:${f.rule}`) }
  }
  const FACT_GRAPH_REL = 'src/server/kernel/fact-graph/new-ingress.ts'
  const ADAPTER_REL = 'src/server/kernel/oracles/new-wire-adapter.ts'
  const LOSSY = [
    'export function merge(path: string, query: Record<string, string>): string {',
    "  const params = new URLSearchParams(path.split('?')[1] ?? '')",
    '  for (const [k, v] of Object.entries(query)) params.set(k, v)',
    '  return params.toString()',
    '}',
    'export function withHeader(raw: [string, string][], u: URL): Headers {',
    '  const h: Headers = new Headers(raw)',
    "  h.set('x-tenant', 't')",
    "  u.searchParams.set('id', 'x')",
    "  new Headers().set('a', 'b')",
    '  let sp = u.searchParams',
    "  sp.set('id', 'y')",
    "  new Response('').headers.set('a', 'b')",
    "  sp['set']('id', 'z')",
    '  return h',
    '}',
  ].join('\n')
  const CLEAN = [
    'export function merge(path: string, query: Record<string, string>): string {',
    "  const params = new URLSearchParams(path.split('?')[1] ?? '')",
    '  for (const [k, v] of Object.entries(query)) if (!params.getAll(k).includes(v)) params.append(k, v)',
    '  const seen = new Map<string, string[]>()',
    '  for (const [k, v] of params) seen.set(k, [...(seen.get(k) ?? []), v])',
    '  const ids = new Set<string>()',
    "  ids.add('x')",
    '  const byKey: Map<string, string> = new Map()',
    "  byKey.set('k', 'v')",
    '  return params.toString()',
    '}',
  ].join('\n')

  it('rejects a last-wins URLSearchParams / Headers `.set` in a new fact-graph file and a new kernel adapter', async () => {
    const { status, findings } = await findingsOf(
      fixture({ [FACT_GRAPH_REL]: LOSSY, [ADAPTER_REL]: LOSSY }),
    )
    assert.equal(status, 1)
    for (const rel of [FACT_GRAPH_REL, ADAPTER_REL])
      assert.deepEqual(
        findings.filter(f => f.startsWith(`${rel}:`)),
        [
          `${rel}:3:overwritten-query-param`,
          `${rel}:8:header-line-set`,
          `${rel}:9:overwritten-query-param`,
          `${rel}:10:header-line-set`,
          `${rel}:12:overwritten-query-param`,
          `${rel}:13:header-line-set`,
          `${rel}:14:overwritten-query-param`,
        ],
      )
  })

  it('passes ordered appends, Map / Set writes and repeated-key collectors (zero false alarms)', async () => {
    const { status, findings } = await findingsOf(
      fixture({ [FACT_GRAPH_REL]: CLEAN, [ADAPTER_REL]: CLEAN }),
    )
    assert.equal(status, 0)
    assert.deepEqual(findings, [])
  })

  it('the real tree passes with the oracle fact adapter clean (not ratcheted)', async () => {
    const r = await runCliInProcess(main, ['--json'], { cwd: REPO_ROOT })
    assert.equal(r.status, 0, r.stderr)
    const report = JSON.parse(r.stdout) as { counts: Record<string, number> }
    assert.equal(report.counts['src/server/kernel/fact-graph/oracle-fact-adapter.ts'], undefined)
  })
})
