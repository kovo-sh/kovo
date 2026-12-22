/**
 * Proof (P1 candidate 4): `kovo-graph callers` must surface call sites made at module scope.
 * Top-level route registrations (`router.get('/x', ctrl.getOrder)`) are stored with `calls.caller_id` NULL and get a
 * resolved `call_edges` row with `caller_id` NULL; the reverse closure step filters `caller_id IS NOT NULL` and
 * `externalCallSites` INNER JOINs `defs` on `caller_id`, so those sites vanish with no stderr frontier line.
 * The clean twin (same registration inside a function) must keep reporting its enclosing def.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { after, describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'

const CLI = fileURLToPath(new URL('../scripts/kovo-graph.mts', import.meta.url))

const CTRL = `export function getOrder(id: string) {
  return id
}
`
const MODULE_SCOPE_ROUTES = `import * as ctrl from './ctrl'
import { getOrder } from './ctrl'

declare const router: { get(path: string, h: unknown): void }

router.get('/orders/:id', ctrl.getOrder)
getOrder('boot')
`
const WIRED_ROUTES = `import * as ctrl from './ctrl'

declare const router: { get(path: string, h: unknown): void }

export function register() {
  router.get('/orders/:id', ctrl.getOrder)
}
`

const dirs: string[] = []
const buildGraph = (files: Record<string, string>) => {
  const base = mkdtempSync(join(tmpdir(), 'kovo-graph-modscope-'))
  dirs.push(base)
  const root = join(base, 'src')
  for (const [rel, body] of Object.entries(files)) {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    writeFileSync(join(root, rel), body)
  }
  const db = join(base, 'g.sqlite')
  const b = spawnSync(process.execPath, [CLI, 'build', root, db], { encoding: 'utf8' })
  assert.equal(b.status, 0, b.stderr)
  return (args: readonly string[]) => {
    const r = spawnSync(process.execPath, [CLI, '--db', db, ...args], { encoding: 'utf8' })
    return { code: r.status, out: r.stdout, err: r.stderr }
  }
}

describe('kovo-graph callers — module-scope call sites', () => {
  after(() => {
    for (const d of dirs) rmSync(d, { recursive: true, force: true })
  })

  it('clean twin: a registration inside a function reports its enclosing def', () => {
    const run = buildGraph({ 'ctrl.ts': CTRL, 'wired.ts': WIRED_ROUTES })
    const r = run(['callers', 'getOrder'])
    assert.equal(r.code, 0, r.err)
    assert.match(r.out, /^wired\.ts:5: .*def=register/m)
  })

  it('a top-level router registration of getOrder is surfaced (stdout or stderr), not a silent exit 1', () => {
    const run = buildGraph({ 'ctrl.ts': CTRL, 'routes.ts': MODULE_SCOPE_ROUTES })
    const r = run(['callers', 'getOrder'])
    assert.match(
      `${r.out}\n${r.err}`,
      /routes\.ts:6\b/,
      `exit=${r.code} stdout=${r.out} stderr=${r.err}`,
    )
    assert.match(`${r.out}\n${r.err}`, /routes\.ts:7\b/)
  })

  it('module-scope sites are not dropped when a function-scoped caller also exists', () => {
    const run = buildGraph({
      'ctrl.ts': CTRL,
      'routes.ts': MODULE_SCOPE_ROUTES,
      'wired.ts': WIRED_ROUTES,
    })
    const r = run(['callers', 'getOrder'])
    assert.equal(r.code, 0, r.err)
    assert.match(r.out, /^wired\.ts:5: .*def=register/m)
    assert.match(`${r.out}\n${r.err}`, /routes\.ts:6\b/, `stdout=${r.out} stderr=${r.err}`)
  })

  it('callers of an external receiver method (router.get) reports module-scope registration sites', () => {
    const run = buildGraph({ 'ctrl.ts': CTRL, 'routes.ts': MODULE_SCOPE_ROUTES })
    const r = run(['callers', 'router.get'])
    assert.doesNotMatch(r.err, /unknown target/)
    assert.match(
      `${r.out}\n${r.err}`,
      /routes\.ts:6\b/,
      `exit=${r.code} stdout=${r.out} stderr=${r.err}`,
    )
  })
})
