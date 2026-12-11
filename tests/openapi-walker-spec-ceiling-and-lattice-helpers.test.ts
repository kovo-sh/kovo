/**
 * Rung 1: the route-IR `declared_spec` walk admits multi-MiB OpenAPI documents under the registered declared-document
 * ceiling (never cut at the 512 KiB source ceiling) while non-spec JSON never holds the total byte budget; the `$0`
 * repo topology digest indexes OpenAPI-less Python / Java repos; and the privilege-tier lattice owns the weak-deny-gate
 * excision + builder-chain handler unwrap (same semantics as their former call-graph-binder home).
 *
 * Hermetic (temp repos, in-memory sources), < 5s.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { after, describe, it } from 'node:test'
import ts from 'typescript'
import { DECLARED_SPEC_MAX_FILE_BYTES } from '../src/server/core/budgets/run-safety-budgets-repo-topology.ts'
import {
  residualDenyText,
  unwrapHandler,
  type RoleLadder,
} from '../src/server/discovery/audit/privilege-tier-lattice.ts'
import { buildRepoTopologyDigest } from '../src/server/discovery/repo-topology.ts'
import { extractDeclaredRouteIR } from '../src/server/discovery/route-ir/declared-spec-routes.ts'
import {
  DECLARED_SPEC_ROUTE_IR_BUDGET,
  DEFAULT_ROUTE_IR_BUDGET,
  walkRouteIRFiles,
} from '../src/server/discovery/route-ir/walker.ts'

const roots: string[] = []
after(() => {
  for (const r of roots) rmSync(r, { recursive: true, force: true })
})

function repo(files: Readonly<Record<string, string>>): string {
  const root = mkdtempSync(join(tmpdir(), 'kovo-spec-walk-'))
  roots.push(root)
  for (const [rel, body] of Object.entries(files)) {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    writeFileSync(join(root, rel), body)
  }
  return root
}

/** An OpenAPI 3 JSON document with `ops` GET operations, each padded so the document passes `minBytes`. */
function bigOpenApiJson(ops: number, minBytes: number): string {
  const pad = 'p'.repeat(Math.ceil(minBytes / ops))
  const paths: Record<string, unknown> = {}
  for (let i = 0; i < ops; i++) paths[`/items/op${i}/{id}`] = { get: { description: pad } }
  return JSON.stringify({ openapi: '3.0.3', info: { title: 't', version: '1' }, paths })
}

describe('declared_spec walk: registered declared-document ceiling', () => {
  const SPEC = bigOpenApiJson(700, 2 * 1024 * 1024)

  it('parses a 2 MiB OpenAPI document completely (not cut at the 512 KiB source ceiling)', () => {
    assert.ok(Buffer.byteLength(SPEC) > 2 * 1024 * 1024)
    assert.ok(Buffer.byteLength(SPEC) > DEFAULT_ROUTE_IR_BUDGET.maxFileBytes)
    assert.equal(DECLARED_SPEC_ROUTE_IR_BUDGET.maxFileBytes, DECLARED_SPEC_MAX_FILE_BYTES)
    assert.ok(DECLARED_SPEC_MAX_FILE_BYTES >= 16 * 1024 * 1024)
    const root = repo({ 'public/openapi3.json': SPEC })
    const ir = extractDeclaredRouteIR({ source: { kind: 'root', root }, signal: null })
    assert.equal(ir.records.length, 700)
    assert.deepEqual(ir.truncated, [])
    assert.equal(ir.diagnostics.parseFailures, 0)
    const inMemory = extractDeclaredRouteIR({
      source: { kind: 'files', files: [{ path: 'public/openapi3.json', content: SPEC }] },
      signal: null,
    })
    assert.equal(inMemory.records.length, 700)
  })

  it('counts a document over the declared-document ceiling as maxFileBytes truncation', () => {
    const root = repo({ 'api/openapi.json': SPEC })
    const tight = { ...DECLARED_SPEC_ROUTE_IR_BUDGET, maxFileBytes: 1024 * 1024 }
    const walk = walkRouteIRFiles(root, 'declared_spec', tight)
    assert.equal(walk.files.length, 0)
    assert.deepEqual(walk.truncated, [{ budget: 'maxFileBytes', limit: 1024 * 1024, dropped: 1 }])
  })

  it('never charges non-spec JSON / YAML to the total byte budget', () => {
    const blob = JSON.stringify({ panels: 'x'.repeat(600 * 1024) })
    const root = repo({
      'a-dashboards/one.json': blob,
      'a-dashboards/two.yaml': `kind: dashboard\nbody: ${'y'.repeat(600 * 1024)}\n`,
      'z-api/openapi.json': SPEC,
    })
    const budget = { ...DECLARED_SPEC_ROUTE_IR_BUDGET, maxTotalBytes: Buffer.byteLength(SPEC) + 1 }
    const walk = walkRouteIRFiles(root, 'declared_spec', budget)
    assert.deepEqual(
      walk.files.map(f => f.path),
      ['z-api/openapi.json'],
    )
    assert.deepEqual(walk.truncated, [])
  })

  it('source walks keep the 512 KiB per-file ceiling', () => {
    const root = repo({ 'src/huge.ts': `export const x = '${'a'.repeat(600 * 1024)}'\n` })
    const walk = walkRouteIRFiles(root, 'source')
    assert.equal(walk.files.length, 0)
    assert.equal(walk.truncated[0]?.budget, 'maxFileBytes')
  })
})

describe('repo topology digest: OpenAPI-less repos', () => {
  it('indexes a Python repo without any declared spec', () => {
    const root = repo({
      'app/__init__.py': '',
      'app/views.py': 'def index(request):\n    return None\n',
      'app/templates/index.jinja': '<p>{{ x }}</p>\n',
      'app/__pycache__/views.cpython-312.pyc': 'x',
      '.venv/lib/site.py': 'x = 1\n',
    })
    const d = buildRepoTopologyDigest(root)
    assert.ok(d.telemetry.files > 0)
    assert.equal(d.repoFiles, 'app/__init__.py\napp/templates/index.jinja\napp/views.py\n')
    assert.equal(
      extractDeclaredRouteIR({ source: { kind: 'root', root }, signal: null }).records.length,
      0,
    )
    assert.match(d.repoTree, /files: 3 /)
  })

  it('indexes a Java repo without any declared spec (one walk feeds both docs)', () => {
    const root = repo({
      'pom.xml': '<project/>\n',
      'src/main/java/a/Ctl.java': 'class Ctl {}\n',
      'src/main/resources/application.yml': 'server:\n  port: 8080\n',
      'build/classes/a/Ctl.class': 'x',
    })
    const d = buildRepoTopologyDigest(root)
    assert.equal(d.telemetry.files, 3)
    assert.equal(d.telemetry.nonCodeFiles, 2)
    assert.equal(d.repoFiles.trim().split('\n').length, d.telemetry.files)
    assert.match(d.repoTree, /`src\/main\/java\/a\/` \.java×1/)
  })
})

describe('privilege-tier lattice: relocated deny-text + handler helpers', () => {
  const LADDER: RoleLadder = { roles: ['owner', 'admin', 'member'], adminRank: 1 }

  it('residualDenyText excises weak (member-tier) deny gates and keeps strong ones', () => {
    const weak = "if (!user.roles.includes('member')) throw new Error('Forbidden')\nreturn 1"
    assert.equal(residualDenyText(weak, LADDER).includes('Forbidden'), false)
    const strong = "if (!user.roles.includes('admin')) throw new Error('Forbidden')\nreturn 1"
    assert.equal(residualDenyText(strong, LADDER).includes('Forbidden'), true)
    assert.equal(residualDenyText('return 1', LADDER), 'return 1')
  })

  it('unwrapHandler returns the last function argument of a builder chain', () => {
    const sf = ts.createSourceFile(
      'h.ts',
      'const a = client.schema(s).action(async () => 1)\nconst b = (await wrap(x))\nconst c = (async () => 2)',
      ts.ScriptTarget.Latest,
      true,
    )
    const inits = sf.statements.map(
      st => (st as ts.VariableStatement).declarationList.declarations[0]!.initializer,
    )
    const [a, b, c] = inits.map(e => unwrapHandler(e))
    assert.ok(a && ts.isArrowFunction(a) && a.body.getText(sf) === '1')
    assert.equal(b, undefined)
    assert.ok(c && ts.isArrowFunction(c))
    assert.equal(unwrapHandler(undefined), undefined)
  })
})
