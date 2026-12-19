/**
 * BL-TENANT-NOUNS-EXACT-MERGE: each piece of tenant-scope noun vocabulary has exactly one home:
 * the path-noun regex in `kernel/invariants/state-witness.ts`, the scope-key regex and the route-owner
 * matcher in `v8-oracle-hydrate.ts`, and the owner-tenant key list in `kernel/support/tenant-nouns.ts`.
 * The test pins exact pattern/flag/key parity with the copies that were merged, per-call freshness of the
 * global route-owner matcher, and that no other former holder re-declares a private copy.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, resolve } from 'node:path'
import test, { describe } from 'node:test'
import { fileURLToPath } from 'node:url'
import ts from 'typescript-v6'
import { liveShimGroupFiles, loadLiveShimPooling } from '../scripts/lib/path-aliases.ts'
import { TENANT_SCOPE_PATH_NOUN_RE } from '../src/server/kernel/invariants/state-witness.ts'
import { OWNER_TENANT_KEYS, isOwnerTenantKey } from '../src/server/kernel/support/tenant-nouns.ts'
import { TENANT_SCOPE_KEY_RE, tenantRouteOwnerSegRe } from '../src/server/v8-oracle-hydrate.ts'

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..')

interface ModuleShape {
  readonly regexSources: readonly string[]
  readonly stringLiterals: readonly string[]
  readonly importSpecifiers: readonly string[]
}

/** AST view of a module: regex literal sources, string literal values, and import/re-export specifiers. */
function moduleShape(rel: string): ModuleShape {
  const file = resolve(root, rel)
  const sf = ts.createSourceFile(file, readFileSync(file, 'utf8'), ts.ScriptTarget.Latest, true)
  const regexSources: string[] = []
  const stringLiterals: string[] = []
  const importSpecifiers: string[] = []
  const visit = (node: ts.Node): void => {
    if (node.kind === ts.SyntaxKind.RegularExpressionLiteral) {
      const lit = (node as ts.RegularExpressionLiteral).text
      regexSources.push(lit.slice(1, lit.lastIndexOf('/')))
    } else if (ts.isStringLiteralLike(node)) {
      stringLiterals.push(node.text)
    }
    if ((ts.isImportDeclaration(node) || ts.isExportDeclaration(node)) && node.moduleSpecifier) {
      if (ts.isStringLiteral(node.moduleSpecifier)) importSpecifiers.push(node.moduleSpecifier.text)
    }
    ts.forEachChild(node, visit)
  }
  visit(sf)
  return { regexSources, stringLiterals, importSpecifiers }
}

/** Strips one outer non-capturing group so `(?:a|b)` and `a|b` compare as the same alternation. */
const unwrapGroup = (src: string): string =>
  src.startsWith('(?:') && src.endsWith(')') ? src.slice(3, -1) : src

const PATH_NOUN_SOURCE = String.raw`^(?:tenants?|orgs?|organi[sz]ations?|workspaces?|accounts?|merchants?)$`
const SCOPE_KEY_ALTS = String.raw`tenant|org|organi[sz]ation|workspace|account|merchant|compan(?:y|ies)|team|customer|realm|owner|group|partner|client|domain`
const ROUTE_OWNER_SOURCE = String.raw`(?:^|\/)(?:tenants?|orgs?|organi[sz]ations?|workspaces?|accounts?|merchants?)\/([a-z0-9][a-z0-9._-]{1,63})(?:\/|$)`
const OWNER_SNAKE_KEYS =
  'owner_tenant_id owner_org_id destination_tenant dest_tenant_id tenant_id tenant org_id'

/** Former holder -> canonical regex sources it owns (declared exactly once) and its tenant-nouns.ts imports. */
const HOLDERS: ReadonlyArray<readonly [string, readonly string[], number]> = [
  ['src/server/composite-terminal.ts', [], 1],
  ['src/server/v8-oracle-hydrate.ts', [SCOPE_KEY_ALTS, ROUTE_OWNER_SOURCE], 1],
  ['src/server/kernel/support/conversion-guards.ts', [], 0],
  ['src/server/kernel/invariants/state-witness.ts', [PATH_NOUN_SOURCE], 0],
]

describe('kernel tenant-noun vocabulary (one home each)', () => {
  test('patterns and flags are byte-identical to the merged copies', () => {
    assert.equal(TENANT_SCOPE_PATH_NOUN_RE.source, PATH_NOUN_SOURCE)
    assert.equal(TENANT_SCOPE_PATH_NOUN_RE.flags, '')
    assert.equal(TENANT_SCOPE_KEY_RE.source, SCOPE_KEY_ALTS)
    assert.equal(TENANT_SCOPE_KEY_RE.flags, 'i')
    const owner = tenantRouteOwnerSegRe()
    assert.equal(owner.source, ROUTE_OWNER_SOURCE)
    assert.equal(owner.flags, 'gi')
  })

  test('owner-tenant keys keep the flattened-then-snake order of the former keyVars expansion', () => {
    const expanded = OWNER_SNAKE_KEYS.split(' ').flatMap(w =>
      w.includes('_') ? [w.replace(/_/g, ''), w] : [w],
    )
    assert.deepEqual([...OWNER_TENANT_KEYS], expanded)
    assert.ok(Object.isFrozen(OWNER_TENANT_KEYS))
    for (const k of OWNER_TENANT_KEYS) assert.ok(isOwnerTenantKey(k.toUpperCase()), k)
    assert.ok(isOwnerTenantKey('ownerTenantId'))
    assert.ok(!isOwnerTenantKey('owner_tenant'))
  })

  test('the global route-owner matcher is fresh per call (no shared lastIndex)', () => {
    const a = tenantRouteOwnerSegRe()
    assert.notEqual(a, tenantRouteOwnerSegRe())
    assert.ok(a.test('/orgs/org_b/x'))
    assert.ok(a.lastIndex > 0)
    assert.equal(tenantRouteOwnerSegRe().lastIndex, 0)
    const owners = [...'/api/Workspaces/ws_b/exports/ws_c'.matchAll(tenantRouteOwnerSegRe())].map(
      m => m[1],
    )
    assert.deepEqual(owners, ['ws_b'])
  })

  test('route-owner and path-noun matchers agree on every tenant noun spelling', () => {
    for (const noun of ['organisations', 'organizations', 'organisation', 'workspaces', 'orgs']) {
      assert.ok(TENANT_SCOPE_PATH_NOUN_RE.test(noun), noun)
      const owners = [...`/api/${noun}/org_c/exports/org_b`.matchAll(tenantRouteOwnerSegRe())]
      assert.deepEqual(
        owners.map(m => m[1]),
        ['org_c'],
        `${noun}: route-owner matcher must see the path owner`,
      )
    }
  })

  test('the shared key module stays zero-import and regex-free', () => {
    const shape = moduleShape('src/server/kernel/support/tenant-nouns.ts')
    assert.deepEqual(shape.importSpecifiers, [])
    assert.deepEqual(shape.regexSources, [])
  })

  const canonical = [PATH_NOUN_SOURCE, SCOPE_KEY_ALTS, ROUTE_OWNER_SOURCE]
  // A holder split under an active `liveShimUntil` move is one group `[from, ...targets]`: the regex homes and the
  // tenant-nouns.ts imports are conserved across the group (a verbatim split moves them, never duplicates them).
  const pooling = loadLiveShimPooling(root)
  for (const [rel, owned, keyImportCount] of HOLDERS) {
    test(`${rel} declares only the tenant-noun regexes it owns, each once`, () => {
      const group = liveShimGroupFiles(rel, pooling)
      const shapes = group.map(moduleShape)
      const keyImports = shapes.flatMap(s =>
        s.importSpecifiers.filter(x => x.endsWith('/tenant-nouns.ts')),
      )
      assert.equal(
        keyImports.length,
        keyImportCount,
        `tenant-nouns.ts imports across ${group.join(', ')}`,
      )
      const copies = shapes
        .flatMap(s => s.regexSources)
        .map(src => (canonical.includes(src) ? src : unwrapGroup(src)))
        .filter(src => canonical.includes(src))
      assert.deepEqual(
        copies.sort(),
        [...owned].sort(),
        `${group.join(', ')} re-declares a tenant-noun regex`,
      )
      const keyLists = shapes.flatMap(s =>
        s.stringLiterals.filter(v => v.includes('owner_tenant_id') || v.includes('ownertenantid')),
      )
      assert.deepEqual(keyLists, [], `${group.join(', ')} re-declares the owner-tenant key list`)
    })
  }
})
