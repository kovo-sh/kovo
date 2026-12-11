/**
 * BL-TENANT-NOUNS-EXACT-MERGE: the tenant-scope noun vocabulary lives only in `kernel/support/tenant-nouns.ts`.
 * Pins the exact pattern/flag/key parity with the copies it replaced, the per-call freshness of the global
 * route-owner matcher, and that none of the four former holders re-declares a private copy.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, resolve } from 'node:path'
import test, { describe } from 'node:test'
import { fileURLToPath } from 'node:url'
import ts from 'typescript'
import {
  OWNER_TENANT_KEYS,
  TENANT_SCOPE_KEY_RE,
  TENANT_SCOPE_PATH_NOUN_RE,
  tenantRouteOwnerSegRe,
} from '../src/server/kernel/support/tenant-nouns.ts'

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

const FORMER_HOLDERS = [
  'src/server/composite-terminal.ts',
  'src/server/v8-oracle-hydrate.ts',
  'src/server/kernel/support/conversion-guards.ts',
  'src/server/kernel/invariants/state-witness.ts',
] as const

describe('kernel tenant-noun vocabulary (single home)', () => {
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

  test('the shared module stays zero-import', () => {
    assert.deepEqual(moduleShape('src/server/kernel/support/tenant-nouns.ts').importSpecifiers, [])
  })

  const canonical = new Set([PATH_NOUN_SOURCE, SCOPE_KEY_ALTS, ROUTE_OWNER_SOURCE])
  for (const rel of FORMER_HOLDERS) {
    test(`${rel} imports the vocabulary instead of re-declaring it`, () => {
      const shape = moduleShape(rel)
      assert.equal(shape.importSpecifiers.filter(s => s.endsWith('/tenant-nouns.ts')).length, 1)
      const copies = shape.regexSources.filter(
        src => canonical.has(src) || canonical.has(unwrapGroup(src)),
      )
      assert.deepEqual(copies, [], `${rel} re-declares a tenant-noun regex`)
      const keyLists = shape.stringLiterals.filter(
        v => v.includes('owner_tenant_id') || v.includes('ownertenantid'),
      )
      assert.deepEqual(keyLists, [], `${rel} re-declares the owner-tenant key list`)
    })
  }
})
