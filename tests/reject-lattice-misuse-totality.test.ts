/**
 * Rung-1 (<5s, $0) forward totality for prove-sandbox misuse codes (C56 M4b): every `reasonCode` a
 * `ProveSandboxApiMisuseError` can carry (literal 3rd argument, a resolved const, a forwarding wrapper's call sites and
 * default, or a `ProveHttpBodyError` pass-through) must be a member of the typed `ProveSandboxMisuseCode` union and
 * classify as `integrity` (script defect) or `glue` (environment), never fall through to `'refuted'` (which poisons the
 * lead escrow). The real prove host narrows emitted misuse codes at its seam and keeps `errorClass: 'script_error'`.
 */
import assert from 'node:assert/strict'
import { readdirSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'
import ts from 'typescript'

import { createCodingProveHost } from '../src/server/verify/coding-prove/prove-host.ts'
import { proveNextMoveOf } from '../src/server/verify/coding-prove/prove-next-move.ts'
import {
  classifyKernelRejectCode,
  isClassifiedRejectCode,
  isKernelRefutation,
  isProveSandboxMisuseCode,
} from '../src/server/verify/leads/reject-lattice.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'

const ROOT = fileURLToPath(new URL('..', import.meta.url))
const LATTICE = join(ROOT, 'src/server/verify/leads/reject-lattice.ts')
const MISUSE_CLASS = 'ProveSandboxMisuseCode'
const ENVIRONMENT_CODES = new Set([
  'browser_unavailable',
  'browser_scratch_unavailable',
  'fs_sentinel_unavailable',
  'fs_sentinel_read_only',
])

interface Parsed {
  readonly path: string
  readonly sf: ts.SourceFile
}

function sourceFiles(): Parsed[] {
  const out: Parsed[] = []
  const walk = (dir: string): void => {
    for (const e of readdirSync(dir, { withFileTypes: true })) {
      const p = join(dir, e.name)
      if (e.isDirectory()) {
        if (e.name !== 'node_modules') walk(p)
      } else if (/\.m?ts$/.test(e.name) && !e.name.endsWith('.d.ts')) {
        const text = readFileSync(p, 'utf8')
        if (text.includes('ProveSandboxApiMisuseError') || text.includes('ProveHttpBodyError'))
          out.push({ path: p, sf: ts.createSourceFile(p, text, ts.ScriptTarget.Latest, true) })
      }
    }
  }
  walk(join(ROOT, 'src'))
  walk(join(ROOT, 'worker'))
  return out
}

function unionMembers(): Set<string> {
  const sf = ts.createSourceFile(
    'l.ts',
    readFileSync(LATTICE, 'utf8'),
    ts.ScriptTarget.Latest,
    true,
  )
  const out = new Set<string>()
  const visit = (n: ts.Node): void => {
    if (
      ts.isTypeAliasDeclaration(n) &&
      n.name.text === MISUSE_CLASS &&
      ts.isUnionTypeNode(n.type)
    ) {
      for (const t of n.type.types)
        if (ts.isLiteralTypeNode(t) && ts.isStringLiteral(t.literal)) out.add(t.literal.text)
    }
    ts.forEachChild(n, visit)
  }
  visit(sf)
  return out
}

/** `const NAME = 'literal'` (optionally typed / `as const`) per file, for identifier resolution. */
function constLiteralsOf(sf: ts.SourceFile): Map<string, string> {
  const m = new Map<string, string>()
  const visit = (n: ts.Node): void => {
    if (ts.isVariableDeclaration(n) && ts.isIdentifier(n.name) && n.initializer) {
      let init: ts.Expression = n.initializer
      while (ts.isAsExpression(init) || ts.isSatisfiesExpression(init)) init = init.expression
      if (ts.isStringLiteral(init)) m.set(n.name.text, init.text)
    }
    ts.forEachChild(n, visit)
  }
  visit(sf)
  return m
}

/** A same-file const, else the const a relative named import binds (one hop, exact module path). */
function constOf(path: string, sf: ts.SourceFile, name: string): string | undefined {
  const local = constLiteralsOf(sf).get(name)
  if (local !== undefined) return local
  for (const st of sf.statements) {
    if (!ts.isImportDeclaration(st) || !ts.isStringLiteral(st.moduleSpecifier)) continue
    const bindings = st.importClause?.namedBindings
    if (!bindings || !ts.isNamedImports(bindings)) continue
    const spec = bindings.elements.find(e => e.name.text === name)
    if (!spec || !st.moduleSpecifier.text.startsWith('.')) continue
    const target = join(path, '..', st.moduleSpecifier.text)
    const text = readFileSync(target, 'utf8')
    const imported = ts.createSourceFile(target, text, ts.ScriptTarget.Latest, true)
    return constLiteralsOf(imported).get((spec.propertyName ?? spec.name).text)
  }
  return undefined
}

function enclosingFunction(n: ts.Node): ts.SignatureDeclaration | undefined {
  for (let p = n.parent; p; p = p.parent) if (ts.isFunctionLike(p)) return p
  return undefined
}

function functionName(fn: ts.SignatureDeclaration): string | undefined {
  if (fn.name && ts.isIdentifier(fn.name)) return fn.name.text
  const parent = fn.parent
  return parent && ts.isVariableDeclaration(parent) && ts.isIdentifier(parent.name)
    ? parent.name.text
    : undefined
}

/** Every reason code a producer can hand `ProveSandboxApiMisuseError`; unresolvable arguments are reported. */
function producerCodes(): { codes: Set<string>; unresolved: string[] } {
  const files = sourceFiles()
  const codes = new Set<string>()
  const unresolved: string[] = []
  const where = (sf: ts.SourceFile, n: ts.Node): string =>
    `${sf.fileName.slice(ROOT.length)}:${sf.getLineAndCharacterOfPosition(n.getStart()).line + 1}`
  const resolve = (path: string, sf: ts.SourceFile, arg: ts.Expression): boolean => {
    if (ts.isStringLiteral(arg) || ts.isNoSubstitutionTemplateLiteral(arg)) {
      codes.add(arg.text)
      return true
    }
    if (ts.isIdentifier(arg)) {
      const lit = constOf(path, sf, arg.text)
      if (lit !== undefined) codes.add(lit)
      return lit !== undefined
    }
    unresolved.push(`${where(sf, arg)} ${arg.getText()}`)
    return true
  }
  for (const { path, sf } of files) {
    const forwarders = new Map<string, { index: number; fallback: ts.Expression | undefined }>()
    const visitNew = (n: ts.Node): void => {
      if (ts.isNewExpression(n) && ts.isIdentifier(n.expression)) {
        const args = n.arguments ?? []
        if (n.expression.text === 'ProveHttpBodyError' && args[0]) {
          if (!resolve(path, sf, args[0])) unresolved.push(`${where(sf, n)} ${args[0].getText()}`)
        }
        if (n.expression.text === 'ProveSandboxApiMisuseError') {
          const arg = args[2]
          if (!arg) codes.add('sandbox_api_misuse')
          else if (
            ts.isPropertyAccessExpression(arg) &&
            arg.name.text === 'reasonCode' &&
            sf.text.includes('instanceof ProveHttpBodyError')
          ) {
            // A `ProveHttpBodyError` pass-through: its codes are collected from that class's constructions.
          } else if (ts.isIdentifier(arg)) {
            const fn = enclosingFunction(n)
            const index = fn?.parameters.findIndex(
              p => ts.isIdentifier(p.name) && p.name.text === arg.text,
            )
            const name = fn && functionName(fn)
            if (fn && name && index !== undefined && index >= 0) {
              forwarders.set(name, { index, fallback: fn.parameters[index]!.initializer })
            } else if (!resolve(path, sf, arg)) unresolved.push(`${where(sf, n)} ${arg.text}`)
          } else resolve(path, sf, arg)
        }
      }
      ts.forEachChild(n, visitNew)
    }
    visitNew(sf)
    for (const [name, { index, fallback }] of forwarders) {
      if (fallback) resolve(path, sf, fallback)
      const visitCall = (n: ts.Node): void => {
        if (ts.isCallExpression(n) && ts.isIdentifier(n.expression) && n.expression.text === name) {
          const arg = n.arguments[index]
          if (arg && !resolve(path, sf, arg)) unresolved.push(`${where(sf, n)} ${arg.getText()}`)
          if (!arg && !fallback) unresolved.push(`${where(sf, n)} (no reason code, no default)`)
        }
        ts.forEachChild(n, visitCall)
      }
      visitCall(sf)
    }
  }
  return { codes, unresolved }
}

test('every ProveSandboxApiMisuseError producer code is a ProveSandboxMisuseCode member (and vice versa)', () => {
  const union = unionMembers()
  assert.ok(union.size >= 10, `extractor found only ${union.size} union members`)
  const { codes, unresolved } = producerCodes()
  assert.deepEqual(unresolved, [], 'misuse reason-code arguments the totality scan cannot resolve')
  assert.ok(codes.has('adopt_unusable_response') && codes.has('unknown_persona'))
  assert.deepEqual(
    [...codes].filter(c => !union.has(c)).sort(),
    [],
    'misuse codes missing from ProveSandboxMisuseCode (classify them in reject-lattice.ts)',
  )
  assert.deepEqual(
    [...union].filter(c => !codes.has(c)).sort(),
    [],
    'ProveSandboxMisuseCode members without a live producer',
  )
})

test('misuse codes classify as integrity (script defect) or glue (environment), never refuted', () => {
  for (const code of unionMembers()) {
    assert.equal(isProveSandboxMisuseCode(code), true, code)
    assert.equal(isClassifiedRejectCode(code), true, code)
    assert.equal(isKernelRefutation(code), false, code)
    const expected = ENVIRONMENT_CODES.has(code) ? 'glue' : 'integrity'
    assert.equal(classifyKernelRejectCode(code), expected, code)
  }
  assert.equal(isProveSandboxMisuseCode('not_a_misuse_code'), false)
  assert.equal(classifyKernelRejectCode('not_a_misuse_code'), 'inconclusive')
})

test('the real prove host emits registered misuse codes as script_error rejections', async () => {
  const sent: string[] = []
  const host = createCodingProveHost({
    ...proveHostTestPorts(),
    runId: 'misuse-totality',
    targetOrigin: 'http://127.0.0.1:9',
    personas: attestedPersonas([
      { id: 'org_a', tenant: 'tenant-a', role: 'owner', authenticated: true },
    ]),
    onCounter: () => {},
    send: async (_persona, req) => {
      sent.push(req.url)
      return { status: 404, headers: { 'content-type': 'application/json' }, body: '{}' }
    },
  })
  const prove = (script: string) =>
    host.runProofScript({ oracle: 'tenancy_canary', mode: 'read', script })
  const persona = await prove(`await kovo.get('nobody', '/api/x')`)
  assert.equal(persona.reasonCode, 'unknown_persona', JSON.stringify(persona))
  assert.equal(persona.errorClass, 'script_error')
  assert.equal(sent.length, 0, 'an unknown persona never reaches the wire')
  const adopt = await prove(`const r = await kovo.get('org_a', '/api/x'); kovo.adopt(r, '/id')`)
  assert.equal(adopt.reasonCode, 'adopt_unusable_response', JSON.stringify(adopt))
  assert.equal(adopt.errorClass, 'script_error')
  for (const out of [persona, adopt]) {
    assert.equal(classifyKernelRejectCode(out.reasonCode ?? ''), 'integrity')
    const facts = { reasonCode: out.reasonCode ?? '', fix: [], visibility: null, probe: undefined }
    assert.notEqual(proveNextMoveOf(facts).category, 'target_refuted')
  }
})
