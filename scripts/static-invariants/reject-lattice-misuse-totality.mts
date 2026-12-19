/**
 * Forward totality for prove-sandbox misuse codes (C56 M4b), static half of
 * `tests/reject-lattice-misuse-totality.test.ts` (the classification and real prove-host pins stay runtime tests
 * there): every `reasonCode` a `ProveSandboxApiMisuseError` can carry across `src/` + `worker/` (literal 3rd argument,
 * a resolved const, a forwarding wrapper's call sites and default, a typed subclass's `super(..)`, or a
 * `ProveHttpBodyError` pass-through) is a member of the typed `ProveSandboxMisuseCode` union, every member has a live
 * producer, and no producer argument is unresolvable.
 */
import { posix } from 'node:path'
import ts from 'typescript-v6'
import { unwrapExpression } from '../lib/ts-unwrap-expression.mts'
import type { RepoInvariant, RepoInvariantContext } from '../check-repo-invariants.mts'

const LATTICE = 'src/server/verify/leads/reject-lattice.ts'
const MISUSE_CLASS = 'ProveSandboxMisuseCode'
const ROOTS = ['src', 'worker'] as const
const MIN_UNION_MEMBERS = 10

interface Parsed {
  readonly path: string
  readonly sf: ts.SourceFile
}

function sourceFiles(ctx: RepoInvariantContext): Parsed[] {
  const out: Parsed[] = []
  for (const root of ROOTS)
    for (const path of ctx.files(root)) {
      if (!/\.m?ts$/.test(path) || path.endsWith('.d.ts')) continue
      const text = ctx.read(path)
      if (text.includes('ProveSandboxApiMisuseError') || text.includes('ProveHttpBodyError'))
        out.push({ path, sf: ctx.sourceFile(path) })
    }
  return out
}

function unionMembers(sf: ts.SourceFile): Set<string> {
  const out = new Set<string>()
  const visit = (n: ts.Node): void => {
    if (ts.isTypeAliasDeclaration(n) && n.name.text === MISUSE_CLASS && ts.isUnionTypeNode(n.type))
      for (const t of n.type.types)
        if (ts.isLiteralTypeNode(t) && ts.isStringLiteral(t.literal)) out.add(t.literal.text)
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
      const init = unwrapExpression(n.initializer)
      if (ts.isStringLiteral(init)) m.set(n.name.text, init.text)
    }
    ts.forEachChild(n, visit)
  }
  visit(sf)
  return m
}

/** A same-file const, else the const a relative named import binds (one hop, exact module path). */
function constOf(
  ctx: RepoInvariantContext,
  path: string,
  sf: ts.SourceFile,
  name: string,
): string | undefined {
  const local = constLiteralsOf(sf).get(name)
  if (local !== undefined) return local
  for (const st of sf.statements) {
    if (!ts.isImportDeclaration(st) || !ts.isStringLiteral(st.moduleSpecifier)) continue
    const bindings = st.importClause?.namedBindings
    if (!bindings || !ts.isNamedImports(bindings)) continue
    const spec = bindings.elements.find(e => e.name.text === name)
    if (!spec || !st.moduleSpecifier.text.startsWith('.')) continue
    const target = posix.join(posix.dirname(path), st.moduleSpecifier.text)
    return constLiteralsOf(ctx.sourceFile(target)).get((spec.propertyName ?? spec.name).text)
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

/** True when `n` sits in a class whose `extends` clause names `ProveSandboxApiMisuseError`. */
function extendsMisuseError(n: ts.Node): boolean {
  let cur: ts.Node | undefined = n.parent
  while (cur && !ts.isClassLike(cur)) cur = cur.parent
  return (cur?.heritageClauses ?? []).some(h =>
    h.types.some(t => t.expression.getText() === 'ProveSandboxApiMisuseError'),
  )
}

/** Every reason code a producer can hand `ProveSandboxApiMisuseError`; unresolvable arguments are reported. */
function producerCodes(ctx: RepoInvariantContext): { codes: Set<string>; unresolved: string[] } {
  const files = sourceFiles(ctx)
  const codes = new Set<string>()
  const unresolved: string[] = []
  const where = (path: string, sf: ts.SourceFile, n: ts.Node): string =>
    `${path}:${sf.getLineAndCharacterOfPosition(n.getStart()).line + 1}`
  const resolve = (path: string, sf: ts.SourceFile, arg: ts.Expression): boolean => {
    if (ts.isStringLiteral(arg) || ts.isNoSubstitutionTemplateLiteral(arg)) {
      codes.add(arg.text)
      return true
    }
    if (ts.isIdentifier(arg)) {
      const lit = constOf(ctx, path, sf, arg.text)
      if (lit !== undefined) codes.add(lit)
      return lit !== undefined
    }
    unresolved.push(`${where(path, sf, arg)} ${arg.getText()}`)
    return true
  }
  for (const { path, sf } of files) {
    const forwarders = new Map<string, { index: number; fallback: ts.Expression | undefined }>()
    const visitNew = (n: ts.Node): void => {
      // A typed subclass (`class X extends ProveSandboxApiMisuseError`) produces the code it hands `super(..)`.
      if (
        ts.isCallExpression(n) &&
        n.expression.kind === ts.SyntaxKind.SuperKeyword &&
        n.arguments[2] &&
        extendsMisuseError(n)
      )
        resolve(path, sf, n.arguments[2])
      if (ts.isNewExpression(n) && ts.isIdentifier(n.expression)) {
        const args = n.arguments ?? []
        if (n.expression.text === 'ProveHttpBodyError' && args[0]) {
          if (!resolve(path, sf, args[0]))
            unresolved.push(`${where(path, sf, n)} ${args[0].getText()}`)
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
            } else if (!resolve(path, sf, arg)) unresolved.push(`${where(path, sf, n)} ${arg.text}`)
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
          if (arg && !resolve(path, sf, arg))
            unresolved.push(`${where(path, sf, n)} ${arg.getText()}`)
          if (!arg && !fallback)
            unresolved.push(`${where(path, sf, n)} (no reason code, no default)`)
        }
        ts.forEachChild(n, visitCall)
      }
      visitCall(sf)
    }
  }
  return { codes, unresolved }
}

const unionOf = (codes: readonly string[]): string =>
  `export type ${MISUSE_CLASS} =\n${codes.map(c => `  | '${c}'`).join('\n')}\n`
const CODES = Array.from({ length: MIN_UNION_MEMBERS }, (_, i) => `code_${i}`)
const ALL = ['adopt_unusable_response', 'unknown_persona', ...CODES]
const PRODUCER = `import { UNKNOWN } from './codes.ts'
function misuse(msg: string, code = 'adopt_unusable_response') { return new ProveSandboxApiMisuseError(msg, 1, code) }
misuse('x', 'code_0')
throw new ProveSandboxApiMisuseError('m', 1, UNKNOWN)
${CODES.slice(1)
  .map(c => `throw new ProveSandboxApiMisuseError('m', 1, '${c}')`)
  .join('\n')}
`

export const invariant: RepoInvariant = {
  id: 'reject-lattice-misuse-totality',
  description:
    'every ProveSandboxApiMisuseError producer code is a ProveSandboxMisuseCode member and vice versa',
  check(ctx) {
    const union = unionMembers(ctx.sourceFile(LATTICE))
    if (union.size < MIN_UNION_MEMBERS)
      return [`extractor found only ${union.size} ${MISUSE_CLASS} members`]
    const out: string[] = []
    const { codes, unresolved } = producerCodes(ctx)
    for (const u of unresolved) out.push(`unresolvable misuse reason-code argument: ${u}`)
    for (const c of ['adopt_unusable_response', 'unknown_persona'])
      if (!codes.has(c)) out.push(`expected live producer code ${c}`)
    for (const c of [...codes].filter(c => !union.has(c)).sort())
      out.push(`${c} is missing from ${MISUSE_CLASS} (classify it in reject-lattice.ts)`)
    for (const c of [...union].filter(c => !codes.has(c)).sort())
      out.push(`${MISUSE_CLASS} member ${c} has no live producer`)
    return out
  },
  fixtures: {
    clean: {
      [LATTICE]: unionOf(ALL),
      'src/server/verify/coding-prove/codes.ts': "export const UNKNOWN = 'unknown_persona'\n",
      'src/server/verify/coding-prove/prove-sdk.ts': PRODUCER,
      'worker/bridge.ts': 'export const bridge = 1\n',
    },
    violating: {
      [LATTICE]: unionOf([...ALL, 'orphan_code']),
      'src/server/verify/coding-prove/codes.ts': "export const UNKNOWN = 'unknown_persona'\n",
      'src/server/verify/coding-prove/prove-sdk.ts': `${PRODUCER}throw new ProveSandboxApiMisuseError('m', 1, 'unregistered')\nthrow new ProveSandboxApiMisuseError('m', 1, pick())\n`,
      'worker/bridge.ts': 'export const bridge = 1\n',
    },
  },
}
