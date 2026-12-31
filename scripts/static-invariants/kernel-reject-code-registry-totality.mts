/**
 * Every reject-code registry row an oracle module emits is a member of a kernel-owned union the registry classifies
 * totally: `src/server/verify/leads/reject-codes/<oracle>.ts` must carry `satisfies Record<<Oracle>RejectCode, ...>`
 * (or an `Exclude<...>` of it) over a type imported from `src/server/kernel/**`, so dropping or misspelling the row
 * fails `tsc`. `Partial<Record<...>>` proves nothing on its own and does not count.
 *
 * The other way round, every `*RejectCode` union an oracle module declares is closed (string literals only, however it is
 * composed) and each of its codes is a registry row under such a total clause. `tsc` cannot see either gap: a union no
 * registry imports, or a code a registry `Exclude`s as another registry's although none lists it.
 *
 * Scope is structural, never an allowlist: a row no `kernel/oracles/*.ts` module spells (host stage codes, codes only
 * `kernel/causal/**` or `kernel/support/**` emit) has no oracle union to bind to and is not judged here.
 */
import { posix } from 'node:path'
import ts from 'typescript-v6'
import { unwrapExpression } from '../lib/ts-unwrap-expression.mts'
import type { RepoInvariant, RepoInvariantContext } from '../check-repo-invariants.mts'

const REGISTRY_DIR = 'src/server/verify/leads/reject-codes'
const ORACLE_DIR = 'src/server/kernel/oracles'
const KERNEL_PREFIX = 'src/server/kernel/'
const JUDGED_TABLES: ReadonlySet<string> = new Set(['kernel', 'refuted'])
/** A code the kernel shares with a host stage may be listed as the host's. */
const ALL_TABLES: ReadonlySet<string> = new Set([...JUDGED_TABLES, 'host'])

const nameOf = (n: ts.PropertyName | undefined): string | null =>
  n && (ts.isIdentifier(n) || ts.isStringLiteral(n)) ? n.text : null

function constInit(sf: ts.SourceFile, name: string): ts.Expression | null {
  for (const st of sf.statements)
    if (ts.isVariableStatement(st))
      for (const d of st.declarationList.declarations)
        if (ts.isIdentifier(d.name) && d.name.text === name && d.initializer)
          return unwrapExpression(d.initializer)
  return null
}

/** The module a relative `import * as ns` binds. */
function namespaceModule(path: string, sf: ts.SourceFile, ns: string): string | null {
  for (const st of sf.statements) {
    if (!ts.isImportDeclaration(st) || !ts.isStringLiteral(st.moduleSpecifier)) continue
    const b = st.importClause?.namedBindings
    if (
      b &&
      ts.isNamespaceImport(b) &&
      b.name.text === ns &&
      st.moduleSpecifier.text.startsWith('.')
    )
      return posix.join(posix.dirname(path), st.moduleSpecifier.text)
  }
  return null
}

/** Statically spelled keys of a table: an object literal, a (possibly imported) const, a spread, or a call's argument. */
function tableKeys(ctx: RepoInvariantContext, path: string, node: ts.Expression): string[] {
  const sf = ctx.sourceFile(path)
  const e = unwrapExpression(node)
  if (ts.isIdentifier(e)) {
    const init = constInit(sf, e.text)
    if (init) return tableKeys(ctx, path, init)
    const target = importedFrom(path, sf, e.text)
    return target ? exportedTableKeys(ctx, target.path, target.name) : []
  }
  if (ts.isPropertyAccessExpression(e) && ts.isIdentifier(e.expression)) {
    const target = namespaceModule(path, sf, e.expression.text)
    return target ? exportedTableKeys(ctx, target, e.name.text) : []
  }
  if (ts.isCallExpression(e)) return e.arguments.flatMap(a => tableKeys(ctx, path, a))
  if (!ts.isObjectLiteralExpression(e)) return []
  return e.properties.flatMap(p => {
    if (ts.isSpreadAssignment(p)) return tableKeys(ctx, path, p.expression)
    const key = nameOf(p.name)
    return key === null ? [] : [key]
  })
}

function exportedTableKeys(ctx: RepoInvariantContext, path: string, name: string): string[] {
  const init = ctx.exists(path) ? constInit(ctx.sourceFile(path), name) : null
  return init ? tableKeys(ctx, path, init) : []
}

/** The rows of `tables` in a module's exported `OracleRejectCodes` object. */
function registryRows(
  ctx: RepoInvariantContext,
  path: string,
  tables: ReadonlySet<string>,
): string[] {
  const sf = ctx.sourceFile(path)
  const rows: string[] = []
  for (const st of sf.statements) {
    if (!ts.isVariableStatement(st)) continue
    for (const d of st.declarationList.declarations) {
      if (d.type?.getText(sf) !== 'OracleRejectCodes' || !d.initializer) continue
      const obj = unwrapExpression(d.initializer)
      if (!ts.isObjectLiteralExpression(obj)) continue
      for (const p of obj.properties)
        if (ts.isPropertyAssignment(p) && tables.has(nameOf(p.name) ?? ''))
          rows.push(...tableKeys(ctx, path, p.initializer))
    }
  }
  return rows
}

/** Named import or re-export of `name`: the module it resolves to and its name there. */
function importedFrom(
  path: string,
  sf: ts.SourceFile,
  name: string,
): { path: string; name: string } | null {
  for (const st of sf.statements) {
    const named = ts.isImportDeclaration(st)
      ? st.importClause?.namedBindings
      : ts.isExportDeclaration(st)
        ? st.exportClause
        : undefined
    if (!named || !(ts.isNamedImports(named) || ts.isNamedExports(named))) continue
    const from = (st as ts.ImportDeclaration | ts.ExportDeclaration).moduleSpecifier
    if (!from || !ts.isStringLiteral(from) || !from.text.startsWith('.')) continue
    for (const el of named.elements)
      if (el.name.text === name)
        return {
          path: posix.join(posix.dirname(path), from.text),
          name: (el.propertyName ?? el.name).text,
        }
  }
  return null
}

/** Stands for a kernel type no closed list of codes spells (`string`, a template literal, an unread type operator). */
const OPEN_MEMBER = '<open>'

/** String members of a union type: literals, `keyof typeof TABLE`, `Exclude<U, _>`, and (imported) aliases. */
function unionMembers(
  ctx: RepoInvariantContext,
  path: string,
  type: ts.TypeNode,
  kernelOwned: boolean,
): string[] {
  const sf = ctx.sourceFile(path)
  if (ts.isParenthesizedTypeNode(type)) return unionMembers(ctx, path, type.type, kernelOwned)
  if (ts.isUnionTypeNode(type))
    return type.types.flatMap(t => unionMembers(ctx, path, t, kernelOwned))
  // A literal or table spelled in the registry itself is a tautology, so only kernel files contribute members.
  if (ts.isLiteralTypeNode(type))
    return !kernelOwned ? [] : [ts.isStringLiteral(type.literal) ? type.literal.text : OPEN_MEMBER]
  if (ts.isTypeOperatorNode(type)) {
    const q = type.type
    if (!kernelOwned) return []
    if (!ts.isTypeQueryNode(q) || !ts.isIdentifier(q.exprName)) return [OPEN_MEMBER]
    return tableKeys(ctx, path, q.exprName)
  }
  if (!ts.isTypeReferenceNode(type) || !ts.isIdentifier(type.typeName))
    return kernelOwned ? [OPEN_MEMBER] : []
  const name = type.typeName.text
  if (name === 'Exclude' && type.typeArguments?.[0]) {
    const all = unionMembers(ctx, path, type.typeArguments[0], kernelOwned)
    // A registry excludes the codes it lists in another table; a kernel union excludes what is no reject code.
    if (!kernelOwned || !type.typeArguments[1]) return all
    const dropped = new Set(unionMembers(ctx, path, type.typeArguments[1], true))
    return all.filter(m => !dropped.has(m))
  }
  for (const st of sf.statements)
    if (ts.isTypeAliasDeclaration(st) && st.name.text === name)
      return unionMembers(ctx, path, st.type, kernelOwned)
  const target = importedFrom(path, sf, name)
  if (!target || !ctx.exists(target.path)) return []
  const targetSf = ctx.sourceFile(target.path)
  const alias = targetSf.statements.find(
    (st): st is ts.TypeAliasDeclaration =>
      ts.isTypeAliasDeclaration(st) && st.name.text === target.name,
  )
  const owned = target.path.startsWith(KERNEL_PREFIX)
  if (alias) return unionMembers(ctx, target.path, alias.type, owned)
  const onward = importedFrom(target.path, targetSf, target.name)
  return onward
    ? unionMembers(ctx, target.path, ts.factory.createTypeReferenceNode(target.name), owned)
    : []
}

/** Kernel union members a `satisfies Record<U, ...>` of this registry makes total (never one under `Partial`). */
function totalMembers(ctx: RepoInvariantContext, path: string): Set<string> {
  const out = new Set<string>()
  const collect = (t: ts.TypeNode): void => {
    if (ts.isIntersectionTypeNode(t)) t.types.forEach(collect)
    else if (ts.isTypeReferenceNode(t) && t.typeName.getText() === 'Record' && t.typeArguments?.[0])
      for (const m of unionMembers(ctx, path, t.typeArguments[0], false)) out.add(m)
  }
  const visit = (n: ts.Node): void => {
    if (ts.isSatisfiesExpression(n)) collect(n.type)
    ts.forEachChild(n, visit)
  }
  visit(ctx.sourceFile(path))
  return out
}

/** Every string an oracle module spells in value position (literal or table key) -> the first module spelling it. */
function oracleLiterals(ctx: RepoInvariantContext): Map<string, string> {
  const out = new Map<string, string>()
  for (const path of ctx.files(ORACLE_DIR)) {
    if (!path.endsWith('.ts')) continue
    const add = (code: string): void => {
      if (!out.has(code)) out.set(code, path)
    }
    const visit = (n: ts.Node): void => {
      if (ts.isTypeNode(n)) return
      if (ts.isStringLiteralLike(n)) add(n.text)
      else if (ts.isPropertyAssignment(n) && ts.isIdentifier(n.name)) add(n.name.text)
      ts.forEachChild(n, visit)
    }
    visit(ctx.sourceFile(path))
  }
  return out
}

/** Every `*RejectCode` alias an oracle module declares. */
function oracleUnions(
  ctx: RepoInvariantContext,
): { readonly path: string; readonly alias: ts.TypeAliasDeclaration }[] {
  return ctx
    .files(ORACLE_DIR)
    .filter(path => path.endsWith('.ts'))
    .flatMap(path =>
      ctx
        .sourceFile(path)
        .statements.filter(
          (st): st is ts.TypeAliasDeclaration =>
            ts.isTypeAliasDeclaration(st) && st.name.text.endsWith('RejectCode'),
        )
        .map(alias => ({ path, alias })),
    )
}

/** The oracle unions that are open, or name a code outside `classified`. */
function unregisteredUnions(
  ctx: RepoInvariantContext,
  classified: (code: string) => boolean,
): string[] {
  return oracleUnions(ctx).flatMap(({ path, alias }) => {
    const at = `${path}: ${alias.name.text}`
    const members = unionMembers(ctx, path, alias.type, true)
    if (members.includes(OPEN_MEMBER) || members.length === 0)
      return [`${at} is not a closed union of string literals; spell every code it may hold`]
    const missing = [...new Set(members)].filter(m => !classified(m))
    return missing.length === 0
      ? []
      : [
          `${at} has codes no registry under ${REGISTRY_DIR} classifies totally: ${missing.join(', ')}; ` +
            `list each in one table under \`satisfies Record<${alias.name.text}, ...>\``,
        ]
  })
}

const ORACLE = `export type DemoRejectCode = keyof typeof GAPS | 'demo_safe'
const GAPS = { demo_gap: 'no evidence' } as const
export const judge = (safe: boolean): string => (safe ? 'demo_safe' : 'demo_gap')
`
const registryOf = (
  kernelType: string,
): string => `import type { DemoRejectCode } from '../../../kernel/oracles/demo.ts'
import type { NonRefutedRejectClass, OracleRejectCodes, RefutedReading } from './types.ts'
const REFUTED = { demo_safe: 'target_safe' } as const satisfies Partial<Record<DemoRejectCode, RefutedReading>>
const KERNEL = { demo_gap: 'inconclusive', support_only: 'script_defect' } as const satisfies ${kernelType}
export const DEMO: OracleRejectCodes = { registry: 'demo', kernel: KERNEL, host: {}, refuted: REFUTED }
`

export const invariant: RepoInvariant = {
  id: 'kernel-reject-code-registry-totality',
  description:
    'every oracle *RejectCode union is closed and registered, and every oracle-emitted registry row is total over one ' +
    '(satisfies Record<...>)',
  check(ctx) {
    const emitted = oracleLiterals(ctx)
    const out: string[] = []
    let judged = 0
    const registered = new Set<string>()
    const totalAnywhere = new Set<string>()
    /** Codes whose own row is already a violation (named once, on the registry). */
    const reported = new Set<string>()
    for (const path of ctx.files(REGISTRY_DIR)) {
      if (!path.endsWith('.ts')) continue
      const rows = registryRows(ctx, path, JUDGED_TABLES)
      const total = totalMembers(ctx, path)
      for (const code of registryRows(ctx, path, ALL_TABLES)) registered.add(code)
      for (const code of total) totalAnywhere.add(code)
      const oracleRows = rows.filter(code => emitted.has(code))
      if (oracleRows.length === 0) continue
      judged += oracleRows.length
      for (const code of oracleRows)
        if (!total.has(code)) {
          reported.add(code)
          out.push(
            `${path}: ${code} (emitted by ${emitted.get(code)}) is in no kernel union this registry satisfies totally; ` +
              'add it to the oracle *RejectCode type and use `satisfies Record<<Oracle>RejectCode, ...>`',
          )
        }
    }
    out.push(
      ...unregisteredUnions(
        ctx,
        code => reported.has(code) || (registered.has(code) && totalAnywhere.has(code)),
      ),
    )
    if (judged === 0) out.push(`extractor found no oracle-emitted row under ${REGISTRY_DIR}`)
    return out
  },
  fixtures: {
    clean: {
      [`${ORACLE_DIR}/demo.ts`]: ORACLE,
      [`${REGISTRY_DIR}/demo.ts`]: registryOf(
        'Record<Exclude<DemoRejectCode, keyof typeof REFUTED>, NonRefutedRejectClass> & Record<string, NonRefutedRejectClass>',
      ),
    },
    violating: {
      [`${ORACLE_DIR}/demo.ts`]: ORACLE,
      [`${REGISTRY_DIR}/demo.ts`]: registryOf('Record<string, NonRefutedRejectClass>'),
    },
  },
}
