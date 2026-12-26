/**
 * A closed union read by a partial `switch` loses arms silently: the KIS replay gate answered `default: return false` for
 * a kernel arm added after it was written, so a capsule citing that arm was refused with no compile error. Three shapes
 * are flagged (AST, no baseline):
 *
 *  1. `default: return false` in the replay decoders (`src/server/verify/replay/`). They gate untrusted records against
 *     kernel unions: read the tag with `closedTagOf` (`kis-closed-tags.ts`), refuse `unrecognized` by name, end with
 *     `assertNever`.
 *  2. A `switch` over a value declared as a closed kernel / replay / premise union (or its discriminant) that names only
 *     some arms, or whose `default` is no never-check: end it with `assertNever`. A switch naming every arm without a
 *     `default` passes. The declared type is resolved by syntax alone (an annotated parameter or variable, `T['kind']`,
 *     `NonNullable<T>`, an import alias): an inferred type is not judged.
 *  3. `instanceof BrokerDenied` (import aliases included) outside `broker-denial.ts`: ask `isBrokerDenied` or
 *     `classifyBrokerFailure`.
 *
 * A closed module is any file of the kernel or the replay decoders, or one tagged `// @closed-union` in its header comment.
 * A tag below the first statement is flagged, as it would close nothing.
 *
 * Kernel files declare the unions but are not judged here (the kernel has its own review lane).
 */
import ts from 'typescript-v6'
import type { RepoInvariant, RepoInvariantContext } from '../check-repo-invariants.mts'
import { unwrapExpression } from '../lib/ts-unwrap-expression.mts'

const SERVER = 'src/server/'
const KERNEL = 'src/server/kernel/'
const REPLAY = 'src/server/verify/replay/'
const CLASSIFIER = 'src/server/boundary/transport/broker-denial.ts'
const DENIED = 'BrokerDenied'
/** Directories whose exported unions are all closed vocabularies. Any other module declares itself with {@link TAG}. */
const CLOSED_SCOPES = [KERNEL, REPLAY] as const
/** The file tag: alone on a comment line above the first statement (`// @closed-union`). Never list files here. */
const TAG = '@closed-union'

/** A closed union: the property its arms are told apart by (`null`: a union of string literals) and every tag. */
interface ClosedUnion {
  readonly discriminant: string | null
  readonly tags: ReadonlySet<string>
}
type UnionIndex = ReadonlyMap<string, readonly ClosedUnion[]>
/** A declared type reference: the union's name, and the member read off it (`T['kind']`). */
interface TypeRef {
  readonly name: string
  readonly member: string | null
}

const DISCRIMINANTS = ['kind', 'family', 'dimension', 'plane'] as const

function literalTags(type: ts.TypeNode | undefined): readonly string[] | null {
  if (type === undefined) return null
  const arms = ts.isUnionTypeNode(type) ? type.types : [type]
  const tags = arms.flatMap(a =>
    ts.isLiteralTypeNode(a) && ts.isStringLiteral(a.literal) ? [a.literal.text] : [],
  )
  return tags.length === arms.length ? tags : null
}

function closedUnionOf(type: ts.TypeNode): ClosedUnion | null {
  if (!ts.isUnionTypeNode(type)) return null
  const literals = literalTags(type)
  if (literals !== null) return { discriminant: null, tags: new Set(literals) }
  for (const discriminant of DISCRIMINANTS) {
    const perArm = type.types.map(arm => {
      if (!ts.isTypeLiteralNode(arm)) return null
      const member = arm.members.find(
        (m): m is ts.PropertySignature =>
          ts.isPropertySignature(m) && ts.isIdentifier(m.name) && m.name.text === discriminant,
      )
      return literalTags(member?.type)
    })
    if (perArm.every(tags => tags !== null)) return { discriminant, tags: new Set(perArm.flat()) }
  }
  return null
}

/** Whether a comment line of `text` holds the tag and nothing else (prose that mentions it is no tag). */
function hasTagLine(text: string): boolean {
  return text.split('\n').some(line => {
    const l = line.trim()
    return l === `// ${TAG}` || l === `/** ${TAG} */` || l === `* ${TAG}`
  })
}

type TagPlace = 'header' | 'misplaced' | 'none'

function tagPlace(text: string): TagPlace {
  if (!text.includes(TAG) || !hasTagLine(text)) return 'none'
  const headerEnd = ts.getLeadingCommentRanges(text, 0)?.at(-1)?.end ?? 0
  return hasTagLine(text.slice(0, headerEnd)) ? 'header' : 'misplaced'
}

function closedUnions(ctx: RepoInvariantContext, closed: ReadonlySet<string>): UnionIndex {
  const index = new Map<string, ClosedUnion[]>()
  for (const rel of closed) {
    for (const s of ctx.sourceFile(rel).statements) {
      const union = ts.isTypeAliasDeclaration(s) ? closedUnionOf(s.type) : null
      if (union === null) continue
      const { name } = s as ts.TypeAliasDeclaration
      index.set(name.text, [...(index.get(name.text) ?? []), union])
    }
  }
  return index
}

/** Local name -> exported name of everything `rel` imports from a closed module, plus its own declarations. */
function closedNames(
  ctx: RepoInvariantContext,
  rel: string,
  closed: ReadonlySet<string>,
): ReadonlyMap<string, string> {
  const names = new Map<string, string>()
  const resolved = new Map(ctx.imports(rel).map(e => [e.specifier, e.isLocal ? e.resolved : null]))
  for (const s of ctx.sourceFile(rel).statements) {
    if (ts.isTypeAliasDeclaration(s) && closed.has(rel)) names.set(s.name.text, s.name.text)
    if (!ts.isImportDeclaration(s) || !ts.isStringLiteral(s.moduleSpecifier)) continue
    const from = resolved.get(s.moduleSpecifier.text)
    const bindings = s.importClause?.namedBindings
    if (!from || !closed.has(from)) continue
    if (bindings === undefined || !ts.isNamedImports(bindings)) continue
    for (const e of bindings.elements) names.set(e.name.text, (e.propertyName ?? e.name).text)
  }
  return names
}

function typeRefOf(type: ts.TypeNode): TypeRef | null {
  if (ts.isParenthesizedTypeNode(type)) return typeRefOf(type.type)
  if (ts.isIndexedAccessTypeNode(type)) {
    const base = typeRefOf(type.objectType)
    const [member] = literalTags(type.indexType) ?? []
    return base === null || base.member !== null || member === undefined
      ? null
      : { ...base, member }
  }
  if (!ts.isTypeReferenceNode(type) || !ts.isIdentifier(type.typeName)) return null
  const [inner] = type.typeArguments ?? []
  if (type.typeName.text === 'NonNullable' && inner !== undefined) return typeRefOf(inner)
  return { name: type.typeName.text, member: null }
}

/** The annotated type of the nearest binding of `id`; `null` when that binding carries no annotation. */
function declaredType(id: ts.Identifier): ts.TypeNode | null {
  const binds = (d: ts.VariableDeclaration | ts.ParameterDeclaration): boolean =>
    ts.isIdentifier(d.name)
      ? d.name.text === id.text
      : d.name.elements.some(
          e => ts.isBindingElement(e) && ts.isIdentifier(e.name) && e.name.text === id.text,
        )
  const typeOf = (d: ts.VariableDeclaration | ts.ParameterDeclaration): ts.TypeNode | null =>
    ts.isIdentifier(d.name) ? (d.type ?? null) : null
  for (let scope: ts.Node | undefined = id.parent; scope !== undefined; scope = scope.parent) {
    if (ts.isFunctionLike(scope)) {
      const param = scope.parameters.find(binds)
      if (param !== undefined) return typeOf(param)
    }
    const lists: ts.VariableDeclarationList[] = []
    if (ts.isBlock(scope) || ts.isSourceFile(scope) || ts.isCaseOrDefaultClause(scope)) {
      for (const s of scope.statements) if (ts.isVariableStatement(s)) lists.push(s.declarationList)
    } else if (
      ts.isForStatement(scope) ||
      ts.isForOfStatement(scope) ||
      ts.isForInStatement(scope)
    ) {
      if (scope.initializer && ts.isVariableDeclarationList(scope.initializer))
        lists.push(scope.initializer)
    }
    const decl = lists.flatMap(l => [...l.declarations]).find(binds)
    if (decl !== undefined) return typeOf(decl)
  }
  return null
}

/** The closed unions the switched expression is declared as (several when kernel modules share a type name). */
function switchedUnions(
  expression: ts.Expression,
  names: ReadonlyMap<string, string>,
  index: UnionIndex,
): readonly ClosedUnion[] {
  const e = unwrapExpression(expression)
  const base = unwrapExpression(ts.isPropertyAccessExpression(e) ? e.expression : e)
  if (!ts.isIdentifier(base)) return []
  const type = declaredType(base)
  const ref = type === null ? null : typeRefOf(type)
  const exported = ref === null ? undefined : names.get(ref.name)
  if (ref === null || exported === undefined) return []
  const read = ts.isPropertyAccessExpression(e) ? e.name.text : null
  if (read !== null && ref.member !== null) return []
  return (index.get(exported) ?? []).filter(u => u.discriminant === (read ?? ref.member))
}

/** The default arm proves exhaustiveness: it hands the value to an `assertNever*` or a `never`-typed binding. */
function isNeverCheck(clause: ts.DefaultClause, neverFns: ReadonlySet<string>): boolean {
  let proven = false
  const visit = (n: ts.Node): void => {
    if (ts.isCallExpression(n) && ts.isIdentifier(n.expression)) {
      const { text } = n.expression
      if (text.startsWith('assertNever') || neverFns.has(text)) proven = true
    }
    if (ts.isVariableDeclaration(n) && n.type?.kind === ts.SyntaxKind.NeverKeyword) proven = true
    if (!proven) ts.forEachChild(n, visit)
  }
  visit(clause)
  return proven
}

/** Functions of the file whose first parameter is `never`. */
function neverFunctions(sf: ts.SourceFile): ReadonlySet<string> {
  return new Set(
    sf.statements.flatMap(s =>
      ts.isFunctionDeclaration(s) &&
      s.name !== undefined &&
      s.parameters[0]?.type?.kind === ts.SyntaxKind.NeverKeyword
        ? [s.name.text]
        : [],
    ),
  )
}

function returnsFalse(clause: ts.DefaultClause): boolean {
  const [first] = clause.statements
  const only = first && ts.isBlock(first) ? first.statements[0] : first
  return (
    only !== undefined &&
    ts.isReturnStatement(only) &&
    only.expression !== undefined &&
    unwrapExpression(only.expression).kind === ts.SyntaxKind.FalseKeyword
  )
}

function deniedNames(sf: ts.SourceFile): ReadonlySet<string> {
  const names = new Set([DENIED])
  for (const s of sf.statements) {
    const bindings = ts.isImportDeclaration(s) ? s.importClause?.namedBindings : undefined
    if (bindings === undefined || !ts.isNamedImports(bindings)) continue
    for (const e of bindings.elements)
      if ((e.propertyName ?? e.name).text === DENIED) names.add(e.name.text)
  }
  return names
}

function check(ctx: RepoInvariantContext): readonly string[] {
  const files = ctx.files('src').filter(f => f.startsWith(SERVER) && /\.[cm]?tsx?$/.test(f))
  const tags = new Map(files.map(f => [f, tagPlace(ctx.read(f))]))
  const closed = new Set(
    files.filter(f => CLOSED_SCOPES.some(d => f.startsWith(d)) || tags.get(f) === 'header'),
  )
  const index = closedUnions(ctx, closed)
  if (index.size === 0) return [`no closed union found under ${KERNEL}`]
  const out = files
    .filter(f => tags.get(f) === 'misplaced' && !closed.has(f))
    .map(f => `${f} ${TAG} below the first statement closes nothing: move it to the file header`)
  for (const rel of files) {
    if (rel.startsWith(KERNEL)) continue
    const text = ctx.read(rel)
    const judgesDenied = rel !== CLASSIFIER && text.includes(DENIED) && text.includes('instanceof')
    if (!judgesDenied && !text.includes('switch')) continue
    const sf = ctx.sourceFile(rel)
    const at = (n: ts.Node): string =>
      `${rel}:${sf.getLineAndCharacterOfPosition(n.getStart(sf)).line + 1}`
    const names = closedNames(ctx, rel, closed)
    const neverFns = neverFunctions(sf)
    const denied = deniedNames(sf)
    const judgeSwitch = (n: ts.SwitchStatement): void => {
      const clause = n.caseBlock.clauses.find(ts.isDefaultClause)
      if (rel.startsWith(REPLAY) && clause !== undefined && returnsFalse(clause)) {
        out.push(
          `${at(clause)} \`default: return false\` in a replay decoder: use closedTagOf + assertNever`,
        )
        return
      }
      const unions = switchedUnions(n.expression, names, index)
      if (unions.length === 0 || (clause !== undefined && isNeverCheck(clause, neverFns))) return
      const cases = new Set(
        n.caseBlock.clauses.flatMap(c =>
          ts.isCaseClause(c) && ts.isStringLiteralLike(c.expression) ? [c.expression.text] : [],
        ),
      )
      const missing = unions.map(u => [...u.tags].filter(t => !cases.has(t)))
      if (clause === undefined && missing.some(m => m.length === 0)) return
      const [first] = missing.sort((a, b) => a.length - b.length)
      const gap = first && first.length > 0 ? ` (unnamed: ${first.join(', ')})` : ''
      out.push(`${at(n)} partial switch over a closed union${gap}: name every arm and assertNever`)
    }
    const visit = (n: ts.Node): void => {
      if (ts.isSwitchStatement(n)) judgeSwitch(n)
      if (
        judgesDenied &&
        ts.isBinaryExpression(n) &&
        n.operatorToken.kind === ts.SyntaxKind.InstanceOfKeyword
      ) {
        const right = unwrapExpression(n.right)
        const name = ts.isPropertyAccessExpression(right) ? right.name : right
        if (ts.isIdentifier(name) && denied.has(name.text))
          out.push(`${at(n)} ad-hoc instanceof ${DENIED}: use isBrokerDenied (${CLASSIFIER})`)
      }
      ts.forEachChild(n, visit)
    }
    visit(sf)
  }
  return out
}

const UNIONS = {
  'src/server/kernel/move.ts':
    "export type Move = { readonly kind: 'attach' } | { readonly kind: 'seize' } | { readonly kind: 'birth' }\n" +
    "export type Verdict = 'pass' | 'fail'\n",
  [CLASSIFIER]:
    "import { BrokerDenied } from './broker-types.ts'\n" +
    'export const isBrokerDenied = (e: unknown) => e instanceof BrokerDenied\n',
  'src/server/engine/stop-cause.ts':
    "// @closed-union\nexport type StopCause = { readonly kind: 'ended' } | { readonly kind: 'lost' }\n",
  'src/server/engine/untagged.ts':
    "export type Loose = { readonly kind: 'ended' } | { readonly kind: 'lost' }\n",
  'src/server/boundary/transport/broker-types.ts': 'export class BrokerDenied extends Error {}\n',
}

export const invariant: RepoInvariant = {
  id: 'closed-union-exhaustiveness',
  description:
    'closed kernel / replay / premise unions are read exhaustively (closedTagOf / assertNever, never a silent ' +
    'default), and a broker refusal is classified only by broker-denial.ts',
  check,
  fixtures: {
    clean: {
      ...UNIONS,
      'src/server/verify/replay/gate.ts':
        "import type { Move } from '../../kernel/move.ts'\n" +
        "const MOVES: Record<Move['kind'], true> = { attach: true, seize: true, birth: true }\n" +
        'export function gate(v: any): boolean {\n  const tag = closedTagOf(MOVES, v.kind)\n' +
        "  switch (tag) { case 'attach': case 'seize': case 'birth': return true\n" +
        "    case 'unrecognized': return false\n default: return assertNever(tag) }\n}\n",
      'src/server/verify/reader.ts':
        "import type { Move, Verdict } from '../kernel/move.ts'\n" +
        'export function total(m: Move): number {\n' +
        "  switch (m.kind) { case 'attach': return 1\n case 'seize': return 2\n case 'birth': return 3\n" +
        '    default: return assertNever(m) }\n}\n' +
        'export function named(v: Verdict): number {\n' +
        "  switch (v) { case 'pass': return 1\n case 'fail': return 0 }\n}\n" +
        'export function open(word: string): boolean {\n' +
        "  switch (word) { case 'attach': return true\n default: return false }\n}\n" +
        'export const refused = (e: unknown) => isBrokerDenied(e)\n',
      'src/server/engine/stop-reader.ts':
        "import type { StopCause } from './stop-cause.ts'\nimport type { Loose } from './untagged.ts'\n" +
        'export function total(c: StopCause): number {\n' +
        "  switch (c.kind) { case 'ended': return 1\n case 'lost': return 2\n default: return assertNever(c) }\n}\n" +
        'export function loose(c: Loose): boolean {\n' +
        "  switch (c.kind) { case 'ended': return true\n default: return false }\n}\n",
    },
    violating: {
      ...UNIONS,
      'src/server/verify/reader.ts':
        "import type { Move as M } from '../kernel/move.ts'\n" +
        'export function partial(m: M): boolean {\n' +
        "  switch (m.kind) { case 'attach': return true\n default: return false }\n}\n",
      'src/server/engine/stop-reader.ts':
        "import type { StopCause } from './stop-cause.ts'\n" +
        'export function partial(c: StopCause): boolean {\n' +
        "  switch (c.kind) { case 'ended': return true\n default: return false }\n}\n",
    },
  },
}
