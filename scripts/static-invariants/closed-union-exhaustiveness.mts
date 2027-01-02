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
 *  4. In the projector builders, `firstRoleArm` (it drops every later bound exchange), and a `RoleArm` told apart by
 *     comparing its `kind` with `one` or `several` instead of a `switch` over its three arms.
 *  5. In the prove host, `param === 'a' ? 'a' : 'b'` over a raw param read: a misspelled value passes as `'b'`.
 *  6. In a persisted-capsule gate (`kis-*.ts`), one function that compares an `unknown` value's tag with several literals
 *     which are some, not all, arms of a closed union: a capsule citing an unnamed arm is refused in silence. Read the tag
 *     with `closedTagOf` and end with `assertNever`. A comparison naming every arm passes until the union grows.
 *
 * A closed module is any file of the kernel or the replay decoders, one tagged `// @closed-union` in its header comment, or one of
 * {@link CLOSED_MODULES}.
 * A tag below the first statement is flagged, as it would close nothing.
 *
 * Kernel files declare the unions but are not judged here (the kernel has its own review lane).
 */
import ts from 'typescript-v6'
import type { FileScan, RepoInvariant, RepoInvariantContext } from '../check-repo-invariants.mts'
import { unwrapExpression } from '../lib/ts-unwrap-expression.mts'

const SERVER = 'src/server/'
const KERNEL = 'src/server/kernel/'
const REPLAY = 'src/server/verify/replay/'
const CLASSIFIER = 'src/server/boundary/transport/broker-denial.ts'
const DENIED = 'BrokerDenied'
/** Directories whose exported unions are all closed vocabularies. Any other module declares itself with {@link TAG}. */
const CLOSED_SCOPES = [KERNEL, REPLAY] as const
/** The file tag: alone on a comment line above the first statement (`// @closed-union`). Prefer it to a list entry. */
const TAG = '@closed-union'
/**
 * Shrink-only: closed vocabularies whose module carries no {@link TAG} yet. A module that gains the tag leaves this list
 * (`tests/tsaf-wA2-disc-orch-engine.test.ts`); a new closed module takes the tag.
 */
export const CLOSED_MODULES: readonly string[] = [
  'src/server/boundary/browser/cross-site-cdp-witness.ts', // CrossSiteMessageLog, WitnessFrameGap
  'src/server/boundary/browser/scoped-browser-types.ts', // AttestedCalls
  'src/server/boundary/transport/persona-principal-vetoes.ts', // CustodyDenialCode
  'src/server/core/coverage/surface-ledger-types.ts', // ProofSettlementState
  'src/server/core/ports/browser-witness.ts', // CrossSiteWireLog
  'src/server/runtime/lab/lab-db-anchor.ts', // AdminDbLogin
  'src/server/runtime/llm/provider-core-errors.ts', // FrameFailure
  'src/server/verify/coding-prove/prove-oracle-routing.ts', // RoleArm
]
/** The persisted-capsule gates (rule 6). */
const GATES = `${REPLAY}kis-`
const PROVE_HOST = 'src/server/verify/coding-prove/'
const BUILDERS = `${PROVE_HOST}projector/builders/`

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

/** The strings of same-file `const X = [...] as const` behind `(typeof X)[number]`. */
function constListTags(type: ts.TypeNode): readonly string[] | null {
  if (!ts.isIndexedAccessTypeNode(type) || type.indexType.kind !== ts.SyntaxKind.NumberKeyword)
    return null
  const of = ts.isParenthesizedTypeNode(type.objectType) ? type.objectType.type : type.objectType
  if (!ts.isTypeQueryNode(of) || !ts.isIdentifier(of.exprName)) return null
  const { text } = of.exprName
  for (const s of type.getSourceFile().statements) {
    if (!ts.isVariableStatement(s)) continue
    const list = s.declarationList.declarations.find(
      d => ts.isIdentifier(d.name) && d.name.text === text,
    )?.initializer
    const items = list && unwrapExpression(list)
    if (items && ts.isArrayLiteralExpression(items) && items.elements.every(ts.isStringLiteral))
      return items.elements.map(e => (e as ts.StringLiteral).text)
  }
  return null
}

function closedUnionOf(type: ts.TypeNode): ClosedUnion | null {
  const listed = constListTags(type)
  if (listed !== null) return { discriminant: null, tags: new Set(listed) }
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

/** A {@link ClosedUnion} as it is stored and as it stands in a scan's id. */
interface UnionText {
  readonly discriminant: string | null
  readonly tags: readonly string[]
}
const textOfUnion = ({ discriminant, tags }: ClosedUnion): UnionText => ({
  discriminant,
  tags: [...tags],
})
const unionOfText = ({ discriminant, tags }: UnionText): ClosedUnion => ({
  discriminant,
  tags: new Set(tags),
})

/** The closed unions one file declares, by name. */
const declaredUnions: FileScan<(readonly [string, UnionText])[]> = (_rel, _text, sourceFile) =>
  sourceFile().statements.flatMap(s => {
    const union = ts.isTypeAliasDeclaration(s) ? closedUnionOf(s.type) : null
    return union === null
      ? []
      : [[(s as ts.TypeAliasDeclaration).name.text, textOfUnion(union)] as const]
  })

function closedUnions(ctx: RepoInvariantContext, closed: ReadonlySet<string>): UnionIndex {
  const index = new Map<string, ClosedUnion[]>()
  for (const rel of closed)
    for (const [name, union] of ctx.scan(import.meta.url, 'unions', rel, declaredUnions))
      index.set(name, [...(index.get(name) ?? []), unionOfText(union)])
  return index
}

/** A type name of a file: declared there (`from` is null) or imported by name from the module `from`. */
interface TypeName {
  readonly local: string
  readonly exported: string
  readonly from: string | null
}

const typeNames: FileScan<TypeName[]> = (_rel, _text, sourceFile) =>
  sourceFile().statements.flatMap((s): TypeName[] => {
    if (ts.isTypeAliasDeclaration(s))
      return [{ local: s.name.text, exported: s.name.text, from: null }]
    if (!ts.isImportDeclaration(s) || !ts.isStringLiteral(s.moduleSpecifier)) return []
    const from = s.moduleSpecifier.text
    const bindings = s.importClause?.namedBindings
    if (bindings === undefined || !ts.isNamedImports(bindings)) return []
    return bindings.elements.map(e => ({
      local: e.name.text,
      exported: (e.propertyName ?? e.name).text,
      from,
    }))
  })

/** Local name -> the closed unions it can mean, for all `rel` imports from a closed module and its own declarations. */
function closedNames(
  ctx: RepoInvariantContext,
  rel: string,
  closed: ReadonlySet<string>,
  index: UnionIndex,
): UnionIndex {
  const names = new Map<string, readonly ClosedUnion[]>()
  const resolved = new Map(ctx.imports(rel).map(e => [e.specifier, e.isLocal ? e.resolved : null]))
  for (const { local, exported, from } of ctx.scan(import.meta.url, 'names', rel, typeNames)) {
    const module = from === null ? rel : resolved.get(from)
    if (module && closed.has(module)) names.set(local, index.get(exported) ?? [])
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
function switchedUnions(expression: ts.Expression, names: UnionIndex): readonly ClosedUnion[] {
  const e = unwrapExpression(expression)
  const base = unwrapExpression(ts.isPropertyAccessExpression(e) ? e.expression : e)
  if (!ts.isIdentifier(base)) return []
  const type = declaredType(base)
  const ref = type === null ? null : typeRefOf(type)
  if (ref === null) return []
  const read = ts.isPropertyAccessExpression(e) ? e.name.text : null
  if (read !== null && ref.member !== null) return []
  return (names.get(ref.name) ?? []).filter(u => u.discriminant === (read ?? ref.member))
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

const stringOf = (e: ts.Expression): string | null => {
  const x = unwrapExpression(e)
  return ts.isStringLiteralLike(x) ? x.text : null
}
const isEquality = (n: ts.Node): n is ts.BinaryExpression =>
  ts.isBinaryExpression(n) && n.operatorToken.kind === ts.SyntaxKind.EqualsEqualsEqualsToken
const calls = (e: ts.Expression, name: string): boolean => {
  const x = unwrapExpression(e)
  return ts.isCallExpression(x) && ts.isIdentifier(x.expression) && x.expression.text === name
}

/** Rule 4, one builder file. */
function roleArmReads(sf: ts.SourceFile, flag: (n: ts.Node, why: string) => void): void {
  const arms = new Set<string>()
  const index = (n: ts.Node): void => {
    if (ts.isVariableDeclaration(n) && n.initializer && ts.isIdentifier(n.name))
      if (calls(n.initializer, 'roleArmOf')) arms.add(n.name.text)
    ts.forEachChild(n, index)
  }
  index(sf)
  const readsArmKind = (e: ts.Expression): boolean => {
    const x = unwrapExpression(e)
    if (!ts.isPropertyAccessExpression(x) || x.name.text !== 'kind') return false
    const on = unwrapExpression(x.expression)
    return calls(on, 'roleArmOf') || (ts.isIdentifier(on) && arms.has(on.text))
  }
  const visit = (n: ts.Node): void => {
    if (ts.isCallExpression(n) && calls(n, 'firstRoleArm'))
      flag(n, '`firstRoleArm` drops every later bound exchange: read the slot through soleRoleArms')
    // `kind !== 'none'` asks only whether the slot is bound; naming `one` or `several` alone loses the other.
    const arm = ts.isBinaryExpression(n) && readsArmKind(n.left) ? stringOf(n.right) : null
    if (arm !== null && arm !== 'none')
      flag(n, 'partial read of a `RoleArm`: switch on its three arms and assertNever')
    ts.forEachChild(n, visit)
  }
  visit(sf)
}

/** `paramsOf(state)['x']`, `params.x`, `args['x']`: a param as the script spelled it. */
function isRawParam(e: ts.Expression): boolean {
  const x = unwrapExpression(e)
  if (!ts.isPropertyAccessExpression(x) && !ts.isElementAccessExpression(x)) return false
  const on = unwrapExpression(x.expression)
  if (calls(on, 'paramsOf')) return true
  const name = ts.isIdentifier(on) ? on.text : ts.isPropertyAccessExpression(on) ? on.name.text : ''
  return name === 'params' || name === 'args'
}
/** Rule 5: `raw === 'a' ? 'a' : 'b'`. */
function coercesParam(n: ts.Node): boolean {
  if (!ts.isConditionalExpression(n)) return false
  const test = unwrapExpression(n.condition)
  if (!isEquality(test) || !isRawParam(test.left)) return false
  const [asked, yes, no] = [test.right, n.whenTrue, n.whenFalse].map(stringOf)
  return asked !== null && asked === yes && no !== null
}

/** Rule 6, one gate file: every (function, value) whose compared tags are a strict part of some closed union. */
function partialTagGates(
  sf: ts.SourceFile,
  unions: readonly ClosedUnion[],
  flag: (n: ts.Node, why: string) => void,
): void {
  const judge = (fn: ts.SignatureDeclaration): void => {
    const unknowns = new Set(
      fn.parameters.flatMap(p =>
        p.type?.kind === ts.SyntaxKind.UnknownKeyword && ts.isIdentifier(p.name)
          ? [p.name.text]
          : [],
      ),
    )
    if (unknowns.size === 0) return
    const compared = new Map<string, { readonly at: ts.Node; readonly tags: Set<string> }>()
    const visit = (n: ts.Node): void => {
      const read = isEquality(n) ? unwrapExpression(n.left) : null
      const tag = isEquality(n) ? stringOf(n.right) : null
      if (read !== null && tag !== null && ts.isPropertyAccessExpression(read)) {
        let root: ts.Expression = read
        while (ts.isPropertyAccessExpression(root)) root = unwrapExpression(root.expression)
        const isTag = (DISCRIMINANTS as readonly string[]).includes(read.name.text)
        if (isTag && ts.isIdentifier(root) && unknowns.has(root.text)) {
          const slot = compared.get(read.getText(sf)) ?? { at: n, tags: new Set<string>() }
          slot.tags.add(tag)
          compared.set(read.getText(sf), slot)
        }
      }
      ts.forEachChild(n, visit)
    }
    visit(fn)
    for (const [read, { at, tags }] of compared) {
      if (tags.size < 2) continue
      const holding = unions.filter(
        u => u.discriminant !== null && [...tags].every(t => u.tags.has(t)),
      )
      if (holding.length === 0 || holding.some(u => u.tags.size === tags.size)) continue
      const missing = [...holding[0]!.tags].filter(t => !tags.has(t))
      flag(
        at,
        `\`${read}\` compared with some arms of a closed union (unnamed: ${missing.join(', ')}): use closedTagOf + assertNever`,
      )
    }
  }
  const visit = (n: ts.Node): void => {
    if (ts.isFunctionLike(n)) judge(n)
    ts.forEachChild(n, visit)
  }
  visit(sf)
}

const namesDenied = (rel: string, text: string): boolean =>
  rel !== CLASSIFIER && text.includes(DENIED) && text.includes('instanceof')

/** Whether `text` can hold anything to judge (a file that cannot is never parsed). */
const isJudged = (rel: string, text: string): boolean =>
  namesDenied(rel, text) ||
  rel.startsWith(PROVE_HOST) ||
  rel.startsWith(GATES) ||
  text.includes('switch')

/** What is wrong in one file that is no kernel file. `names`: its type names that mean closed unions; `all`: every union. */
function judgeFile(
  rel: string,
  text: string,
  sourceFile: () => ts.SourceFile,
  names: UnionIndex,
  all: readonly ClosedUnion[],
): string[] {
  const out: string[] = []
  const judgesDenied = namesDenied(rel, text)
  const inProveHost = rel.startsWith(PROVE_HOST)
  const sf = sourceFile()
  const at = (n: ts.Node): string =>
    `${rel}:${sf.getLineAndCharacterOfPosition(n.getStart(sf)).line + 1}`
  const flag = (n: ts.Node, why: string): void => void out.push(`${at(n)} ${why}`)
  if (rel.startsWith(BUILDERS)) roleArmReads(sf, flag)
  if (rel.startsWith(GATES)) partialTagGates(sf, all, flag)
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
    const unions = switchedUnions(n.expression, names)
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
    if (inProveHost && coercesParam(n))
      flag(n, 'coerces a raw param onto a closed union: a misspelled value must be refused')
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
  return out
}

function check(ctx: RepoInvariantContext): readonly string[] {
  const files = ctx.files('src').filter(f => f.startsWith(SERVER) && /\.[cm]?tsx?$/.test(f))
  const tags = new Map(files.map(f => [f, tagPlace(ctx.read(f))]))
  const closed = new Set(
    files.filter(
      f =>
        CLOSED_SCOPES.some(d => f.startsWith(d)) ||
        tags.get(f) === 'header' ||
        CLOSED_MODULES.includes(f),
    ),
  )
  const index = closedUnions(ctx, closed)
  if (index.size === 0) return [`no closed union found under ${KERNEL}`]
  const out = files
    .filter(f => tags.get(f) === 'misplaced' && !closed.has(f))
    .map(f => `${f} ${TAG} below the first statement closes nothing: move it to the file header`)
  for (const rel of files) {
    if (rel.startsWith(KERNEL) || !isJudged(rel, ctx.read(rel))) continue
    // What the scan reads of other files is part of its id: the unions its names mean, and every union for a gate.
    const names = [...closedNames(ctx, rel, closed, index)].map(
      ([name, unions]) => [name, unions.map(textOfUnion)] as const,
    )
    const all = rel.startsWith(GATES) ? [...index.values()].flat().map(textOfUnion) : []
    out.push(
      ...ctx.scan(import.meta.url, `judge:${JSON.stringify([names, all])}`, rel, (_, text, sf) =>
        judgeFile(
          rel,
          text,
          sf,
          new Map(names.map(([name, unions]) => [name, unions.map(unionOfText)])),
          all.map(unionOfText),
        ),
      ),
    )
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
  'src/server/kernel/standing.ts':
    "export type Standing<A> = { readonly kind: 'never' } | { readonly kind: 'revoked'; readonly by: A } | " +
    "{ readonly kind: 'expired' }\n",
  'src/server/boundary/transport/persona-principal-vetoes.ts':
    "const CODES = ['quarantined', 'degraded'] as const\nexport type CustodyDenialCode = (typeof CODES)[number]\n",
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
      'src/server/verify/replay/kis-standing.ts':
        'export const isStanding = (v: unknown): boolean =>\n' +
        "  isRec(v) && (v.kind === 'never' || v.kind === 'revoked' || v.kind === 'expired')\n" +
        "export const isNever = (v: unknown): boolean => isRec(v) && v.kind === 'never'\n",
      [`${BUILDERS}file.ts`]:
        'export function settle(state, modes) {\n' +
        "  const read = roleArmOf(state.exchanges, modes, 'probe')\n" +
        "  switch (read.kind) { case 'none': return gap()\n case 'one': return judge(read.arm)\n" +
        "    case 'several': return ambiguous(read)\n default: return assertNever(read) }\n}\n",
      [`${PROVE_HOST}variant.ts`]:
        "export const cls = (state) => declaredClassOf(paramsOf(state)['cls'])\n" +
        "export const op = (mode) => (mode === 'delete' ? 'delete' : 'read')\n",
      'src/server/engine/veto-reader.ts':
        "import type { CustodyDenialCode } from '../boundary/transport/persona-principal-vetoes.ts'\n" +
        'export function total(c: CustodyDenialCode): number {\n' +
        "  switch (c) { case 'quarantined': return 1\n case 'degraded': return 2 }\n}\n",
      [`${BUILDERS}bound.ts`]:
        "export const bound = (state, modes) => roleArmOf(state.exchanges, modes, 'probe').kind !== 'none'\n",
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
      'src/server/verify/replay/kis-standing.ts':
        'export const isStanding = (v: unknown): boolean =>\n' +
        "  isRec(v) && (v.kind === 'never' || (v.kind === 'revoked' && isStr(v.by)))\n",
      [`${BUILDERS}file.ts`]:
        "export const probeOf = (state, modes) => firstRoleArm(state.exchanges, modes, 'probe')\n",
      [`${BUILDERS}terminal.ts`]:
        'export function armOf(state, modes) {\n' +
        "  const read = roleArmOf(state.exchanges, modes, 'probe')\n" +
        "  return read.kind === 'one' ? read.arm : undefined\n}\n",
      [`${PROVE_HOST}variant.ts`]:
        "export const cls = (state) => (paramsOf(state)['cls'] === 'pollution' ? 'pollution' : 'assignment')\n",
      'src/server/engine/veto-reader.ts':
        "import type { CustodyDenialCode } from '../boundary/transport/persona-principal-vetoes.ts'\n" +
        'export function partial(c: CustodyDenialCode): boolean {\n' +
        "  switch (c) { case 'degraded': return true\n default: return false }\n}\n",
    },
  },
}
