/**
 * The confirmation kernel's wire plane keeps its closed shapes (zero baseline, no debt table):
 *  - `shared-truncated`: `WireLeafExtraction` is a union whose arms each fix `truncated` to a literal `true` / `false`. A
 *    `truncated: boolean` beside the leaves lets a reader take a cut leaf set for the whole message.
 *  - `untagged-opaque`: a `bodyFormat: 'opaque'` (object literal or type member) sits beside a `kind` tag, and no type
 *    member mixes `'opaque'` with decoded formats. An untagged one reads as "no leaves", i.e. a proven absence.
 *  - `bare-numeral`: the wire-plane modules ({@link NUMERAL_FILES}) spell a decoded scalar only through `wireNumeral`, never
 *    `String(leaf)`, `leaf.toString()` or `${leaf}` alone. The rule has no type information, so it bans these spellings for
 *    every plain identifier there; a string needs none of them and a boolean has two literals.
 */
import ts from 'typescript-v6'
import type { RepoInvariant, RepoInvariantContext } from '../check-repo-invariants.mts'
import { unwrapExpression } from '../lib/ts-unwrap-expression.mts'

const ROOT = 'src/server/kernel'
const LEAVES = `${ROOT}/wire-leaves.ts`
const DISPATCH = `${ROOT}/wire-body-dispatch.ts`
const NUMERAL_FILES: readonly string[] = [
  LEAVES,
  DISPATCH,
  `${ROOT}/support/response-leaves.ts`,
  `${ROOT}/oracles/header-contract.ts`,
  `${ROOT}/invariants/crypto-forgery.ts`,
]
/** The one function that may spell a number, in its home module. */
const MINT = 'wireNumeral'

const at = (rel: string, sf: ts.SourceFile, n: ts.Node): string =>
  `${rel}:${sf.getLineAndCharacterOfPosition(n.getStart(sf)).line + 1}`

const nameOf = (n: ts.PropertyName | undefined): string | null =>
  n && (ts.isIdentifier(n) || ts.isStringLiteralLike(n)) ? n.text : null

const isBooleanLiteralType = (t: ts.TypeNode | undefined): boolean =>
  t !== undefined &&
  ts.isLiteralTypeNode(t) &&
  (t.literal.kind === ts.SyntaxKind.TrueKeyword || t.literal.kind === ts.SyntaxKind.FalseKeyword)

const isOpaqueType = (t: ts.TypeNode): boolean =>
  ts.isLiteralTypeNode(t) && ts.isStringLiteral(t.literal) && t.literal.text === 'opaque'

function sharedTruncated(ctx: RepoInvariantContext): string[] {
  const sf = ctx.sourceFile(LEAVES)
  const decl = sf.statements.find(
    (s): s is ts.TypeAliasDeclaration | ts.InterfaceDeclaration =>
      (ts.isTypeAliasDeclaration(s) || ts.isInterfaceDeclaration(s)) &&
      s.name.text === 'WireLeafExtraction',
  )
  if (!decl) return [`${LEAVES}: no \`WireLeafExtraction\` declaration to check (fail closed)`]
  if (!ts.isTypeAliasDeclaration(decl) || !ts.isUnionTypeNode(decl.type))
    return [
      `${at(LEAVES, sf, decl)} shared-truncated: \`WireLeafExtraction\` must be a tagged union`,
    ]
  // An arm may intersect a named base, so a shared `truncated` could hide in any interface of the module.
  const out: string[] = []
  const visit = (n: ts.Node): void => {
    if (
      ts.isPropertySignature(n) &&
      nameOf(n.name) === 'truncated' &&
      (n.questionToken !== undefined || !isBooleanLiteralType(n.type))
    )
      out.push(
        `${at(LEAVES, sf, n)} shared-truncated: give each \`WireLeafExtraction\` arm a literal \`truncated\`, ` +
          'never a shared `boolean`',
      )
    ts.forEachChild(n, visit)
  }
  visit(sf)
  return out
}

function untaggedOpaque(rel: string, sf: ts.SourceFile): string[] {
  const out: string[] = []
  const flag = (n: ts.Node): void => {
    out.push(
      `${at(rel, sf, n)} untagged-opaque: \`bodyFormat: 'opaque'\` needs its own arm with a \`kind\` tag`,
    )
  }
  const visit = (n: ts.Node): void => {
    if (ts.isObjectLiteralExpression(n)) {
      const tagged = n.properties.some(p => nameOf(p.name) === 'kind')
      for (const p of n.properties) {
        if (!ts.isPropertyAssignment(p) || nameOf(p.name) !== 'bodyFormat') continue
        const v = unwrapExpression(p.initializer)
        if (!tagged && ts.isStringLiteralLike(v) && v.text === 'opaque') flag(p)
      }
    }
    if (ts.isTypeLiteralNode(n) || ts.isInterfaceDeclaration(n)) {
      const tagged = n.members.some(m => nameOf(m.name) === 'kind')
      for (const m of n.members) {
        if (!ts.isPropertySignature(m) || nameOf(m.name) !== 'bodyFormat' || !m.type) continue
        const mixed = ts.isUnionTypeNode(m.type) && m.type.types.some(isOpaqueType)
        if (mixed || (!tagged && isOpaqueType(m.type))) flag(m)
      }
    }
    ts.forEachChild(n, visit)
  }
  visit(sf)
  return out
}

/** The plain identifier a `String(x)` / `x.toString()` / `${x}`-only template spells, else `null`. */
function spelledIdentifier(n: ts.Node): string | null {
  const id = (e: ts.Expression | undefined): string | null => {
    const u = e && unwrapExpression(e)
    return u && ts.isIdentifier(u) ? u.text : null
  }
  if (ts.isTemplateExpression(n)) {
    const [only, ...rest] = n.templateSpans
    return n.head.text === '' && rest.length === 0 && only?.literal.text === ''
      ? id(only.expression)
      : null
  }
  if (!ts.isCallExpression(n)) return null
  const callee = unwrapExpression(n.expression)
  if (ts.isIdentifier(callee)) return callee.text === 'String' ? id(n.arguments[0]) : null
  return ts.isPropertyAccessExpression(callee) &&
    callee.name.text === 'toString' &&
    n.arguments.length === 0
    ? id(callee.expression)
    : null
}

function bareNumerals(rel: string, sf: ts.SourceFile): string[] {
  const out: string[] = []
  const visit = (n: ts.Node): void => {
    if (
      rel === DISPATCH &&
      ts.isVariableDeclaration(n) &&
      ts.isIdentifier(n.name) &&
      n.name.text === MINT
    )
      return
    const name = spelledIdentifier(n)
    if (name !== null)
      out.push(
        `${at(rel, sf, n)} bare-numeral: spell \`${name}\` through \`${MINT}\` (${DISPATCH})`,
      )
    ts.forEachChild(n, visit)
  }
  visit(sf)
  return out
}

function check(ctx: RepoInvariantContext): string[] {
  const out = sharedTruncated(ctx)
  for (const rel of ctx.files(ROOT)) {
    if (!rel.endsWith('.ts') || !ctx.read(rel).includes('bodyFormat')) continue
    out.push(...untaggedOpaque(rel, ctx.sourceFile(rel)))
  }
  for (const rel of NUMERAL_FILES) out.push(...bareNumerals(rel, ctx.sourceFile(rel)))
  return out
}

const CLEAN_DISPATCH = [
  'export const wireNumeral = (n) => String(n) as WireNumeral',
  "export const leaf = (x) => (typeof x === 'number' ? wireNumeral(x) : x ? 'true' : 'false')",
  'export const path = (key) => `json:${key}`',
  '',
].join('\n')
const CLEAN_LEAVES = [
  'interface Base { readonly leaves: readonly string[] }',
  'export type WireLeafExtraction =',
  "  | (Base & { readonly kind: 'complete'; readonly truncated: false; readonly bodyFormat: 'json' })",
  "  | (Base & { readonly kind: 'opaque'; readonly truncated: false; readonly bodyFormat: 'opaque' })",
  "export const cut = { kind: 'opaque_cut', leaves: [], bodyFormat: 'opaque', truncated: true }",
  "export const reads = (set) => set.bodyFormat === 'opaque'",
  '',
].join('\n')
const EMPTY = 'export {}\n'
const REST = Object.fromEntries(
  NUMERAL_FILES.filter(f => f !== LEAVES && f !== DISPATCH).map(f => [f, EMPTY]),
)

export const invariant: RepoInvariant = {
  id: 'kernel-wire-plane-invariants',
  description:
    'kernel wire leaves keep tagged cut / opaque arms and spell numbers only through wireNumeral',
  check,
  fixtures: {
    clean: { ...REST, [DISPATCH]: CLEAN_DISPATCH, [LEAVES]: CLEAN_LEAVES },
    violating: {
      ...REST,
      [DISPATCH]: [
        CLEAN_DISPATCH,
        'export const a = (numLeaf) => String(numLeaf)',
        'export const b = (numLeaf) => numLeaf.toString()',
        'export const c = (numLeaf) => `${numLeaf}`',
        '',
      ].join('\n'),
      [LEAVES]: [
        "interface Base { readonly truncated: boolean; readonly bodyFormat: 'json' | 'opaque' }",
        "export type WireLeafExtraction = (Base & { kind: 'a' }) | (Base & { kind: 'b' })",
        "export const untagged = { leaves: [], bodyFormat: 'opaque' }",
        '',
      ].join('\n'),
    },
  },
}
