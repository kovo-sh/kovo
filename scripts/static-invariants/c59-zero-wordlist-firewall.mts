/**
 * The scoped self-grant / resource RBAC kernel proves a role from structure, never from its name (AST, comments ignored):
 *
 *  - PURE files (the two oracles and their leaves, the scoped lattice, the scoped persona rank): no `RegExp`, no rank table, no
 *    role-vocabulary literal or role-keyed table entry, no string-literal comparison against a role-shaped read.
 *  - PRODUCERS (their premise builders and settlements): no rank table and no role-set check (wire codecs keep regex).
 *  - The value-import closure of both, and every importer of a legacy `ROLE_RANK` export: only the legacy modules of
 *    {@link LEGACY_RANK_MODULES} may read a rank table. The list is a ceiling: a new reader or importer fails, and an
 *    entry may leave the tree at any time.
 */
import { posix } from 'node:path'
import ts from 'typescript-v6'
import type { RepoInvariant, RepoInvariantContext } from '../check-repo-invariants.mts'

const SELF_GRANT_LEAVES = 'src/server/kernel/oracles/self-grant'
const PURE_ROOTS = [
  'src/server/kernel/oracles/self-role-grant.ts',
  'src/server/kernel/oracles/resource-scoped-rbac.ts',
  'src/server/kernel/support/scoped-capability-lattice.ts',
  'src/server/core/auth/scoped-persona-rank.ts',
] as const
const PRODUCERS = [
  'src/server/verify/coding-prove/prove-field-restriction-premises.ts',
  'src/server/verify/inline/live-resource-scoped-witnesses.ts',
  'src/server/verify/coding-prove/prove-self-grant-settlement.ts',
  'src/server/verify/coding-prove/prove-resource-rbac-settlement.ts',
] as const
const RANK_TABLES: ReadonlySet<string> = new Set(['ROLE_RANK', 'CANONICAL_RANK'])
/** Shrink-only: a module here covers the shards the move ledger split it into. */
const LEGACY_RANK_MODULES: ReadonlySet<string> = new Set([
  'src/server/composite-terminal.ts',
  'src/server/oracle-invariants.ts',
  'src/server/v8-oracle-families.ts',
  'src/server/v8-oracle-hydrate.ts',
])
/** Detector vocabulary: role words a structural kernel must never name. */
const ROLE_VOCAB: ReadonlySet<string> = new Set(
  (
    'owner admin administrator superadmin super_admin superuser root member members viewer editor guest manager ' +
    'moderator maintainer developer reporter staff collaborator contributor billing_admin org_admin'
  ).split(' '),
)
/** Role-shaped read names: a string-literal comparison against one of these is a role-set check. */
const ROLE_READ = /(^|_)(role|roles|rank|tier|persona|privilege|permission)s?$/i

type Tier = 'pure' | 'producer' | 'closure'

const EQUALITY: ReadonlySet<ts.SyntaxKind> = new Set([
  ts.SyntaxKind.EqualsEqualsEqualsToken,
  ts.SyntaxKind.ExclamationEqualsEqualsToken,
  ts.SyntaxKind.EqualsEqualsToken,
  ts.SyntaxKind.ExclamationEqualsToken,
])
const isRoleWord = (s: string): boolean => ROLE_VOCAB.has(s.trim().toLowerCase())
const readName = (e: ts.Expression): string | null =>
  ts.isIdentifier(e)
    ? e.text
    : ts.isPropertyAccessExpression(e)
      ? e.name.text
      : ts.isElementAccessExpression(e) && ts.isStringLiteralLike(e.argumentExpression)
        ? e.argumentExpression.text
        : null

/** String literals the file declares as literal types: closed ADT discriminants, unless they are role words. */
function declaredLiterals(sf: ts.SourceFile): ReadonlySet<string> {
  const out = new Set<string>()
  const visit = (n: ts.Node): void => {
    if (ts.isLiteralTypeNode(n) && ts.isStringLiteral(n.literal)) out.add(n.literal.text)
    ts.forEachChild(n, visit)
  }
  visit(sf)
  return out
}

/** `line what` of every construct banned at `tier`. */
function bannedSites(sf: ts.SourceFile, tier: Tier): string[] {
  const out: string[] = []
  const declared = declaredLiterals(sf)
  const hit = (n: ts.Node, what: string): void => {
    out.push(`${sf.getLineAndCharacterOfPosition(n.getStart(sf)).line + 1} ${what}`)
  }
  const roleSetCheck = (lit: ts.Expression, other: ts.Expression): string | null => {
    if (!ts.isStringLiteralLike(lit)) return null
    const name = readName(other)
    const roleRead = name !== null && ROLE_READ.test(name) && !declared.has(lit.text)
    return isRoleWord(lit.text) || roleRead ? lit.text : null
  }
  const visit = (n: ts.Node): void => {
    if (ts.isIdentifier(n) && RANK_TABLES.has(n.text)) hit(n, `rank table ${n.text}`)
    if (tier !== 'closure') {
      if (ts.isBinaryExpression(n) && EQUALITY.has(n.operatorToken.kind)) {
        const word = roleSetCheck(n.left, n.right) ?? roleSetCheck(n.right, n.left)
        if (word !== null) hit(n, `role-set check against '${word}'`)
      }
      if (
        ts.isCaseClause(n) &&
        ts.isStringLiteralLike(n.expression) &&
        isRoleWord(n.expression.text)
      )
        hit(n, `role case '${n.expression.text}'`)
    }
    if (tier === 'pure') {
      if (ts.isRegularExpressionLiteral(n)) hit(n, 'RegExp literal')
      if ((ts.isNewExpression(n) || ts.isCallExpression(n)) && readName(n.expression) === 'RegExp')
        hit(n, 'RegExp constructor')
      if (ts.isStringLiteralLike(n) && isRoleWord(n.text) && !ts.isImportDeclaration(n.parent))
        hit(n, `role literal '${n.text}'`)
      if (
        ts.isPropertyAssignment(n) &&
        (ts.isIdentifier(n.name) || ts.isStringLiteralLike(n.name)) &&
        isRoleWord(n.name.text)
      )
        hit(n, `role-keyed table entry '${n.name.text}'`)
    }
    ts.forEachChild(n, visit)
  }
  visit(sf)
  return out
}

const bannedIn = (ctx: RepoInvariantContext, rel: string, tier: Tier): string[] =>
  ctx.scan(import.meta.url, `banned:${tier}`, rel, (_rel, _text, sf) => bannedSites(sf(), tier))

/** The relative modules `rel` loads at runtime (type-only imports carry no table). */
function valueImports(rel: string, sf: ts.SourceFile): string[] {
  return sf.statements.flatMap(st => {
    const spec =
      ts.isImportDeclaration(st) || ts.isExportDeclaration(st) ? st.moduleSpecifier : undefined
    if (spec === undefined || !ts.isStringLiteral(spec) || !spec.text.startsWith('.')) return []
    if (ts.isExportDeclaration(st) && st.isTypeOnly) return []
    if (ts.isImportDeclaration(st) && st.importClause !== undefined) {
      const { isTypeOnly, name, namedBindings } = st.importClause
      const named =
        namedBindings !== undefined && ts.isNamedImports(namedBindings) ? namedBindings : null
      const allTypes =
        name === undefined &&
        named !== null &&
        named.elements.length > 0 &&
        named.elements.every(e => e.isTypeOnly)
      if (isTypeOnly || allTypes) return []
    }
    return [posix.join(posix.dirname(rel), spec.text)]
  })
}

function closureOf(ctx: RepoInvariantContext, roots: readonly string[]): ReadonlySet<string> {
  const seen = new Set(roots)
  // A `Set` iterates members added while it is walked; an absent module makes `ctx.scan` throw (fail closed).
  for (const rel of seen) {
    const deps = ctx.scan(import.meta.url, 'value-imports', rel, (_rel, _text, sf) =>
      valueImports(rel, sf()),
    )
    for (const dep of deps) seen.add(dep)
  }
  return seen
}

/** The legacy modules plus every shard a live move-ledger split of one of them names. */
function legacyFiles(ctx: RepoInvariantContext): ReadonlySet<string> {
  const dir = 'scripts/path-moves.d'
  const ledgers = [
    'scripts/path-moves.json',
    ...(ctx.exists(dir) ? ctx.list(dir).map(name => `${dir}/${name}`) : []),
  ].filter(rel => rel.endsWith('.json') && ctx.exists(rel))
  const out = new Set(LEGACY_RANK_MODULES)
  for (const rel of ledgers) {
    const { moves } = JSON.parse(ctx.read(rel)) as {
      moves: readonly { from: string; to: string; liveShimUntil?: string }[]
    }
    for (const m of moves)
      if (m.liveShimUntil !== undefined && LEGACY_RANK_MODULES.has(m.from)) out.add(m.to)
  }
  return out
}

const importsRoleRank = (sf: ts.SourceFile): boolean =>
  sf.statements.some(st => {
    const named = ts.isImportDeclaration(st) ? st.importClause?.namedBindings : undefined
    return (
      named !== undefined &&
      ts.isNamedImports(named) &&
      named.elements.some(e => (e.propertyName ?? e.name).text === 'ROLE_RANK')
    )
  })

function check(ctx: RepoInvariantContext): string[] {
  const out: string[] = []
  const legacy = legacyFiles(ctx)
  const pureFiles = [
    ...PURE_ROOTS,
    ...ctx.files(SELF_GRANT_LEAVES).filter(rel => rel.endsWith('.ts')),
  ]
  for (const [tier, files] of [
    ['pure', pureFiles],
    ['producer', PRODUCERS],
  ] as const)
    for (const rel of files) for (const site of bannedIn(ctx, rel, tier)) out.push(`${rel}:${site}`)
  const roots = [...pureFiles, ...PRODUCERS]
  for (const rel of closureOf(ctx, roots)) {
    if (legacy.has(rel) || roots.some(root => root === rel)) continue
    for (const site of bannedIn(ctx, rel, 'closure'))
      out.push(`${rel}:${site}: a new rank-table reader in the scoped RBAC import closure`)
  }
  const sources = [...ctx.files('src'), ...(ctx.exists('worker') ? ctx.files('worker') : [])]
  for (const rel of sources) {
    if (!rel.endsWith('.ts') || rel.endsWith('.d.ts') || legacy.has(rel)) continue
    if (!ctx.read(rel).includes('ROLE_RANK')) continue
    if (ctx.scan(import.meta.url, 'role-rank', rel, (_rel, _text, sf) => importsRoleRank(sf())))
      out.push(`${rel}: a new importer of the legacy ROLE_RANK table`)
  }
  return out
}

const LEGACY_SHARD = 'src/server/kernel/oracles/legacy-family-1.ts'
const SELF_GRANT_LEAF_FIXTURE = `${SELF_GRANT_LEAVES}/leaf.ts`
const CLEAN = {
  ...Object.fromEntries(
    [...PURE_ROOTS, SELF_GRANT_LEAF_FIXTURE, ...PRODUCERS].map(rel => [
      rel,
      '// owner admin /regex/ ROLE_RANK in a comment never counts\nexport const same = (a: R, b: R) => a.role === b.role\n',
    ]),
  ),
  // The producers may keep a wire-codec regex, compare a declared discriminant and reach a quarantined legacy shard.
  [PRODUCERS[0]]:
    "import { rank } from '../../kernel/oracles/legacy-family-1.ts'\n" +
    "type W = { privilege: 'low_priv' }\n" +
    "export const low = (w: W) => w.privilege === 'low_priv' && /x/.test(rank)\n",
  [LEGACY_SHARD]:
    "import { ROLE_RANK } from '../../oracle-invariants.ts'\nexport const rank = String(ROLE_RANK)\n",
  'src/server/oracle-invariants.ts': 'export const ROLE_RANK = 1\n',
  'scripts/path-moves.d/families.json': JSON.stringify({
    version: 1,
    moves: [{ from: 'src/server/v8-oracle-families.ts', to: LEGACY_SHARD, liveShimUntil: 'x' }],
  }),
}

export const invariant: RepoInvariant = {
  id: 'c59-zero-wordlist-firewall',
  description:
    'the scoped self-grant / resource RBAC kernel and its producers never judge a role by name; legacy rank-table ' +
    'readers and importers only shrink',
  check,
  fixtures: {
    clean: CLEAN,
    violating: {
      ...CLEAN,
      [PURE_ROOTS[0]]:
        "export const r = /adm/i\nexport const s = new Set(['viewer'])\nexport const t = { owner: 3 }\n",
      [SELF_GRANT_LEAF_FIXTURE]: "export const privileged = (p: P) => p.role === 'manager'\n",
      [PRODUCERS[1]]:
        "import '../../new-reader.ts'\nexport const f = (p: P) => p.role === 'manager'\n",
      'src/server/new-reader.ts':
        "import { ROLE_RANK } from './oracle-invariants.ts'\nexport const n = ROLE_RANK\n",
    },
  },
}
