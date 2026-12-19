/**
 * Repo-wide accessor-getter index for the guard role-operand analysis (`cam-guard-role-operands.ts`, `layer: discovery`).
 * A plain property read (`if (!req.user.isAdminOrUp) return res.sendStatus(403)`) is analyzed through EVERY in-repo
 * `get` accessor of that name, the controller's own and those declared in other files (`models/User.js`), each read in
 * its own module scope. All candidates must agree on a role requirement: a disagreeing duplicate, a getter naming no
 * role, an entity-bypassable or role-denying body, and any getter on a cycle admit nothing. Every getter is evaluated
 * once per extraction through ONE run-scoped ledger keyed by canonical `(file, getter)` (`getterLedger`), so mutual
 * recursion across files (`get a() { return this.b }` <-> `get b() { return this.a }`) terminates and fails closed.
 * Names are structural keys only: no role vocabulary or attribute name is consulted.
 */
import ts from 'typescript-v6'
import {
  getterLedger,
  repoRoleAnalyzer,
  type GetterIndex,
  type GuardImportResolver,
  type LocalGuard,
  type RoleAnalyzer,
} from './cam-guard-role-operands.ts'

/** One indexed TS / JS source file of the policy walk's bounded index. */
export interface GetterSourceFile {
  readonly rel: string
  readonly text: string
}

/** Getter bodies calling imported predicates resolve nothing (fail closed): the index binds no module graph. */
const NO_IMPORTS: GuardImportResolver = { importedGuard: () => undefined }
/**
 * Syntactic accessor head (`get x(`, `get #x(`, `get 'x'(`): a statically named `get` accessor always spells one, so the
 * files it names are a superset of the declaring files (only those are parsed).
 */
// @syntactic-regex: lexer — accessor-head prefilter over raw text; ts.createSourceFile parses the hits
const ACCESSOR_HEAD_RE = /\bget\s+(?:#?([A-Za-z_$][\w$]*)|'([^'\n]*)'|"([^"\n]*)")\s*\(/g
/** Accessor name -> files spelling its head, in one pass over every file's text. */
function accessorHeads(
  files: readonly GetterSourceFile[],
): ReadonlyMap<string, GetterSourceFile[]> {
  const out = new Map<string, GetterSourceFile[]>()
  for (const f of files)
    for (const m of f.text.matchAll(ACCESSOR_HEAD_RE)) {
      const name = m[1] ?? m[2] ?? m[3]!,
        at = out.get(name) ?? []
      if (at.at(-1) !== f) out.set(name, [...at, f])
    }
  return out
}

/**
 * Repo-wide getter requirement lookup over the policy walk's TS / JS files: the opaque role constants a plain property
 * read `name` admits when every in-repo `get` accessor of that name agrees on a role restriction, else `[]`. Only files
 * spelling a `get <name>(` accessor head are parsed (once per extraction, lazily); the returned closure and its parsed
 * ASTs live exactly as long as the caller holds it (the policy model drops it when its extraction ends).
 */
export function repoGetterRoles(
  files: readonly GetterSourceFile[],
): (name: string) => readonly string[] {
  const analyzers = new Map<string, RoleAnalyzer | null>(),
    declaring = new Map<string, readonly LocalGuard[]>()
  let heads: ReadonlyMap<string, GetterSourceFile[]> | undefined
  const analyzerOf = (f: GetterSourceFile): RoleAnalyzer | null => {
    if (analyzers.has(f.rel)) return analyzers.get(f.rel)!
    const kind = f.rel.endsWith('x') ? ts.ScriptKind.TSX : ts.ScriptKind.TS
    const sf = ts.createSourceFile(f.rel, f.text, ts.ScriptTarget.Latest, true, kind)
    const a = repoRoleAnalyzer(sf, NO_IMPORTS, index)
    analyzers.set(f.rel, a)
    return a
  }
  /** Every in-repo getter named `name`, whichever file reads it (memoized per name). */
  const declared = (name: string): readonly LocalGuard[] => {
    const hit = declaring.get(name)
    if (hit) return hit
    heads ??= accessorHeads(files)
    const out = (heads.get(name) ?? []).flatMap(f => analyzerOf(f)?.getterGuards(name) ?? [])
    declaring.set(name, out)
    return out
  }
  const index: GetterIndex = { candidates: declared, ledger: getterLedger() }
  const memo = new Map<string, readonly string[]>()
  return name => {
    const hit = memo.get(name)
    if (hit) return hit
    // Every declaring analyzer sees the same repo-wide candidate set: any one of them reads the agreed requirement.
    const req = declared(name)[0]?.home.propertyAdmits(name)
    const roles = req && !req.entity && !req.deniesRole ? req.roles : []
    memo.set(name, roles)
    return roles
  }
}
