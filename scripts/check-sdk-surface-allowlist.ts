#!/usr/bin/env node
/**
 * check-sdk-surface-allowlist (CUTOVER-CLOSEOUT-GATES a): closed-world `kovo.*` proof-script SDK surface ratchet.
 *
 * Three surfaces describe the `kovo` sandbox global and must agree key-for-key:
 *   1. the runtime `kovoApi` object literal `openRoundSandbox` freezes (`prove-host-sandbox.ts`; spreads are resolved to
 *      the keys of the spread variable's / callee's returned object literal or annotated return type literal),
 *   2. `SDK_SURFACE_SPEC.members` (`sdk-surface-spec.ts`), and
 *   3. `interface KovoSandbox` in the rendered `kovo.d.ts` (`renderKovoSdkDts()`, parsed with the TS parser).
 * Every exposed key must be in `SDK_V2_ALLOWED_KOVO_MEMBERS ∪ PENDING_V1_KOVO_MEMBERS`; a pending v1 key that no surface
 * exposes any more must be deleted from `PENDING_V1_KOVO_MEMBERS` in the same change (monotonic toward `[]`).
 *
 * The `kovo.users` surface: every `SDK_V2_REQUIRED_USER_MEMBERS` / `SDK_V2_REQUIRED_USERS_COLLECTION_MEMBERS` entry must
 * be declared on the runtime `SandboxUser` / `KovoUsers` (`prove-actor-surface.ts`) AND the rendered `KovoUser` /
 * `KovoUsers`, unless it is still listed in its `PENDING_V2_*` set; a pending entry implemented on both fails until it is
 * deleted from the set.
 *
 * `--base <ref>` makes every `PENDING_*` set shrink-only against this file at `<ref>` (no new pending entry may be added;
 * a file absent at `<ref>` has no baseline; an unresolvable ref fails closed).
 *
 * Usage: node scripts/check-sdk-surface-allowlist.ts [--root <dir>] [--base <ref>] [--json]
 */
import { spawnSync } from 'node:child_process'
import { readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import ts from 'typescript-v6'
import { unwrapExpression } from './lib/ts-unwrap-expression.mts'

const TAG = 'check-sdk-surface-allowlist'
const SELF_REL = 'scripts/check-sdk-surface-allowlist.ts'
const PROVE_DIR = 'src/server/verify/coding-prove'
const HOST_SANDBOX_REL = `${PROVE_DIR}/prove-host-sandbox.ts`
const ACTOR_SURFACE_REL = `${PROVE_DIR}/prove-actor-surface.ts`
const KOVO_API_BINDING = 'kovoApi'
const GIT_TIMEOUT_MS = 30_000

/** The exact SDK v2 `kovo.*` surface. */
export const SDK_V2_ALLOWED_KOVO_MEMBERS: readonly string[] = [
  'round',
  'origin',
  'origins',
  'users',
  'user',
  'mint',
  'sync',
  'diff',
  'crossSite',
]

/** Legacy v1 `kovo.*` keys still exposed on `main` (shrink-only: delete each key in the change that retires it). */
export const PENDING_V1_KOVO_MEMBERS: readonly string[] = [
  'args',
  'bind',
  'bindFromHop',
  'browser',
  'chain',
  'fetchPageBundles',
  'hop',
  'http',
  'matrix',
  'personas',
  'principals',
  'seed',
  'settle',
  'state',
  'ws',
]

/** Members every `kovo.users` entry carries on the v2 surface. */
export const SDK_V2_REQUIRED_USER_MEMBERS: readonly string[] = [
  'fetch',
  'secret',
  'newPage',
  'pages',
  'waitForEvent',
  'clone',
  'storageState',
  'loginAs',
  'WebSocket',
  'EventSource',
]

/** Members the `kovo.users` collection carries on the v2 surface. */
export const SDK_V2_REQUIRED_USERS_COLLECTION_MEMBERS: readonly string[] = [
  'owner',
  'outsider',
  'peer',
  'admin',
  'anon',
  'all',
  'create',
]

/** Required user members not yet on both the runtime `SandboxUser` and the rendered `KovoUser` (shrink-only). */
export const PENDING_V2_USER_MEMBERS: readonly string[] = [
  'clone',
  'storageState',
  'WebSocket',
  'EventSource',
]

/** Required collection members not yet on both the runtime and rendered `KovoUsers` (shrink-only). */
export const PENDING_V2_USERS_COLLECTION_MEMBERS: readonly string[] = ['create']

export interface SdkSurfaceRatchet {
  readonly allowed: readonly string[]
  readonly pendingV1: readonly string[]
  readonly requiredUser: readonly string[]
  readonly requiredUsers: readonly string[]
  readonly pendingUser: readonly string[]
  readonly pendingUsers: readonly string[]
}

export const SDK_SURFACE_RATCHET: SdkSurfaceRatchet = {
  allowed: SDK_V2_ALLOWED_KOVO_MEMBERS,
  pendingV1: PENDING_V1_KOVO_MEMBERS,
  requiredUser: SDK_V2_REQUIRED_USER_MEMBERS,
  requiredUsers: SDK_V2_REQUIRED_USERS_COLLECTION_MEMBERS,
  pendingUser: PENDING_V2_USER_MEMBERS,
  pendingUsers: PENDING_V2_USERS_COLLECTION_MEMBERS,
}

/** The `PENDING_*` constant name of each ratchet set (the `--base` baseline reads them back by name). */
const PENDING_CONSTANTS = {
  pendingV1: 'PENDING_V1_KOVO_MEMBERS',
  pendingUser: 'PENDING_V2_USER_MEMBERS',
  pendingUsers: 'PENDING_V2_USERS_COLLECTION_MEMBERS',
} as const satisfies Record<string, string>
type PendingKey = keyof typeof PENDING_CONSTANTS
export type PendingSets = Readonly<Record<PendingKey, readonly string[]>>

/** Every surface's member names; `unresolved` lists surface shapes the AST reader could not resolve (fail closed). */
export interface SdkSurfaces {
  readonly kovoApi: ReadonlySet<string>
  readonly specMembers: ReadonlySet<string>
  readonly dtsKovoSandbox: ReadonlySet<string>
  readonly actorUser: ReadonlySet<string>
  readonly actorUsers: ReadonlySet<string>
  readonly dtsUser: ReadonlySet<string>
  readonly dtsUsers: ReadonlySet<string>
  readonly unresolved: readonly string[]
}

export type SdkSurfaceViolationKind =
  | 'unresolved_surface'
  | 'pending_overlaps_allowed'
  | 'kovo_member_outside_allowlist'
  | 'kovo_surface_disagreement'
  | 'stale_pending_v1'
  | 'missing_required_member'
  | 'stale_pending_v2'
  | 'pending_grew'

export interface SdkSurfaceViolation {
  readonly kind: SdkSurfaceViolationKind
  readonly detail: string
}

const KOVO_SURFACES = [
  ['kovoApi', 'kovoApi (prove-host-sandbox.ts)'],
  ['specMembers', 'SDK_SURFACE_SPEC.members'],
  ['dtsKovoSandbox', 'kovo.d.ts interface KovoSandbox'],
] as const satisfies ReadonlyArray<readonly [keyof SdkSurfaces, string]>

function requiredMemberViolations(
  what: string,
  required: readonly string[],
  pending: readonly string[],
  surfaces: ReadonlyArray<readonly [string, ReadonlySet<string>]>,
): SdkSurfaceViolation[] {
  const out: SdkSurfaceViolation[] = []
  const pendingSet = new Set(pending)
  for (const p of pending)
    if (!required.includes(p))
      out.push({
        kind: 'stale_pending_v2',
        detail: `${what} pending '${p}' is not a required member`,
      })
  for (const name of required) {
    const missing = surfaces.filter(([, keys]) => !keys.has(name)).map(([label]) => label)
    if (pendingSet.has(name)) {
      if (missing.length === 0)
        out.push({
          kind: 'stale_pending_v2',
          detail: `${what} '${name}' is implemented on every surface: delete it from its PENDING_V2_* set`,
        })
    } else if (missing.length > 0) {
      out.push({
        kind: 'missing_required_member',
        detail: `${what} required member '${name}' is missing from ${missing.join(', ')}`,
      })
    }
  }
  return out
}

/** Pure verdict over the collected surfaces (empty = pass). */
export function evaluateSdkSurface(
  surfaces: SdkSurfaces,
  ratchet: SdkSurfaceRatchet = SDK_SURFACE_RATCHET,
): SdkSurfaceViolation[] {
  const out: SdkSurfaceViolation[] = surfaces.unresolved.map(detail => ({
    kind: 'unresolved_surface' as const,
    detail,
  }))
  const allowed = new Set(ratchet.allowed)
  const pending = new Set(ratchet.pendingV1)
  for (const key of pending)
    if (allowed.has(key))
      out.push({
        kind: 'pending_overlaps_allowed',
        detail: `'${key}' is both allowed (v2) and pending (v1)`,
      })
  const every = new Set(KOVO_SURFACES.flatMap(([k]) => [...surfaces[k]]))
  for (const key of [...every].sort()) {
    const exposing = KOVO_SURFACES.filter(([k]) => surfaces[k].has(key)).map(([, label]) => label)
    if (!allowed.has(key) && !pending.has(key))
      out.push({
        kind: 'kovo_member_outside_allowlist',
        detail: `kovo.${key} (exposed by ${exposing.join(', ')}) is neither SDK v2 nor a pending v1 key`,
      })
    if (exposing.length !== KOVO_SURFACES.length) {
      const absent = KOVO_SURFACES.filter(([k]) => !surfaces[k].has(key)).map(([, label]) => label)
      out.push({
        kind: 'kovo_surface_disagreement',
        detail: `kovo.${key} is exposed by ${exposing.join(', ')} but not by ${absent.join(', ')}`,
      })
    }
  }
  for (const key of [...pending].sort())
    if (!every.has(key))
      out.push({
        kind: 'stale_pending_v1',
        detail: `kovo.${key} is no longer exposed: delete it from PENDING_V1_KOVO_MEMBERS`,
      })
  out.push(
    ...requiredMemberViolations('kovo.users entry', ratchet.requiredUser, ratchet.pendingUser, [
      ['SandboxUser (prove-actor-surface.ts)', surfaces.actorUser],
      ['kovo.d.ts interface KovoUser', surfaces.dtsUser],
    ]),
    ...requiredMemberViolations(
      'kovo.users collection',
      ratchet.requiredUsers,
      ratchet.pendingUsers,
      [
        ['KovoUsers (prove-actor-surface.ts)', surfaces.actorUsers],
        ['kovo.d.ts interface KovoUsers', surfaces.dtsUsers],
      ],
    ),
  )
  return out
}

/** `PENDING_*` growth over the `--base` baseline (shrink-only). */
export function pendingGrowth(base: PendingSets, current: PendingSets): SdkSurfaceViolation[] {
  return (Object.keys(PENDING_CONSTANTS) as PendingKey[]).flatMap(k => {
    const before = new Set(base[k])
    return current[k]
      .filter(name => !before.has(name))
      .map(name => ({
        kind: 'pending_grew' as const,
        detail: `${PENDING_CONSTANTS[k]} gained '${name}' (shrink-only: implement or drop the member instead)`,
      }))
  })
}

const parse = (fileName: string, text: string): ts.SourceFile =>
  ts.createSourceFile(fileName, text, ts.ScriptTarget.Latest, true, ts.ScriptKind.TS)

function memberName(name: ts.PropertyName | undefined): string | null {
  if (name === undefined) return null
  if (ts.isIdentifier(name) || ts.isStringLiteral(name) || ts.isPrivateIdentifier(name))
    return name.text
  return null
}

function visitAll(node: ts.Node, fn: (n: ts.Node) => void): void {
  fn(node)
  ts.forEachChild(node, child => visitAll(child, fn))
}

/** Members of every `interface <name>` declaration in `sf` (declaration-merged, plus same-file `extends` bases). */
export function interfaceMembersOf(
  sf: ts.SourceFile,
  name: string,
  unresolved: string[],
): Set<string> {
  const decls = new Map<string, ts.InterfaceDeclaration[]>()
  visitAll(sf, n => {
    if (ts.isInterfaceDeclaration(n)) decls.set(n.name.text, [...(decls.get(n.name.text) ?? []), n])
  })
  const out = new Set<string>()
  const seen = new Set<string>()
  const collect = (iface: string): boolean => {
    if (seen.has(iface)) return true
    seen.add(iface)
    const found = decls.get(iface)
    if (found === undefined) return false
    for (const d of found) {
      for (const m of d.members) {
        if (ts.isCallSignatureDeclaration(m) || ts.isIndexSignatureDeclaration(m)) continue
        const key = memberName(m.name)
        if (key === null)
          unresolved.push(`${sf.fileName}: interface ${iface} has a computed member name`)
        else out.add(key)
      }
      // A base declared outside this file carries no members this ratchet pins (only own `required` names count).
      for (const h of d.heritageClauses ?? [])
        for (const t of h.types) if (ts.isIdentifier(t.expression)) collect(t.expression.text)
    }
    return true
  }
  if (!collect(name)) unresolved.push(`${sf.fileName}: no interface ${name}`)
  return out
}

/** Reads (and parses) a TS module of the checkout; null when it does not exist. */
export type ModuleReader = (absPath: string) => ts.SourceFile | null

function fnLike(n: ts.Node): n is ts.FunctionLikeDeclaration {
  return (
    ts.isFunctionDeclaration(n) ||
    ts.isArrowFunction(n) ||
    ts.isFunctionExpression(n) ||
    ts.isMethodDeclaration(n)
  )
}

/** `Object.freeze(x)` -> `x` (any depth); other expressions unchanged. */
function unfreeze(e: ts.Expression): ts.Expression {
  let cur = unwrapExpression(e)
  while (
    ts.isCallExpression(cur) &&
    ts.isPropertyAccessExpression(cur.expression) &&
    ts.isIdentifier(cur.expression.expression) &&
    cur.expression.expression.text === 'Object' &&
    cur.expression.name.text === 'freeze' &&
    cur.arguments.length === 1
  )
    cur = unwrapExpression(cur.arguments[0]!)
  return cur
}

interface KeyResolver {
  readonly read: ModuleReader
  readonly unresolved: string[]
  readonly depth: number
}

function variableInitializer(sf: ts.SourceFile, name: string): ts.Expression[] {
  const found: ts.Expression[] = []
  visitAll(sf, n => {
    if (
      ts.isVariableDeclaration(n) &&
      ts.isIdentifier(n.name) &&
      n.name.text === name &&
      n.initializer
    )
      found.push(n.initializer)
  })
  return found
}

function functionNamed(sf: ts.SourceFile, name: string): ts.FunctionLikeDeclaration | null {
  for (const st of sf.statements) {
    if (ts.isFunctionDeclaration(st) && st.name?.text === name && st.body) return st
    if (ts.isVariableStatement(st))
      for (const d of st.declarationList.declarations)
        if (
          ts.isIdentifier(d.name) &&
          d.name.text === name &&
          d.initializer &&
          fnLike(d.initializer)
        )
          return d.initializer
  }
  return null
}

/** The declaration of callee `name` visible from `sf`: a local function or a named relative import's export. */
function resolveCallee(
  sf: ts.SourceFile,
  name: string,
  r: KeyResolver,
): { fn: ts.FunctionLikeDeclaration; sf: ts.SourceFile } | null {
  const local = functionNamed(sf, name)
  if (local) return { fn: local, sf }
  for (const st of sf.statements) {
    if (!ts.isImportDeclaration(st) || !ts.isStringLiteral(st.moduleSpecifier)) continue
    const named = st.importClause?.namedBindings
    if (!named || !ts.isNamedImports(named)) continue
    const spec = named.elements.find(e => e.name.text === name)
    if (!spec || !st.moduleSpecifier.text.startsWith('.')) continue
    const target = r.read(resolve(dirname(sf.fileName), st.moduleSpecifier.text))
    const fn = target ? functionNamed(target, (spec.propertyName ?? spec.name).text) : null
    return fn && target ? { fn, sf: target } : null
  }
  return null
}

function returnedExpressions(fn: ts.FunctionLikeDeclaration): ts.Expression[] {
  if (fn.body === undefined) return []
  if (!ts.isBlock(fn.body)) return [fn.body]
  const out: ts.Expression[] = []
  const walk = (n: ts.Node): void => {
    if (fnLike(n) || ts.isClassLike(n)) return
    if (ts.isReturnStatement(n) && n.expression) out.push(n.expression)
    ts.forEachChild(n, walk)
  }
  ts.forEachChild(fn.body, walk)
  return out
}

/** Keys of the object a spread / call / identifier evaluates to (resolved through one module hop per call). */
function keysOfExpression(
  e: ts.Expression,
  sf: ts.SourceFile,
  r: KeyResolver,
  out: Set<string>,
): void {
  const where = `${sf.fileName}:${sf.getLineAndCharacterOfPosition(e.getStart(sf)).line + 1}`
  if (r.depth > 8) {
    r.unresolved.push(`${where}: spread resolution too deep`)
    return
  }
  const inner = unfreeze(e)
  const next: KeyResolver = { ...r, depth: r.depth + 1 }
  if (ts.isObjectLiteralExpression(inner)) {
    for (const p of inner.properties) {
      if (ts.isSpreadAssignment(p)) keysOfExpression(p.expression, sf, next, out)
      else {
        const key = memberName(p.name)
        if (key === null) r.unresolved.push(`${where}: computed key in object literal`)
        else out.add(key)
      }
    }
    return
  }
  if (ts.isIdentifier(inner)) {
    const inits = variableInitializer(sf, inner.text)
    if (inits.length === 1) keysOfExpression(inits[0]!, sf, next, out)
    else
      r.unresolved.push(
        `${where}: spread '${inner.text}' has ${inits.length} declarations (need exactly 1)`,
      )
    return
  }
  if (ts.isCallExpression(inner) && ts.isIdentifier(inner.expression)) {
    const callee = resolveCallee(sf, inner.expression.text, r)
    if (callee === null) {
      r.unresolved.push(`${where}: cannot resolve spread callee '${inner.expression.text}'`)
      return
    }
    const annotated = callee.fn.type
    if (annotated && ts.isTypeLiteralNode(annotated)) {
      for (const m of annotated.members) {
        const key = memberName(m.name)
        if (key === null)
          r.unresolved.push(`${where}: computed member in '${inner.expression.text}' return type`)
        else out.add(key)
      }
      return
    }
    const returns = returnedExpressions(callee.fn)
    if (returns.length === 0)
      r.unresolved.push(`${where}: '${inner.expression.text}' returns no object`)
    for (const ret of returns) keysOfExpression(ret, callee.sf, next, out)
    return
  }
  r.unresolved.push(`${where}: unsupported spread expression '${inner.getText(sf)}'`)
}

/** The `kovoApi` object literal's keys in `prove-host-sandbox.ts` (spreads resolved; unresolved shapes reported). */
export function kovoApiKeysOf(
  sf: ts.SourceFile,
  read: ModuleReader,
  unresolved: string[],
): Set<string> {
  const inits = variableInitializer(sf, KOVO_API_BINDING)
  const out = new Set<string>()
  if (inits.length !== 1) {
    unresolved.push(
      `${sf.fileName}: expected exactly one '${KOVO_API_BINDING}' declaration, found ${inits.length}`,
    )
    return out
  }
  const literal = unfreeze(inits[0]!)
  if (!ts.isObjectLiteralExpression(literal)) {
    unresolved.push(
      `${sf.fileName}: '${KOVO_API_BINDING}' is not an (Object.freeze'd) object literal`,
    )
    return out
  }
  keysOfExpression(literal, sf, { read, unresolved, depth: 0 }, out)
  return out
}

function checkoutReader(): ModuleReader {
  const cache = new Map<string, ts.SourceFile | null>()
  return absPath => {
    const file = absPath.endsWith('.ts') ? absPath : `${absPath}.ts`
    if (!cache.has(file)) {
      let text: string | null
      try {
        text = readFileSync(file, 'utf8')
      } catch (err) {
        if ((err as NodeJS.ErrnoException).code !== 'ENOENT') throw err
        text = null
      }
      cache.set(file, text === null ? null : parse(file, text))
    }
    return cache.get(file) ?? null
  }
}

/** Collect every surface of the checkout at `root` (the spec + rendered d.ts are imported from that checkout). */
export async function collectSdkSurfaces(root: string): Promise<SdkSurfaces> {
  const unresolved: string[] = []
  const read = checkoutReader()
  const required = (rel: string): ts.SourceFile => {
    const sf = read(join(root, rel))
    if (sf === null) throw new Error(`${TAG}: missing ${rel}`)
    return sf
  }
  const kovoApi = kovoApiKeysOf(required(HOST_SANDBOX_REL), read, unresolved)
  const actor = required(ACTOR_SURFACE_REL)
  const actorUser = interfaceMembersOf(actor, 'SandboxUser', unresolved)
  const actorUsers = interfaceMembersOf(actor, 'KovoUsers', unresolved)
  // Inline repo-path literals keep these `import()` sites resolvable by the test-impact graph (not opaque).
  const spec = (await import(
    pathToFileURL(join(root, 'src/server/verify/coding-prove/sdk-surface-spec.ts')).href
  )) as {
    SDK_SURFACE_SPEC: { members: Readonly<Record<string, unknown>> }
  }
  const dtsModule = (await import(
    pathToFileURL(join(root, 'src/server/verify/coding-prove/kovo-sdk-dts.ts')).href
  )) as {
    renderKovoSdkDts: () => string
  }
  const dts = parse('kovo.d.ts', dtsModule.renderKovoSdkDts())
  return {
    kovoApi,
    specMembers: new Set(Object.keys(spec.SDK_SURFACE_SPEC.members)),
    dtsKovoSandbox: interfaceMembersOf(dts, 'KovoSandbox', unresolved),
    actorUser,
    actorUsers,
    dtsUser: interfaceMembersOf(dts, 'KovoUser', unresolved),
    dtsUsers: interfaceMembersOf(dts, 'KovoUsers', unresolved),
    unresolved,
  }
}

/** The `PENDING_*` string-array constants declared in a copy of this file (missing constant = empty set). */
export function pendingSetsOf(sourceText: string): PendingSets {
  const sf = parse(SELF_REL, sourceText)
  const read = (constant: string): string[] => {
    const inits = variableInitializer(sf, constant)
    const arr = inits.length === 1 ? inits[0]! : null
    if (arr === null) return []
    if (!ts.isArrayLiteralExpression(arr))
      throw new Error(`${TAG}: ${constant} is not an array literal`)
    return arr.elements.map(el => {
      if (!ts.isStringLiteralLike(el))
        throw new Error(`${TAG}: ${constant} holds a non-literal entry`)
      return el.text
    })
  }
  return {
    pendingV1: read(PENDING_CONSTANTS.pendingV1),
    pendingUser: read(PENDING_CONSTANTS.pendingUser),
    pendingUsers: read(PENDING_CONSTANTS.pendingUsers),
  }
}

function git(root: string, args: readonly string[]) {
  return spawnSync('git', ['-C', root, ...args], { encoding: 'utf8', timeout: GIT_TIMEOUT_MS })
}

/** This file's `PENDING_*` sets at `ref` (null when the file does not exist there; an unresolvable ref throws). */
export function basePendingSets(root: string, ref: string): PendingSets | null {
  const commit = git(root, ['rev-parse', '--verify', '--quiet', `${ref}^{commit}`])
  if (commit.status !== 0)
    throw new Error(`${TAG}: --base ref '${ref}' does not resolve to a commit`)
  const sha = commit.stdout.trim()
  if (git(root, ['cat-file', '-e', `${sha}:${SELF_REL}`]).status !== 0) return null
  const shown = git(root, ['show', `${sha}:${SELF_REL}`])
  if (shown.status !== 0)
    throw new Error(`${TAG}: git show ${sha}:${SELF_REL} failed: ${shown.stderr.trim()}`)
  return pendingSetsOf(shown.stdout)
}

export async function main(argv: readonly string[] = process.argv.slice(2)): Promise<number> {
  const flag = (name: string): string | undefined => {
    const i = argv.indexOf(name)
    return i >= 0 ? argv[i + 1] : undefined
  }
  const root = resolve(flag('--root') ?? fileURLToPath(new URL('..', import.meta.url)))
  const base = flag('--base')
  const violations = evaluateSdkSurface(await collectSdkSurfaces(root))
  if (base !== undefined && base !== '') {
    const before = basePendingSets(root, base)
    if (before !== null) violations.push(...pendingGrowth(before, SDK_SURFACE_RATCHET))
  }
  if (argv.includes('--json')) process.stdout.write(`${JSON.stringify({ violations })}\n`)
  for (const v of violations) process.stderr.write(`${TAG}: ${v.kind}: ${v.detail}\n`)
  if (violations.length === 0) process.stdout.write(`${TAG}: PASS\n`)
  return violations.length === 0 ? 0 : 1
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href)
  main(process.argv.slice(2)).then(
    code => {
      process.exitCode = code
    },
    (err: unknown) => {
      process.stderr.write(`${TAG}: FAIL ${err instanceof Error ? err.message : String(err)}\n`)
      process.exitCode = 1
    },
  )
