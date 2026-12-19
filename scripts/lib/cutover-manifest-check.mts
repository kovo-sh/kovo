/**
 * cutover-manifest-check.mts — the pre-authored `## Deliverable Check` manifest gate (CUTOVER-CLOSEOUT-GATES c).
 *
 * A worker brief may carry one fenced ```json block under a `## Deliverable Check` heading:
 *
 *   { "must_exist":     [{ "kind": "file", "path": "..." }, { "kind": "export", "file": "...", "name": "..." },
 *                        { "kind": "member", "file": "...", "container": "SandboxUser", "name": "WebSocket" },
 *                        { "kind": "production_caller", "file": "...", "export": "x", "callerGlob": "src/**\/*.ts" }],
 *     "must_not_exist": [{ "kind": "file", "path": "..." }, { "kind": "member", ... },
 *                        { "kind": "call_signature", "file": "...", "container": "KovoMint" },
 *                        { "kind": "call_pattern", "glob": "src/**\/*.ts", "callee": "kovo.mint" }] }
 *
 * `parseDeliverableCheck` is pure and synchronous (the brief lint calls it at dispatch time); `evaluateDeliverableCheck`
 * reads the repo and checks every rule on the TypeScript AST (comments and string literals never match).
 * `production_caller` (brief manifests only, never DAG `requires`): `file` exports `export` AND >= 1 non-test file
 * matching `callerGlob` (default `src/**\/*.ts`) imports it and references it (scripts/lib/deliverable-production-caller.mts).
 * Fail closed: a `member` / `call_signature` rule whose anchor (file + container) is gone, or a `call_pattern` glob that
 * matches zero source files, fails as DELIVERABLE_ANCHOR_MISSING — assert a whole-file deletion with `kind: "file"`.
 */
import { existsSync, globSync, readFileSync, statSync } from 'node:fs'
import { isAbsolute, join, normalize, sep } from 'node:path'
import type ts from 'typescript-v6'
import { findProductionCallers } from './deliverable-production-caller.mts'

export const DELIVERABLE_CHECK_HEADING = '## Deliverable Check'

export type DeliverableFailureCode =
  | 'DELIVERABLE_SCHEMA_INVALID'
  | 'DELIVERABLE_MISSING'
  | 'DELIVERABLE_NOT_DELETED'
  | 'DELIVERABLE_ANCHOR_MISSING'

export type FileRule = { readonly kind: 'file'; readonly path: string }
export type ExportRule = { readonly kind: 'export'; readonly file: string; readonly name: string }
export type MemberRule = {
  readonly kind: 'member'
  readonly file: string
  readonly container: string
  readonly name: string
}
export type CallSignatureRule = {
  readonly kind: 'call_signature'
  readonly file: string
  readonly container: string
}
export type CallPatternRule = {
  readonly kind: 'call_pattern'
  readonly glob: string
  readonly callee: string
}

/** `callerGlob` is optional in the brief JSON; `parseDeliverableCheck` fills `DEFAULT_PRODUCTION_CALLER_GLOB`. */
export type ProductionCallerRule = {
  readonly kind: 'production_caller'
  readonly file: string
  readonly export: string
  readonly callerGlob: string
}
const DEFAULT_PRODUCTION_CALLER_GLOB = 'src/**/*.ts'

/** `must_exist` shapes shared with DAG `requires` (snapshot-evaluable: no repo-wide glob). */
export type MustExistRule = FileRule | ExportRule | MemberRule
/** `must_exist` shapes a brief's `## Deliverable Check` manifest accepts (working-tree evaluation). */
export type ManifestMustExistRule = MustExistRule | ProductionCallerRule
export type MustNotExistRule = FileRule | MemberRule | CallSignatureRule | CallPatternRule

export interface DeliverableManifest {
  readonly must_exist: readonly ManifestMustExistRule[]
  readonly must_not_exist: readonly MustNotExistRule[]
}

export type DeliverableParse =
  | { readonly kind: 'absent' }
  | { readonly kind: 'invalid'; readonly line: number; readonly errors: readonly string[] }
  | { readonly kind: 'present'; readonly line: number; readonly manifest: DeliverableManifest }

export interface DeliverableFailure {
  readonly code: DeliverableFailureCode
  readonly rule: string
  readonly detail: string
}

/** Rule keys per kind (exact key sets: unknown or missing keys are schema errors). */
const RULE_KEYS = {
  file: ['path'],
  export: ['file', 'name'],
  member: ['file', 'container', 'name'],
  call_signature: ['file', 'container'],
  call_pattern: ['glob', 'callee'],
  production_caller: ['file', 'export'],
} as const
/** Optional rule keys per kind (absent = no optional keys). */
const OPTIONAL_RULE_KEYS: Partial<Record<RuleKind, readonly string[]>> = {
  production_caller: ['callerGlob'],
}
type RuleKind = keyof typeof RULE_KEYS
const MUST_EXIST_KINDS: readonly RuleKind[] = ['file', 'export', 'member']
const MANIFEST_MUST_EXIST_KINDS: readonly RuleKind[] = [...MUST_EXIST_KINDS, 'production_caller']
const MUST_NOT_EXIST_KINDS: readonly RuleKind[] = [
  'file',
  'member',
  'call_signature',
  'call_pattern',
]
const PATH_KEYS = new Set(['path', 'file', 'glob', 'callerGlob'])
const IDENT = /^[A-Za-z_$][\w$]*$/
const CALLEE = /^[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*$/

/** Cutover-shaped stream slugs (`*-cutover*`, `*-delete-*`, `*-retire-*`) must carry a Deliverable Check block. */
export function isCutoverStream(stream: string): boolean {
  return /(?:^|-)(?:cutover|delete|retire)(?:-|$)/.test(stream)
}

/** A markdown heading carrying a backticked Design-Jam authority token: `` `DESIGN-JAM-<ID>: <option>` ``. */
const DESIGN_JAM_AUTHORITY = /^#{1,6}\s.*`(DESIGN-JAM-[A-Z0-9][A-Z0-9-]*:\s*[^`\s]+)`/

/** The Design-Jam authority token a brief's heading cites (e.g. `DESIGN-JAM-META-V2: b`), or null. */
function designJamAuthority(brief: string): string | null {
  for (const line of String(brief).split(/\r?\n/)) {
    const m = DESIGN_JAM_AUTHORITY.exec(line)
    if (m) return m[1]!
  }
  return null
}

export type DeliverableRequirement =
  | { readonly kind: 'required'; readonly why: string }
  | { readonly kind: 'optional' }

/**
 * Whether a dispatched brief MUST carry a `## Deliverable Check` block: a cutover-shaped stream slug, or a brief
 * whose heading cites a Design-Jam authority (every jam-originated stream). Legacy ad-hoc briefs stay optional.
 */
export function deliverableCheckRequirement(o: {
  readonly stream: string
  readonly brief: string
}): DeliverableRequirement {
  if (isCutoverStream(o.stream))
    return { kind: 'required', why: `cutover-shaped stream "${o.stream}"` }
  const jam = designJamAuthority(o.brief)
  return jam === null
    ? { kind: 'optional' }
    : { kind: 'required', why: `Design-Jam stream (\`${jam}\`)` }
}

function repoRelativeProblem(p: string): string | null {
  if (isAbsolute(p) || p.startsWith('~') || p.startsWith('$')) return 'must be repo-relative'
  if (normalize(p).split(sep).includes('..') || p.split('/').includes('..'))
    return 'must not contain ".."'
  return null
}

function isRecord(v: unknown): v is Record<string, unknown> {
  return typeof v === 'object' && v !== null && !Array.isArray(v)
}

function validateRule(
  raw: unknown,
  where: string,
  kinds: readonly RuleKind[],
  errors: string[],
): void {
  if (!isRecord(raw)) return void errors.push(`${where}: rule must be an object`)
  const kind = raw.kind
  if (typeof kind !== 'string' || !(kinds as readonly string[]).includes(kind)) {
    return void errors.push(`${where}: kind ${JSON.stringify(kind)} not one of ${kinds.join('|')}`)
  }
  const want: readonly string[] = RULE_KEYS[kind as RuleKind]
  const optional: readonly string[] = OPTIONAL_RULE_KEYS[kind as RuleKind] ?? []
  for (const key of Object.keys(raw)) {
    if (key !== 'kind' && !want.includes(key) && !optional.includes(key))
      errors.push(`${where}: unknown key "${key}" for kind ${kind}`)
  }
  for (const key of [...want, ...optional.filter(k => k in raw)]) {
    const v = raw[key]
    if (typeof v !== 'string' || !v.trim()) {
      errors.push(`${where}: "${key}" must be a non-empty string`)
      continue
    }
    const pathProblem = PATH_KEYS.has(key) ? repoRelativeProblem(v) : null
    if (pathProblem) errors.push(`${where}: "${key}" ${pathProblem}`)
    if ((key === 'container' || key === 'name') && kind !== 'export' && !IDENT.test(v))
      errors.push(`${where}: "${key}" must be an identifier`)
    if (key === 'name' && kind === 'export' && v !== 'default' && !IDENT.test(v))
      errors.push(`${where}: "name" must be an identifier`)
    if (key === 'export' && v !== 'default' && !IDENT.test(v))
      errors.push(`${where}: "export" must be an identifier`)
    if (key === 'callee' && !CALLEE.test(v))
      errors.push(`${where}: "callee" must be a dotted identifier path`)
  }
}

/** Validate a `must_exist`-shaped rule list (`file` / `export` / `member`); errors are prefixed `<label>[i]`. */
export function validateMustExistRules(list: readonly unknown[], label: string): string[] {
  const errors: string[] = []
  list.forEach((rule, i) => validateRule(rule, `${label}[${i}]`, MUST_EXIST_KINDS, errors))
  return errors
}

/** Validate a parsed JSON value against the manifest schema; returns the error list (empty = valid). */
export function validateDeliverableManifest(value: unknown): string[] {
  const errors: string[] = []
  if (!isRecord(value)) return ['manifest must be a JSON object']
  for (const key of Object.keys(value)) {
    if (key !== 'must_exist' && key !== 'must_not_exist')
      errors.push(`unknown top-level key "${key}"`)
  }
  let total = 0
  for (const [key, kinds] of [
    ['must_exist', MANIFEST_MUST_EXIST_KINDS],
    ['must_not_exist', MUST_NOT_EXIST_KINDS],
  ] as const) {
    const list = value[key]
    if (list === undefined) continue
    if (!Array.isArray(list)) {
      errors.push(`"${key}" must be an array`)
      continue
    }
    total += list.length
    list.forEach((rule, i) => validateRule(rule, `${key}[${i}]`, kinds, errors))
  }
  if (total === 0 && errors.length === 0)
    errors.push('manifest declares no must_exist / must_not_exist rules')
  return errors
}

/** Locate and strictly parse the brief's `## Deliverable Check` fenced JSON block (pure, synchronous). */
export function parseDeliverableCheck(text: string): DeliverableParse {
  const lines = String(text).split(/\r?\n/)
  const heads = lines.flatMap((l, i) => (l.trim() === DELIVERABLE_CHECK_HEADING ? [i] : []))
  if (heads.length === 0) return { kind: 'absent' }
  const line = heads[0] + 1
  if (heads.length > 1) {
    return {
      kind: 'invalid',
      line,
      errors: [`${heads.length} "${DELIVERABLE_CHECK_HEADING}" sections (want 1)`],
    }
  }
  const body: string[] = []
  for (const l of lines.slice(heads[0] + 1)) {
    if (/^#{1,2}\s/.test(l)) break
    body.push(l)
  }
  const fences = body.flatMap((l, i) => (/^\s*```/.test(l) ? [i] : []))
  const opens = fences.filter((_, k) => k % 2 === 0)
  if (fences.length !== 2 || !/^\s*```json\s*$/.test(body[fences[0]])) {
    const why =
      opens.length === 0
        ? 'no fenced ```json block'
        : fences.length % 2
          ? 'unterminated fence'
          : 'want exactly one'
    return {
      kind: 'invalid',
      line,
      errors: [`section needs exactly one fenced \`\`\`json block (${why})`],
    }
  }
  let value: unknown
  try {
    value = JSON.parse(body.slice(fences[0] + 1, fences[1]).join('\n'))
  } catch (err) {
    if (!(err instanceof SyntaxError)) throw err
    return { kind: 'invalid', line, errors: [`malformed JSON: ${err.message}`] }
  }
  const errors = validateDeliverableManifest(value)
  if (errors.length) return { kind: 'invalid', line, errors }
  const v = value as {
    must_exist?: (
      | MustExistRule
      | (Omit<ProductionCallerRule, 'callerGlob'> & { callerGlob?: string })
    )[]
    must_not_exist?: MustNotExistRule[]
  }
  const mustExist = (v.must_exist ?? []).map((r): ManifestMustExistRule =>
    r.kind === 'production_caller'
      ? { ...r, callerGlob: r.callerGlob ?? DEFAULT_PRODUCTION_CALLER_GLOB }
      : r,
  )
  return {
    kind: 'present',
    line,
    manifest: { must_exist: mustExist, must_not_exist: v.must_not_exist ?? [] },
  }
}

// ---------------------------------------------------------------------------------------------
// Evaluation (TypeScript AST)
// ---------------------------------------------------------------------------------------------

const SOURCE_EXT = /\.(?:[cm]?[jt]sx?)$/

type TsApi = typeof ts
type Anchor =
  | { readonly kind: 'ok'; readonly sf: ts.SourceFile }
  | { readonly kind: 'missing'; readonly why: string }

/**
 * The repo snapshot rules read: the working tree (`workingTreeSnapshot`) or one git commit
 * (`dispatch-requires-preflight.mts`, the DAG `requires` preflight against a node's resolved `baseSha`).
 */
export interface SourceSnapshot {
  /** True when `path` is a regular file in the snapshot. */
  readonly hasFile: (path: string) => boolean
  /** UTF-8 text of the regular file at `path`, or null when it is absent / not a file. */
  readonly readFile: (path: string) => string | null
}

function workingTreeSnapshot(repo: string): SourceSnapshot {
  return {
    hasFile: path => isFile(join(repo, path)),
    readFile: path => (isFile(join(repo, path)) ? readFileSync(join(repo, path), 'utf8') : null),
  }
}

export function describeDeliverableRule(rule: ManifestMustExistRule | MustNotExistRule): string {
  switch (rule.kind) {
    case 'file':
      return `file ${rule.path}`
    case 'export':
      return `export ${rule.name} in ${rule.file}`
    case 'member':
      return `member ${rule.container}.${rule.name} in ${rule.file}`
    case 'call_signature':
      return `call_signature on ${rule.container} in ${rule.file}`
    case 'call_pattern':
      return `call ${rule.callee}(...) in ${rule.glob}`
    case 'production_caller':
      return `production_caller of ${rule.export} (${rule.file}) in ${rule.callerGlob}`
  }
}

function isFile(path: string): boolean {
  return existsSync(path) && statSync(path).isFile()
}

function parseSource(api: TsApi, abs: string, rel: string): ts.SourceFile {
  return api.createSourceFile(rel, readFileSync(abs, 'utf8'), api.ScriptTarget.Latest, true)
}

function loadAnchor(api: TsApi, snapshot: SourceSnapshot, file: string): Anchor {
  const text = snapshot.readFile(file)
  return text === null
    ? { kind: 'missing', why: `${file} not found` }
    : { kind: 'ok', sf: api.createSourceFile(file, text, api.ScriptTarget.Latest, true) }
}

function propName(api: TsApi, name: ts.PropertyName | ts.BindingName | undefined): string | null {
  if (!name) return null
  if (api.isIdentifier(name) || api.isPrivateIdentifier(name)) return name.text
  if (
    api.isStringLiteral(name) ||
    api.isNumericLiteral(name) ||
    api.isNoSubstitutionTemplateLiteral(name)
  )
    return name.text
  return null
}

/** The shared wrapper peel (`scripts/lib/ts-unwrap-expression.mts`), loaded lazily together with `typescript-v6`. */
type Unwrap = (e: ts.Expression) => ts.Expression

/** Type-literal members reachable from a type node (literal, intersection, parenthesized). */
function typeMembers(api: TsApi, t: ts.TypeNode): ts.TypeElement[] {
  if (api.isTypeLiteralNode(t)) return [...t.members]
  if (api.isIntersectionTypeNode(t)) return t.types.flatMap(x => typeMembers(api, x))
  if (api.isParenthesizedTypeNode(t)) return typeMembers(api, t.type)
  return []
}

type ContainerMembers = { readonly names: Set<string>; readonly callSignatures: number }

/** Every top-level interface / type alias / class / object-literal const named `container` (merged). */
function findContainer(
  api: TsApi,
  unwrap: Unwrap,
  sf: ts.SourceFile,
  container: string,
): ContainerMembers | null {
  let found = false
  const names = new Set<string>()
  let callSignatures = 0
  const addTypeElements = (els: readonly ts.TypeElement[]): void => {
    for (const el of els) {
      if (api.isCallSignatureDeclaration(el)) callSignatures += 1
      const n = propName(api, el.name)
      if (n !== null) names.add(n)
    }
  }
  const visit = (node: ts.Node): void => {
    if (api.isInterfaceDeclaration(node) && node.name.text === container) {
      found = true
      addTypeElements(node.members)
    } else if (api.isTypeAliasDeclaration(node) && node.name.text === container) {
      found = true
      addTypeElements(typeMembers(api, node.type))
    } else if (api.isClassDeclaration(node) && node.name?.text === container) {
      found = true
      for (const m of node.members) {
        const n = propName(api, m.name)
        if (n !== null) names.add(n)
      }
    } else if (
      api.isVariableDeclaration(node) &&
      api.isIdentifier(node.name) &&
      node.name.text === container
    ) {
      const init = node.initializer && unwrap(node.initializer)
      if (init && api.isObjectLiteralExpression(init)) {
        found = true
        for (const p of init.properties) {
          const n = propName(api, p.name)
          if (n !== null) names.add(n)
        }
      }
    }
    api.forEachChild(node, visit)
  }
  visit(sf)
  return found ? { names, callSignatures } : null
}

function hasModifier(api: TsApi, node: ts.Node, kind: ts.SyntaxKind): boolean {
  return api.canHaveModifiers(node) && (api.getModifiers(node) ?? []).some(m => m.kind === kind)
}

function exportedNames(api: TsApi, sf: ts.SourceFile): Set<string> {
  const out = new Set<string>()
  for (const st of sf.statements) {
    if (api.isExportDeclaration(st)) {
      if (st.exportClause && api.isNamedExports(st.exportClause))
        for (const el of st.exportClause.elements) out.add(el.name.text)
      else if (st.exportClause && api.isNamespaceExport(st.exportClause))
        out.add(st.exportClause.name.text)
      continue
    }
    if (api.isExportAssignment(st)) {
      out.add('default')
      continue
    }
    if (!hasModifier(api, st, api.SyntaxKind.ExportKeyword)) continue
    if (hasModifier(api, st, api.SyntaxKind.DefaultKeyword)) out.add('default')
    if (api.isVariableStatement(st)) {
      for (const d of st.declarationList.declarations)
        if (api.isIdentifier(d.name)) out.add(d.name.text)
    } else if (
      api.isFunctionDeclaration(st) ||
      api.isClassDeclaration(st) ||
      api.isInterfaceDeclaration(st) ||
      api.isTypeAliasDeclaration(st) ||
      api.isEnumDeclaration(st) ||
      api.isModuleDeclaration(st)
    ) {
      const n = st.name && propName(api, st.name)
      if (n) out.add(n)
    }
  }
  return out
}

/** Dotted callee path (`a.b.c`, `a?.b`, `a['b']`), or null for computed / non-path callees. */
function calleePath(api: TsApi, unwrap: Unwrap, e: ts.Expression): string | null {
  const cur = unwrap(e)
  if (api.isIdentifier(cur)) return cur.text
  if (cur.kind === api.SyntaxKind.ThisKeyword) return 'this'
  if (api.isPropertyAccessExpression(cur)) {
    const head = calleePath(api, unwrap, cur.expression)
    return head === null ? null : `${head}.${cur.name.text}`
  }
  if (api.isElementAccessExpression(cur) && api.isStringLiteralLike(cur.argumentExpression)) {
    const head = calleePath(api, unwrap, cur.expression)
    return head === null ? null : `${head}.${cur.argumentExpression.text}`
  }
  return null
}

function callSites(api: TsApi, unwrap: Unwrap, sf: ts.SourceFile, callee: string): number[] {
  const lines: number[] = []
  const visit = (node: ts.Node): void => {
    if (
      (api.isCallExpression(node) || api.isNewExpression(node)) &&
      calleePath(api, unwrap, node.expression) === callee
    )
      lines.push(sf.getLineAndCharacterOfPosition(node.getStart(sf)).line + 1)
    api.forEachChild(node, visit)
  }
  visit(sf)
  return lines
}

type CallSite = { readonly file: string; readonly line: number }

/** `callee(...)` / `new callee(...)` sites in the source files `rule.glob` matches; null when it matches none. */
function callPatternSites(
  api: TsApi,
  unwrap: Unwrap,
  repo: string,
  rule: CallPatternRule,
): CallSite[] | null {
  const files = globSync(rule.glob, {
    cwd: repo,
    exclude: (p: string) => /(?:^|[/\\])(?:node_modules|\.git)$/.test(String(p)),
  }).filter(f => SOURCE_EXT.test(f) && isFile(join(repo, f)))
  if (files.length === 0) return null
  return files.sort().flatMap(f => {
    const sf = parseSource(api, join(repo, f), f)
    const file = f.split(sep).join('/')
    return callSites(api, unwrap, sf, rule.callee).map(line => ({ file, line }))
  })
}

/** Async entry for `callPatternSites` (loads `typescript-v6` lazily): the brief lint's caller-gap advisory. */
export async function findCallPatternSites(
  rule: CallPatternRule,
  repo: string,
): Promise<readonly CallSite[] | null> {
  const api = (await import('typescript-v6')).default
  const { unwrapExpression: unwrap } = await import('./ts-unwrap-expression.mts')
  return callPatternSites(api, unwrap, repo, rule)
}

function evalCallPattern(
  api: TsApi,
  unwrap: Unwrap,
  repo: string,
  rule: CallPatternRule,
): DeliverableFailure | null {
  const hits = callPatternSites(api, unwrap, repo, rule)
  if (hits === null)
    return {
      code: 'DELIVERABLE_ANCHOR_MISSING',
      rule: describeDeliverableRule(rule),
      detail: 'glob matched 0 source files',
    }
  return hits.length
    ? {
        code: 'DELIVERABLE_NOT_DELETED',
        rule: describeDeliverableRule(rule),
        detail: `call sites: ${hits.map(h => `${h.file}:${h.line}`).join(', ')}`,
      }
    : null
}

/** `file` exports `export` and >= 1 non-test `callerGlob` file imports + references it; else DELIVERABLE_MISSING. */
function evalProductionCaller(
  api: TsApi,
  unwrap: Unwrap,
  repo: string,
  snapshot: SourceSnapshot,
  rule: ProductionCallerRule,
): DeliverableFailure | null {
  const missing = (detail: string): DeliverableFailure => ({
    code: 'DELIVERABLE_MISSING',
    rule: describeDeliverableRule(rule),
    detail,
  })
  const anchor = loadAnchor(api, snapshot, rule.file)
  if (anchor.kind === 'missing') return missing(anchor.why)
  if (!exportedNames(api, anchor.sf).has(rule.export))
    return missing(`${rule.file} does not export ${rule.export}`)
  const found = findProductionCallers(api, unwrap, repo, rule)
  if (found.kind === 'no-files')
    return missing(`callerGlob ${rule.callerGlob} matched 0 non-test source files`)
  if (found.callers.length > 0) return null
  const tests = found.testOnlyCallers.length
    ? `; only test callers: ${found.testOnlyCallers.join(', ')}`
    : ''
  return missing(
    `no production caller: 0 of ${found.scanned} non-test ${rule.callerGlob} files import and reference ` +
      `${rule.export} from ${rule.file}${tests} — wire a live caller in production code`,
  )
}

function failureSink(failures: DeliverableFailure[]) {
  return (
    code: DeliverableFailureCode,
    rule: ManifestMustExistRule | MustNotExistRule,
    detail: string,
  ) => void failures.push({ code, rule: describeDeliverableRule(rule), detail })
}

/** `must_exist` failures (`DELIVERABLE_MISSING`) of `rules` read from `snapshot` (TypeScript AST). */
function mustExistFailures(
  api: TsApi,
  unwrap: Unwrap,
  rules: readonly MustExistRule[],
  snapshot: SourceSnapshot,
): DeliverableFailure[] {
  const failures: DeliverableFailure[] = []
  const fail = failureSink(failures)
  for (const rule of rules) {
    if (rule.kind === 'file') {
      if (!snapshot.hasFile(rule.path)) fail('DELIVERABLE_MISSING', rule, 'file not found')
      continue
    }
    const anchor = loadAnchor(api, snapshot, rule.file)
    if (anchor.kind === 'missing') {
      fail('DELIVERABLE_MISSING', rule, anchor.why)
      continue
    }
    if (rule.kind === 'export') {
      if (!exportedNames(api, anchor.sf).has(rule.name))
        fail('DELIVERABLE_MISSING', rule, 'no such export')
      continue
    }
    const c = findContainer(api, unwrap, anchor.sf, rule.container)
    if (!c) fail('DELIVERABLE_MISSING', rule, `container ${rule.container} not found`)
    else if (!c.names.has(rule.name)) fail('DELIVERABLE_MISSING', rule, 'member not declared')
  }
  return failures
}

/** Evaluate `must_exist`-shaped rules against any snapshot (e.g. a git commit); empty = every rule holds. */
export async function evaluateMustExist(
  rules: readonly MustExistRule[],
  snapshot: SourceSnapshot,
): Promise<DeliverableFailure[]> {
  const api = (await import('typescript-v6')).default
  const { unwrapExpression: unwrap } = await import('./ts-unwrap-expression.mts')
  return mustExistFailures(api, unwrap, rules, snapshot)
}

/** Evaluate every rule against `repo`; returns the failures (empty = deliverables met). */
export async function evaluateDeliverableCheck(
  manifest: DeliverableManifest,
  repo: string,
): Promise<DeliverableFailure[]> {
  const api = (await import('typescript-v6')).default
  const { unwrapExpression: unwrap } = await import('./ts-unwrap-expression.mts')
  const snapshot = workingTreeSnapshot(repo)
  const shared = manifest.must_exist.filter(
    (r): r is MustExistRule => r.kind !== 'production_caller',
  )
  const failures = mustExistFailures(api, unwrap, shared, snapshot)
  const fail = failureSink(failures)
  for (const rule of manifest.must_exist) {
    if (rule.kind !== 'production_caller') continue
    const f = evalProductionCaller(api, unwrap, repo, snapshot, rule)
    if (f) failures.push(f)
  }

  for (const rule of manifest.must_not_exist) {
    if (rule.kind === 'file') {
      if (existsSync(join(repo, rule.path)))
        fail('DELIVERABLE_NOT_DELETED', rule, 'path still exists')
      continue
    }
    if (rule.kind === 'call_pattern') {
      const f = evalCallPattern(api, unwrap, repo, rule)
      if (f) failures.push(f)
      continue
    }
    const anchor = loadAnchor(api, snapshot, rule.file)
    if (anchor.kind === 'missing') {
      fail(
        'DELIVERABLE_ANCHOR_MISSING',
        rule,
        `${anchor.why} (assert whole-file deletion with kind "file")`,
      )
      continue
    }
    const c = findContainer(api, unwrap, anchor.sf, rule.container)
    if (!c) {
      fail('DELIVERABLE_ANCHOR_MISSING', rule, `container ${rule.container} not found`)
      continue
    }
    if (rule.kind === 'member' && c.names.has(rule.name))
      fail('DELIVERABLE_NOT_DELETED', rule, 'member declared')
    if (rule.kind === 'call_signature' && c.callSignatures > 0)
      fail('DELIVERABLE_NOT_DELETED', rule, `${c.callSignatures} call signature(s) declared`)
  }
  return failures
}

/** One structured line per failure: `<CODE> <rule> — <detail>`. */
export function formatDeliverableFailure(f: DeliverableFailure): string {
  return `${f.code} ${f.rule} — ${f.detail}`
}
