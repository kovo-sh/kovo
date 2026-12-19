/**
 * cutover-manifest-check.mts — the pre-authored `## Deliverable Check` manifest gate (CUTOVER-CLOSEOUT-GATES c).
 *
 * A worker brief may carry one fenced ```json block under a `## Deliverable Check` heading:
 *
 *   { "must_exist":     [{ "kind": "file", "path": "..." }, { "kind": "export", "file": "...", "name": "..." },
 *                        { "kind": "member", "file": "...", "container": "SandboxUser", "name": "WebSocket" }],
 *     "must_not_exist": [{ "kind": "file", "path": "..." }, { "kind": "member", ... },
 *                        { "kind": "call_signature", "file": "...", "container": "KovoMint" },
 *                        { "kind": "call_pattern", "glob": "src/**\/*.ts", "callee": "kovo.mint" }] }
 *
 * `parseDeliverableCheck` is pure and synchronous (the brief lint calls it at dispatch time); `evaluateDeliverableCheck`
 * reads the repo and checks every rule on the TypeScript AST (comments and string literals never match).
 * Fail closed: a `member` / `call_signature` rule whose anchor (file + container) is gone, or a `call_pattern` glob that
 * matches zero source files, fails as DELIVERABLE_ANCHOR_MISSING — assert a whole-file deletion with `kind: "file"`.
 */
import { existsSync, globSync, readFileSync, statSync } from 'node:fs'
import { isAbsolute, join, normalize, sep } from 'node:path'
import type ts from 'typescript-v6'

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

export type MustExistRule = FileRule | ExportRule | MemberRule
export type MustNotExistRule = FileRule | MemberRule | CallSignatureRule | CallPatternRule

export interface DeliverableManifest {
  readonly must_exist: readonly MustExistRule[]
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
} as const
type RuleKind = keyof typeof RULE_KEYS
const MUST_EXIST_KINDS: readonly RuleKind[] = ['file', 'export', 'member']
const MUST_NOT_EXIST_KINDS: readonly RuleKind[] = [
  'file',
  'member',
  'call_signature',
  'call_pattern',
]
const PATH_KEYS = new Set(['path', 'file', 'glob'])
const IDENT = /^[A-Za-z_$][\w$]*$/
const CALLEE = /^[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*$/

/** Cutover-shaped stream slugs (`*-cutover*`, `*-delete-*`, `*-retire-*`) must carry a Deliverable Check block. */
export function isCutoverStream(stream: string): boolean {
  return /(?:^|-)(?:cutover|delete|retire)(?:-|$)/.test(stream)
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
  for (const key of Object.keys(raw)) {
    if (key !== 'kind' && !want.includes(key))
      errors.push(`${where}: unknown key "${key}" for kind ${kind}`)
  }
  for (const key of want) {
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
    if (key === 'callee' && !CALLEE.test(v))
      errors.push(`${where}: "callee" must be a dotted identifier path`)
  }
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
    ['must_exist', MUST_EXIST_KINDS],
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
  const v = value as { must_exist?: MustExistRule[]; must_not_exist?: MustNotExistRule[] }
  return {
    kind: 'present',
    line,
    manifest: { must_exist: v.must_exist ?? [], must_not_exist: v.must_not_exist ?? [] },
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

function describe(rule: MustExistRule | MustNotExistRule): string {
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
  }
}

function isFile(path: string): boolean {
  return existsSync(path) && statSync(path).isFile()
}

function parseSource(api: TsApi, abs: string, rel: string): ts.SourceFile {
  return api.createSourceFile(rel, readFileSync(abs, 'utf8'), api.ScriptTarget.Latest, true)
}

function loadAnchor(api: TsApi, repo: string, file: string): Anchor {
  const abs = join(repo, file)
  return isFile(abs)
    ? { kind: 'ok', sf: parseSource(api, abs, file) }
    : { kind: 'missing', why: `${file} not found` }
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

function evalCallPattern(
  api: TsApi,
  unwrap: Unwrap,
  repo: string,
  rule: CallPatternRule,
): DeliverableFailure | null {
  const files = globSync(rule.glob, {
    cwd: repo,
    exclude: (p: string) => /(?:^|[/\\])(?:node_modules|\.git)$/.test(String(p)),
  }).filter(f => SOURCE_EXT.test(f) && isFile(join(repo, f)))
  if (files.length === 0)
    return {
      code: 'DELIVERABLE_ANCHOR_MISSING',
      rule: describe(rule),
      detail: 'glob matched 0 source files',
    }
  const hits = files.sort().flatMap(f => {
    const sf = parseSource(api, join(repo, f), f)
    return callSites(api, unwrap, sf, rule.callee).map(l => `${f.split(sep).join('/')}:${l}`)
  })
  return hits.length
    ? {
        code: 'DELIVERABLE_NOT_DELETED',
        rule: describe(rule),
        detail: `call sites: ${hits.join(', ')}`,
      }
    : null
}

/** Evaluate every rule against `repo`; returns the failures (empty = deliverables met). */
export async function evaluateDeliverableCheck(
  manifest: DeliverableManifest,
  repo: string,
): Promise<DeliverableFailure[]> {
  const api = (await import('typescript-v6')).default
  const { unwrapExpression: unwrap } = await import('./ts-unwrap-expression.mts')
  const failures: DeliverableFailure[] = []
  const fail = (
    code: DeliverableFailureCode,
    rule: MustExistRule | MustNotExistRule,
    detail: string,
  ): void => void failures.push({ code, rule: describe(rule), detail })

  for (const rule of manifest.must_exist) {
    if (rule.kind === 'file') {
      if (!isFile(join(repo, rule.path))) fail('DELIVERABLE_MISSING', rule, 'file not found')
      continue
    }
    const anchor = loadAnchor(api, repo, rule.file)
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
    const anchor = loadAnchor(api, repo, rule.file)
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
