/**
 * Track d `$0` advisory entrypoint -> guard -> id-reference -> sink index: ONE deterministic JSONL doc
 * (`/kovo-shared/entrypoint-sink-index.jsonl`) a white-box worker slices with `rg` / `jq` from turn 1. A pure projection
 * of what the session static pass ALREADY holds: the policy walk's files (TS / JS through the TS parser), the run's C61
 * polyglot IR (`parsedFiles()`, never a second grammar parse) and the policy model's guards / unguarded-sibling leads.
 * Row kinds (sorted by file, line): `entrypoint` (syntax only: a call with a `/`-path literal first argument and a
 * handler last argument, a `/`-path annotation / decorator, or a GraphQL root-type resolver map member; `chain` = the
 * registration's middle arguments as written, `siblingOnlyChain` = chain entries a same-file sibling carries and this
 * one lacks), `guard`, `unguarded_sibling`, `id_refs` (identifier-shaped keys per symbol) and `sink` (import-resolved
 * high-impact API call sites). Advisory only: rows never seed obligations or premises. Bounded by the registered
 * `ENTRYPOINT_SINK_INDEX_MAX_BYTES` (a `truncated` trailer row) and the caller's deadline (`filesSkipped`).
 */
import { existsSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import ts from 'typescript'
import { SHARED_FILE_MODE, writeFileAtomic } from '../core/scratch/shared-plane-files.ts'
import type { RepoSourceFile } from './audit/data-access-obligations.ts'
import type { PolicyModel } from './audit/policy-model-types.ts'
import type { Expr, ParsedSyntaxFile } from './syntax/polyglot-ir.ts'

/** The index doc name (staged in the run scratch root, published onto the run-shared plane). */
export const ENTRYPOINT_SINK_INDEX_DOC = 'entrypoint-sink-index.jsonl'
/**
 * Physical disk / agent-read ceiling of the doc (4 MiB, the run-shared plane's per-doc bound beside
 * `PROBE_COVERAGE_PLANE_MAX_BYTES`): rows past it are dropped in sorted order and counted (`truncated` row).
 */
export const ENTRYPOINT_SINK_INDEX_MAX_BYTES = 4 * 1024 * 1024

type Fam = 'js' | ParsedSyntaxFile['lang']
const SINK_TABLE: Readonly<Record<string, string>> = {
  process_exec:
    'js:child_process.exec js:child_process.execSync js:child_process.spawn js:child_process.spawnSync ' +
    'js:child_process.execFile js:child_process.execFileSync js:child_process.fork js:execa js:shelljs.exec ' +
    'python:subprocess.run python:subprocess.call python:subprocess.Popen python:subprocess.check_output ' +
    'python:subprocess.check_call python:os.system python:os.popen go:exec.Command go:exec.CommandContext ' +
    'php:exec php:shell_exec php:system php:passthru php:proc_open php:popen ruby:system ruby:Open3.capture3 ' +
    'ruby:IO.popen java:new.ProcessBuilder csharp:Process.Start',
  template_eval:
    'js:eval js:new.Function js:vm.runInNewContext js:vm.runInContext js:vm.runInThisContext js:ejs.render ' +
    'js:pug.render js:handlebars.compile js:lodash.template python:eval python:exec ' +
    'python:flask.render_template_string python:jinja2.Template php:eval ruby:eval ruby:ERB.new',
  archive_fs_write:
    'js:fs.writeFile js:fs.writeFileSync js:fs.createWriteStream js:fs/promises.writeFile js:tar.x ' +
    'js:tar.extract js:*.extractAllTo python:shutil.unpack_archive python:tarfile.open python:*.extractall ' +
    'go:os.WriteFile go:os.Create go:os.OpenFile go:zip.OpenReader php:file_put_contents ' +
    'php:move_uploaded_file php:*.extractTo java:Files.write java:Files.copy',
  outbound_fetch:
    'js:fetch js:axios js:axios.get js:axios.post js:axios.request js:node-fetch js:got js:http.request ' +
    'js:https.request js:http.get js:https.get js:undici.request python:requests.get python:requests.post ' +
    'python:requests.request python:urllib.request.urlopen python:httpx.get python:httpx.post ' +
    'go:http.Get go:http.Post go:http.NewRequest go:http.NewRequestWithContext php:file_get_contents ' +
    'php:curl_exec ruby:Net.HTTP.get ruby:HTTParty.get java:new.URL',
  auth_verify:
    'js:jsonwebtoken.verify js:jsonwebtoken.decode js:jose.jwtVerify js:jose.compactVerify js:*.verifyIdToken ' +
    'python:jwt.decode python:jose.jwt.decode python:*.verify_id_token go:jwt.Parse go:jwt.ParseWithClaims ' +
    'php:Firebase\\JWT\\JWT.decode java:Jwts.parser java:Jwts.parserBuilder',
}
const SINKS = new Map(
  Object.entries(SINK_TABLE).flatMap(([kind, keys]) => keys.split(' ').map(k => [k, kind])),
)
/** Identifier-shaped key syntax (`id`, `fooId`, `foo_id`, `uuid`, `slug`): lexical shape only, no domain nouns. */
const ID_KEY =
  /^(?:ids?|ID|uuid|guid|slug)$|[a-z0-9](?:Ids?|IDs?|Uuid|Slug)$|_(?:ids?|IDS?|uuid|slug)$/
const GRAPHQL_ROOTS: ReadonlySet<string> = new Set(['Query', 'Mutation', 'Subscription'])
const TS_EXTS: ReadonlySet<string> = new Set('.ts .mts .cts .tsx .js .mjs .cjs .jsx'.split(' '))
const scriptKind = (ext: string): ts.ScriptKind => {
  if (!ext.includes('t')) return ts.ScriptKind.JSX // JSX parses plain JS too
  return ext.endsWith('x') ? ts.ScriptKind.TSX : ts.ScriptKind.TS
}
const ROW_KINDS = 'entrypoint guard unguarded_sibling id_refs sink'.split(' ')

type Row<K extends string, F> = Readonly<{ kind: K; at: string; symbol: string } & F>
type Strs = readonly string[]
type EntryFields = { hint: string; chain: Strs; policyGuards: Strs; siblingOnlyChain: Strs }
export type EntrypointSinkRow =
  | Row<'entrypoint', EntryFields & { unguardedAmongGuarded: boolean }>
  | Row<'guard', { guardKind: string; roles: Strs; hint: string | null }>
  | Row<'unguarded_sibling', { hint: string; guardedSiblings: Strs; reason: string }>
  | Row<'id_refs', { names: Strs }>
  | Row<'sink', { sinkKind: string; callee: string }>

export interface EntrypointSinkIndexInput {
  /** The policy walk's admitted source files (TypeScript / JavaScript are read here). */
  readonly files: readonly RepoSourceFile[]
  /** The run's polyglot IR (`PolyglotSyntaxIndex.parsedFiles()`): the files the session already lowered. */
  readonly syntaxFiles: readonly ParsedSyntaxFile[]
  readonly policy: Pick<PolicyModel, 'rules' | 'missingGuardLeads'> | null
  readonly maxBytes: number
  /** Deadline / abort probe, checked before each file (skipped files are counted, never silent). */
  readonly shouldStop: () => boolean
}

/** The serialized doc (`text`, JSONL) and its counts-only telemetry. */
export interface EntrypointSinkIndex {
  readonly text: string
  readonly counts: Readonly<Record<string, number>>
}

type Entry = { file: string; line: number; symbol: string; hint: string; chain: string[] }
type Unplaced = EntrypointSinkRow extends infer R
  ? R extends unknown
    ? Omit<R, 'at'>
    : never
  : never
interface Acc {
  readonly entries: Entry[]
  readonly rows: { file: string; line: number; row: Unplaced }[]
  readonly ids: Map<string, { file: string; line: number; symbol: string; names: Set<string> }>
}
const lastSeg = (s: string): string => s.slice(s.lastIndexOf('.') + 1)
const isPath = (s: string | null | undefined): s is string => !!s && s.startsWith('/')
const pushRow = (acc: Acc, file: string, line: number, row: Unplaced): void =>
  void acc.rows.push({ file, line, row })

/** One file's recorders: `alias` resolves a callee's first segment (`cp.exec` -> `child_process.exec`). */
function noter(acc: Acc, fam: Fam, file: string, alias: ReadonlyMap<string, string>) {
  const canon = (text: string): string => {
    const dot = text.indexOf('.')
    const mod = alias.get(dot === -1 ? text : text.slice(0, dot))
    return mod === undefined ? text : mod + (dot === -1 ? '' : text.slice(dot))
  }
  return {
    id(line: number, symbol: string | null, name: string | null): void {
      if (symbol === null || name === null || !ID_KEY.test(name)) return
      const key = `${file}\0${symbol}`
      const hit = acc.ids.get(key) ?? { file, line, symbol, names: new Set<string>() }
      hit.line = Math.min(hit.line, line)
      acc.ids.set(key, hit.names.add(name) && hit)
    },
    sink(line: number, sym: string | null, rawCallee: string, ctor: boolean): void {
      const callee = `${ctor ? 'new.' : ''}${canon(rawCallee.replaceAll('::', '.'))}`
      const sinkKind = SINKS.get(`${fam}:${callee}`) ?? SINKS.get(`${fam}:*.${lastSeg(callee)}`)
      if (!sinkKind) return
      pushRow(acc, file, line, { kind: 'sink', symbol: sym ?? '<module>', sinkKind, callee })
    },
    entry(line: number, symbol: string, hint: string, chain: string[]): void {
      acc.entries.push({ file, line, symbol, hint, chain })
    },
  }
}
/** Go package name of an import path (`github.com/x/jwt/v5` -> `jwt`); other languages keep the source as written. */
function irModule(lang: Fam, source: string): string {
  const segs = source.split('/')
  const last = segs.at(-1) ?? source
  if (lang !== 'go') return source
  return /^v\d+$/.test(last) && segs.length > 1 ? (segs.at(-2) ?? last) : last
}

// ---- TypeScript / JavaScript (TS parser over the policy walk's files) ----------------------------------------------
function tsText(e: ts.Node): string | null {
  if (ts.isIdentifier(e)) return e.text
  if (!ts.isPropertyAccessExpression(e)) return ts.isCallExpression(e) ? tsText(e.expression) : null
  const head = tsText(e.expression)
  return head === null ? null : `${head}.${e.name.text}`
}
const tsStr = (e: ts.Node | undefined): string | null =>
  e && (ts.isStringLiteral(e) || ts.isNoSubstitutionTemplateLiteral(e)) ? e.text : null
const tsFn = (e: ts.Node): boolean => ts.isArrowFunction(e) || ts.isFunctionExpression(e)
const tsName = (n: ts.Node | undefined): string | null =>
  n && (ts.isIdentifier(n) || ts.isStringLiteral(n)) ? n.text : null
const jsModule = (m: string): string => m.replace(/^node:/, '')

function tsFile(f: RepoSourceFile, acc: Acc): void {
  const sf = ts.createSourceFile(f.rel, f.text, ts.ScriptTarget.Latest, false, scriptKind(f.ext))
  const line = (n: ts.Node): number => sf.getLineAndCharacterOfPosition(n.getStart(sf)).line + 1
  const alias = new Map<string, string>()
  const note = noter(acc, 'js', f.rel, alias)
  const visit = (n: ts.Node, sym: string | null): void => {
    let next = sym
    if (ts.isImportDeclaration(n) && ts.isStringLiteral(n.moduleSpecifier)) {
      const mod = jsModule(n.moduleSpecifier.text)
      const nb = n.importClause?.namedBindings
      if (n.importClause?.name) alias.set(n.importClause.name.text, mod)
      if (nb && ts.isNamespaceImport(nb)) alias.set(nb.name.text, mod)
      else
        for (const e of nb?.elements ?? [])
          alias.set(e.name.text, `${mod}.${tsName(e.propertyName ?? e.name)}`)
    } else if (ts.isVariableDeclaration(n) && n.initializer) {
      const init = n.initializer
      const req =
        ts.isCallExpression(init) && tsText(init.expression) === 'require'
          ? tsStr(init.arguments[0])
          : null
      if (req !== null && ts.isIdentifier(n.name)) alias.set(n.name.text, jsModule(req))
      else if (req !== null && ts.isObjectBindingPattern(n.name))
        for (const el of n.name.elements) {
          const local = tsName(el.name)
          if (local !== null)
            alias.set(local, `${jsModule(req)}.${tsName(el.propertyName) ?? local}`)
        }
      if (ts.isIdentifier(n.name) && tsFn(init)) next = n.name.text
    } else if ((ts.isFunctionDeclaration(n) || ts.isMethodDeclaration(n)) && n.name) {
      next = tsName(n.name) ?? sym
      const decos = ts.canHaveDecorators(n) ? (ts.getDecorators(n) ?? []) : []
      for (const d of decos) {
        const call = d.expression
        const path = ts.isCallExpression(call) ? call.arguments.map(tsStr).find(isPath) : null
        const chain = decos.flatMap(o => (o === d ? [] : (tsText(o.expression) ?? [])))
        if (path && next !== null) note.entry(line(n), next, `${tsText(call)} ${path}`, chain)
      }
    } else if (ts.isPropertyAssignment(n) && GRAPHQL_ROOTS.has(tsName(n.name) ?? '')) {
      if (ts.isObjectLiteralExpression(n.initializer)) {
        for (const m of n.initializer.properties) {
          const symbol = `${tsName(n.name)}.${tsName(m.name)}`
          if (tsName(m.name) !== null) note.entry(line(m), symbol, `graphql ${symbol}`, [])
          ts.forEachChild(m, c => visit(c, symbol))
        }
        return
      }
    } else if (ts.isParameter(n) || ts.isBindingElement(n)) {
      const prop = ts.isBindingElement(n) && n.propertyName ? n.propertyName : n.name
      note.id(line(n), sym, tsName(prop))
    } else if (ts.isPropertyAccessExpression(n)) note.id(line(n), sym, n.name.text)
    else if (ts.isElementAccessExpression(n)) note.id(line(n), sym, tsStr(n.argumentExpression))
    else if (ts.isNewExpression(n)) {
      const callee = tsText(n.expression)
      if (callee !== null) note.sink(line(n), sym, callee, true)
    } else if (ts.isCallExpression(n)) {
      const callee = tsText(n.expression)
      const args = n.arguments
      const last = args.at(-1)
      if (callee !== null) note.sink(line(n), sym, callee, false)
      for (const a of args) note.id(line(a), sym, tsStr(a))
      const routed = ts.isPropertyAccessExpression(n.expression) && isPath(tsStr(args[0]))
      if (callee !== null && routed && last && args.length > 1) {
        const hint = `${lastSeg(callee)} ${tsStr(args[0])}`
        const chain = args.slice(1, -1).flatMap(a => tsText(a) ?? [])
        note.entry(line(n), tsFn(last) ? hint : (tsText(last) ?? hint), hint, chain)
        if (tsFn(last)) {
          visit(n.expression, sym)
          for (const a of args) visit(a, a === last ? hint : sym)
          return
        }
      }
    }
    ts.forEachChild(n, c => visit(c, next))
  }
  visit(sf, null)
}

// ---- polyglot IR (the run's C61 index; no re-parse) -------------------------------------------------------------
function irText(e: Expr): string | null {
  if (e.kind === 'ident' || e.kind === 'string') return e.kind === 'ident' ? e.name : e.value
  if (e.kind === 'list') return e.items.flatMap(i => irText(i) ?? []).join('.') || null
  if (e.kind !== 'member') return e.kind === 'call' ? irText(e.callee) : null
  const head = irText(e.object)
  return head === null ? null : `${head}.${e.property}`
}
const irStr = (e: Expr | undefined): string | null => (e?.kind === 'string' ? e.value : null)
type IrFunction = Extract<ParsedSyntaxFile['decls'][number], { kind: 'function' }>

function irFile(f: ParsedSyntaxFile, acc: Acc): void {
  const alias = new Map<string, string>()
  for (const imp of f.imports) {
    const mod = irModule(f.lang, imp.source)
    alias.set(imp.alias ?? lastSeg(mod.replaceAll('\\', '.').replaceAll('/', '.')), mod)
    for (const n of imp.names) alias.set(n.alias ?? n.name, `${mod}.${n.name}`)
  }
  const note = noter(acc, f.lang, f.rel, alias)
  /** Structural walk of the plain-JS IR (depth bounded by `POLYGLOT_LOWER_BUDGETS.maxSyntaxDepth`). */
  const walk = (node: unknown, sym: string | null, scope: string | null): void => {
    if (Array.isArray(node)) return void node.forEach(n => walk(n, sym, scope))
    if (node === null || typeof node !== 'object') return
    const n = node as { kind?: string; span?: { startLine: number } }
    const line = n.span?.startLine ?? 0
    const next = n.kind === 'type' ? (node as { name: string }).name : sym
    if (n.kind === 'function') {
      const fn = node as IrFunction
      const symbol = scope === null ? fn.name : `${scope}.${fn.name}`
      for (const a of fn.annotations) {
        const path = a.args.map(x => irStr(x.value)).find(isPath)
        const chain = fn.annotations.flatMap(o => (o === a ? [] : [o.name]))
        if (path) note.entry(a.span.startLine, symbol, `${a.name} ${path}`, chain)
      }
      for (const p of [...fn.params, ...(fn.receiver ? [fn.receiver] : [])])
        note.id(line, symbol, p.name)
      return walk(fn.body, symbol, scope)
    }
    if (n.kind === 'member') note.id(line, sym, (node as { property: string }).property)
    if (n.kind === 'index') note.id(line, sym, irStr((node as { index: Expr }).index))
    if (n.kind === 'new') note.sink(line, sym, (node as { typeText: string }).typeText, true)
    if (n.kind === 'call') {
      const c = node as Extract<Expr, { kind: 'call' }>
      const callee = irText(c.callee)
      const last = c.args.at(-1)?.value
      if (callee !== null) note.sink(line, sym, callee, false)
      for (const a of c.args) note.id(line, sym, irStr(a.value))
      const routed = c.callee.kind === 'member' && isPath(irStr(c.args[0]?.value))
      if (callee !== null && routed && last && c.args.length > 1) {
        const hint = `${lastSeg(callee)} ${irStr(c.args[0]?.value)}`
        const chain = c.args.slice(1, -1).flatMap(a => irText(a.value) ?? [])
        note.entry(line, last.kind === 'func' ? hint : (irText(last) ?? hint), hint, chain)
        if (last.kind === 'func')
          return void (walk(c.callee, sym, scope), walk(c.args, hint, scope))
      }
    }
    const childScope = n.kind === 'type' ? next : scope
    for (const [k, v] of Object.entries(node))
      if (k !== 'span' && k !== 'key') walk(v, next, childScope)
  }
  walk(f.decls, null, null)
  walk(f.topLevel, '<module>', null)
}

// ---- assembly ---------------------------------------------------------------------------------------------------
export function buildEntrypointSinkIndex(input: EntrypointSinkIndexInput): EntrypointSinkIndex {
  const acc: Acc = { entries: [], rows: [], ids: new Map() }
  let filesSkipped = 0
  const files = input.files.filter(f => TS_EXTS.has(f.ext))
  for (const f of files) input.shouldStop() ? (filesSkipped += 1) : tsFile(f, acc)
  for (const f of input.syntaxFiles) input.shouldStop() ? (filesSkipped += 1) : irFile(f, acc)
  const rules = input.policy?.rules ?? []
  const guardsOf = (e: Entry): string[] => {
    const own = rules.filter(
      r => r.file === e.file && lastSeg(r.enclosingSymbol) === lastSeg(e.symbol),
    )
    return [...new Set(own.map(r => r.guardKind))]
  }
  let unguardedAmongGuarded = 0
  for (const e of acc.entries) {
    const siblings = acc.entries.filter(s => s !== e && s.file === e.file)
    const policyGuards = guardsOf(e)
    const sibChain = [...new Set(siblings.flatMap(s => s.chain))].filter(c => !e.chain.includes(c))
    const guardedSibling = sibChain.length > 0 || siblings.some(s => guardsOf(s).length > 0)
    const flagged = policyGuards.length === 0 && guardedSibling
    if (flagged) unguardedAmongGuarded += 1
    const { file, line, symbol, hint, chain } = e
    const row = { hint, chain, policyGuards, siblingOnlyChain: sibChain.sort() }
    pushRow(acc, file, line, { kind: 'entrypoint', symbol, ...row, unguardedAmongGuarded: flagged })
  }
  for (const r of rules) {
    const g = { guardKind: r.guardKind, roles: r.role ? [r.role] : [], hint: r.routeHint ?? null }
    pushRow(acc, r.file, r.line, { kind: 'guard', symbol: r.enclosingSymbol, ...g })
  }
  for (const l of input.policy?.missingGuardLeads ?? []) {
    const base = { symbol: l.enclosingSymbol }
    const hint = l.routeHint ?? l.operationHint
    const lead = { hint, guardedSiblings: l.guardedSiblings, reason: l.reason }
    pushRow(acc, l.file, l.line, { kind: 'unguarded_sibling', ...base, ...lead })
    // The extractor's own role-defining-mutation evidence is the index's role / permission write sink.
    if (l.reason === 'role_defining_mutation')
      pushRow(acc, l.file, l.line, { kind: 'sink', ...base, sinkKind: 'role_write', callee: hint })
  }
  for (const { file, line, symbol, names } of acc.ids.values())
    pushRow(acc, file, line, { kind: 'id_refs', symbol, names: [...names].sort() })
  const multiIdSymbols = [...acc.ids.values()].filter(v => v.names.size > 1).length
  const extra = { filesSkipped, tsFiles: files.length, irFiles: input.syntaxFiles.length }
  return serialize(acc, input.maxBytes, { ...extra, unguardedAmongGuarded, multiIdSymbols })
}

/** Deduplicate, sort (file, line, row) and emit JSONL up to `maxBytes`; clipped rows end in a `truncated` row. */
function serialize(acc: Acc, maxBytes: number, extra: Record<string, number>): EntrypointSinkIndex {
  const place = ({ file, line, row: { kind, ...rest } }: Acc['rows'][number]): string =>
    JSON.stringify({ kind, at: `${file}:${line}`, ...rest })
  const lines = [...new Map(acc.rows.map(r => [place(r), r])).entries()]
  lines.sort(([ja, a], [jb, b]) => cmp(a.file, b.file) || a.line - b.line || cmp(ja, jb))
  const counts: Record<string, number> = Object.fromEntries(ROW_KINDS.map(k => [k, 0]))
  let text = ''
  let bytes = 0
  let kept = 0
  for (const [json, { row }] of lines) {
    const size = Buffer.byteLength(json) + 1
    if (bytes + size > maxBytes) break
    text += `${json}\n`
    bytes += size
    kept += 1
    counts[row.kind] = (counts[row.kind] ?? 0) + 1
  }
  const droppedRows = lines.length - kept
  if (droppedRows > 0)
    text += `${JSON.stringify({ kind: 'truncated', budgetId: 'ENTRYPOINT_SINK_INDEX_MAX_BYTES', droppedRows })}\n`
  return { text, counts: { ...counts, ...extra, droppedRows } }
}
const cmp = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0)

/** Stage the doc in the run scratch root (atomic, shared mode; failures throw). */
export function writeEntrypointSinkIndex(index: EntrypointSinkIndex, dir: string): void {
  writeFileAtomic(join(dir, ENTRYPOINT_SINK_INDEX_DOC), index.text, SHARED_FILE_MODE)
}

/** Publish a staged doc from the run scratch root onto the run-shared plane; `false` when none was staged. */
export function publishStagedEntrypointSinkIndex(runDir: string, planeDir: string): boolean {
  const staged = join(runDir, ENTRYPOINT_SINK_INDEX_DOC)
  if (!existsSync(staged)) return false
  const published = join(planeDir, ENTRYPOINT_SINK_INDEX_DOC)
  writeFileAtomic(published, readFileSync(staged), SHARED_FILE_MODE)
  return true
}
