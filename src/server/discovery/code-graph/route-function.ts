/**
 * The one function of the scanned source that answers a route, read from the code graph (`null`: not certain).
 *
 * A run holds the `path:line` anchors its route readings were registered at. An anchor alone is not enough: it may sit on
 * the route table, on a helper, or in a function that only sets routes up. So a function counts only when the source
 * itself ties it to the route, in one of three ways that name no framework:
 *   - it is the only function handed over in a call whose earlier arguments spell the route (`path('notes/', notes)`),
 *     and no other argument after the route names anything: the graph may not know what such a name stands for;
 *   - its decorators spell the route, or its class's do and the function has some of its own;
 *   - it is named after the HTTP method, in a directory that spells the route.
 * Every file read must still hold the text the graph was built from.
 */
import { createHash } from 'node:crypto'
import { DatabaseSync } from 'node:sqlite'
import { httpMethods } from '../../../domain.ts'
import { ARGUMENT_FUNCTIONS_KEY, rowsOf } from './schema.ts'

/** A route as the source spells it, and where its readings were anchored. */
export interface AnchoredRoute {
  readonly method: string
  /** `/notes/:id`: placeholders as `:name`, no query and no protocol operation. */
  readonly template: string
  /** `path:line`, repo-relative and 1-based. */
  readonly anchors: readonly string[]
}

export interface RouteFunction {
  readonly path: string
  /** The line that names the function; the one it starts on when it has no name. */
  readonly line: number
  readonly endLine: number
}

/** The current text of a repo-relative file (`null`: it no longer reads). */
type SourceTextReader = (path: string) => string | null

/** Part of a file, as offsets into its text. */
interface Span {
  readonly start: number
  readonly end: number
}

const holds = (outer: Span, at: number): boolean => at >= outer.start && at < outer.end

/** A function an anchor may stand for: a definition of the graph, or one written as an argument of a call. */
interface Candidate extends Span {
  readonly path: string
  readonly text: string
  readonly kind:
    | { readonly kind: 'definition'; readonly def: Definition }
    | { readonly kind: 'argument' }
}

const DEFINITION = {
  id: 'int',
  parent_id: 'int?',
  path: 'str',
  name: 'str',
  start_line: 'int',
  line: 'int',
  end_line: 'int',
} as const
type Definition = ReturnType<typeof rowsOf<typeof DEFINITION>>[number]

/** Whether `text` holds `word` as a whole path segment or name. */
// @syntactic-regex: lexer `spells` — quotes, slashes and brackets end a word; letters, digits, `_`, `-` and `.` do not
const spells = (text: string, word: string): boolean => text.split(/[^\w.-]+/).includes(word)

/** The last segment of a template that is no parameter (`null`: it has none, so nothing can spell the route). */
const lastWordOf = (template: string): string | null =>
  template
    .split('/')
    .filter(s => s !== '' && !s.startsWith(':'))
    .at(-1) ?? null

/** Whether names such as `GetMapping` or `post` allow `method`: ones naming no HTTP method allow every one. */
function allowsMethod(names: readonly string[], method: string): boolean {
  const has = (name: string, m: string): boolean => name.toLowerCase().includes(m.toLowerCase())
  const naming = names.filter(name => httpMethods.some(m => has(name, m)))
  return naming.length === 0 || naming.some(name => has(name, method))
}

/** The argument list around an offset: its brackets, the name in front of it, and what stands before the offset. */
interface ArgumentList extends Span {
  readonly callee: string
  readonly before: string
}

/** The argument lists around `offset`, innermost first, up to the first other bracket. Lists closed inside are left out. */
function* argumentListsAround(text: string, offset: number): Generator<ArgumentList> {
  let before: string[] = []
  let depth = 0
  for (let i = offset - 1; i >= 0; i -= 1) {
    const c = text[i]!
    if (')]}'.includes(c)) depth += 1
    else if (!'([{'.includes(c)) {
      if (depth === 0) before.push(c)
    } else if (depth > 0) depth -= 1
    else if (c !== '(') return
    else {
      // @syntactic-regex: lexer `ArgumentList` — the identifier directly in front of the bracket
      const callee = /[\w$]+$/.exec(text.slice(0, i).trimEnd())?.[0] ?? ''
      yield { start: i, end: closingOf(text, i), callee, before: before.reverse().join('') }
      before = []
    }
  }
}

function closingOf(text: string, open: number): number {
  let depth = 0
  for (let i = open; i < text.length; i += 1) {
    if ('([{'.includes(text[i]!)) depth += 1
    else if (')]}'.includes(text[i]!)) depth -= 1
    if (depth === 0) return i
  }
  return text.length
}

/** The offset a 1-based line starts at. */
function offsetOf(text: string, line: number): number {
  let at = 0
  for (let n = 1; n < line; n += 1) {
    const next = text.indexOf('\n', at)
    if (next < 0) return text.length
    at = next + 1
  }
  return at
}

const lineAt = (text: string, offset: number): number => text.slice(0, offset).split('\n').length

/** Where `name` stands as code (not inside a quoted word) at or after `from`; `-1`: nowhere. */
function codeNameAt(text: string, name: string, from: number): number {
  for (let at = text.indexOf(name, from); at >= 0; at = text.indexOf(name, at + 1))
    // @syntactic-regex: lexer `codeNameAt` — a quote, slash or identifier character beside it makes it no code name
    if (!/[\w'"`/-]/.test(`${text[at - 1] ?? ''}${text[at + name.length] ?? ''}`)) return at
  return -1
}

/** One token of an argument list; `name` is a code name that is no keyword (`name=`, `name:`) of an argument. */
interface ListToken {
  readonly kind: 'quoted' | 'name' | 'other'
  readonly text: string
}

const LIST_TOKEN =
  // @syntactic-regex: lexer `ListToken` — quoted text, a number, a name (with `=` or `:` when a keyword), any other character
  /(?<quoted>\w*(?:(?<q>['"])(?:\\.|(?!\k<q>)[^\\\n])*\k<q>|`(?:\\.|[^`\\])*`))|\d\w*|(?<name>[\p{L}\w$]+)(?<key>\s*[=:](?![=:>]))?|\S/gsu

function* listTokens(text: string): Generator<ListToken> {
  for (const { 0: token, groups } of text.matchAll(LIST_TOKEN)) {
    const kind = groups?.['quoted']
      ? 'quoted'
      : groups?.['name'] && !groups['key']
        ? 'name'
        : 'other'
    yield { kind, text: token }
  }
}

/**
 * Walks away from a function handed over, out of the calls that wrap it, until `levels` brackets around it are passed.
 * `isNamed`: a name stood in another argument, or in a call beside it (`get(list).post(save)`); the names that wrap the
 * function itself (`requireUser(list)`, `views.list`) are none.
 */
function walkOut(
  tokens: Iterable<ListToken>,
  [enters, leaves]: readonly [string, string],
  levels: number,
): { readonly isNamed: boolean; readonly left: number } {
  let depth = 0
  let left = 0
  let isSameArgument = true
  for (const { kind, text } of tokens) {
    if (kind === 'name') {
      if (depth > 0 || !isSameArgument) return { isNamed: true, left }
    } else if (enters.includes(text)) depth += 1
    else if (leaves.includes(text)) {
      if (depth > 0) depth -= 1
      else {
        left += 1
        isSameArgument = true
        if (left === levels) break
      }
    } else if (text === ',' && depth === 0) isSameArgument = false
  }
  return { isNamed: false, left }
}

/** Whether an argument list names anything but the function at `at` after the argument that spells `word`. */
function namesAnother(text: string, list: Span, at: Span, word: string): boolean {
  const before = [...listTokens(text.slice(list.start + 1, at.start))]
  let depth = 0
  const route = before.findIndex(token => {
    if (token.kind !== 'other') return depth === 0 && spells(token.text, word)
    if ('([{'.includes(token.text)) depth += 1
    else if (')]}'.includes(token.text)) depth -= 1
    return false
  })
  if (route < 0) return true
  const outwards = walkOut(before.slice(route + 1).reverse(), [')]}', '([{'], Infinity)
  if (outwards.isNamed) return true
  return walkOut(listTokens(text.slice(at.end)), ['([{', ')]}'], outwards.left + 1).isNamed
}

class RouteFunctionReader {
  private readonly db: DatabaseSync
  private readonly read: SourceTextReader
  private readonly method: string
  private readonly word: string
  private readonly texts = new Map<string, string | null>()

  constructor(db: DatabaseSync, read: SourceTextReader, method: string, word: string) {
    this.db = db
    this.read = read
    this.method = method
    this.word = word
  }

  /** The one function tied to the route among those an anchor lies in or whose name an anchored line hands over. */
  only(anchors: readonly string[]): RouteFunction | null {
    const tied = new Map<string, RouteFunction>()
    for (const c of anchors.flatMap(at => this.candidatesAt(at))) {
      if (!this.isTied(c) || this.setsUpRoutes(c)) continue
      const line = c.kind.kind === 'definition' ? c.kind.def.line : lineAt(c.text, c.start)
      const endLine = c.kind.kind === 'definition' ? c.kind.def.end_line : lineAt(c.text, c.end)
      tied.set(`${c.path}:${line}`, { path: c.path, line, endLine })
    }
    const [only, ...others] = tied.values()
    return only !== undefined && others.length === 0 ? only : null
  }

  private candidatesAt(anchor: string): Candidate[] {
    const colon = anchor.lastIndexOf(':')
    const path = anchor.slice(0, colon)
    const line = Number(anchor.slice(colon + 1))
    const text = this.textOf(path)
    if (text === null) return []
    const around = this.definitions(
      'FROM defs d WHERE d.path = ? AND d.callable = 1 AND d.start_line <= ? AND d.end_line >= ?',
      [path, line, line],
    )
    const row = { start: offsetOf(text, line), end: offsetOf(text, line + 1) }
    const named = this.namesHandedOver(path, text, row).flatMap(n => n.definitions)
    const written = this.argumentFunctions(path).filter(f => f.start < row.end && f.end > row.start)
    return [
      ...[...around, ...named].flatMap(def => this.candidateOf(def)),
      ...written.map(f => ({ ...f, path, text, kind: { kind: 'argument' } as const })),
    ]
  }

  private candidateOf(def: Definition): Candidate[] {
    const text = this.textOf(def.path)
    if (text === null) return []
    const span = { start: offsetOf(text, def.start_line), end: offsetOf(text, def.end_line + 1) }
    return [{ ...span, path: def.path, text, kind: { kind: 'definition', def } }]
  }

  private isTied(c: Candidate): boolean {
    if (c.kind.kind === 'argument') return this.isOnlyOneHandedOver(c.path, c.text, c)
    const { def } = c.kind
    return this.isNamedAfterMethod(def) || this.isDecorated(def) || this.isHandedOver(def)
  }

  /** `router.post('/', save)` inside a function: it answers no route itself, it declares them. */
  private setsUpRoutes(c: Candidate): boolean {
    const inside = [
      ...this.argumentFunctions(c.path).map(f => f.start),
      ...this.namesHandedOver(c.path, c.text, c).map(n => n.at),
    ].filter(at => at > c.start && at < c.end)
    return inside.some(at => {
      const [list] = argumentListsAround(c.text, at)
      return list !== undefined && list.callee.toLowerCase() === this.method.toLowerCase()
    })
  }

  private isNamedAfterMethod(def: Definition): boolean {
    return def.name === this.method && def.path.split('/').slice(0, -1).includes(this.word)
  }

  private isDecorated(def: Definition): boolean {
    const heads = this.decoratorsOf(def.id)
    if (heads.length === 0 || !allowsMethod(heads, this.method)) return false
    const owner =
      def.parent_id === null
        ? []
        : this.definitions('FROM defs d WHERE d.id = ? AND d.callable = 0', [def.parent_id])
    return [def, ...owner].some(
      d => this.decoratorsOf(d.id).length > 0 && spells(this.textAbove(d), this.word),
    )
  }

  private decoratorsOf(defId: number): string[] {
    const rows = this.db
      .prepare("SELECT head FROM header_refs WHERE def_id = ? AND role = 'decoration'")
      .all(defId)
    return rowsOf(rows, { head: 'str' }).map(r => r.head)
  }

  /** The source of a definition before its name: its decorators and modifiers. */
  private textAbove(def: Definition): string {
    const text = this.textOf(def.path) ?? ''
    const end = codeNameAt(text, def.name, offsetOf(text, def.line))
    return end < 0 ? '' : text.slice(offsetOf(text, def.start_line), end)
  }

  private isHandedOver(def: Definition): boolean {
    const rows = this.db
      .prepare(
        `SELECT DISTINCT f.path, c.line FROM call_edges e JOIN calls c ON c.id = e.call_id
         JOIN files f ON f.id = c.file_id WHERE e.target_id = ? AND c.node_type = 'arg_ref'`,
      )
      .all(def.id)
    return rowsOf(rows, { path: 'str', line: 'int' }).some(({ path, line }) => {
      const text = this.textOf(path)
      const at = text === null ? -1 : codeNameAt(text, def.name, offsetOf(text, line))
      const span = { start: at, end: at + def.name.length }
      return text !== null && at >= 0 && this.isOnlyOneHandedOver(path, text, span)
    })
  }

  /** Whether the function at `at` is the only one handed over in the argument list that spells the route before it. */
  private isOnlyOneHandedOver(path: string, text: string, at: Span): boolean {
    const list = [...argumentListsAround(text, at.start)].find(l => spells(l.before, this.word))
    if (list === undefined || !allowsMethod([list.callee], this.method)) return false
    if (namesAnother(text, list, at, this.word)) return false
    const written: Span[] = []
    for (const f of this.argumentFunctions(path))
      if (holds(list, f.start) && !written.some(outer => holds(outer, f.start))) written.push(f)
    const named = this.namesHandedOver(path, text, list).filter(
      n => !written.some(f => holds(f, n.at)),
    )
    return written.length + named.length === 1
  }

  /** The functions of a file written as an argument of a call, outer ones first. */
  private argumentFunctions(path: string): Span[] {
    const rows = this.db
      .prepare(
        `SELECT s.value ->> 'start' AS "start", s.value ->> 'end' AS "end"
         FROM meta, json_each(meta.value) f, json_each(f.value) s
         WHERE meta.key = ? AND f.key = ? ORDER BY "start", "end" DESC`,
      )
      .all(ARGUMENT_FUNCTIONS_KEY, path)
    return rowsOf(rows, { start: 'int', end: 'int' })
  }

  /** The names in a span handed over as an argument that the graph resolves to a definition, and where each stands. */
  private namesHandedOver(
    path: string,
    text: string,
    span: Span,
  ): { readonly at: number; readonly definitions: readonly Definition[] }[] {
    const rows = this.db
      .prepare(
        `SELECT c.id, c.callee, c.line FROM calls c JOIN files f ON f.id = c.file_id
         WHERE c.node_type = 'arg_ref' AND f.path = ? AND c.line BETWEEN ? AND ?
           AND EXISTS (SELECT 1 FROM call_edges e WHERE e.call_id = c.id)`,
      )
      .all(path, lineAt(text, span.start), lineAt(text, span.end))
    return rowsOf(rows, { id: 'int', callee: 'str', line: 'int' })
      .map(r => ({ ...r, at: codeNameAt(text, r.callee, offsetOf(text, r.line)) }))
      .filter(r => holds(span, r.at))
      .map(({ id, at }) => ({
        at,
        definitions: this.definitions(
          `FROM call_edges e JOIN defs d ON d.id = e.target_id WHERE e.call_id = ?`,
          [id],
        ),
      }))
  }

  /** A file's text, only while it is the one the graph was built from. */
  private textOf(path: string): string | null {
    const known = this.texts.get(path)
    if (known !== undefined) return known
    const [file] = rowsOf(this.db.prepare('SELECT sha1 FROM files WHERE path = ?').all(path), {
      sha1: 'str',
    })
    const now = file === undefined ? null : this.read(path)
    const isScanned = now !== null && createHash('sha1').update(now).digest('hex') === file?.sha1
    const text = isScanned ? now : null
    this.texts.set(path, text)
    return text
  }

  private definitions(from: string, values: readonly (string | number)[]): Definition[] {
    const columns = 'd.id, d.parent_id, d.path, d.name, d.start_line, d.line, d.end_line'
    return rowsOf(this.db.prepare(`SELECT ${columns} ${from}`).all(...values), DEFINITION)
  }
}

/** The one function that answers `route` in the graph at `dbPath` (`null`: none, several, or a file that changed). */
export function routeFunctionOf(
  dbPath: string,
  read: SourceTextReader,
  { method, template, anchors }: AnchoredRoute,
): RouteFunction | null {
  const word = lastWordOf(template)
  if (word === null || anchors.length === 0) return null
  const db = new DatabaseSync(dbPath, { readOnly: true })
  try {
    return new RouteFunctionReader(db, read, method, word).only(anchors)
  } finally {
    db.close()
  }
}
