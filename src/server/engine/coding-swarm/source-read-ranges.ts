/**
 * Which source lines the run's sessions were actually served: the `read=` ranges beside each route file's registered
 * operation count. A handler file with one registered route is not a covered file, and only the model can judge what the
 * unread rest holds, so the host states the ranges and draws no conclusion.
 *
 * A range is read off the text of a `bash` result, never off the command's flags: the command only names the files to
 * compare with, and a line counts when the result carries it verbatim, alone, as part of the longest matching block, or
 * behind its own line number (`rg -n`, `cat -n`, `nl`). Text that fits several places is left out, and so is a file
 * the command never spelled (a glob, a variable), so the ranges can miss a read but never invent one.
 */
import { posix } from 'node:path'
import { isAsciiDigit } from '../../core/text/ascii-chars.ts'
import { parseRepoRelativePath, type RepoRelativePath } from '../../core/path/repo-relative-path.ts'
import type { JailedSourceLines } from '../source-tools.ts'

/** One block of lines, 1-based and inclusive. */
export interface LineRange {
  readonly start: number
  readonly end: number
}

/** The lines of one file some session was served: sorted, disjoint and never adjacent. */
export interface SourceRead {
  readonly totalLines: number
  readonly ranges: readonly LineRange[]
}

interface SourceFile {
  readonly path: RepoRelativePath
  readonly lines: readonly string[]
}

interface FileLine {
  readonly file: SourceFile
  /** 0-based. */
  readonly index: number
}

/** The file of a `path:line` anchor. */
export const fileOfAnchor = (at: string): string => at.slice(0, at.lastIndexOf(':'))

/** `ranges` with `added` folded in. */
function withRange(ranges: readonly LineRange[], added: LineRange): LineRange[] {
  const isApart = (r: LineRange): boolean => r.end + 1 < added.start || added.end + 1 < r.start
  const touching = [added, ...ranges.filter(r => !isApart(r))]
  const merged = {
    start: Math.min(...touching.map(r => r.start)),
    end: Math.max(...touching.map(r => r.end)),
  }
  return [...ranges.filter(isApart), merged].sort((a, b) => a.start - b.start)
}

/** Run-scoped: one per surface adapter, shared by the Root and every worker. */
export class SourceReadRanges {
  private readonly files = new Map<string, SourceRead>()

  record(path: string, totalLines: number, range: LineRange): void {
    this.files.set(path, {
      totalLines,
      ranges: withRange(this.files.get(path)?.ranges ?? [], range),
    })
  }

  /** `null`: no session was served a line of it. */
  of(path: string): SourceRead | null {
    return this.files.get(path) ?? null
  }
}

/** A final newline ends the last line; it does not open another one. */
const linesOf = (lines: readonly string[]): readonly string[] =>
  lines.at(-1) === '' ? lines.slice(0, -1) : lines

/** A file one worker registered routes in, as its report names it. */
export type RouteFileUnread =
  | {
      readonly kind: 'read'
      readonly path: string
      readonly totalLines: number
      /** The lines no session of the run was served (`[]`: every line was). */
      readonly unread: readonly LineRange[]
    }
  | { readonly kind: 'refused'; readonly path: string; readonly reason: string }

/** What `reads` leaves of the file at `path`, whose checkout lines are `source`. */
export function unreadOf(
  reads: SourceReadRanges,
  path: string,
  source: JailedSourceLines,
): RouteFileUnread {
  if (!source.ok) return { kind: 'refused', path, reason: source.errorCode }
  const totalLines = linesOf(source.lines).length
  const unread: LineRange[] = []
  let next = 1
  for (const { start, end } of reads.of(path)?.ranges ?? []) {
    if (start > next) unread.push({ start: next, end: start - 1 })
    next = end + 1
  }
  if (next <= totalLines) unread.push({ start: next, end: totalLines })
  return { kind: 'read', path, totalLines, unread }
}

/** `1-10,21-30`. */
export const rangesText = (ranges: readonly LineRange[]): string =>
  ranges.map(({ start, end }) => `${start}-${end}`).join(',')

/** `[host facts] route_file=<path> unread=<ranges | none>/<all lines>`: what is left unread, with no word on what it holds. */
export function unreadRouteFileLine(file: RouteFileUnread): string {
  const head = `[host facts] route_file=${file.path} unread=`
  return file.kind === 'refused'
    ? `${head}unknown (${file.reason})`
    : `${head}${rangesText(file.unread) || 'none'}/${file.totalLines}`
}

/** The files `words` name, from the checkout root or from a directory another word names, and those heading a result line. */
function namedFiles(
  words: readonly string[],
  output: readonly string[],
  load: (path: RepoRelativePath) => JailedSourceLines,
): SourceFile[] {
  const files = new Map<string, SourceFile>()
  const dirs: string[] = []
  const take = (spelled: string): void => {
    const parsed = parseRepoRelativePath(spelled)
    if (parsed.kind === 'rejected') return
    const source = load(parsed.path)
    if (source.ok) files.set(parsed.path, { path: parsed.path, lines: linesOf(source.lines) })
    else if (source.errorCode === 'NOT_A_FILE') dirs.push(parsed.path)
  }
  const spelled = new Set(words)
  for (const word of spelled) take(word)
  // `rg` over a directory heads each line with its file.
  const heads = new Set(output.flatMap(l => (l.includes(':') ? [l.slice(0, l.indexOf(':'))] : [])))
  for (const head of heads) take(head)
  for (const dir of new Set(dirs)) for (const name of [...spelled, ...heads]) take(`${dir}/${name}`)
  return [...files.values()]
}

/** `text` past the `path:` or `path-` that names `path`, however much of its directory the command left out. */
function withoutHead(path: string, text: string): string {
  const name = posix.basename(path)
  const at = text.indexOf(name)
  if (at < 0) return text
  const end = at + name.length
  const head = parseRepoRelativePath(text.slice(0, end))
  if (head.kind === 'rejected' || !`/${path}`.endsWith(`/${head.path}`)) return text
  return text[end] === ':' || text[end] === '-' ? text.slice(end + 1) : text
}

/** The line of `file` that `text` shows behind its own number, after its path or alone (`null`: none). */
function numberedLineOf(file: SourceFile, text: string): FileLine | null {
  const rest = withoutHead(file.path, text).trimStart()
  let digits = 0
  while (digits < rest.length && isAsciiDigit(rest[digits]!)) digits += 1
  if (digits === 0) return null
  const index = Number(rest.slice(0, digits)) - 1
  const line = file.lines[index]
  if (line === undefined) return null
  // One separator (`:`, `-`, a tab), or one and a blank.
  const isShown = [1, 2].some(width => rest.slice(digits + width) === line)
  return isShown && rest.length > digits ? { file, index } : null
}

/** Record every checkout line `text`, the result of a command of `words`, served. */
export function recordServedSource(
  reads: SourceReadRanges,
  words: readonly string[],
  text: string,
  load: (path: RepoRelativePath) => JailedSourceLines,
): void {
  const output = linesOf(text.split('\n')).map(l => (l.endsWith('\r') ? l.slice(0, -1) : l))
  const files = namedFiles(words, output, load)
  if (files.length === 0) return
  const places = new Map<string, FileLine[]>()
  for (const file of files)
    for (const [index, line] of file.lines.entries()) {
      const held = places.get(line)
      if (held === undefined) places.set(line, [{ file, index }])
      else held.push({ file, index })
    }
  const record = ({ file, index }: FileLine, length: number): void =>
    reads.record(file.path, file.lines.length, { start: index + 1, end: index + length })
  for (let i = 0; i < output.length;) {
    let fits = places.get(output[i]!) ?? []
    if (fits.length === 0) {
      const numbered = files.flatMap(file => numberedLineOf(file, output[i]!) ?? [])
      if (numbered.length === 1) record(numbered[0]!, 1)
      i += 1
      continue
    }
    let length = 1
    for (; i + length < output.length; length += 1) {
      const longer = fits.filter(p => p.file.lines[p.index + length] === output[i + length])
      if (longer.length === 0) break
      fits = longer
    }
    const isBlank = output.slice(i, i + length).every(l => l.trim() === '')
    if (fits.length === 1 && !isBlank) record(fits[0]!, length)
    i += length
  }
}
