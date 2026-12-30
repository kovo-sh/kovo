/**
 * stale-sweep-callers: gate (a) of scripts/stale-script-sweep.mts, "does this script have a static caller?".
 *
 * Pure over in-memory repo snapshots (`stale-sweep-sources.mts` reads the committed `main` tree) and system-dir texts.
 * It is deliberately generous: an unneeded "caller" only keeps a file, a missed one deletes live code.
 *
 *   mention     the file name in any non-doc, non-test, non-generated file of any swept repo (same basename = mention),
 *               a relative import specifier that resolves to it, or a Python module import of it
 *   system      the file name in a systemd unit, crontab or ~/.local/bin entry (or a symlink target there)
 *   directory   its directory is loaded at runtime: see `directoryLoads`
 *   test        a test names it and also covers another live module (fixpoint, so two dead scripts never keep each
 *               other alive through one shared test)
 *   keep-rare   `// @keep-rare: <reason>` or `# @keep-rare: <reason>` in the first 20 lines
 */
import { basename, dirname, posix } from 'node:path'
import type { SyntaxOf } from './stale-sweep-syntax.mts'

/** Directories whose tracked scripts are swept, where present. */
export const SCRIPT_ROOTS: readonly string[] = [
  'scripts',
  'priorities/scripts',
  'tmux',
  'fleet-control-plane',
]
export const ARCHIVE_PATH = 'scripts/archived-scripts.md'
/** How far into a file `@keep-rare` is honored (an annotation is a header, not a stray comment). */
const KEEP_RARE_HEADER_LINES = 20

const SCRIPT_FILE = /\.(?:ts|mts|mjs|js|sh|py)$/
const DECLARATION = /\.d\.m?ts$/
export const JS_FILE = /\.(?:ts|tsx|mts|mjs|js)$/
const TEST_ENTRY = /(?:\.(?:test|spec)\.[a-z]+|(?:^|\/)test_[^/]*\.py|_test\.py)$/
const TEST_DIR = /(?:^|\/)(?:tests?|__tests__)\//
const KEEP_RARE = /^\s*(?:\/\/|#)\s*@keep-rare:[ \t]*(\S.*)$/
export const FILE_TOKEN = /[A-Za-z0-9_][\w.-]*\.(?:ts|mts|mjs|js|sh|py)(?![\w-])/g
const RELATIVE_SPECIFIER = /['"`](\.{1,2}\/[^'"`\s]+)['"`]/g
const PY_IMPORT = /^\s*(?:from\s+([\w.]+)\s+import\s+(.+)|import\s+(.+))$/gm

export interface RepoSnapshot {
  readonly root: string
  readonly name: string
  /** Repo-relative path -> text of every tracked text file at the swept ref. */
  readonly files: ReadonlyMap<string, string>
}
export interface SystemText {
  readonly path: string
  readonly text: string
}
/** `ignored`: names scripts without needing them (generated censuses, archived docs). */
export type FileKind = 'code' | 'test' | 'doc' | 'ignored'

export function fileKind(path: string, text: string): FileKind {
  if (path === ARCHIVE_PATH || path === 'scripts/fast-test-timings.json') return 'ignored'
  // Old plans say what a script was for, not that someone still needs it.
  if (path.startsWith('archive/') && path.endsWith('.md')) return 'ignored'
  if (path.endsWith('.md') || path.endsWith('.mdx')) return 'doc'
  if (TEST_DIR.test(path) || TEST_ENTRY.test(path)) return 'test'
  // Ratchet censuses list files; they never run them.
  if (path.endsWith('-baseline.json')) return 'ignored'
  if (path.endsWith('.json') && /^\{\s*(?:"version":[^,]*,\s*)?"generator":/.test(text))
    return 'ignored'
  return 'code'
}

export function isCandidate(path: string): boolean {
  if (!SCRIPT_ROOTS.some(root => path.startsWith(`${root}/`))) return false
  if (!SCRIPT_FILE.test(path) || DECLARATION.test(path)) return false
  if (TEST_DIR.test(path) || TEST_ENTRY.test(path)) return false
  if (path.startsWith('scripts/static-invariants/')) return false
  return !dirname(path)
    .split('/')
    .some(dir => dir === 'lib' || dir.endsWith('.d'))
}

/** The `.d.mts` / `.d.ts` that lives and dies with a JS implementation, when tracked. */
export function declarationOf(path: string, files: ReadonlyMap<string, string>): string | null {
  const decl = path.replace(/\.(m?)js$/, '.d.$1ts')
  return decl !== path && files.has(decl) ? decl : null
}

export function keepRareReason(text: string): string | null {
  for (const line of text.split('\n').slice(0, KEEP_RARE_HEADER_LINES)) {
    const reason = KEEP_RARE.exec(line)?.[1]
    if (reason) return reason.trim()
  }
  return null
}

/** Repo files a relative specifier can mean (exact, extension-less, or a `.js` spelling of a TS file). */
function resolveSpecifier(
  from: string,
  spec: string,
  files: ReadonlyMap<string, string>,
): string | null {
  const target = posix.normalize(posix.join(dirname(from), spec.replace(/[?#].*$/, '')))
  const stem = target.replace(/\.[mc]?js$/, '')
  const options = [target, ...['.ts', '.mts', '.tsx', '.mjs', '.js'].map(ext => stem + ext)]
  return options.find(option => files.has(option)) ?? null
}

export type Loader = 'list' | 'run'
export interface LoadPattern {
  readonly via: Loader
  /** Repo-relative path pattern, `*` = a runtime value; a leading `*` is an unknown base directory. */
  readonly pattern: string
}

/** A cheap necessary condition for a load pattern of a JS/TS file: only a file that matches is parsed for them. */
export const LOADER_SEED =
  /\b(?:readdir|glob|opendir|spawn|exec|execFile|fork)(?:Sync)?\(|\bimport\((?!['"])/
const TEXT_LOADER =
  /\b(?:for|ls|find|glob|listdir|iterdir|scandir|run-parts|import_module|COPY|ADD|cp|rsync)\b/
const TEXT_PATH = /[\w./-]*\/(?:[\w./-]|\*|\$\{?\w+\}?)*/g

export const tidy = (p: string): string => posix.normalize(p).replace(/(?<=.)\/$/, '')

/** The load patterns (stale-sweep-syntax-op.mts `jsLoadPatterns`) of shell, Python, YAML and
 *  friends: globs / variables under a directory, or a loader verb naming one. */
export function textLoadPatterns(text: string): LoadPattern[] {
  const out: LoadPattern[] = []
  for (const line of text.split('\n')) {
    if (!line.includes('/') || line.trimStart().startsWith('#')) continue
    const loader = TEXT_LOADER.test(line)
    for (const [raw] of line.matchAll(TEXT_PATH)) {
      const pattern = tidy(raw.replace(/\$\{?\w+\}?/g, '*'))
      if (pattern.includes('*')) out.push({ via: 'run', pattern })
      if (loader) out.push({ via: 'list', pattern })
    }
  }
  return out
}

const escapeRegExp = (s: string): string => s.replace(/[\\^$.*+?()[\]{}|]/g, '\\$&')

/** `pattern` split into its literal directory (unknown bases dropped) and the file part after it. */
function splitPattern(pattern: string): { dir: string; tail: string | null; anchored: boolean } {
  const named = pattern.replace(/^(?:\.{0,2}\/|\*+(?:\/|$))+/, '')
  const star = named.indexOf('*')
  if (star < 0) return { dir: named, tail: null, anchored: named === pattern }
  const cut = named.lastIndexOf('/', star)
  return {
    dir: named.slice(0, Math.max(0, cut)),
    tail: named.slice(cut + 1),
    anchored: named === pattern,
  }
}

/**
 * Matcher of the scripts one file loads by directory, or null when it loads none.
 *
 * Below a script root, naming the directory marks everything in it. A script root itself is stricter, because linters
 * and censuses list `scripts/` only to read it and generic runners spawn `scripts/<argument>`: a partial name
 * (`scripts/bench-*.ts`) marks what it matches, and a bare `scripts/*` marks the root only when the same file also
 * lists that root. Otherwise the runtime name is spelled out by some caller, which the mention scan finds.
 */
export function directoryLoads(
  patterns: readonly LoadPattern[],
  dirs: ReadonlySet<string>,
): ((path: string) => boolean) | null {
  const parsed = patterns.map(p => ({ via: p.via, ...splitPattern(p.pattern) }))
  const hits = (p: { dir: string; anchored: boolean }): string[] =>
    p.dir === ''
      ? []
      : [...dirs].filter(d => d === p.dir || (!p.anchored && d.endsWith(`/${p.dir}`)))
  const listed = new Set(parsed.filter(p => p.via === 'list' && p.tail === null).flatMap(hits))
  const matchers: ((path: string) => boolean)[] = []
  for (const p of parsed) {
    for (const dir of hits(p)) {
      if (!SCRIPT_ROOTS.includes(dir)) matchers.push(path => path.startsWith(`${dir}/`))
      else if (p.via === 'run' && p.tail !== null && (p.tail !== '*' || listed.has(dir))) {
        const tail = p.tail.split('*').map(escapeRegExp).join('[^/]*')
        const re = new RegExp(`^${escapeRegExp(dir)}/${tail}$`)
        matchers.push(path => re.test(path))
      }
    }
  }
  return matchers.length ? path => matchers.some(match => match(path)) : null
}

/** What a test file names: swept scripts (by file name) and other tracked modules (by specifier or path). */
function testCoverage(
  path: string,
  literals: readonly string[],
  files: ReadonlyMap<string, string>,
) {
  const names = new Set(literals.flatMap(l => l.match(FILE_TOKEN) ?? []))
  const modules = new Set<string>()
  for (const literal of literals.flatMap(l => l.split(/\s+/))) {
    const hit = literal.startsWith('.')
      ? resolveSpecifier(path, literal, files)
      : files.has(literal)
        ? literal
        : null
    if (hit !== null && fileKind(hit, '') === 'code') modules.add(hit)
  }
  return { names, modules }
}

export interface DedicatedTest {
  readonly path: string
  /** Every swept script of the repo the test covers: it may go only when all of them go. */
  readonly covers: readonly string[]
}
export interface CallerFacts {
  /** One readable reason the script is alive, or null when nothing calls it. */
  readonly caller: string | null
  /** `<repo>:<path>` of every doc naming the script. */
  readonly docs: readonly string[]
  readonly mentionedByTest: boolean
  /** Tests that cover only caller-less scripts, this one included. */
  readonly dedicatedTests: readonly DedicatedTest[]
}

interface Entry {
  readonly repo: RepoSnapshot
  readonly path: string
  caller: string | null
  readonly docs: string[]
  mentionedByTest: boolean
  readonly tests: { path: string; covers: Entry[]; coversLiveModule: boolean }[]
}

/** Gate (a) for every candidate of every repo: repo name -> script path -> facts. */
export function findCallers(
  repos: readonly RepoSnapshot[],
  system: readonly SystemText[],
  syntax: SyntaxOf,
): Map<string, Map<string, CallerFacts>> {
  const entries: Entry[] = repos.flatMap(repo =>
    [...repo.files.keys()].filter(isCandidate).map(path => ({
      repo,
      path,
      caller: keepRareReason(repo.files.get(path) ?? '') === null ? null : '@keep-rare',
      docs: [],
      mentionedByTest: false,
      tests: [],
    })),
  )
  const byName = Map.groupBy(entries, e => basename(e.path))
  const byModule = Map.groupBy(
    entries.filter(e => e.path.endsWith('.py')),
    e => basename(e.path, '.py'),
  )
  const named = (text: string): Entry[] =>
    [...new Set(text.match(FILE_TOKEN) ?? [])].flatMap(name => byName.get(name) ?? [])
  const call = (e: Entry, by: string): void => void (e.caller ??= by)

  for (const { path, text } of system) for (const e of named(text)) call(e, `system ${path}`)

  for (const repo of repos) {
    const own = new Map(entries.filter(e => e.repo === repo).map(e => [e.path, e]))
    const dirs = new Set<string>()
    for (const path of own.keys())
      for (let d = dirname(path); d !== '.'; d = dirname(d))
        if (SCRIPT_ROOTS.some(root => d === root || d.startsWith(`${root}/`))) dirs.add(d)

    for (const [path, text] of repo.files) {
      const at = `${repo.name}:${path}`
      const kind = fileKind(path, text)
      switch (kind) {
        case 'ignored':
          break
        case 'doc':
          for (const e of named(text)) e.docs.push(at)
          break
        case 'test': {
          const mentioned = named(text)
          if (mentioned.length === 0) break
          for (const e of mentioned) e.mentionedByTest = true
          const { names, modules } = testCoverage(
            path,
            JS_FILE.test(path) ? syntax(repo, path).words : [text],
            repo.files,
          )
          const covered = mentioned.filter(e => names.has(basename(e.path)))
          const covers = covered.filter(e => e.repo === repo)
          // Another repo's test, or a shared helper, cannot be deleted with the script: it is a caller.
          for (const e of covered)
            if (e.repo !== repo || !TEST_ENTRY.test(path)) call(e, `test support ${at}`)
          const declarations = new Set(covers.map(e => declarationOf(e.path, repo.files)))
          const coversLiveModule = [...modules].some(m => !own.has(m) && !declarations.has(m))
          for (const e of covers) e.tests.push({ path, covers, coversLiveModule })
          break
        }
        case 'code': {
          const self = own.get(path)
          for (const e of named(text))
            if (e !== self && declarationOf(e.path, e.repo.files) !== path) call(e, `mention ${at}`)
          if (JS_FILE.test(path)) {
            for (const [, spec = ''] of text.matchAll(RELATIVE_SPECIFIER)) {
              const e = own.get(resolveSpecifier(path, spec, repo.files) ?? '')
              if (e && e !== self) call(e, `import ${at}`)
            }
          } else if (path.endsWith('.py')) {
            for (const [, from = '', what = '', plain = ''] of text.matchAll(PY_IMPORT))
              for (const word of `${from} ${what} ${plain}`.match(/\w+/g) ?? [])
                for (const e of byModule.get(word) ?? []) if (e !== self) call(e, `import ${at}`)
          }
          const patterns = JS_FILE.test(path)
            ? syntax(repo, path).loads
            : path.endsWith('.json')
              ? []
              : textLoadPatterns(text)
          const loads = directoryLoads(patterns, dirs)
          if (loads)
            for (const [p, e] of own) if (p !== path && loads(p)) call(e, `directory ${at}`)
          break
        }
        default:
          throw new Error(`unknown file kind ${String(kind satisfies never)}`)
      }
    }
  }

  // A shared test is a caller; making one script live can make another test shared, so run to a fixpoint.
  for (let changed = true; changed;) {
    changed = false
    for (const e of entries) {
      if (e.caller !== null) continue
      const shared = e.tests.find(
        t => t.coversLiveModule || t.covers.some(c => c !== e && c.caller !== null),
      )
      if (!shared) continue
      e.caller = `shared test ${e.repo.name}:${shared.path}`
      changed = true
    }
  }

  const out = new Map(repos.map(r => [r.name, new Map<string, CallerFacts>()]))
  for (const e of entries)
    out.get(e.repo.name)!.set(e.path, {
      caller: e.caller,
      docs: e.docs,
      mentionedByTest: e.mentionedByTest,
      dedicatedTests:
        e.caller === null
          ? e.tests.map(t => ({ path: t.path, covers: t.covers.map(c => c.path) }))
          : [],
    })
  return out
}
