/**
 * Where our private content lives: `private-sources.json` in the host state root (kovo-state-dir.mts `privateSources`;
 * `KOVO_PRIVATE_SOURCES` names another file). The file is written by the operator, never committed, and holds paths only:
 *
 *   {
 *     "schema": "kovo.private-sources/v1",
 *     "keys": [{ "label": "model key file", "files": ["~/keys/*.key"], "notSecret": { "~/keys/b.key": ["MODEL"] } }],
 *     "names": "~/private/app-names.txt",
 *     "reports": { "dirs": ["~/private/reports"], "runWords": 12, "rareWords": 3 }
 *   }
 *
 *   - a path is absolute, starts with `~/`, or is relative to this file; `files` are globs (`*` skips dot files);
 *   - `label` is printed with a finding (`model key file 3, setting "MODEL"`: the third of its files in sorted order), so
 *     it must not say anything private; the name of a setting that does is withheld;
 *   - `notSecret` (optional): per credential file the settings whose value is no key, by the name a refusal prints (of JSON
 *     the path: `a.0.b`; of any other file every setting of that name). The whole value then counts for nothing: when a
 *     part of it is secret, list a file that holds this part alone as well. A value without a name cannot be listed: give
 *     it one in its file (`NAME=value`);
 *   - `names`: one name per line, `common: <name>` for a plain English word (private-names.mts `readNameList`). Write a
 *     name in its parts (`zork-quux` or `Zork Quux`): it is then found with any joint, in camel case and as one word. A
 *     name in one part (`zorkquux`) is NOT found as `ZorkQuux`, on purpose: two words of camel-case code that together
 *     spell a product's name are not that product;
 *   - `runWords` / `rareWords` (optional): how many consecutive words make a run, and how many of them must be rarely
 *     used ones (public-push-guard.mts; the defaults are argued in tests/public-push-guard.test.ts).
 *
 * Everything is read again for every check and compared in memory; nothing derived from it is written to disk. A source
 * that cannot be read, or gives nothing, makes the whole file unusable: no check ever runs with a part of it. So does one
 * credential file without a key (private-keys.mts says what is one); only a file that is gone from a report folder when
 * it is read, or a link to nothing there, is skipped, because people edit those folders all day. A reason names the
 * field, or the label and number of the credential file, and the error code only, because a path itself may be private.
 */
import { globSync, lstatSync, readFileSync, readdirSync, realpathSync, statSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { resolveKovoStatePath } from './kovo-state-dir.mts'
import { KeyIndex, keyValues } from './private-keys.mts'
import { type NameMatcher, readNameList, tokenMatcher } from './private-names.mts'
import { RunIndex, type Words, keepWords, wordsOf } from './private-report-text.mts'
import { isBinary } from './public-push-commits.mts'

type Env = Readonly<Record<string, string | undefined>>

export interface PrivateSources {
  readonly keys: KeyIndex
  readonly names: {
    readonly match: NameMatcher
    /** Tokens of the names that are plain English words. */
    readonly common: ReadonlySet<string>
  }
  readonly reports: { readonly runs: RunIndex; readonly rareWords: number }
  /** What was loaded, in numbers. */
  readonly summary: string
}
export type LoadedSources =
  | { readonly kind: 'loaded'; readonly sources: PrivateSources }
  | { readonly kind: 'unusable'; readonly reason: string }

const SCHEMA = 'kovo.private-sources/v1'
/**
 * Runs of 9 words shared with private reports matched 573 harmless places of the public history. Between this tree and
 * 4,000 unrelated package files, 12 words with 3 rarely used ones matched nothing but lists of numbers, which no longer
 * count; a pasted sentence or two still holds such a run.
 */
const DEFAULT_RUN = { words: 12, rare: 3 }

/** A reason that is safe to print. */
class Unusable extends Error {}

interface SourcesFile {
  readonly keys: readonly {
    readonly label: string
    readonly files: readonly string[]
    /** Credential file -> its settings that are no secret. */
    readonly notSecret: readonly (readonly [string, readonly string[]])[]
  }[]
  readonly names: string
  readonly reports: {
    readonly dirs: readonly string[]
    readonly runWords: number
    readonly rareWords: number
  }
}

function object(value: unknown, at: string): Record<string, unknown> {
  if (value === null || typeof value !== 'object' || Array.isArray(value))
    throw new Unusable(`${at} must be an object`)
  return value as Record<string, unknown>
}
function fields(
  value: unknown,
  at: string,
  required: readonly string[],
  optional: readonly string[] = [],
): Record<string, unknown> {
  const fieldsOf = object(value, at)
  const known = [...required, ...optional]
  if (Object.keys(fieldsOf).some(k => !known.includes(k)))
    throw new Unusable(`${at} has an unknown field (known: ${known.join(', ')})`)
  for (const k of required)
    if (!Object.hasOwn(fieldsOf, k)) throw new Unusable(`${at} has no "${k}" field`)
  return fieldsOf
}
function text(value: unknown, at: string): string {
  if (typeof value !== 'string' || value.trim() === '' || value !== value.trim())
    throw new Unusable(`${at} must be a non-empty string without outer spaces`)
  return value
}
function texts(value: unknown, at: string): string[] {
  return list(value, at).map((v, i) => text(v, `${at}[${i}]`))
}
function list(value: unknown, at: string): readonly unknown[] {
  if (!Array.isArray(value) || value.length === 0)
    throw new Unusable(`${at} must be a non-empty list`)
  return value
}
function count(value: unknown, at: string, fallback: number): number {
  if (value === undefined) return fallback
  if (!Number.isInteger(value) || Number(value) < 1)
    throw new Unusable(`${at} must be a whole number of 1 or more`)
  return Number(value)
}

function decode(raw: string): SourcesFile {
  let json: unknown
  try {
    json = JSON.parse(raw)
  } catch {
    throw new Unusable('it is not valid JSON') // the parser's message quotes the content
  }
  const doc = fields(json, 'the file', ['schema', 'keys', 'names', 'reports'])
  if (doc.schema !== SCHEMA) throw new Unusable(`"schema" must be "${SCHEMA}"`)
  const keys = list(doc.keys, '"keys"').map((entry, i) => {
    const at = `keys[${i}]`
    const k = fields(entry, at, ['label', 'files'], ['notSecret'])
    const listed = Object.entries(object(k.notSecret ?? {}, `${at}.notSecret`))
    const notSecret = listed.map(([path, names], j) => {
      return [path, texts(names, `${at}.notSecret[${j}]`)] as const
    })
    return { label: text(k.label, `${at}.label`), files: texts(k.files, `${at}.files`), notSecret }
  })
  const r = fields(doc.reports, '"reports"', ['dirs'], ['runWords', 'rareWords'])
  const dirs = texts(r.dirs, 'reports.dirs')
  const runWords = count(r.runWords, 'reports.runWords', DEFAULT_RUN.words)
  const rareWords = count(r.rareWords, 'reports.rareWords', Math.min(DEFAULT_RUN.rare, runWords))
  if (rareWords > runWords) throw new Unusable('reports.rareWords is larger than reports.runWords')
  return { keys, names: text(doc.names, '"names"'), reports: { dirs, runWords, rareWords } }
}

/** `read()`, with a failure told by its code only. */
function readable<T>(at: string, read: () => T): T {
  try {
    return read()
  } catch (err) {
    if (err instanceof Unusable) throw err
    throw new Unusable(
      `${at} cannot be read (${(err as NodeJS.ErrnoException).code ?? 'unknown error'})`,
    )
  }
}

/** `read()` of something in a folder people edit; nothing when it is gone by now, or a link to nothing. */
function unlessGone<T>(read: () => T[]): T[] {
  try {
    return read()
  } catch (err) {
    if (['ENOENT', 'ELOOP'].includes((err as NodeJS.ErrnoException).code ?? '')) return []
    throw err
  }
}

/** The content of every file below `dir`, symbolic links followed once. */
function contentsBelow(dir: string, seen: Set<string>): Buffer[] {
  const real = realpathSync(dir)
  if (seen.has(real)) return []
  seen.add(real)
  return readdirSync(real)
    .filter(name => name !== '.git')
    .sort()
    .flatMap(name =>
      unlessGone(() => {
        const path = join(real, name)
        const at = statSync(path)
        if (at.isDirectory()) return contentsBelow(path, seen)
        return at.isFile() ? [readFileSync(path)] : []
      }),
    )
}

function loadKeys(file: SourcesFile, pathOf: (p: string) => string, names: NameMatcher) {
  const values = new Map<string, { readonly name: string; readonly setting: string | null }>()
  const notSecret = new Map<string, Set<string>>()
  for (const [glob, settings] of file.keys.flatMap(k => k.notSecret))
    for (const path of globSync(pathOf(glob)))
      notSecret.set(path, new Set([...(notSecret.get(path) ?? []), ...settings]))
  let files = 0
  /** The first credential file that gave no key; told once no label can hold private content. */
  let unusable: Unusable | null = null
  file.keys.forEach(({ label, files: globs }, i) => {
    const paths = globs.flatMap((glob, j) => {
      const at = `keys[${i}].files[${j}]`
      const found = readable(at, () => globSync(pathOf(glob)).filter(p => statSync(p).isFile()))
      if (found.length === 0) throw new Unusable(`${at} matches no file`)
      return found.sort()
    })
    for (const [n, path] of [...new Set(paths)].entries()) {
      const name = `${label} ${n + 1}`
      files++
      try {
        const content = readable(name, () => readFileSync(path, 'utf8'))
        const found = keyValues(content, notSecret.get(path) ?? new Set())
        if (found.size === 0) throw new Unusable(`${name} holds no key`)
        for (const [v, setting] of found) if (!values.has(v)) values.set(v, { name, setting })
      } catch (err) {
        if (!(err instanceof Unusable)) throw err
        unusable ??= err
      }
    }
  })
  const keys = new KeyIndex(new Map([...values].map(([v, { name }]) => [v, name])))
  const isPrivate = (printed: string): boolean => {
    const bytes = Buffer.from(printed)
    return names(bytes).length + keys.find(bytes).length > 0
  }
  for (const [i, { label }] of file.keys.entries())
    if (isPrivate(label))
      throw new Unusable(`keys[${i}].label is printed, but holds private content`)
  if (unusable) throw unusable as Unusable
  const labelOf = (name: string, setting: string | null): string => {
    if (setting === null) return name
    return `${name}, setting ${isPrivate(setting) ? '(name withheld)' : JSON.stringify(setting)}`
  }
  const labels = [...values].map(([v, { name, setting }]) => [v, labelOf(name, setting)] as const)
  const told = `${values.size} key values of ${files} files`
  return { index: new KeyIndex(new Map(labels)), told }
}

function loadReports(file: SourcesFile, pathOf: (p: string) => string) {
  let binary = 0
  const texts = file.reports.dirs.flatMap((dir, i): Words[] => {
    const at = `reports.dirs[${i}]`
    const contents = readable(at, () => contentsBelow(pathOf(dir), new Set()))
    const words = contents
      .filter(c => !isBinary(c) || (binary++, false))
      .map(c => keepWords(wordsOf(c)))
    if (!words.some(w => w.count >= file.reports.runWords))
      throw new Unusable(`${at} holds no report text`)
    return words
  })
  const skipped = binary ? ` (${binary} binary files not read)` : ''
  const runs = new RunIndex(file.reports.runWords, texts)
  return { runs, told: `${runs.size} report runs of ${texts.length} files${skipped}` }
}

/** Is there a sources file on this host, usable or not? */
export function hasPrivateSources(env: Env): boolean {
  try {
    return (
      lstatSync(resolveKovoStatePath('privateSources', env), { throwIfNoEntry: false }) !==
      undefined
    )
  } catch {
    return true // something is there that cannot be looked at: loading it says what
  }
}

/** The private content of this host, read now. */
export function loadPrivateSources(env: Env): LoadedSources {
  const at = resolveKovoStatePath('privateSources', env)
  const pathOf = (p: string): string => {
    if (!p.startsWith('~/')) return resolve(dirname(at), p)
    if (!env.HOME) throw new Unusable('a path starts with ~/ but HOME is not set')
    return join(env.HOME, p.slice(2))
  }
  try {
    const file = decode(readable('it', () => readFileSync(at, 'utf8')))
    const names = readNameList(readable('"names"', () => readFileSync(pathOf(file.names), 'utf8')))
    if (names.length === 0) throw new Unusable('"names" holds no name')
    const strict = new Set(names.filter(n => !n.common).flatMap(n => n.tokens))
    const common = names.filter(n => n.common).flatMap(n => n.tokens)
    const match = tokenMatcher([...strict, ...common])
    const keys = loadKeys(file, pathOf, match)
    const { runs, told } = loadReports(file, pathOf)
    const sources = {
      keys: keys.index,
      names: { match, common: new Set(common.filter(t => !strict.has(t))) },
      reports: { runs, rareWords: file.reports.rareWords },
      summary: `${keys.told}, ${names.length} names, ${told}`,
    }
    return { kind: 'loaded', sources }
  } catch (err) {
    if (!(err instanceof Unusable)) throw err
    return { kind: 'unusable', reason: `the private sources file of this host: ${err.message}` }
  }
}
