#!/usr/bin/env node
/**
 * Monotone open-FN compression ratchet (`$0`, <0.5s, read-only).
 *
 * Sources (auto-discovered from git-tracked + untracked-unignored files, or `--files a,b`):
 *   - `known-open-fn.json` / `known-overstrict-fn.json` ledgers anywhere in the repo;
 *   - the `KNOWN_OPEN_FN_CELLS` / `KNOWN_OVERSTRICT_KERNEL_FNS` literal blocks in
 *     `tests/zero-llm-quirk-matrix.test.ts` and `tests/kernel-property-fn-fp-fuzzer.test.ts`.
 * No source present => `{ checked: 0 }`, exit 0.
 *
 * Invariants (fail closed, exit 1):
 *   a) Unwaivable 0.0% FP law: no open-FN key may contain `:clean` or start with `fp-` (any case) —
 *      a false positive is never parked as a known quirk.
 *   b) Monotone shrink: when `--base` (default `origin/main` if it resolves) has a previous version of
 *      the same ledger/block, its key count may only shrink or stay equal (`--allow-new-axis` waives
 *      growth only; it never waives the FP law).
 *
 * JSON ledger shapes: array of strings / `{ id | key | cell }` objects, an object keyed by entry id,
 * or `{ entries: <either> }`. Any other shape or unparseable source => exit 2 (never silently 0).
 *
 * Usage: node scripts/check-quirk-ratchet.ts [--base <ref>] [--files <p1,p2>] [--json] [--allow-new-axis]
 * Exit: 0 ok | 1 ratchet violation | 2 bad input / unreadable source / unresolvable explicit base.
 */
import { execFileSync } from 'node:child_process'
import { existsSync, readFileSync } from 'node:fs'
import { relative, resolve } from 'node:path'
import { pathToFileURL } from 'node:url'
import { parseArgs } from 'node:util'

const LEDGER_NAMES = ['known-open-fn.json', 'known-overstrict-fn.json']
const BLOCK_FILES = [
  'tests/zero-llm-quirk-matrix.test.ts',
  'tests/kernel-property-fn-fp-fuzzer.test.ts',
]
const BLOCK_DECL =
  /\b(?:const|let|var)\s+(KNOWN_OPEN_FN_CELLS|KNOWN_OVERSTRICT_KERNEL_FNS)\b[^=]*=/g
const FALLBACK_BASE = 'origin/main'
const KEY_FIELDS = ['id', 'key', 'cell']

type Failure = Error & { exitCode: number }
const fail = (message: string, exitCode = 2): Failure =>
  Object.assign(new Error(message), { exitCode })

interface Source {
  path: string
  block: string | null
  keys: string[]
}

interface SourceReport {
  path: string
  block: string | null
  count: number
  baseCount: number | null
  added: string[]
  removed: string[]
}

interface Violation {
  kind: 'fp_law' | 'open_fn_grew'
  path: string
  block: string | null
  keys: string[]
  count?: number
  baseCount?: number
}

function git(repo: string, args: string[]): string | null {
  try {
    return execFileSync('git', ['-C', repo, ...args], {
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'pipe'],
      maxBuffer: 64 << 20,
    })
  } catch {
    // Callers decide: a missing blob / unresolvable ref is data here, never an ignored crash.
    return null
  }
}

/* ---------------- key extraction ---------------- */

function keyOfElement(el: unknown): string | null {
  if (typeof el === 'string') return el
  if (el && typeof el === 'object' && !Array.isArray(el)) {
    for (const k of KEY_FIELDS) {
      const v = (el as Record<string, unknown>)[k]
      if (typeof v === 'string') return v
    }
  }
  return null
}

function keysFromJsonValue(value: unknown, where: string): string[] {
  const container =
    value && typeof value === 'object' && !Array.isArray(value) && 'entries' in value
      ? (value as { entries: unknown }).entries
      : value
  if (Array.isArray(container)) {
    return container.map((el, i) => {
      const k = keyOfElement(el)
      if (k === null) throw fail(`${where}: entry ${i} has no string id/key/cell`)
      return k
    })
  }
  if (container && typeof container === 'object') return Object.keys(container)
  throw fail(`${where}: expected an array, an object keyed by entry id, or { entries }`)
}

function keysFromJsonText(text: string, where: string): string[] {
  let value: unknown
  try {
    value = JSON.parse(text)
  } catch (err) {
    throw fail(`${where}: unparseable JSON (${(err as Error).message})`)
  }
  return keysFromJsonValue(value, where)
}

const OPENERS: Record<string, string> = { '[': ']', '{': '}', '(': ')' }
const CLOSERS = new Set(Object.values(OPENERS))

/** Skips a quoted string / template / comment starting at `i`; returns the next index, or `i` if none. */
function skipNonCode(src: string, i: number): number {
  const c = src[i]
  if (c === '/' && src[i + 1] === '/') {
    const nl = src.indexOf('\n', i)
    return nl === -1 ? src.length : nl + 1
  }
  if (c === '/' && src[i + 1] === '*') {
    const end = src.indexOf('*/', i + 2)
    return end === -1 ? src.length : end + 2
  }
  if (c === "'" || c === '"' || c === '`') {
    let j = i + 1
    while (j < src.length && src[j] !== c) j += src[j] === '\\' ? 2 : 1
    return j + 1
  }
  return i
}

interface Token {
  kind: 'str' | 'open' | 'close' | 'comma' | 'colon' | 'word'
  text: string
  depth: number
}

/** Flat token stream of one balanced literal (strings decoded, depth relative to the outer opener). */
function tokenize(src: string, start: number, where: string): Token[] {
  const tokens: Token[] = []
  let depth = 0
  let i = start
  while (i < src.length) {
    const c = src[i]
    const skipped = skipNonCode(src, i)
    if (skipped !== i) {
      if (c === "'" || c === '"' || c === '`')
        tokens.push({ kind: 'str', text: decodeQuoted(src.slice(i, skipped), where), depth })
      i = skipped
      continue
    }
    if (OPENERS[c]) {
      tokens.push({ kind: 'open', text: c, depth })
      depth += 1
    } else if (CLOSERS.has(c)) {
      depth -= 1
      tokens.push({ kind: 'close', text: c, depth })
      if (depth === 0) return tokens
    } else if (c === ',' || c === ':') {
      tokens.push({ kind: c === ',' ? 'comma' : 'colon', text: c, depth })
    } else if (/[\w$]/.test(c)) {
      let j = i
      while (j < src.length && /[\w$]/.test(src[j])) j += 1
      tokens.push({ kind: 'word', text: src.slice(i, j), depth })
      i = j
      continue
    }
    i += 1
  }
  throw fail(`${where}: unterminated literal`)
}

function decodeQuoted(raw: string, where: string): string {
  if (raw.startsWith('`')) {
    if (raw.includes('${'))
      throw fail(`${where}: interpolated template key ${raw} is not a static entry`)
    return raw.slice(1, -1)
  }
  if (raw.startsWith("'")) raw = `"${raw.slice(1, -1).replace(/\\'/g, "'").replace(/"/g, '\\"')}"`
  try {
    return JSON.parse(raw) as string
  } catch {
    throw fail(`${where}: cannot decode string literal ${raw}`)
  }
}

/**
 * Entry keys of a `NAME = [...] | {...} | new Set([...]) | new Map([...])` literal block. Array
 * elements: a string, a `[key, ...]` tuple (first string), or an object (`id`/`key`/`cell` value,
 * else its first string). Object containers: their property names.
 */
function keysFromBlock(src: string, decl: RegExpMatchArray, where: string): string[] {
  const name = decl[1]
  let i = (decl.index ?? 0) + decl[0].length
  while (i < src.length && src[i] !== '[' && src[i] !== '{' && src[i] !== ';') i += 1
  if (src[i] !== '[' && src[i] !== '{') throw fail(`${where}: ${name} has no array/object literal`)
  const tokens = tokenize(src, i, where)
  // `new Set([...])` / `new Map([...])`: the first bracket is the constructor call's array argument.
  const container = tokens[0].text
  const body = tokens.slice(1, -1)
  const elements: Token[][] = [[]]
  for (const t of body) {
    if (t.depth === 1 && t.kind === 'comma') elements.push([])
    else elements[elements.length - 1].push(t)
  }
  const keys: string[] = []
  for (const el of elements.filter(e => e.length)) {
    const key = container === '{' ? objectPropertyKey(el) : arrayElementKey(el)
    if (key === null) throw fail(`${where}: ${name} has an entry without a static string key`)
    keys.push(key)
  }
  return keys
}

function objectPropertyKey(el: Token[]): string | null {
  const head = el[0]
  if (head.kind === 'open' && head.text === '[') return el[1]?.kind === 'str' ? el[1].text : null
  if (head.kind === 'str' || head.kind === 'word')
    return el[1]?.kind === 'colon' || el.length === 1 ? head.text : null
  return null
}

function arrayElementKey(el: Token[]): string | null {
  const head = el[0]
  if (head.kind === 'str') return head.text
  if (head.kind === 'open' && head.text === '{') {
    for (let j = 1; j + 2 < el.length; j += 1) {
      const t = el[j]
      if (
        t.depth === 2 &&
        t.kind === 'word' &&
        KEY_FIELDS.includes(t.text) &&
        el[j + 1].kind === 'colon' &&
        el[j + 2].kind === 'str'
      )
        return el[j + 2].text
    }
  }
  return el.find(t => t.kind === 'str')?.text ?? null
}

/* ---------------- sources ---------------- */

function discover(repo: string): string[] {
  const listed = git(repo, [
    'ls-files',
    '-z',
    '--cached',
    '--others',
    '--exclude-standard',
    '--',
    ...LEDGER_NAMES.map(n => `*${n}`),
    ...BLOCK_FILES,
  ])
  if (listed === null) throw fail(`not a git repository: ${repo}`)
  return [...new Set(listed.split('\0').filter(Boolean))]
    .filter(p => existsSync(resolve(repo, p)))
    .sort()
}

function sourcesOf(path: string, text: string): Source[] {
  if (path.endsWith('.json')) return [{ path, block: null, keys: keysFromJsonText(text, path) }]
  return [...text.matchAll(BLOCK_DECL)].map(decl => ({
    path,
    block: decl[1],
    keys: keysFromBlock(text, decl, `${path}#${decl[1]}`),
  }))
}

function baseKeys(repo: string, base: string, s: Source): string[] | null {
  const text = git(repo, ['show', `${base}:${s.path}`])
  if (text === null) return null
  const prev = sourcesOf(s.path, text).find(p => p.block === s.block)
  return prev ? prev.keys : null
}

const isFpKey = (k: string): boolean => k.includes(':clean') || k.toLowerCase().startsWith('fp-')

/* ---------------- main ---------------- */

const OPTIONS = {
  base: { type: 'string' },
  files: { type: 'string' },
  json: { type: 'boolean', default: false },
  'allow-new-axis': { type: 'boolean', default: false },
} as const

function resolveBase(repo: string, explicit: string | undefined): string | null {
  const ref = explicit ?? FALLBACK_BASE
  const sha = git(repo, ['rev-parse', '--verify', '--quiet', `${ref}^{commit}`])?.trim()
  if (sha) return sha
  if (explicit !== undefined) throw fail(`--base: cannot resolve ${explicit}`)
  return null
}

function run(argv: string[]): { code: number; report: Record<string, unknown> } {
  const { values } = parseArgs({ args: argv, options: OPTIONS, strict: true })
  const cwd = process.cwd()
  const repo = git(cwd, ['rev-parse', '--show-toplevel'])?.trim()
  if (!repo) throw fail(`not a git repository: ${cwd}`)
  const paths = values.files
    ? values.files
        .split(',')
        .map(p => p.trim())
        .filter(Boolean)
        .map(p => relative(repo, resolve(cwd, p)))
    : discover(repo)
  const sources: Source[] = []
  for (const p of paths) {
    const abs = resolve(repo, p)
    if (!existsSync(abs)) throw fail(`--files: ${p} does not exist`)
    if (!/\.(json|m?ts)$/.test(p))
      throw fail(`--files: ${p} is neither a JSON ledger nor a .ts registry file`)
    sources.push(...sourcesOf(p, readFileSync(abs, 'utf8')))
  }
  const base = sources.length ? resolveBase(repo, values.base) : null
  const reports: SourceReport[] = []
  const violations: Violation[] = []
  for (const s of sources) {
    const fpKeys = s.keys.filter(isFpKey)
    if (fpKeys.length)
      violations.push({ kind: 'fp_law', path: s.path, block: s.block, keys: fpKeys })
    const prev = base ? baseKeys(repo, base, s) : null
    const prevSet = new Set(prev ?? [])
    const curSet = new Set(s.keys)
    const added = prev ? s.keys.filter(k => !prevSet.has(k)) : []
    const removed = prev ? prev.filter(k => !curSet.has(k)) : []
    reports.push({
      path: s.path,
      block: s.block,
      count: s.keys.length,
      baseCount: prev?.length ?? null,
      added,
      removed,
    })
    if (prev && s.keys.length > prev.length && !values['allow-new-axis']) {
      violations.push({
        kind: 'open_fn_grew',
        path: s.path,
        block: s.block,
        keys: added,
        count: s.keys.length,
        baseCount: prev.length,
      })
    }
  }
  const report = {
    ok: violations.length === 0,
    checked: sources.length,
    base,
    allowNewAxis: values['allow-new-axis'],
    sources: reports,
    violations,
  }
  return { code: violations.length ? 1 : 0, report }
}

function render(r: Record<string, unknown>): string {
  const violations = r.violations as Violation[]
  const lines = [
    `check-quirk-ratchet: ${r.ok ? 'PASS' : 'FAIL'} (${r.checked} source(s), base ${r.base ?? 'none'})`,
  ]
  for (const v of violations) {
    const where = v.block ? `${v.path}#${v.block}` : v.path
    if (v.kind === 'fp_law')
      lines.push(
        `  FAIL [fp_law] ${where}: FP entries can never be parked as open FN: ${v.keys.join(', ')}`,
      )
    else
      lines.push(
        `  FAIL [open_fn_grew] ${where}: ${v.baseCount} -> ${v.count} (added ${v.keys.join(', ')}); shrink-only unless --allow-new-axis`,
      )
  }
  return `${lines.join('\n')}\n`
}

export function main(): number {
  const json = process.argv.includes('--json')
  try {
    const { code, report } = run(process.argv.slice(2))
    process.stdout.write(json ? `${JSON.stringify(report)}\n` : render(report))
    return code
  } catch (err) {
    const e = err as { message?: string; exitCode?: number; code?: unknown }
    process.stderr.write(`check-quirk-ratchet: ${e.message}\n`)
    return e.exitCode ?? 2
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href)
  process.exitCode = main()
