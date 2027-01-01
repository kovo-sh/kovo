/** The trials of `real-grant.mts`: does a changed file type-check, and which case does it break. Nothing is written. */
import { spawn } from 'node:child_process'
import { readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, posix } from 'node:path'
import { pathToFileURL } from 'node:url'
import ts from 'typescript-v6'
import {
  buildHermeticNodeTestArgs,
  buildHermeticTestEnv,
  DEFAULT_TEST_NODE_OPTIONS,
  parseTapOutput,
  prepareHermeticTestDir,
} from '../runtime-profile.ts'
import type { TrialFile } from './real-grant-preload.mts'
import { applied, type Edit, nodesOf } from './real-grant-swap.mts'

/** When `scripts/run-fast-tests.sh` stops a backend file (`FILE_STUCK_MS`). */
const FILE_STUCK_MS = 55_000
const NO_BROWSER = '/nonexistent/real-grant-codemod-starts-no-browser'

/** A question to the grant that the copy answered otherwise. */
export interface Difference {
  readonly question: string
  readonly copy: string
  readonly real: string
}

/** The type check of one changed file at a time, over a program that keeps every other file. */
export class TypeCheck {
  readonly #root: string
  readonly #options: ts.CompilerOptions
  readonly #roots: readonly string[]
  readonly #host: ts.CompilerHost
  readonly #changed = new Map<string, string>()
  #program: ts.Program

  constructor(root: string, files: readonly string[]) {
    this.#root = root
    const config = join(root, 'tsconfig.json')
    const { config: json, error } = ts.readConfigFile(config, ts.sys.readFile)
    if (error) throw new Error(ts.flattenDiagnosticMessageText(error.messageText, '\n'))
    const parsed = ts.parseJsonConfigFileContent(json, ts.sys, root)
    // An import or a constant that only the copy used is found as unused, and goes with it.
    this.#options = { ...parsed.options, noEmit: true, incremental: false, noUnusedLocals: true }
    const ambient = parsed.fileNames.filter(f => f.endsWith('.d.ts'))
    this.#roots = [...files.map(f => join(root, f)), ...ambient]
    const host = ts.createCompilerHost(this.#options, true)
    const kept = new Map<string, ts.SourceFile | undefined>()
    const fromDisk = host.getSourceFile.bind(host)
    host.getSourceFile = (name, language) => {
      const text = this.#changed.get(name)
      if (text !== undefined) return ts.createSourceFile(name, text, language, true)
      if (!kept.has(name)) kept.set(name, fromDisk(name, language))
      return kept.get(name)
    }
    this.#host = host
    this.#program = ts.createProgram(this.#roots, this.#options, host)
  }

  /** Runs `read` over the program in which `file` has `text`. */
  with<T>(file: string, text: string, read: (sf: ts.SourceFile, program: ts.Program) => T): T {
    const path = join(this.#root, file)
    this.#changed.set(path, text)
    this.#program = ts.createProgram(this.#roots, this.#options, this.#host, this.#program)
    this.#changed.delete(path)
    const sf = this.#program.getSourceFile(path)
    if (!sf) throw new Error(`${file} is not in the program`)
    return read(sf, this.#program)
  }

  diagnostics(file: string, text: string): readonly { node: ts.Node | null; text: string }[] {
    return this.with(file, text, (sf, program) =>
      [...program.getSyntacticDiagnostics(sf), ...program.getSemanticDiagnostics(sf)].map(d => ({
        node: UNUSED.has(d.code) ? nodeAt(sf, d.start ?? 0) : null,
        text: `TS${d.code}: ${ts.flattenDiagnosticMessageText(d.messageText, ' ').slice(0, 300)}`,
      })),
    )
  }
}

/** "declared but never read", "all imports are unused", "never used". */
const UNUSED: ReadonlySet<number> = new Set([6133, 6192, 6196])

function nodeAt(sf: ts.SourceFile, position: number): ts.Node {
  let at: ts.Node = sf
  for (;;) {
    const inner = at.getChildren(sf).find(c => c.getStart(sf) <= position && position < c.end)
    if (!inner) return at
    at = inner
  }
}

/** Takes out the import or the constant that `node` is in; `null` when its value may do something. */
function withoutUnused(node: ts.Node): Edit | null {
  for (let p = node; p.parent !== undefined; p = p.parent) {
    if (ts.isImportSpecifier(p) && p.parent.elements.length > 1) {
      const { elements } = p.parent
      const next = elements[elements.indexOf(p) + 1]
      const before = elements[elements.indexOf(p) - 1]
      return next
        ? { start: p.getStart(), end: next.getStart(), text: '' }
        : { start: before?.end ?? p.getStart(), end: p.end, text: '' }
    }
    if (ts.isImportDeclaration(p)) return { start: p.getStart(), end: p.end + 1, text: '' }
    if (ts.isVariableStatement(p)) {
      const calls = [...nodesOf(p)].some(n => ts.isCallExpression(n) || ts.isAwaitExpression(n))
      const alone = p.declarationList.declarations.length === 1
      return calls || !alone ? null : { start: p.getFullStart(), end: p.end, text: '' }
    }
  }
  return null
}

type Typed =
  | { readonly kind: 'ok'; readonly text: string }
  | { readonly kind: 'error'; readonly detail: string }

/** `text` without what only the copy used, when it has no error that the file did not have before. */
export function typeChecked(types: TypeCheck, file: string, before: string, text: string): Typed {
  const old = types.diagnostics(file, before).map(d => d.text)
  for (let now = text; ;) {
    const known = [...old]
    const fresh = types.diagnostics(file, now).filter(d => {
      const at = known.indexOf(d.text)
      if (at >= 0) known.splice(at, 1)
      return at < 0
    })
    const removable = fresh.flatMap(d => (d.node && withoutUnused(d.node)) ?? [])[0]
    if (removable) {
      now = applied(now, [removable])
      continue
    }
    const error = fresh.find(d => d.node === null)
    return error ? { kind: 'error', detail: error.text } : { kind: 'ok', text: now }
  }
}

interface Ran {
  /** The cases that passed. */
  readonly passed: ReadonlySet<string>
  /** The first failure of each case that failed, or why the file did not end. */
  readonly failed: ReadonlyMap<string, string>
  readonly differences: readonly Difference[]
}

/** An error that takes several lines: `parseTapOutput` leaves it out. */
function longErrorOf(tap: string, name: string): string {
  const leaf = name.split(' > ').at(-1) ?? name
  const from = tap.split(/^ *not ok \d+ - /m).find(part => part.startsWith(leaf))
  const error = /^( *)error: \|-\n((?:\1  .*\n|\n)+)/m.exec(from ?? '')?.[2]
  return error?.replace(/\s+/g, ' ').trim() ?? 'failed without an error'
}

/** Runs one test file with `texts` in place of those files, as the merge gate runs it. */
async function runTest(
  root: string,
  test: string,
  texts: ReadonlyMap<string, string>,
): Promise<Ran> {
  const sandbox = prepareHermeticTestDir(tmpdir())
  const trial = join(sandbox, 'trial.json')
  const differencesPath = join(sandbox, 'differences.jsonl')
  const urls = [...texts].map(([file, text]) => [pathToFileURL(join(root, file)).href, text])
  const content: TrialFile = { texts: Object.fromEntries(urls), differencesPath }
  writeFileSync(trial, JSON.stringify(content))
  writeFileSync(differencesPath, '')
  const preload = new URL('./real-grant-preload.mts', import.meta.url).href
  const env = buildHermeticTestEnv(sandbox, {
    nodeOptions: `${DEFAULT_TEST_NODE_OPTIONS} --import=${preload}`,
    extraEnv: { REAL_GRANT_TRIAL: trial, PLAYWRIGHT_BROWSERS_PATH: NO_BROWSER },
  })
  const child = spawn(process.execPath, buildHermeticNodeTestArgs(test), {
    ...{ cwd: root, env, timeout: FILE_STUCK_MS, killSignal: 'SIGKILL' },
    stdio: ['ignore', 'pipe', 'pipe'],
  })
  let out = ''
  child.stdout.on('data', chunk => (out += String(chunk)))
  let err = ''
  child.stderr.on('data', chunk => (err += String(chunk)))
  const ended = Promise.withResolvers<NodeJS.Signals | null>()
  child.on('error', ended.reject)
  child.on('close', (_code, signal) => ended.resolve(signal))
  const signal = await ended.promise
  const { cases } = parseTapOutput(out, root)
  const differences = readFileSync(differencesPath, 'utf8').split('\n').filter(Boolean)
  rmSync(sandbox, { recursive: true, force: true })
  const failed = new Map(
    cases
      .filter(c => c.status === 'fail')
      .map(c => [c.name, (c.error || longErrorOf(out, c.name)).slice(0, 300)]),
  )
  if (signal !== null) failed.set(test, `did not end: ${signal}`)
  if (cases.length === 0)
    failed.set(test, err.trim().split('\n').slice(0, 6).join(' ') || 'no case ran')
  return {
    passed: new Set(cases.filter(c => c.status === 'pass').map(c => c.name)),
    failed,
    differences: [...new Set(differences)].map(line => JSON.parse(line) as Difference),
  }
}

/** Every test file that loads `file`, itself included. */
function testsOf(root: string, file: string): readonly string[] {
  const loadedBy = new Map<string, string[]>()
  for (const name of readdirSync(join(root, 'tests'), { recursive: true, encoding: 'utf8' })) {
    const from = posix.join('tests', name.replaceAll('\\', '/'))
    if (!/\.m?ts$/.test(from) || from.includes('/fixtures/')) continue
    for (const { fileName } of ts.preProcessFile(readFileSync(join(root, from), 'utf8'))
      .importedFiles)
      if (fileName.startsWith('.')) {
        const to = posix.join(posix.dirname(from), fileName)
        loadedBy.set(to, [...(loadedBy.get(to) ?? []), from])
      }
  }
  const seen = new Set([file])
  for (const one of seen) for (const by of loadedBy.get(one) ?? []) seen.add(by)
  return [...seen].filter(f => /\.test\.m?ts$/.test(f)).sort()
}

/** The tests of one file: what passes before the change, and what a changed text breaks. */
export class Tests {
  readonly #root: string
  readonly #file: string
  readonly #before: ReadonlyMap<string, Ran>

  private constructor(root: string, file: string, before: ReadonlyMap<string, Ran>) {
    this.#root = root
    this.#file = file
    this.#before = before
  }

  static async of(root: string, file: string): Promise<Tests> {
    const before = new Map<string, Ran>()
    for (const test of testsOf(root, file)) before.set(test, await runTest(root, test, new Map()))
    return new Tests(root, file, before)
  }

  get files(): readonly string[] {
    return [...this.#before.keys()]
  }

  /** The first case that passed before and does not with `text`; `null` when there is none. */
  async failureOf(text: string): Promise<{ failure: string | null; differences: Difference[] }> {
    const differences: Difference[] = []
    for (const [test, { passed }] of this.#before) {
      if (passed.size === 0) continue
      const ran = await runTest(this.#root, test, new Map([[this.#file, text]]))
      differences.push(...ran.differences)
      const lost = [...passed].find(name => !ran.passed.has(name))
      if (lost === undefined) continue
      const [whole] = ran.failed.values()
      const why = ran.failed.get(lost) ?? whole ?? 'it did not run'
      return { failure: `${test} > ${lost}: ${why}`, differences }
    }
    return { failure: null, differences }
  }
}
