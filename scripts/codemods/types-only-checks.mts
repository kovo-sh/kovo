/**
 * That only types changed, for `uncast-browser-stand-ins.mts`: the JavaScript of a file before and after, its layout, the
 * project's own compiler and the test files.
 */
import { spawn, spawnSync } from 'node:child_process'
import { existsSync } from 'node:fs'
import { stripTypeScriptTypes } from 'node:module'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { format, type FormatConfig } from 'oxfmt'
import ts from 'typescript-v6'

const TEST_JOBS = 4

/** A replacement in the unedited text of `file`. */
export interface Edit {
  readonly file: string
  readonly start: number
  readonly end: number
  readonly text: string
}

export function applyEdits(text: string, edits: readonly Edit[]): string {
  let out = text
  for (const e of edits.toSorted((a, b) => b.start - a.start))
    out = out.slice(0, e.start) + e.text + out.slice(e.end)
  return out
}

const FORMAT: FormatConfig = {
  semi: false,
  singleQuote: true,
  arrowParens: 'avoid',
  printWidth: 100,
}

async function formatted(name: string, text: string): Promise<string> {
  const { code, errors } = await format(name, text, FORMAT)
  if (errors.length > 0) throw new Error(`${name}: ${errors[0]?.message}`)
  return code
}

/** A file that was formatted stays formatted; any other keeps its layout. */
export const formatLike = async (old: string, text: string, file: string): Promise<string> =>
  (await formatted(file, old)) === old ? await formatted(file, text) : text

/** The JavaScript of a file without white space, redundant parentheses and trailing commas. */
export async function javascriptOf(text: string): Promise<string> {
  const js = await formatted('stripped.js', stripTypeScriptTypes(text))
  return js.replace(/\s+/g, '').replace(/,(?=[)\]}])/g, '')
}

/** Drop the type imports the edits left without a use. */
export function withoutUnusedTypes(file: string, old: string, text: string): string {
  const parse = (t: string) => ts.createSourceFile(file, t, ts.ScriptTarget.Latest, true)
  const uses = (sf: ts.SourceFile): Map<string, number> => {
    const n = new Map<string, number>()
    const visit = (x: ts.Node): void => {
      if (ts.isIdentifier(x)) n.set(x.text, (n.get(x.text) ?? 0) + 1)
      x.forEachChild(visit)
    }
    visit(sf)
    return n
  }
  const sf = parse(text)
  const [before, now] = [uses(parse(old)), uses(sf)]
  const edits: Edit[] = []
  for (const s of sf.statements) {
    const names = ts.isImportDeclaration(s) ? s.importClause?.namedBindings : undefined
    if (names === undefined || !ts.isNamedImports(names)) continue
    const typeOnly = names.parent.phaseModifier === ts.SyntaxKind.TypeKeyword
    const idle = names.elements.filter(el => {
      const own = el.propertyName?.text === el.name.text ? 2 : 1
      const spare = now.get(el.name.text) === own && (before.get(el.name.text) ?? 0) > own
      return spare && (typeOnly || el.isTypeOnly)
    })
    if (idle.length === 0) continue
    if (idle.length === names.elements.length) {
      // `import { type A } from 'x'` still loads x: only a type-only import may go as a whole.
      if (typeOnly) edits.push({ file, start: s.getStart(sf), end: s.end + 1, text: '' })
      continue
    }
    for (const el of idle) {
      const at = names.elements.indexOf(el)
      const next = names.elements[at + 1]
      const last = names.elements[at - 1]
      if (next !== undefined)
        edits.push({ file, start: el.getStart(sf), end: next.getStart(sf), text: '' })
      else if (last !== undefined) edits.push({ file, start: last.end, end: el.end, text: '' })
    }
  }
  return applyEdits(text, edits)
}

/** The first error and the number of errors of each file, from the compiler the project itself is checked with. */
export function projectErrors(
  root: string,
): ReadonlyMap<string, { readonly first: string; readonly n: number }> {
  const bin = join(
    dirname(fileURLToPath(import.meta.resolve('typescript/package.json'))),
    'bin/tsc',
  )
  const info = join(root, '.kovo/tsc.tsbuildinfo')
  const warm = existsSync(info) ? ['--incremental', '--tsBuildInfoFile', info] : []
  const run = spawnSync(process.execPath, [bin, '--noEmit', '--pretty', 'false', ...warm], {
    cwd: root,
    encoding: 'utf8',
    maxBuffer: Number.POSITIVE_INFINITY,
  })
  const errors = new Map<string, { first: string; n: number }>()
  for (const [, file = '', first = ''] of run.stdout.matchAll(/^(\S.*?)\(\d+,\d+\): error (.*)$/gm))
    errors.set(file, { first: errors.get(file)?.first ?? first, n: (errors.get(file)?.n ?? 0) + 1 })
  if (run.status !== 0 && errors.size === 0)
    throw new Error(`tsc ended with ${run.status ?? run.signal}: ${run.stdout}${run.stderr}`)
  return errors
}

/** Run one test file without a real browser: a launch fails, a test that can do without skips. */
function testPasses(root: string, file: string): Promise<boolean> {
  const { NODE_TEST_CONTEXT: _, ...env } = process.env
  const child = spawn(process.execPath, ['--test', file], {
    cwd: root,
    env: { ...env, PLAYWRIGHT_BROWSERS_PATH: join(root, '.no-browser-here') },
    stdio: 'ignore',
  })
  return new Promise((done, fail) => {
    child.once('error', fail)
    child.once('exit', code => done(code === 0))
  })
}

export async function failingTests(root: string, files: readonly string[]): Promise<string[]> {
  const failed: string[] = []
  const queue = [...files]
  const worker = async (): Promise<void> => {
    for (let f = queue.shift(); f !== undefined; f = queue.shift())
      if (!(await testPasses(root, f))) failed.push(f)
  }
  await Promise.all(Array.from({ length: TEST_JOBS }, worker))
  return failed
}
