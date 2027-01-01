/** Every machine of this repository: where it is made, its table, and the check of its laws. */
import { readdirSync, readFileSync } from 'node:fs'
import { registerHooks } from 'node:module'
import { extname, join, relative } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import ts from 'typescript-v6'
import type { Kind } from '../../src/server/interlock/machine.ts'
import {
  commonLaws,
  type Ends,
  everyStep,
  isSame,
  type Law,
  type Plan,
  type Table,
  walk,
} from './walk-machine.ts'

const ROOT = fileURLToPath(new URL('../../', import.meta.url))
const MACHINE = new URL('../../src/server/interlock/machine.ts', import.meta.url).href
const RECORDER = new URL('./interlock-recorder.ts', import.meta.url).href

interface Recorded extends Table<never, never> {
  /** The state that the last `decide` was asked about: what the module had just read. */
  asked: unknown
}
const tables = new Map<string, Recorded[]>()
export const record = (maker: string, table: object): void => {
  const file = relative(ROOT, fileURLToPath(maker))
  tables.set(file, [...(tables.get(file) ?? []), table as Recorded])
}
registerHooks({
  resolve(specifier, context, next) {
    const found = next(specifier, context)
    const by = context.parentURL ?? ''
    if (found.url !== MACHINE || by.startsWith(RECORDER)) return found
    return { ...found, url: `${RECORDER}?for=${encodeURIComponent(by)}` }
  },
})

/** Whether the code of `path` imports what makes a machine. Text that only looks like an import does not count. */
const makesMachine = (path: string): boolean => {
  const text = readFileSync(path, 'utf8')
  if (!text.includes('machine.ts')) return false
  return ts.createSourceFile(path, text, ts.ScriptTarget.Latest).statements.some(s => {
    if (!ts.isImportDeclaration(s) || !ts.isStringLiteral(s.moduleSpecifier)) return false
    const names = s.importClause
    if (!names?.namedBindings || names.isTypeOnly) return false
    if (!s.moduleSpecifier.text.startsWith('.')) return false
    if (new URL(s.moduleSpecifier.text, pathToFileURL(path)).href !== MACHINE) return false
    if (ts.isNamespaceImport(names.namedBindings)) return true
    return names.namedBindings.elements.some(
      e => !e.isTypeOnly && /^(machine|liveMachine)$/.test((e.propertyName ?? e.name).text),
    )
  })
}
/** The files of the program that make a machine, whether or not anybody thought of its test. */
export const filesWithMachine = (): string[] =>
  ['src', 'scripts', 'worker', 'tools'].flatMap(folder =>
    readdirSync(join(ROOT, folder), { recursive: true, withFileTypes: true })
      .filter(f => f.isFile() && ['.ts', '.mts', '.tsx'].includes(extname(f.name)))
      .map(f => join(f.parentPath, f.name))
      .filter(path => !path.includes('node_modules') && makesMachine(path))
      .map(path => relative(ROOT, path)),
  )

export interface Laws<S extends Kind, E extends Kind> extends Plan<S, E> {
  readonly ends: Ends<S, E>
  /** Only for a stored machine: the state that is read back after these events, each of them stored. */
  readonly reload?: (state: S, start: S, path: readonly E[]) => S
  readonly laws: readonly Law<S, E>[]
}
export interface Report {
  readonly states: number
  readonly events: number
  readonly steps: number
  readonly laws: readonly string[]
  /** One text for each law that does not hold, with the events that lead there. */
  readonly broken: readonly string[]
}
export interface Entry {
  readonly file: string
  readonly check: () => Promise<Report>
}

/** How a law gets at a state that was stored. */
interface Stored<S> {
  readonly read: (raw: unknown) => S
  /** What the module itself had read when it last asked its machine: for a module that keeps its reading to itself. */
  readonly asked: () => S
}
/** Loads `file`, which makes one machine, and holds the laws against its walk. */
export async function machineIn<S extends Kind, E extends Kind>(
  file: string,
  plan: (table: Table<S, E>, stored: Stored<S>) => Laws<S, E>,
): Promise<Entry> {
  await import(pathToFileURL(join(ROOT, file)).href)
  const made = tables.get(file) ?? []
  if (made.length !== 1) throw new Error(`${file} makes ${made.length} machines; this takes one`)
  const recorded = made[0]!
  const table = recorded as unknown as Table<S, E>
  const {
    ends,
    reload,
    laws: own,
    ...rest
  } = plan(table, {
    read: raw => {
      if ('read' in table.machine) return table.machine.read(raw)
      throw new Error(`${file} stores nothing`)
    },
    asked: () => recorded.asked as S,
  })
  const stored: Law<S, E>[] = []
  if (reload !== undefined)
    stored.push(
      everyStep(
        'A state that is saved and loaded is the same state',
        ({ at, event, to, answer }) => {
          if (answer !== 'moved') return true
          return isSame(reload(to, at.start, [...at.path, event] as E[]), to)
        },
      ),
    )
  const laws = [...commonLaws(table, ends), ...stored, ...own]
  return {
    file,
    check: async () => {
      const walked = await walk(table, rest)
      return {
        states: walked.places.length,
        events: Object.values(rest.events).flat().length,
        steps: walked.steps.length,
        laws: laws.map(law => law.says),
        broken: laws.flatMap(law => {
          const at = law.broken(walked)
          return at === undefined ? [] : [`${file}\nThis does not hold: ${law.says}\n  ${at}`]
        }),
      }
    },
  }
}
