/**
 * The micro-exercise registry, read off this directory: one exercise is ONE file, `<id>.ts` with an `ex<N>-...` id, and
 * exports it; there is no list to edit. The registry is sorted by `ex<N>`, which is also the short alias. A file that exports
 * no exercise, or one under another id, and two files with the same `ex<N>` throw at load.
 */
import { readdirSync } from 'node:fs'
import { join } from 'node:path'
import { pathToFileURL } from 'node:url'
import type { MicroExercise } from './types.ts'

const isExercise = (v: unknown): v is MicroExercise =>
  typeof v === 'object' &&
  v !== null &&
  typeof (v as MicroExercise).id === 'string' &&
  typeof (v as MicroExercise).verifyBehavior === 'function' &&
  typeof (v as MicroExercise).source === 'function'

const EXERCISE_FILE = /^(ex(\d+)-.+)\.ts$/

/** Short `ex<N>` alias of an `ex<N>-...` id; `null` for ids without that prefix (selectable by full id only). */
export const exerciseAlias = (ex: Pick<MicroExercise, 'id'>): string | null =>
  /^(ex\d+)-/.exec(ex.id)?.[1] ?? null

/** The exercise of every `ex<N>-*.ts` file in `dir`, ordered by `ex<N>`. */
export async function discoverExercises(dir: string): Promise<readonly MicroExercise[]> {
  const files = readdirSync(dir)
    .flatMap(name => {
      const [, id, ordinal] = EXERCISE_FILE.exec(name) ?? []
      return id === undefined ? [] : [{ file: join(dir, name), id, ordinal: Number(ordinal) }]
    })
    .sort((a, b) => a.ordinal - b.ordinal)
  if (files.length === 0) throw new Error(`${dir}: no micro-exercises`)
  const dup = files.find((f, i) => files[i - 1]?.ordinal === f.ordinal)
  if (dup) throw new Error(`micro-exercise alias 'ex${dup.ordinal}' is ambiguous`)
  return Promise.all(
    files.map(async ({ file, id }) => {
      const exported = Object.values((await import(pathToFileURL(file).href)) as object)
      const [exercise, ...others] = exported.filter(isExercise)
      if (exercise === undefined || others.length > 0)
        throw new Error(`${file}: exports ${others.length === 0 ? 'no' : 'more than one'} exercise`)
      if (exercise.id !== id) throw new Error(`${file}: id '${exercise.id}' is not the file name`)
      return exercise
    }),
  )
}

/** The live registry: every exercise in this directory. */
export const EXERCISE_REGISTRY: readonly MicroExercise[] = await discoverExercises(
  import.meta.dirname,
)

/** Selector label for logs / shard `--only`: the alias when there is one, else the full id. */
export const exerciseLabel = (ex: MicroExercise): string => exerciseAlias(ex) ?? ex.id

/** Resolve `ex1,ex7` / full ids against `registry`; throws on an unknown or duplicate selector. */
export function resolveExercises(
  registry: readonly MicroExercise[],
  selectors: readonly string[],
): MicroExercise[] {
  const picked: MicroExercise[] = []
  for (const raw of selectors) {
    const sel = raw.trim()
    const ex = registry.find(e => e.id === sel || exerciseAlias(e) === sel)
    if (!ex)
      throw new Error(
        `unknown exercise '${sel}' (known: ${registry.map(exerciseLabel).join(', ')})`,
      )
    if (picked.includes(ex)) throw new Error(`exercise '${sel}' selected twice`)
    picked.push(ex)
  }
  return picked
}
