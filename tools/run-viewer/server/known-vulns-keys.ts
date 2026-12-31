/**
 * The answer keys: which flaws an app is known to have, one JSON file per app (or per version of its key), read from the
 * folder `--keys-dir` names, and again once a file in it changes. Never from a run folder or the checkout:
 * `known-vulns-guard.ts` refuses those.
 */
import { lstatSync, readdirSync, statSync } from 'node:fs'
import { join } from 'node:path'
import { z } from 'zod'
import { readRegularFile } from '../collect/run-copy.ts'
import { type RunRow, splitCaseVariant } from '../shared.ts'

const text = z.string().min(1)
const endpoint = {
  method: text.transform(method => method.toUpperCase()),
  /** An operation of a single-address API carries its name: `/graphql#gql:mutation:closeLoan`. */
  pathTemplate: z.string().startsWith('/'),
}
const keySchema = z
  .object({
    schema: z.literal('kovo.known-vulns.v1'),
    app: text,
    keyCommit: text,
    keyDate: z.union([z.iso.date(), z.iso.datetime({ offset: true })]),
    cases: z
      .array(
        z.object({
          ...{ caseId: text, title: text, description: z.string(), severity: text },
          /** The flaw's ID in the run's report, where that is another one than `caseId`. */
          scoreId: text.nullish(),
          ...{ vulnClass: text, expectedCheck: z.string().nullable(), ...endpoint },
          matchEndpoints: z.array(z.object(endpoint)).default([]),
          solutionRef: z.string().nullish(),
          solutionText: z.string().nullish(),
          /** Where the flaw is attacked, as the solution says; empty when it names none. */
          parameter: z.string().nullish(),
          /** How the solution was linked to this flaw. By number only, not at all, or not said: it may be another flaw's. */
          solutionMatch: z
            .enum(['exact_id', 'unique_route', 'number_only', 'none'])
            .nullish()
            .transform(match => match ?? 'number_only'),
        }),
      )
      .min(1),
  })
  .refine(({ cases }) => new Set(cases.map(({ caseId }) => caseId)).size === cases.length, {
    message: 'a case ID is used twice',
  })
export type AnswerKey = z.output<typeof keySchema>
export type KnownCase = AnswerKey['cases'][number]

/** Whether what the solution says is this flaw's. What is not confirmed never leaves the server. */
export const isSolutionConfirmed = ({ solutionMatch }: KnownCase): boolean =>
  solutionMatch === 'exact_id' || solutionMatch === 'unique_route'

/** Every version of each app's key, the newest first. */
export type AnswerKeys = ReadonlyMap<string, readonly AnswerKey[]>

/** A file that cannot be read as a key is left out whole and named in `problems`, for the person running the viewer only. */
function loadAnswerKeys(dir: string): {
  readonly keys: AnswerKeys
  readonly problems: readonly string[]
} {
  const found: AnswerKey[] = []
  const problems: string[] = []
  const files = readdirSync(dir, { withFileTypes: true }).filter(({ name }) =>
    name.endsWith('.json'),
  )
  for (const { name } of files)
    try {
      found.push(keySchema.parse(JSON.parse(readRegularFile(join(dir, name)).toString('utf8'))))
    } catch (error) {
      const why = error instanceof z.ZodError ? z.prettifyError(error) : String(error)
      problems.push(`The answer key ${name} is not used: ${why}`)
    }
  found.sort((a, b) => Date.parse(b.keyDate) - Date.parse(a.keyDate))
  return { keys: Map.groupBy(found, ({ app }) => app), problems }
}

/** Changes whenever a key is added, taken away or written anew, also under its old time or as a link to another folder. */
function stampOf(dir: string): string {
  const names = readdirSync(dir).filter(name => name.endsWith('.json'))
  const files = names
    .sort()
    .map(name => [name, lstatSync(join(dir, name), { bigint: true })] as const)
  return [['', statSync(dir, { bigint: true })] as const, ...files]
    .map(([name, { ino, size, mtimeNs, ctimeNs }]) => [name, ino, size, mtimeNs, ctimeNs].join(':'))
    .join('\n')
}

export interface AnswerKeyStore {
  /** As the folder is now. None when it cannot be read, or may no longer be: older keys are never kept instead. */
  readonly current: () => AnswerKeys
}

/** `whyRefused` is asked before each reading of the files, as the folder may have become a link to another one. */
export function createAnswerKeyStore(dir: string, whyRefused: () => string | null): AnswerKeyStore {
  let read: { readonly stamp: string; readonly keys: AnswerKeys } | null = null
  const load = (): AnswerKeys => {
    const refused = whyRefused()
    if (refused !== null) throw new Error(refused)
    const { keys, problems } = loadAnswerKeys(dir)
    for (const problem of problems) console.error(problem)
    return keys
  }
  return {
    current() {
      let stamp: string
      try {
        // Before the files are read, so that one written meanwhile is read again next time.
        stamp = stampOf(dir)
      } catch (error) {
        stamp = `unreadable: ${String(error)}`
      }
      if (read?.stamp === stamp) return read.keys
      let keys: AnswerKeys = new Map()
      try {
        keys = load()
      } catch (error) {
        console.error('run viewer: the answer keys cannot be read:', error)
      }
      read = { stamp, keys }
      return keys
    },
  }
}

/**
 * The worker setups the gauntlet adds to a cell's folder name. Nothing else is ever taken off a name: a clean twin or a
 * negative control must not get the key of its vulnerable pair.
 */
const WORKER_SETUP = /-(?:burn_sized|multi_worker)$/

/** Null: a clean twin, or an app without a key. */
export function keysOf(
  keys: AnswerKeys,
  { app }: Pick<RunRow, 'app'>,
): readonly AnswerKey[] | null {
  const { name, variant } = splitCaseVariant(app)
  if (app === null || name === null || variant === 'clean') return null
  return keys.get(app) ?? keys.get(name) ?? keys.get(name.replace(WORKER_SETUP, '')) ?? null
}

/** The version the run was scored with when that is known and still there, else the newest one. */
export function pickKey(
  versions: readonly AnswerKey[],
  run: { readonly keyCommit: string | null; readonly startedAt: number | null },
): { readonly key: AnswerKey; readonly keyNewerThanRun: boolean } {
  const own = versions.find(({ keyCommit }) => keyCommit === run.keyCommit)
  if (own) return { key: own, keyNewerThanRun: false }
  const key = versions[0]!
  const keyNewerThanRun = run.startedAt !== null && Date.parse(key.keyDate) > run.startedAt
  return { key, keyNewerThanRun }
}
