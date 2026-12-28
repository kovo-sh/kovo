/**
 * The answer keys: which flaws an app is known to have, one JSON file per app (or per version of its key), read once at
 * start from the folder `--keys-dir` names. Never from a run folder or the checkout: `known-vulns-guard.ts` refuses those.
 */
import { readdirSync } from 'node:fs'
import { join } from 'node:path'
import { z } from 'zod'
import { readRegularFile } from '../collect/redact-copy.ts'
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
          ...{ vulnClass: text, expectedCheck: z.string(), ...endpoint },
          matchEndpoints: z.array(z.object(endpoint)).default([]),
          solutionRef: z.string().optional(),
          solutionText: z.string().optional(),
          /** Where the flaw is attacked, as the solution says; empty when it names none. */
          parameter: z.string().nullish(),
          /** How the solution was linked to this flaw. By number only, or not said: it may be another flaw's. */
          solutionMatch: z.enum(['exact_id', 'unique_route', 'number_only']).default('number_only'),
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
  solutionMatch !== 'number_only'

/** Every version of each app's key, the newest first. */
export type AnswerKeys = ReadonlyMap<string, readonly AnswerKey[]>

/** A file that cannot be read as a key is left out whole and named in `problems`, for the person running the viewer only. */
export function loadAnswerKeys(dir: string): {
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

/** Null: a clean twin, or an app without a key. */
export function keysOf(
  keys: AnswerKeys,
  { app }: Pick<RunRow, 'app'>,
): readonly AnswerKey[] | null {
  const { name, variant } = splitCaseVariant(app)
  if (app === null || name === null || variant === 'clean') return null
  return keys.get(app) ?? keys.get(name) ?? null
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
