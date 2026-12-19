/**
 * Post-land verify-queue producer (RECALL-GT-TURBO: b). Every commit landing on main that touches a verification
 * scope (the confirmation kernel, coding-prove choreography, protocol wire codecs) appends ONE deduplicated job to
 * Foundry's verify queue (`~/.cache/kovo/verify-queue.jsonl`, `KOVO_VERIFY_QUEUE_PATH` overrides the file), drained by
 * Foundry's `verify-queue-consumer.mjs` timer. The row is the shared `kovo_verify_job_v2` record of
 * postland-contract.mts (`{ id, sha, apps, foundrySha, caseId, requesterRoom, createdAt, ... }`; `note` carries the
 * reason, `createdAt` the enqueue instant): the ONE producer, locked + atomically rewritten, idempotent per
 * (sha, apps, caseId) key, so a re-run on the same landing sha is a `duplicate`.
 */
import { join } from 'node:path'
import {
  defaultPostLandCacheDir,
  enqueueVerifyJobFile,
  VERIFY_QUEUE_FILENAME,
} from './postland-contract.mts'

/** Repo-relative path prefixes whose landing needs a Foundry verify slice. */
export const VERIFY_SCOPE_PREFIXES: readonly string[] = Object.freeze([
  'src/server/kernel/',
  'src/server/verify/coding-prove/',
  'src/server/protocol/codecs/',
])

/** The consumer's representative 12-app preset (verify-queue-consumer.mjs `APP_PRESETS`). */
export const POST_LAND_VERIFY_APPS: readonly string[] = Object.freeze(['rep12'])

/** Room the consumer alerts on a failed / FP / delta slice. */
export const POST_LAND_VERIFY_ROOM = 'coordinator'

/** The verify queue file: `KOVO_VERIFY_QUEUE_PATH`, else `~/.cache/kovo/verify-queue.jsonl`. */
export function verifyQueueFile(env: Readonly<Record<string, string | undefined>>): string {
  const override = env.KOVO_VERIFY_QUEUE_PATH?.trim()
  return override ? override : join(defaultPostLandCacheDir(), VERIFY_QUEUE_FILENAME)
}

/** The changed files inside a verify scope (sorted, unique). */
export function verifyScopeFiles(changedFiles: readonly string[]): string[] {
  const hit = changedFiles.filter(f => VERIFY_SCOPE_PREFIXES.some(p => f.startsWith(p)))
  return [...new Set(hit)].sort()
}

export type PostLandVerifyOutcome =
  | { readonly kind: 'out_of_scope' }
  | { readonly kind: 'would_enqueue'; readonly files: readonly string[]; readonly file: string }
  | {
      readonly kind: 'enqueued' | 'duplicate'
      readonly key: string
      readonly files: readonly string[]
      readonly file: string
    }
  | { readonly kind: 'error'; readonly detail: string; readonly file: string }

export interface PostLandVerifyInput {
  readonly sha: string
  readonly stream: string
  readonly changedFiles: readonly string[]
  readonly queueFile: string
  readonly dryRun: boolean
  readonly now: () => Date
}

/** Enqueue the landing's verify job when it touches a verify scope; never throws (an error is an outcome). */
export function enqueuePostLandVerify(input: PostLandVerifyInput): PostLandVerifyOutcome {
  const files = verifyScopeFiles(input.changedFiles)
  const file = input.queueFile
  if (files.length === 0) return { kind: 'out_of_scope' }
  if (input.dryRun) return { kind: 'would_enqueue', files, file }
  const scopes = VERIFY_SCOPE_PREFIXES.filter(p => files.some(f => f.startsWith(p)))
  const note = `post-land verify: ${files.length} file(s) under ${scopes.join(' ')}`
  try {
    const r = enqueueVerifyJobFile(
      {
        sha: input.sha,
        stream: input.stream,
        apps: POST_LAND_VERIFY_APPS,
        foundrySha: null,
        caseId: null,
        requesterRoom: POST_LAND_VERIFY_ROOM,
        note,
      },
      file,
      input.now,
    )
    return { kind: r.kind, key: r.key, files, file }
  } catch (err) {
    return { kind: 'error', detail: err instanceof Error ? err.message : String(err), file }
  }
}
