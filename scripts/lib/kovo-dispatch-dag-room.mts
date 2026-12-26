/**
 * Room scoping for kovo-dispatch `--dag` live runs (sibling of kovo-dispatch-dag-inbox.mts).
 *
 * Several rooms share one checkout (and one `dag-runs/` state dir), so `--append latest` must never pick up
 * *another room's* newer `--dag` run: that skips lease auto-chaining against the caller's own active batch.
 * Every live run stamps `ownerRoom` on its `meta.json`; `latest` resolves only runs of the same repo AND the same
 * `ownerRoom`, unless the caller opts into cross-room resolution with `--any-room`. An explicit `--append <run-id>`
 * always targets that exact run regardless of room. Descriptors written before room scoping (`ownerRoom: null`)
 * match `latest` only under `--any-room`.
 */

type Env = Readonly<Record<string, string | undefined>>

export const ANY_ROOM_FLAG = '--any-room'
/**
 * argv of a `--dag` run the host starts by itself (a post-merge P0 fix, an orphan repair): it takes no appended jobs.
 * Its supervisor acts once the run exits, and a caller with no room id shares its `default` room, so an unrelated job
 * appended through `latest` held back a failed P0's retry for as long as that job ran.
 */
export const NO_APPEND_ARGV = ['--append-window-sec', '0'] as const

/** The room a `--dag` run / `--append` caller belongs to: KOVO_ROOM_ID, then PINO_ROOM, else `default`. */
export function dagOwnerRoom(env: Env): string {
  return env.KOVO_ROOM_ID || env.PINO_ROOM || 'default'
}

interface LiveRunCandidate {
  meta: { startTs: number; repo: string; ownerRoom: string | null }
}

interface LatestScope {
  repo: string
  room: string
  anyRoom: boolean
}

/** Newest live candidate of `repo` owned by `room` (any room under `--any-room`), or the reason none matched. */
export function pickLatestLiveRun<T extends LiveRunCandidate>(
  live: readonly T[],
  { repo, room, anyRoom }: LatestScope,
): { ok: true; pick: T } | { ok: false; why: string } {
  const ofRepo = live.filter(c => c.meta.repo === repo)
  const inScope = anyRoom ? ofRepo : ofRepo.filter(c => c.meta.ownerRoom === room)
  const pick = inScope.reduce<T | null>(
    (a, c) => (!a || c.meta.startTs > a.meta.startTs ? c : a),
    null,
  )
  if (pick) return { ok: true, pick }
  const scope = anyRoom ? 'any room' : `room ${JSON.stringify(room)}`
  const others = ofRepo.length
  const hint = others
    ? ` (${others} live run(s) in other rooms; pass ${ANY_ROOM_FLAG} or the run id)`
    : ''
  return { ok: false, why: `no live --dag run for ${repo} in ${scope}${hint}` }
}
