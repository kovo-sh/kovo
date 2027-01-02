/**
 * The post-land barrier of a compiled council wave (scripts/council-to-wave-ledger.mts `--post-land-*`): one
 * `wave_barrier` trigger `council-wave:<wave-id>` in `<state>/post-land-triggers.json` over every stream of the compile.
 * scripts/post-land-orchestrator.mts owns the file's schema and fires the trigger once all of those streams landed.
 *
 * The trigger's `registeredAt` is the waves' own ledger `registeredAt`, so both files judge the same landings fresh and
 * a re-run is a no-op. Every other trigger is kept verbatim; an invalid triggers file is refused, never rewritten.
 */
import { rmSync } from 'node:fs'
import {
  type PassRelay,
  type PostLandTrigger,
  TRIGGERS_SCHEMA,
  parseTrigger,
  parseTriggersFile,
} from '../post-land-orchestrator.mts'
import { writeFileAtomic } from './atomic-write.mts'
import { readFileTextOrNull, withFileLockSync } from './file-lock.mts'

const TRIGGERS_LOCK = Object.freeze({
  staleMs: 30_000,
  timeoutMs: 10_000,
  retryMs: 5,
  label: 'post-land-triggers',
  busyCode: 'EPOSTLANDTRIGGERSLOCKBUSY',
})

/** What the operator asked for: no barrier, or one with a verify command and / or a pass relay. */
export type BarrierRequest =
  | { readonly kind: 'none' }
  | {
      readonly kind: 'register'
      readonly remoteVerifyCmd: string | null
      readonly onPassRelay: PassRelay | null
    }

interface BarrierInput {
  readonly request: BarrierRequest
  readonly waveId: string
  readonly streams: readonly string[]
  /** The compiled waves' `registeredAt` in the merged ledger. */
  readonly anchors: readonly string[]
  readonly replace: boolean
}

export type BarrierPlan =
  | { readonly kind: 'none' }
  | { readonly kind: 'refused'; readonly detail: string }
  | {
      readonly kind: 'planned'
      readonly id: string
      readonly action: 'created' | 'unchanged' | 'replaced'
      /** The whole next triggers file; null when it already holds this barrier. */
      readonly text: string | null
    }

const refused = (detail: string): BarrierPlan => ({ kind: 'refused', detail })

/** Everything but the freshness anchor, which always follows the wave ledger. */
const specKey = (t: PostLandTrigger) => JSON.stringify({ ...t, registeredAt: null })

/** Plan the barrier against the current triggers file text (null = no file yet). Pure. */
export function planWaveBarrier(current: string | null, input: BarrierInput): BarrierPlan {
  const { request, streams } = input
  // Without a barrier request only --replace can leave an earlier barrier naming the old streams.
  if (request.kind === 'none' && !input.replace) return { kind: 'none' }
  const id = `council-wave:${input.waveId}`
  let doc: unknown = { schema: TRIGGERS_SCHEMA, triggers: [] }
  if (current !== null)
    try {
      doc = JSON.parse(current)
    } catch (err) {
      return refused(`post-land triggers file is not valid JSON: ${(err as Error).message}`)
    }
  const parsed = parseTriggersFile(doc)
  if (parsed.kind === 'invalid')
    return refused(`post-land triggers file is invalid: ${parsed.detail}`)
  const at = parsed.value.findIndex(t => t.id === id)
  const prev = at < 0 ? null : parsed.value[at]
  const anchors = [...new Set(input.anchors)]
  if (request.kind === 'none') {
    const stillMatches =
      prev === null ||
      (prev.kind === 'wave_barrier' &&
        JSON.stringify(prev.streams) === JSON.stringify(streams) &&
        anchors.every(a => a === prev.registeredAt))
    return stillMatches
      ? { kind: 'none' }
      : refused(
          `trigger ${id} still guards the replaced plan; pass its --post-land-* flags again to update it`,
        )
  }
  if (anchors.length !== 1)
    return refused(
      `the waves of ${input.waveId} were registered at different times (${anchors.join(', ')}), so one barrier ` +
        'cannot tell their new landings from old ones; compile under a new --wave-id',
    )
  const raw = {
    id,
    registeredAt: anchors[0],
    kind: 'wave_barrier',
    streams: [...streams],
    ...(request.remoteVerifyCmd === null ? {} : { remoteVerifyCmd: request.remoteVerifyCmd }),
    ...(request.onPassRelay === null ? {} : { onPassRelay: request.onPassRelay }),
  }
  const next = parseTrigger(raw)
  if (next.kind === 'invalid') return refused(`post-land trigger is invalid: ${next.detail}`)
  const triggers = [...(doc as { triggers: unknown[] }).triggers]
  if (prev === null) triggers.push(raw)
  else {
    const same = specKey(prev) === specKey(next.value)
    if (same && prev.registeredAt === next.value.registeredAt)
      return { kind: 'planned', id, action: 'unchanged', text: null }
    // The same barrier with another anchor is left over from a run that died before its ledger write: re-anchor it.
    if (!same && !input.replace)
      return refused(
        `trigger ${id} is already registered with a different barrier; pass --replace to overwrite it`,
      )
    triggers[at] = raw
  }
  return {
    kind: 'planned',
    id,
    action: prev === null ? 'created' : 'replaced',
    text: `${JSON.stringify({ schema: TRIGGERS_SCHEMA, triggers }, null, 2)}\n`,
  }
}

/**
 * Run `commit` under the triggers file lock. `commit` calls `publish(plan)` right before it writes the wave ledger, so
 * no wave is ever launchable without its barrier; when `commit` then throws, the previous triggers file is restored.
 */
export function withTriggersFile(
  path: string,
  commit: (current: string | null, publish: (plan: BarrierPlan) => void) => void,
): void {
  withFileLockSync(
    path,
    () => {
      const before = readFileTextOrNull(path)
      let published = false
      try {
        commit(before, plan => {
          if (plan.kind !== 'planned' || plan.text === null) return
          writeFileAtomic(path, plan.text)
          published = true
        })
      } catch (err) {
        if (published && before === null) rmSync(path, { force: true })
        else if (published && before !== null) writeFileAtomic(path, before)
        throw err
      }
    },
    TRIGGERS_LOCK,
  )
}
