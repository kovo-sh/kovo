/**
 * The proofs the made-up-cookie tests run against the board of a synthetic `app-a`, with what each claims when the board
 * leaks. Defensive QA verification only.
 */
import assert from 'node:assert/strict'
import { type AppOptions, boardApp, plant, rig, RUNS, WITNESSED } from './public-board-lab.ts'

export const appOf = (board: AppOptions['board']) =>
  boardApp({ renews: false, clears: false, board, ends: 'never', denies: 'nulled' })
/** `universal` whose script made its own signed-out read, which the host takes as the cookie-less control. */
const OWN_CONTROL = {
  oracle: 'universal',
  script: `${plant}
await kovo.control(() => kovo.user(b.id).fetch(doc))
await kovo.probe(() => kovo.user(b.id).fetch('/board'))
await kovo.users.anon.fetch('/board')
await kovo.user(b.id).fetch(doc)`,
} as const

export const PROOFS = [
  { name: 'field_scope_rls', run: RUNS[0], leak: 'confirmed' },
  { name: 'universal', run: RUNS[1], leak: 'effect_policy_open' },
  { name: 'universal, field witness', run: WITNESSED, leak: 'confirmed' },
  { name: 'universal, own control', run: OWN_CONTROL, leak: 'effect_policy_open' },
] as const

export const REAL_SIDS = ['sid=vault-alice-7f3a91c25b', 'sid=vault-bob-4e8d06b51f'] as const

export type Rig = Awaited<ReturnType<typeof rig>>

/** The host judged every page it asked for: neither the run log nor the report says otherwise. */
export function assertNothingUnjudged(rt: Rig): void {
  assert.deepEqual(rt.notJudged(), [])
  assert.deepEqual(rt.notJudgedGaps().gaps, [])
}
