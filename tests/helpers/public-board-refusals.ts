/**
 * What an app refuses a dead session with (`401`, `403` or `404`) must not matter: the public board that session read is
 * nobody's read, and a members' board read on a living session is a leak. One test file per status, so they run side by
 * side.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import {
  type AppOptions,
  boardApp,
  plant,
  type Refusal,
  rig,
  RUNS,
  why,
  WITNESSED,
} from './public-board-lab.ts'

const BOOLS = [true, false] as const
export const RUN_KINDS = [
  { name: 'field_scope_rls', run: RUNS[0], leak: 'confirmed' },
  { name: 'universal', run: RUNS[1], leak: 'effect_policy_open' },
  { name: 'universal, field witness', run: WITNESSED, leak: 'confirmed' },
] as const
/** `served`: only a served answer re-issues the cookie. `always`: a refusal does too. */
const RENEWALS = {
  never: { renews: false, renewsRefused: false },
  served: { renews: true, renewsRefused: false },
  always: { renews: true, renewsRefused: true },
} as const
type Renewal = keyof typeof RENEWALS
interface MatrixCell {
  readonly refuse: Refusal
  /** What a member gets on a record of somebody else. */
  readonly denies: Refusal
  readonly check: '/me' | 'none'
  readonly renewal: Renewal
  readonly themes: 'none' | 'both'
}
const cellsOf = (refuse: Refusal): readonly MatrixCell[] =>
  (['/me', 'none'] as const).flatMap(check =>
    // The app's one refusal, or a `404` of its own for a record of somebody else.
    [...new Set<Refusal>([refuse, 404])].flatMap(denies =>
      (['never', 'served', 'always'] as const).flatMap(renewal =>
        (['none', 'both'] as const).map(themes => ({ refuse, denies, check, renewal, themes })),
      ),
    ),
  )
const labelOf = ({ denies, check, renewal, themes }: MatrixCell): string =>
  `denies ${denies}, check ${check}, renews ${renewal}, themes ${themes}`

export const appOf = (
  { refuse, denies, renewal }: { refuse: Refusal; denies: Refusal; renewal: Renewal },
  over: Pick<AppOptions, 'board' | 'ends'>,
) => boardApp({ ...RENEWALS[renewal], ...over, refuse, denies, clears: false })

type Rt = Awaited<ReturnType<typeof rig>>
export async function assertNoFinding(rt: Rt, run: Parameters<Rt['kernel']['runProofScript']>[0]) {
  const out = await rt.kernel.runProofScript(run)
  assert.equal(out.confirmed, false, why(out))
  assert.notEqual(out.reasonCode, 'effect_policy_open', why(out))
}
export function assertServedSignedOut(app: ReturnType<typeof boardApp>): void {
  assert.ok(
    app.wire.some(w => w.line === 'GET /board' && w.user === null && w.status === 200),
    'the board served a signed-out caller',
  )
}
export async function assertLeak(rt: Rt, { run, leak }: (typeof RUN_KINDS)[number]) {
  const out = await rt.kernel.runProofScript(run)
  if (leak === 'confirmed') assert.equal(out.confirmed, true, why(out))
  else assert.equal(out.reasonCode, leak, why(out))
}

/**
 * Without a check page nobody can prove a cookie a refusal handed out, nor which of two cookies carries the login, and a
 * `401` on a rolling session may be its end: such a leak stays unconfirmed (`renewed-cookie-custody.test.ts`). So does one
 * beside a `401` that replaces the cookie.
 */
function isProvable({ check, renewal, denies, themes }: MatrixCell): boolean {
  if (renewal === 'never') return true
  if (check === 'none') return renewal === 'served' && denies !== 401 && themes === 'none'
  return renewal === 'served' || denies !== 401
}

/** Every proof of one refusal status: with and without a check page, a renewed cookie, a second cookie and a re-login. */
export function describeRefusal(refuse: Refusal): void {
  describe(`clean twin: a session that ended is refused with ${refuse}`, () => {
    for (const c of cellsOf(refuse))
      for (const mints of BOOLS)
        for (const { name, run } of RUN_KINDS)
          it(`${labelOf(c)}, mints ${mints} (${name})`, async t => {
            const app = appOf(c, { board: 'public', ends: 'after_refusal' })
            await assertNoFinding(await rig(t, app, c.themes, { check: c.check, mints }), run)
            assertServedSignedOut(app)
          })
    for (const themes of ['none', 'both'] as const)
      for (const { name, run } of RUN_KINDS)
        it(`it ended right after the check page proved the renewed cookie, themes ${themes} (${name})`, async t => {
          const app = appOf(
            { refuse, denies: 404, renewal: 'always' },
            { board: 'public', ends: 'after_question' },
          )
          await assertNoFinding(await rig(t, app, themes), run)
          assertServedSignedOut(app)
        })
    for (const check of ['/me', 'none'] as const)
      for (const renewal of ['never', 'served'] as const)
        for (const { name, run } of RUN_KINDS)
          it(`the board needs no cookie at all, check ${check}, renews ${renewal} (${name})`, async t => {
            const app = appOf(
              { refuse, denies: 404, renewal },
              { board: 'open', ends: 'after_refusal' },
            )
            await assertNoFinding(await rig(t, app, 'both', { check, mints: false }), run)
            assertServedSignedOut(app)
          })
    for (const renewal of ['never', 'served', 'always'] as const)
      it(`the owner's session ended and the owner reads the board, renews ${renewal}`, async t => {
        const app = appOf({ refuse, denies: 404, renewal }, { board: 'public', ends: 'owner' })
        const script = `${plant}
await kovo.probe(() => kovo.user(a.id).fetch('/board'), { params: { objectId: id, fieldPath: 'notes' } })
await kovo.control('afterRead', () => kovo.user(a.id).fetch(doc))`
        const rt = await rig(t, app, 'both')
        await assertNoFinding(rt, { oracle: 'field_scope_rls', mode: 'differential_mask', script })
        assertServedSignedOut(app)
      })
    for (const check of ['/me', 'none'] as const)
      for (const { name, run } of RUN_KINDS)
        it(`a board of the caller's own notes shows nobody else's, check ${check} (${name})`, async t => {
          const app = appOf(
            { refuse, denies: 404, renewal: 'served' },
            { board: 'own', ends: 'never' },
          )
          await assertNoFinding(await rig(t, app, 'both', { check, mints: false }), run)
        })
  })
  describe(`TP twin: a board that needs a living session shows it to one, beside a ${refuse}`, () => {
    for (const c of cellsOf(refuse).filter(isProvable))
      for (const kind of RUN_KINDS)
        it(`${labelOf(c)} (${kind.name})`, async t => {
          const app = appOf(c, { board: 'members', ends: 'never' })
          await assertLeak(await rig(t, app, c.themes, { check: c.check, mints: false }), kind)
        })
  })
}
