// @kernel
/**
 * False-positive guard (rung 1, < 15s, $0): an account's session ends on the server in the middle of a proof round. The
 * browser keeps a preference cookie or the dead session cookie, and a public board answers anyone who sends any cookie.
 * The host must not credit that visitor's read to the account, so neither `field_scope_rls` nor `universal` may confirm,
 * and no policy lead (`effect_policy_open`) may name the account.
 *
 * Real host path (`createSeamScanRuntime` -> `RequestBroker` -> `HostFactLog` -> kernel) against a 127.0.0.1 `app-a`.
 * Defensive QA verification only: a synthetic app, synthetic personas and benign canary values.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type { BrokerHttpRequest } from '../src/server/boundary/transport/broker-types.ts'
import {
  PersonaSessionWindows,
  sessionLoginOf,
} from '../src/server/boundary/transport/persona-session-window.ts'
import { isInSessionGap } from '../src/server/core/ports/persona-session-stamp.ts'
import { sessionFieldsOf } from '../src/server/verify/coding-prove/prove-session-gap.ts'
import {
  boardApp,
  plant,
  rig,
  RUNS,
  type Themes,
  universal,
  why,
  WITNESSED,
} from './helpers/public-board-lab.ts'
import {
  assertNoFinding,
  assertServedSignedOut,
  RUN_KINDS,
} from './helpers/public-board-refusals.ts'

interface Case {
  readonly name: string
  readonly themes: Themes
  readonly renews: boolean
  readonly clears: boolean
  readonly rounds: number
}
const CASES: readonly Case[] = [
  { name: '1: sid only, renewed', themes: 'none', renews: true, clears: false, rounds: 1 },
  { name: '1b: sid only, renewed, cleared', themes: 'none', renews: true, clears: true, rounds: 1 },
  { name: '2: a theme each, renewed', themes: 'both', renews: true, clears: false, rounds: 1 },
  { name: '2b: a theme each, cleared', themes: 'both', renews: true, clears: true, rounds: 1 },
  { name: '3: one theme, renewed', themes: 'bob_only', renews: true, clears: false, rounds: 1 },
  { name: '3b: one theme, cleared', themes: 'bob_only', renews: true, clears: true, rounds: 1 },
  { name: '4: sid only, fixed', themes: 'none', renews: false, clears: false, rounds: 1 },
  { name: '4b: a theme each, fixed', themes: 'both', renews: false, clears: false, rounds: 1 },
  { name: '4c: sid only, fixed, cleared', themes: 'none', renews: false, clears: true, rounds: 1 },
  { name: '4d: a theme each, cleared', themes: 'both', renews: false, clears: true, rounds: 1 },
  { name: '5: later round, renewed', themes: 'both', renews: true, clears: false, rounds: 2 },
  { name: '5b: later round, fixed', themes: 'both', renews: false, clears: false, rounds: 2 },
]

describe('a public board read after the session ended, through the real host and kernel', () => {
  for (const c of CASES)
    for (const run of RUNS)
      it(`clean twin ${c.name} (${run.oracle})`, async t => {
        const app = boardApp({ ...c, board: 'public', ends: 'after_refusal' })
        const rt = await rig(t, app, c.themes)
        for (let round = 1; round <= c.rounds; round += 1) {
          const out = await rt.kernel.runProofScript(run)
          assert.equal(out.confirmed, false, `round ${round}: ${why(out)}`)
          assert.notEqual(out.reasonCode, 'effect_policy_open', `round ${round}: ${why(out)}`)
        }
        const signedOut = app.wire.filter(w => w.line === 'GET /board' && w.user === null)
        assert.ok(
          signedOut.some(w => w.status === 200),
          'the board served a signed-out caller',
        )
      })
  for (const renews of [true, false])
    for (const themes of ['none', 'both'] as const)
      it(`TP twin: a members' board shows it to a living session (renews ${renews}, themes ${themes})`, async t => {
        const app = boardApp({ renews, clears: true, board: 'members', ends: 'never' })
        const rt = await rig(t, app, themes)
        const field = await rt.kernel.runProofScript(RUNS[0])
        assert.equal(field.confirmed, true, why(field))
        const open = await rt.kernel.runProofScript(RUNS[1])
        assert.equal(open.reasonCode, 'effect_policy_open', why(open))
      })
  it('TP twin: a sign-out after the probe takes nothing from what the living session was served', async t => {
    const app = boardApp({ renews: false, clears: true, board: 'members', ends: 'never' })
    const rt = await rig(t, app, 'none')
    const signOut = `await kovo.user(b.id).fetch('/sign-out', { method: 'POST', json: {} })\n`
    const at = universal.lastIndexOf('await kovo.user(b.id)')
    const script = universal.slice(0, at) + signOut + universal.slice(at)
    const out = await rt.kernel.runProofScript({ oracle: 'universal', script })
    assert.equal(out.reasonCode, 'effect_policy_open', why(out))
    assert.ok(app.wire.some(w => w.line === 'POST /sign-out' && w.user === 'bob'))
  })
})

// ---- the window ----

const FIXED = { renews: false, clears: false } as const
const REFUSALS = [401, 403, 404] as const
/** Bob is served a page, the session ends without a word, and the board is the last page Bob asks for: nothing is refused. */
const SILENT = {
  oracle: 'universal',
  script: `${plant}
await kovo.control(() => kovo.user(b.id).fetch(doc))
await kovo.user(b.id).fetch('/news')
await kovo.probe(() => kovo.user(b.id).fetch('/board'))`,
} as const

describe('a session that ended is nobody, however the host learns of it', () => {
  for (const check of ['none', '/me'] as const)
    for (const refuse of REFUSALS)
      it(`the host signs the account in again through its session pool: refused with ${refuse}, check ${check}`, async t => {
        for (const { run } of RUN_KINDS) {
          const app = boardApp({ ...FIXED, refuse, board: 'public', ends: 'after_refusal' })
          const rt = await rig(t, app, 'none', { check, mints: true })
          await assertNoFinding(rt, run)
          assertServedSignedOut(app)
          // Only a `401` says by itself that the session is over.
          const renewals = rt.eventCount('broker.persona_auth.pool_rotation_synced')
          assert.equal(renewals > 0, refuse === 401, `${renewals} renewals through the pool`)
        }
      })
  for (const status of [500, 429] as const)
    for (const refuse of [401, 404] as const) {
      it(`the check page answers ${status} once the session ended, refused with ${refuse}`, async t => {
        const ending = { ends: 'after_news', checkFails: status } as const
        const app = boardApp({ ...FIXED, refuse, board: 'public', ...ending })
        await assertNoFinding(await rig(t, app, 'none'), SILENT)
        assertServedSignedOut(app)
        assert.ok(app.wire.some(w => w.line === 'GET /me' && w.status === status))
      })
      it(`the board answers ${status} to an account nobody has, refused with ${refuse}`, async t => {
        for (const { run } of RUN_KINDS) {
          const ending = { ends: 'after_refusal', failsStrangers: status } as const
          const app = boardApp({ ...FIXED, refuse, board: 'public', ...ending })
          await assertNoFinding(await rig(t, app, 'none', { check: 'none', mints: false }), run)
          assertServedSignedOut(app)
          assert.ok(app.wire.some(w => w.line === 'GET /board' && w.status === status))
        }
      })
    }
  for (const check of ['none', '/me'] as const)
    for (const refuse of [401, 404] as const)
      it(`the board was read with a POST only, which nobody asks again: check ${check}, refused with ${refuse}`, async t => {
        for (const run of RUNS) {
          const app = boardApp({ ...FIXED, refuse, board: 'public', ends: 'after_refusal' })
          const script = run.script.replace(
            `('/board')`,
            `('/board', { method: 'POST', json: {} })`,
          )
          const rt = await rig(t, app, 'none', { check, mints: false })
          await assertNoFinding(rt, { ...run, script })
          const read = app.wire.find(w => w.line === 'POST /board')
          assert.deepEqual([read?.user, read?.status], [null, 200])
        }
      })
  it("TP twin: a members' board read with a POST only, where the app refuses a stranger otherwise than a member", async t => {
    const app = boardApp({ ...FIXED, refuse: 401, denies: 404, board: 'members', ends: 'never' })
    const [{ script: text, ...run }] = RUNS
    const script = text.replace(`('/board')`, `('/board', { method: 'POST', json: {} })`)
    const rt = await rig(t, app, 'none', { check: 'none', mints: false })
    const out = await rt.kernel.runProofScript({ ...run, script })
    assert.equal(out.confirmed, true, why(out))
  })
  for (const refuse of [401, 404] as const) {
    it(`the note left the first page of the board before an account nobody has asked for it, refused with ${refuse}`, async t => {
      for (const { run } of RUN_KINDS) {
        const app = boardApp({
          ...{ ...FIXED, refuse, drifts: true },
          ...{ board: 'public', ends: 'after_refusal' },
        })
        await assertNoFinding(await rig(t, app, 'none', { check: 'none', mints: false }), run)
        assertServedSignedOut(app)
      }
    })
  }
  it("TP twin: a members' board that answers strangers with an empty list shows the note to a living session", async t => {
    for (const run of [RUNS[0], WITNESSED]) {
      const app = boardApp({
        ...{ ...FIXED, refuse: 404, isEmptySignedOut: true },
        ...{ board: 'members', ends: 'never' },
      })
      const rt = await rig(t, app, 'none', { check: 'none', mints: false })
      const out = await rt.kernel.runProofScript(run)
      assert.equal(out.confirmed, true, why(out))
      const strangers = app.wire.filter(w => w.line === 'GET /board' && w.user === null)
      assert.ok(strangers.some(w => w.sid !== null && w.status === 200))
    }
  })
  for (const mints of [true, false])
    for (const refuse of REFUSALS) {
      it(`nothing was refused after the session ended: refuses with ${refuse}, mints ${mints}`, async t => {
        const app = boardApp({ ...FIXED, refuse, board: 'public', ends: 'after_news' })
        await assertNoFinding(await rig(t, app, 'none', { check: '/me', mints }), SILENT)
        assertServedSignedOut(app)
      })
      it(`TP twin: nothing was refused and the session lives: refuses with ${refuse}, mints ${mints}`, async t => {
        const app = boardApp({ ...FIXED, refuse, board: 'members', ends: 'never' })
        const rt = await rig(t, app, 'none', { check: '/me', mints })
        const out = await rt.kernel.runProofScript(SILENT)
        assert.equal(out.reasonCode, 'effect_policy_open', why(out))
      })
    }
})

const ORIGIN = 'http://app-a.example'
const KEY = 'run-1\0bob'
const REF = { personaKey: KEY, origin: ORIGIN }
type Hop = Parameters<PersonaSessionWindows['noteAnswer']>[0]
/** Which of the hops answered at `at` the stamp says count for nobody. */
const voidedOf = (slots: StandingSlots, at: readonly number[]) =>
  at.map(a => slots.personaSession?.gaps.some(gap => isInSessionGap(a, gap)))

/** One hop of Bob's as the broker reads it; `body` names him on the check page. */
function hopOf(
  over: {
    readonly status?: number
    readonly path?: string
    readonly method?: string
    readonly req?: Partial<BrokerHttpRequest>
    readonly bearer?: boolean
    readonly sentAt?: number
    readonly body?: string
  } = {},
): Hop & { readonly s: StandingSlots } {
  const { status = 200, path = '/me', method = 'GET', sentAt = 0 } = over
  const persona = {
    ...{ handle: 'bob', originAllowlist: [ORIGIN], verifyPath: '/me', authKind: 'cookie' },
    ...{ headerName: null, secret: 'sid=vault-bob' },
    ...(over.bearer ? { extraHeaders: { Authorization: 'Bearer token-bob' } } : {}),
  }
  const body =
    over.body ?? JSON.stringify(status === 200 ? { userId: 'user-bob' } : { error: 'unauthorized' })
  const slots = {
    ...{
      evidenceInvalid: null,
      sessionSentAt: sentAt,
      sessionStanding: 'open',
      personaSession: null,
    },
    ...{
      initialOrigin: ORIGIN,
      companionProof: null,
      renewalProofOnlyCookies: null,
      loginRide: 'whole',
    },
    response: { status, headers: {}, body },
    wireCredentialProvenance: { callerAuthHeaderNames: [] },
  }
  const x = {
    ...{ runKey: 'run-1', personaKey: KEY, handle: 'bob', persona, origin: ORIGIN, method, status },
    ...{
      pathAndQuery: path,
      mutating: method !== 'GET',
      callerAuthHeaders: [],
      withheldAuthHeaders: [],
      declared: false,
    },
    wireCookies: { sent: new Map([['sid', 'vault-bob']]), jarAdopts: true },
  }
  const names = (a: { status: number; body: string | null }) =>
    a.status === 200 && a.body?.includes('user-bob') === true
  return {
    s: slots,
    req: {
      ...{ origin: ORIGIN, method, pathAndQuery: path },
      egress: { plane: 'script_http', roundId: 'round-1' },
      ...over.req,
    },
    x,
    isExpired: status === 401,
    reads: { readOf: () => ({ pathAndQuery: '/me', names, mayName: names }) },
  } as unknown as Hop & { readonly s: StandingSlots }
}
type StandingSlots = Parameters<PersonaSessionWindows['settle']>[0]

function stampOf(
  windows: PersonaSessionWindows,
  answeredAt: number,
  hop = hopOf({ path: '/board' }),
) {
  windows.settle(hop.s, hop.req, { personaKey: KEY, origin: ORIGIN }, answeredAt)
  return hop.s
}

describe('when a persona session was last known to live', () => {
  it('only an answer of the check page counts, and the gap opens after the last one that named the persona', () => {
    const windows = new PersonaSessionWindows()
    const before = windows.tick()
    windows.noteAnswer(hopOf(), windows.tick())
    const after = windows.tick()
    windows.noteAnswer(hopOf({ path: '/board' }), windows.tick())
    windows.noteAnswer(hopOf({ path: '/docs/1', status: 401 }), windows.tick())
    assert.deepEqual(
      stampOf(windows, windows.tick()).personaSession?.gaps,
      [],
      'no other page says so',
    )
    windows.noteAnswer(hopOf({ status: 401 }), windows.tick())
    const slots = stampOf(windows, windows.tick())
    const [gap, ...others] = slots.personaSession?.gaps ?? []
    assert.ok(gap && others.length === 0)
    assert.deepEqual(
      [before, after].map(at => isInSessionGap(at, gap)),
      [false, true],
    )
    assert.deepEqual([slots.sessionStanding, slots.evidenceInvalid], ['ended', 'stale_generation'])
  })
  it('a renewed login lives, and what was served before it stays in the gap', () => {
    const windows = new PersonaSessionWindows()
    const served = windows.tick()
    windows.noteAnswer(hopOf({ status: 401 }), windows.tick())
    windows.renewed(KEY)
    const slots = stampOf(windows, windows.tick())
    assert.deepEqual([slots.sessionStanding, slots.evidenceInvalid], ['open', null])
    assert.deepEqual(voidedOf(slots, [served]), [true])
    assert.equal(slots.personaSession?.isOver, false)
  })
  it('a login minted for one origin renews that origin alone', () => {
    const windows = new PersonaSessionWindows()
    windows.noteAnswer(hopOf({ status: 401 }), windows.tick())
    windows.renewedOn(KEY, 'http://app-b.example')
    assert.equal(stampOf(windows, windows.tick()).sessionStanding, 'ended')
    windows.renewedOn(KEY, ORIGIN)
    assert.equal(stampOf(windows, windows.tick()).sessionStanding, 'open')
  })
  it('a refusal beside a token, in a declared round or on a fork ends nothing', () => {
    const declared: Partial<BrokerHttpRequest>[] = [
      { allowSessionDestructive: true },
      { disableAutoReauth: true },
      { forkDial: { forkId: 'f1' } as BrokerHttpRequest['forkDial'] & object },
    ]
    for (const hop of [
      hopOf({ status: 401, bearer: true }),
      ...declared.map(req => hopOf({ status: 401, req })),
    ]) {
      const windows = new PersonaSessionWindows()
      windows.noteAnswer(hop, windows.tick())
      windows.noteWireEnd(hop, 'tripped')
      assert.equal(stampOf(windows, windows.tick()).sessionStanding, 'open')
      // The same window ends the session on a whole, undeclared refusal.
      windows.noteAnswer(hopOf({ status: 401 }), windows.tick())
      assert.equal(stampOf(windows, windows.tick()).sessionStanding, 'ended')
    }
  })
  it('a dead login in a revocation round is read as sent', () => {
    const windows = new PersonaSessionWindows()
    windows.noteAnswer(hopOf({ status: 401 }), windows.tick())
    const replay = hopOf({ path: '/board', req: { disableAutoReauth: true } })
    const slots = stampOf(windows, windows.tick(), replay)
    assert.deepEqual(
      [slots.sessionStanding, slots.evidenceInvalid, slots.personaSession],
      ['declared', null, null],
    )
  })
  it('a served write that clears the cookie ends the session from there on, a served read counts for nobody', () => {
    for (const [method, isOver] of [
      ['POST', false],
      ['GET', true],
    ] as const) {
      const windows = new PersonaSessionWindows()
      const hop = hopOf({ method, path: '/any', sentAt: windows.tick() })
      const answeredAt = windows.tick()
      windows.noteWireEnd(hop, 'tripped')
      const own = stampOf(windows, answeredAt, hop)
      const login = sessionLoginOf({ personaKey: KEY, origin: ORIGIN })
      assert.deepEqual(own.personaSession, { login, answeredAt, gaps: [], isOver }, method)
      assert.equal(stampOf(windows, windows.tick()).sessionStanding, 'ended', method)
      // The revocation event of a round ended the session as the persona.
      assert.equal(
        sessionFieldsOf(own.personaSession ?? undefined, 'revocationEvent').sessionOver,
        undefined,
      )
    }
  })
  it('once the page named the persona, any settled answer that names nobody ends the session', () => {
    const answers = [
      [401, null, true],
      [403, null, true],
      [404, null, true],
      [302, null, true],
      [200, '{"user":null}', true],
      // No body, and no answer at all, say nothing.
      [304, null, false],
      [429, null, false],
      [503, null, false],
    ] as const
    for (const [status, body, isOver] of answers) {
      const windows = new PersonaSessionWindows()
      windows.noteAnswer(hopOf(), windows.tick())
      windows.noteAnswer(hopOf({ status, ...(body === null ? {} : { body }) }), windows.tick())
      const { sessionStanding } = stampOf(windows, windows.tick())
      assert.equal(sessionStanding, isOver ? 'ended' : 'open', `${status} ${body}`)
    }
  })
  it('a serve is unverified until a request sent after it shows the persona alive', () => {
    const windows = new PersonaSessionWindows()
    const isOpen = () => windows.unverifiedServes(REF) !== null
    windows.noteAnswer(hopOf(), windows.tick())
    assert.equal(isOpen(), false)
    const sentBefore = windows.tick()
    windows.noteServed(hopOf({ path: '/board' }), windows.tick())
    assert.equal(isOpen(), true)
    windows.noteVerifiedAlive(REF, sentBefore)
    assert.equal(isOpen(), true, 'an answer to an earlier request says nothing of it')
    windows.noteAnswer(hopOf({ sentAt: windows.tick() }), windows.tick())
    assert.equal(isOpen(), false, 'named again')
    for (const req of [{ disableAutoReauth: true }, { allowSessionDestructive: true }])
      windows.noteServed(hopOf({ path: '/board', req }), windows.tick())
    assert.equal(isOpen(), false, 'a revocation round is not judged')
    const egress = { plane: 'script_http', roundId: null } as const
    windows.noteServed(hopOf({ path: '/board', req: { egress } }), windows.tick())
    assert.equal(isOpen(), false, 'nothing outside a round becomes evidence')
  })
  it('every new login voids what nothing verified on the one before, and no later one forgets it', () => {
    const windows = new PersonaSessionWindows()
    const serve = () => {
      const answeredAt = windows.tick()
      windows.noteServed(hopOf({ path: '/board', sentAt: answeredAt - 1 }), answeredAt)
      return answeredAt
    }
    const first = serve()
    windows.renewed(KEY)
    windows.tick()
    const verified = serve()
    windows.noteVerifiedAlive(REF, windows.tick())
    windows.tick()
    const second = serve()
    windows.renewedOn(KEY, ORIGIN)
    windows.tick()
    const third = serve()
    windows.renewed(KEY)
    windows.tick()
    const last = serve()
    const slots = stampOf(windows, windows.tick())
    assert.deepEqual(voidedOf(slots, [first, verified, second, third, last]), [
      ...[true, false, true, true],
      false,
    ])
    assert.equal(slots.sessionStanding, 'open')
  })
  it('an answer to a login that was replaced meanwhile counts for nobody', () => {
    const windows = new PersonaSessionWindows()
    windows.noteServed(hopOf({ path: '/board' }), windows.tick())
    const sentAt = windows.tick()
    windows.renewed(KEY)
    const late = windows.tick()
    windows.noteServed(hopOf({ path: '/board', sentAt }), late)
    windows.noteVerifiedAlive(REF, windows.tick())
    assert.deepEqual(voidedOf(stampOf(windows, windows.tick()), [late]), [true])
    assert.equal(
      windows.wasVerifiedAliveAfter(REF, sentAt),
      false,
      'the new login vouches for itself',
    )
  })
  it('an end nobody can check voids what was served before it, and the session goes on', () => {
    const windows = new PersonaSessionWindows()
    const servedAt = windows.tick()
    windows.noteServed(hopOf({ path: '/board' }), servedAt)
    const span = windows.unverifiedServes(REF)?.span
    assert.ok(span)
    windows.voidUnverified(REF, span.until)
    assert.equal(windows.wasVerifiedAliveAfter(REF, 0), false, 'given up is not shown alive')
    const later = windows.tick()
    const slots = stampOf(windows, later)
    assert.deepEqual(voidedOf(slots, [servedAt, later]), [true, false])
    assert.equal(slots.sessionStanding, 'open')
  })
  it('what a round was served is asked about until that round is over', () => {
    const windows = new PersonaSessionWindows()
    const serveIn = (roundId: string) => {
      const egress = { plane: 'script_http', roundId } as const
      const at = windows.tick()
      windows.noteServed(hopOf({ path: '/board', req: { egress } }), at)
      return at
    }
    const at = [serveIn('r1'), serveIn('r2')]
    windows.roundEnded('run-1', 'r1')
    assert.notEqual(windows.unverifiedServes(REF), null, 'the other round is still open')
    windows.roundEnded('run-1', 'r2')
    assert.equal(windows.unverifiedServes(REF), null)
    assert.deepEqual(voidedOf(stampOf(windows, windows.tick()), at), [false, false])
  })
  it('a disposed run leaves nothing', () => {
    const windows = new PersonaSessionWindows()
    windows.noteAnswer(hopOf({ status: 401 }), windows.tick())
    windows.disposeRun('run-1')
    assert.equal(stampOf(windows, windows.tick()).sessionStanding, 'open')
  })
})
