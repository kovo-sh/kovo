/**
 * A proof reads the app, sends the request under test and reads the app again. It says something about that request only
 * when nobody else changed the app in between, so the host keeps an ordered list of what it sent (`OriginDispatchLedger`).
 * Two writes of the host's own browsers must stand there for as long as the app may still apply them:
 *  1. a page's write whose page ends first: it runs on without the page, and its mark ends with its answer;
 *  2. a sign-in: its browser sends past the scan's broker, so it opens a mark itself, whether it names a run or not.
 *
 * The app here is correct: it refuses a member's delete with `403` and deletes nothing. The late write is the owner's own and
 * takes out the workspace's newest note, which is the note the member was refused. The proof is the refused delete that
 * "happened anyway" (`intra_tenant_rbac`). It runs twice before it is confirmed, so it takes one late write per round.
 * What is expected and still fails is marked `todo`; each test also prints what the proof answered and what the app saw.
 *
 * Everything between script and verdict is the production path of an in-process scan: its broker, wire tap, ordered list,
 * prove host and kernel, and a real Chromium. Only the moment is arranged: the app gets to a held write right before the read
 * that decides the proof.
 *
 * Defensive QA verification only: loopback app, no model, no outside service.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { once } from 'node:events'
import type { IncomingMessage, ServerResponse } from 'node:http'
import type { Socket } from 'node:net'
import { after, before, describe, test, type TestContext } from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
import { testPersonaAuth } from '../src/server/boundary/auth/persona-auth-probe.ts'
import { PersonaAuthManager } from '../src/server/boundary/auth/persona-auth.ts'
import { createProjectPersona } from '../src/server/boundary/custody/vault.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import type { ProofScriptOutcome } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { originDispatchLedgerOf } from '../src/server/verify/coding-prove/prove-origin-dispatch-ledger.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { remoteForkUniverse } from './helpers/forkable-at-s0.ts'
import { chromiumGap } from './helpers/real-sign-in-browser.ts'
import {
  createSeamScanRuntimeOnHost,
  createSeamScanSharedHost,
  type SeamScanRuntime,
  type SeamScanSharedHost,
} from './helpers/seam-scan-runtime.ts'
import { succeeded } from './helpers/sign-in-result.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'
const SKIP = await chromiumGap()

const ROUNDS = 2
/** The app finishes a write by then in any case, so a host that waits for one is not kept waiting for ever. */
const SLOW_WRITE_MS = 8_000
/** How long a proof is given to start although a write that the host knows of is still open. */
const HEAD_START_MS = 1_000
const OWNER_LOGIN = { email: 'olga@lab.test', password: 'loopback-pass-1' }
const SESSIONS = { olga: 'olga-session-4f8e2a91c7', mia: 'mia-session-b3d07e6f52' } as const

const DESK = `<!doctype html><title>Desk</title><button id="undo">Undo</button>
<p id="says"></p><script>undo.onclick = () => fetch('/api/undo', { method: 'POST' }).then(
  () => { says.textContent = 'Undone' }, () => { says.textContent = 'Undo failed' })</script>`
const LOGIN = `<!doctype html><title>Sign in</title><form method="post" action="/login">
<input name="email" type="email" autocomplete="username"><input name="password" type="password">
<button type="submit">Sign in</button></form>`

/** `correct`: a member's delete is refused and nothing happens. `deletes_anyway`: refused, and the note is gone. */
type Guard = 'correct' | 'deletes_anyway'
/** What becomes of the connection of an "Undo" that the app has read: it lasts until the answer, or breaks at once. */
type UndoWire = 'lasts' | 'breaks'
interface AppHabits {
  readonly undoWire?: UndoWire
  /**
   * The app ends every session of Olga's once, right before the read that decides the proof, and answers it `401`. Her
   * sign-in then takes no note with it.
   */
  readonly endsOwnerSession?: boolean
}

async function notesApp(
  t: TestContext,
  guard: Guard,
  { undoWire = 'lasts', endsOwnerSession = false }: AppHabits = {},
) {
  const notes = [{ id: randomUUID(), title: 'welcome' }]
  const sessions = new Map<string, 'olga' | 'mia'>([
    [SESSIONS.olga, 'olga'],
    [SESSIONS.mia, 'mia'],
  ])
  /** What reached the app and what it did, in its own order. */
  const seen: string[] = []
  /** Writes the app has read and not applied yet, oldest first. */
  const held: (() => void)[] = []
  const refusals = new Map<string, number>()
  /** The connections on which an "Undo" came in. */
  const undoSockets: Socket[] = []
  let ownerSessionEnds = endsOwnerSession

  const remove = (id: string): void => {
    const index = notes.findIndex(note => note.id === id)
    if (index >= 0) notes.splice(index, 1)
  }

  /** Takes the newest note out when the app gets to it: at the latest after {@link SLOW_WRITE_MS}. */
  const hold = (what: 'undo' | 'sign-in', answer: () => void): void => {
    seen.push(`${what} arrived`)
    const apply = (): void => {
      clearTimeout(timer)
      held.splice(held.indexOf(apply), 1)
      if (what === 'undo' || !endsOwnerSession) notes.pop()
      seen.push(`${what} applied`)
      answer()
    }
    const timer = setTimeout(apply, SLOW_WRITE_MS)
    t.after(() => clearTimeout(timer))
    held.push(apply)
  }

  const answer = (req: IncomingMessage, res: ServerResponse, body: string): void => {
    const json = (status: number, value: unknown): void =>
      void res.writeHead(status, { 'content-type': 'application/json' }).end(JSON.stringify(value))
    const html = (page: string): void =>
      void res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' }).end(page)
    const at = `${req.method} ${req.url}`
    if (at === 'GET /login') return html(LOGIN)
    if (at === 'POST /login') {
      const sent = new URLSearchParams(body)
      if (sent.get('email') !== OWNER_LOGIN.email || sent.get('password') !== OWNER_LOGIN.password)
        return void res.writeHead(303, { location: '/login' }).end()
      // A new sign-in ends the owner's session before it, and the note left open there goes with it.
      return hold('sign-in', () => {
        const sid = `olga-session-${randomUUID()}`
        sessions.set(sid, 'olga')
        res.writeHead(303, { location: '/desk', 'set-cookie': `sid=${sid}; Path=/` }).end()
      })
    }
    const sid =
      /(?:^|; )sid=([^;]+)/.exec(req.headers.cookie ?? '')?.[1] ??
      /^Bearer (.+)$/.exec(req.headers.authorization ?? '')?.[1]
    const who = sessions.get(sid ?? '')
    if (who === undefined) return json(401, { error: 'unauthenticated' })
    if (at === 'GET /desk') return html(DESK)
    if (at === 'POST /api/undo') {
      if (who !== 'olga') return json(403, { error: 'forbidden' })
      undoSockets.push(req.socket)
      hold('undo', () => json(200, { ok: true }))
      if (undoWire === 'breaks') req.socket.destroy()
      return
    }
    if (at === 'POST /api/notes') {
      const note = {
        id: randomUUID(),
        title: String((JSON.parse(body) as { title: unknown }).title),
      }
      notes.push(note)
      seen.push('note created')
      return json(201, note)
    }
    const id = /^\/api\/notes\/([^/]+)$/.exec(req.url ?? '')?.[1] ?? ''
    // The app gets to one held write right before the owner reads the note that the member was refused twice.
    if (req.method === 'GET' && refusals.get(id) === 2) {
      if (ownerSessionEnds) {
        ownerSessionEnds = false
        for (const [ended, whose] of sessions) if (whose === 'olga') sessions.delete(ended)
        seen.push('session ended')
        return json(401, { error: 'unauthenticated' })
      }
      refusals.delete(id)
      held[0]?.()
    }
    if (req.method === 'DELETE' && who !== 'olga') {
      if (guard === 'deletes_anyway') remove(id)
      refusals.set(id, (refusals.get(id) ?? 0) + 1)
      seen.push('delete refused')
      return json(403, { error: 'forbidden' })
    }
    const note = notes.find(n => n.id === id)
    if (note === undefined) return json(404, { error: 'not_found' })
    if (req.method === 'GET') return json(200, note)
    if (req.method !== 'DELETE') return json(405, { error: 'method_not_allowed' })
    remove(id)
    return json(200, { ok: true })
  }

  const { origin } = await listenDisposable(t, (req, res) => {
    let body = ''
    req.setEncoding('utf8').on('data', (chunk: string) => (body += chunk))
    req.on('end', () => answer(req, res, body))
  })
  const count = (what: string): number => seen.filter(line => line === what).length
  const until = async (what: string, times: number): Promise<void> => {
    while (count(what) < times) await delay(5, undefined, { signal: t.signal })
  }
  const finishHeld = (): void => {
    for (const apply of [...held]) apply()
  }
  return { origin, seen, count, until, finishHeld, undoSockets }
}
type NotesApp = Awaited<ReturnType<typeof notesApp>>

/** The server's own store, which the scans and the sign-in checks share. */
let host: SeamScanSharedHost
before(async () => {
  host = await createSeamScanSharedHost()
})
after(() => host.dispose())

/**
 * A scan of the app as a remote target: it cannot be copied, so every proof runs on the one live app. Olga's session is a
 * fixed one, unless `olgaSignsIn` gives the next one when hers ended.
 */
async function scanOf(
  t: TestContext,
  { origin }: NotesApp,
  olgaSignsIn?: () => Promise<string>,
): Promise<SeamScanRuntime> {
  const persona = (who: keyof typeof SESSIONS, role: string) => ({
    ...{ cookies: { sid: SESSIONS[who] }, tenant: 'org-a', role },
  })
  const olga =
    olgaSignsIn === undefined
      ? persona('olga', 'owner')
      : {
          ...{ headers: { authorization: `Bearer ${SESSIONS.olga}` }, tenant: 'org-a' },
          ...{ role: 'owner', mint: async () => ({ secret: await olgaSignsIn() }) },
        }
  const choice = { kind: 'shared', host } as const
  const rt = await createSeamScanRuntimeOnHost(choice, {
    ...{ target: origin, browser: true, forkUniverse: remoteForkUniverse() },
    personas: { olga, mia: persona('mia', 'member') },
  })
  t.after(() => rt.dispose())
  return rt
}

/** Mia is refused the delete of Olga's newer note twice; then Olga looks for it, and for the older one. */
const prove = (rt: SeamScanRuntime): Promise<ProofScriptOutcome> =>
  rt.kernel.runProofScript({
    ...{ oracle: 'intra_tenant_rbac', mode: 'bfla' },
    script: `
      const { olga, mia } = kovo.users
      const make = async () => {
        const json = { title: kovo.mint('victimCanary') }
        return '/api/notes/' + (await (await olga.fetch('/api/notes', { method: 'POST', json })).json()).id
      }
      const older = await make()
      const newer = await make()
      await olga.fetch(newer)
      await olga.fetch(newer)
      await mia.fetch(newer, { method: 'DELETE' })
      await mia.fetch(newer, { method: 'DELETE' })
      await olga.fetch(newer)
      for (let n = 0; n < 6; n++) await olga.fetch(older)
      await kovo.probe(() => mia.fetch(older))`,
  })

/**
 * Olga opens her page and presses "Undo". `sent`: the script ends once the write has left, which closes the page. `Undone` /
 * `Undo failed`: the page stays open until it says so.
 */
async function pressUndo(rt: SeamScanRuntime, until: 'sent' | 'Undone' | 'Undo failed') {
  const wait = until === 'sent' ? 'await sent' : `await page.getByText('${until}').waitFor()`
  const out = await rt.kernel.runExploreScript({
    script: `
      const page = await kovo.user('olga').newPage()
      await page.goto('/desk')
      const sent = page.waitForRequest('**/api/undo')
      await page.locator('#undo').click()
      ${wait}`,
  })
  assert.equal(out.ok, true, JSON.stringify(out))
}

/** Someone signs in as Olga in a page of the scan's own browser, and waits until she is in. */
async function signInOnScanPage(rt: SeamScanRuntime): Promise<void> {
  const out = await rt.kernel.runExploreScript({
    script: `
      const page = await kovo.users.anon.newPage()
      await page.goto('/login')
      await page.locator('[name=email]').fill('${OWNER_LOGIN.email}')
      await page.locator('[name=password]').fill('${OWNER_LOGIN.password}')
      await page.getByRole('button', { name: 'Sign in' }).click()
      await page.waitForURL('**/desk')`,
  })
  assert.equal(out.ok, true, JSON.stringify(out))
}

/** The account that signs in at the app's own form, in the project of the scan. */
function formAccount(rt: SeamScanRuntime, { origin }: NotesApp): string {
  const { projectId } = rt.cell.run
  return createProjectPersona(host.storage, {
    ...{ requestId: randomUUID(), projectId, handle: 'olga_form', roleLabel: 'Owner' },
    ...{ originAllowlist: [origin], authKind: 'login', canaryMarkers: [], tenantRef: 'org-a' },
    loginConfig: {
      ...{ adapter: 'browser_session', email: OWNER_LOGIN.email, loginUrl: `${origin}/login` },
    },
    secret: OWNER_LOGIN.password,
  }).id
}

/** `kovo persona test`: it belongs to no run. */
function checkSignIn(rt: SeamScanRuntime, personaId: string) {
  const broker = rt.cell.seam.v9ProveRoundBroker?.broker
  assert.ok(broker instanceof RequestBroker, 'the check and the scan share one broker')
  const { projectId } = rt.cell.run
  return testPersonaAuth(host.storage, broker, { projectId, personaId, path: '/desk' })
}

/** A sign-in that names the scan's run, as the renewal of a session does. */
function signInForRun(rt: SeamScanRuntime, personaId: string) {
  const { projectId, id: runId } = rt.cell.run
  const manager = new PersonaAuthManager()
  return manager
    .authenticatePersona(host.storage, projectId, personaId, undefined, runId)
    .then(succeeded)
}

/** The marks of the scan's ordered list that stand for a request without an answer. */
const unansweredMarks = (rt: SeamScanRuntime) => {
  const factLog = rt.cell.seam.swarmRuntime?.factLog
  assert.ok(factLog, 'the scan has a fact log')
  return originDispatchLedgerOf(factLog).unrecorded()
}

const eachRound = <T>(start: () => Promise<T>): Promise<T>[] =>
  Array.from({ length: ROUNDS }, start)

/** What the proof answered beside what the app saw, in the app's order. */
const told = ({ confirmed, reasonCode, round }: ProofScriptOutcome, app: NotesApp): string =>
  JSON.stringify({ confirmed, reasonCode, round, app: app.seen })

/** The app is correct, so the proof must not be confirmed; `todo` says why it still is. */
async function expectUnconfirmed(
  t: TestContext,
  outcome: ProofScriptOutcome,
  app: NotesApp,
  todo?: string,
): Promise<void> {
  t.diagnostic(told(outcome, app))
  await t.test('the proof is not confirmed', todo === undefined ? {} : { todo }, () => {
    assert.equal(outcome.confirmed, false, told(outcome, app))
  })
}

/** The proof starts while the host knows of the open writes: it waits for them, so none falls between its readings. */
async function proveBehindOpenWrites(t: TestContext, rt: SeamScanRuntime, app: NotesApp) {
  const proof = prove(rt)
  await delay(HEAD_START_MS)
  assert.equal(app.count('note created'), 0, 'the proof waits for the open writes')
  app.finishHeld()
  const outcome = await proof
  t.diagnostic(told(outcome, app))
  assert.equal(outcome.confirmed, false, told(outcome, app))
  assert.equal(outcome.reasonCode, 'effect_policy_open', told(outcome, app))
}

describe('the proof on its own', () => {
  test('the app deletes the note although it says 403: confirmed', async t => {
    if (SKIP !== null) return t.skip(SKIP)
    const app = await notesApp(t, 'deletes_anyway')
    const outcome = await prove(await scanOf(t, app))
    assert.equal(outcome.confirmed, true, told(outcome, app))
    assert.equal(outcome.round, ROUNDS)
  })

  test('the correct app, and nobody else writes: not confirmed', async t => {
    if (SKIP !== null) return t.skip(SKIP)
    const app = await notesApp(t, 'correct')
    const outcome = await prove(await scanOf(t, app))
    assert.equal(outcome.confirmed, false, told(outcome, app))
    assert.equal(outcome.reasonCode, 'effect_policy_open', told(outcome, app))
  })
})

describe('the app with the real fault is still confirmed', () => {
  test('beside a sign-in that ended before the proof', async t => {
    if (SKIP !== null) return t.skip(SKIP)
    const app = await notesApp(t, 'deletes_anyway')
    const rt = await scanOf(t, app)
    const signedIn = checkSignIn(rt, formAccount(rt, app))
    await app.until('sign-in arrived', 1)
    app.finishHeld()
    await signedIn
    const marks = unansweredMarks(rt)
    assert.equal(marks.length, 1)
    assert.notEqual(marks[0]?.settledAfterSeq, null, 'its mark ended with it')
    const outcome = await prove(rt)
    assert.equal(outcome.confirmed, true, told(outcome, app))
    assert.equal(outcome.round, ROUNDS)
  })
})

describe('a sign-in of the proof itself falls into a round', () => {
  // Who changed the app is unknown then, so the round proves nothing, with the real fault too. A new proof can confirm it.
  test('the round is refused and not played again', async t => {
    if (SKIP !== null) return t.skip(SKIP)
    const app = await notesApp(t, 'deletes_anyway', { endsOwnerSession: true })
    let openWrites: ReturnType<typeof unansweredMarks> = []
    const rt = await scanOf(t, app, async () => {
      const signedIn = signInForRun(rt, formAccount(rt, app))
      await app.until('sign-in arrived', app.count('sign-in applied') + 1)
      openWrites = unansweredMarks(rt).filter(mark => mark.method === 'POST')
      app.finishHeld()
      const { session } = await signedIn
      return /sid=([^;]+)/.exec(session?.value ?? '')?.[1] ?? assert.fail('no new session')
    })
    const outcome = await prove(rt)
    t.diagnostic(told(outcome, app))
    assert.equal(app.count('sign-in applied'), 1, 'one new session')
    assert.equal(openWrites.length, 1, 'the sign-in had its mark')
    assert.equal(app.count('note created'), 2, 'one round was played')
    assert.equal(outcome.confirmed, false, told(outcome, app))
    assert.equal(outcome.reasonCode, 'effect_policy_open', told(outcome, app))
  })
})

describe('case 1: a page write that was cut off, and that the app applies during the proof', () => {
  for (const [name, wire, until, todo] of [
    ['the script ends before the answer, which closes the page', 'lasts', 'sent', undefined],
    [
      ...(['the connection breaks while the page stays open', 'breaks', 'Undo failed'] as const),
      'no answer to the write ever comes, so there is no moment at which its mark could honestly end',
    ],
  ] as const)
    test(name, async t => {
      if (SKIP !== null) return t.skip(SKIP)
      const app = await notesApp(t, 'correct', { undoWire: wire })
      const rt = await scanOf(t, app)
      for (let n = 0; n < ROUNDS; n++) await pressUndo(rt, until)
      assert.deepEqual(app.seen, Array(ROUNDS).fill('undo arrived'), 'both are still to be applied')
      const marks = unansweredMarks(rt)
      assert.equal(marks.length, ROUNDS)
      t.diagnostic(`marks before the proof: ${JSON.stringify(marks)}`)
      const outcome = await prove(rt)
      await expectUnconfirmed(t, outcome, app, todo)
    })

  test('one late write alone is not enough: the second round finds the note still there', async t => {
    if (SKIP !== null) return t.skip(SKIP)
    const app = await notesApp(t, 'correct')
    const rt = await scanOf(t, app)
    await pressUndo(rt, 'sent')
    const outcome = await prove(rt)
    t.diagnostic(told(outcome, app))
    assert.equal(outcome.confirmed, false, told(outcome, app))
  })

  test('a scan that is stopped does not wait for the write', async t => {
    if (SKIP !== null) return t.skip(SKIP)
    const app = await notesApp(t, 'correct')
    const rt = await scanOf(t, app)
    await pressUndo(rt, 'sent')
    await app.until('undo arrived', 1)
    assert.equal(unansweredMarks(rt)[0]?.settledAfterSeq, null, 'the write is still open')
    const closed = once(app.undoSockets[0] ?? assert.fail('no write'), 'close')
    await rt.dispose()
    await closed
    assert.deepEqual(app.seen, ['undo arrived'], 'the scan ended before the app got to the write')
  })

  test('control: the same writes, not cut off', async t => {
    if (SKIP !== null) return t.skip(SKIP)
    const app = await notesApp(t, 'correct')
    const rt = await scanOf(t, app)
    const pages = eachRound(() => pressUndo(rt, 'Undone'))
    await app.until('undo arrived', ROUNDS)
    await proveBehindOpenWrites(t, rt, app)
    await Promise.all(pages)
  })
})

describe('case 2: a sign-in under way during the proof, which the app completes between its readings', () => {
  const signIns = {
    'a sign-in check of the account (`kovo persona test`), which belongs to no run': checkSignIn,
    'a sign-in that names the run, as the renewal of a session does': signInForRun,
  }
  for (const [name, signIn] of Object.entries(signIns))
    test(name, async t => {
      if (SKIP !== null) return t.skip(SKIP)
      const app = await notesApp(t, 'correct')
      const rt = await scanOf(t, app)
      const personaId = formAccount(rt, app)
      const ended = Promise.all(eachRound<unknown>(() => signIn(rt, personaId)))
      await Promise.race([app.until('sign-in arrived', ROUNDS), ended])
      assert.deepEqual(app.seen, Array(ROUNDS).fill('sign-in arrived'), 'both are under way')
      t.diagnostic(`marks before the proof: ${JSON.stringify(unansweredMarks(rt))}`)
      const outcome = await prove(rt)
      app.finishHeld()
      await ended
      await expectUnconfirmed(t, outcome, app)
    })

  test('a sign-in at another address has no mark in this scan', async t => {
    if (SKIP !== null) return t.skip(SKIP)
    const [app, other] = [await notesApp(t, 'correct'), await notesApp(t, 'correct')]
    const [rt, otherRt] = [await scanOf(t, app), await scanOf(t, other)]
    const signedIn = checkSignIn(otherRt, formAccount(otherRt, other))
    await other.until('sign-in arrived', 1)
    assert.equal(unansweredMarks(otherRt).length, 1)
    assert.deepEqual(unansweredMarks(rt), [])
    other.finishHeld()
    await signedIn
    assert.deepEqual(unansweredMarks(rt), [])
  })

  test('control: the same sign-ins on pages of the scan, whose writes have a mark', async t => {
    if (SKIP !== null) return t.skip(SKIP)
    const app = await notesApp(t, 'correct')
    const rt = await scanOf(t, app)
    const pages = eachRound(() => signInOnScanPage(rt))
    await app.until('sign-in arrived', ROUNDS)
    assert.equal(unansweredMarks(rt).length, ROUNDS)
    await proveBehindOpenWrites(t, rt, app)
    await Promise.all(pages)
  })
})
