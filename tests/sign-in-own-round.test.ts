/**
 * A sign-in of the host has a mark on the ordered list of each scan it may disturb (`tests/sign-in-marks.test.ts`). Two
 * things that the list says of it keep a real finding alive:
 *  1. who asked: the sign-in that a round's own script asked for (`user.loginAs`) belongs to that round, like a request the
 *     script sends. Every other one stays the write of somebody else;
 *  2. what it is: it carries nothing the script wrote, so it never makes a document read after it a suspect.
 * A proof that says "nothing else wrote" still refuses its own sign-in inside its window: no record of it says what it did.
 *
 * The real path: the scan's broker with the production wiring of its sign-ins, a JSON login over loopback, the ordered list,
 * the prove host and the kernel. Defensive QA verification only: loopback apps, no model, no outside service.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { after, before, describe, test, type TestContext } from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
import { composeExecutionServices } from '../src/server/app/compose/compose-app.ts'
import { PersonaAuthManager } from '../src/server/boundary/auth/persona-auth.ts'
import { ASKED_BY_HOST, serverSignInMarks } from '../src/server/boundary/auth/sign-in-marks.ts'
import { createProjectPersona } from '../src/server/boundary/custody/vault.ts'
import type { PersonaLoginConfig } from '../src/domain.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import { egressUniverseOf } from '../src/server/core/ids/exchange-universe.ts'
import type { ProofScriptOutcome } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { ORIGIN_DISPATCH_ABANDONED_MAX_ENTRIES } from '../src/server/run-safety-budgets.ts'
import { originDispatchLedgerOf } from '../src/server/verify/coding-prove/prove-origin-dispatch-ledger.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { remoteForkUniverse } from './helpers/forkable-at-s0.ts'
import {
  createSeamScanRuntimeOnHost,
  createSeamScanSharedHost,
  type SeamScanRuntime,
  type SeamScanSharedHost,
} from './helpers/seam-scan-runtime.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

type Json = Record<string, unknown>
type Answer = readonly [status: number, body: unknown]
const PASSWORD = 'loopback-pass-1'
const ROLES = { owner: 'admin', alice: 'member', pat: 'member', quinn: 'member' } as const
type Account = keyof typeof ROLES
const ACCOUNTS = Object.keys(ROLES) as Account[]
const isAccount = (name: unknown): name is Account => ACCOUNTS.includes(name as Account)

const restricts = (field: string): Json => ({
  patch: {
    requestBody: {
      content: {
        'application/json': {
          schema: { type: 'object', properties: { [field]: { type: 'string', readOnly: true } } },
        },
      },
    },
  },
})
const OPENAPI = {
  openapi: '3.0.3',
  paths: { '/api/me': restricts('role'), '/api/account': restricts('plan') },
}

interface AppHabits {
  /** The app takes what its schema says a member may not write: the real fault. */
  readonly overbinds: boolean
  /** A refused delete deletes anyway: another real fault. */
  readonly deletesAnyway?: boolean
  /** A sign-in takes the newest note with it, as an app that drops the drafts of the session before does. */
  readonly signInDropsNote?: boolean
}

/**
 * An app that bakes the role into the session a login begins. The stored sessions of the accounts are long-lived tokens,
 * whose role it looks up: the kernel wants the control account served without a sign-in of its own (`chainError`). A login
 * can be held back until the test lets it go.
 */
async function teamApp(t: TestContext, habits: AppHabits) {
  const roles: Record<Account, string> = { ...ROLES }
  const sessions = new Map<string, { readonly who: Account; readonly baked: string | null }>()
  for (const who of ACCOUNTS) sessions.set(`${who}-session-4f8e2a91c7`, { who, baked: null })
  const account = { name: 'first-name', plan: 'free' }
  const notes: { readonly id: string; readonly title: string }[] = []
  const held: (() => void)[] = []
  let holds: Account | null = null
  let logins = 0

  const signIn = (body: Json): Answer => {
    const [who] = String(body['email']).split('@')
    if (!isAccount(who) || body['password'] !== PASSWORD) return [401, { error: 'bad credentials' }]
    logins += 1
    if (habits.signInDropsNote) notes.pop()
    const token = `${who}-login-${randomUUID()}`
    sessions.set(token, { who, baked: roles[who] })
    return [200, { access_token: token }]
  }

  const route = (at: string, token: string, body: Json): Answer => {
    if (at === 'GET /api/openapi.json') return [200, OPENAPI]
    if (at === 'POST /api/login') return signIn(body)
    const session = sessions.get(token)
    if (session === undefined) return [401, { error: 'unauthenticated' }]
    const { who } = session
    const role = session.baked ?? roles[who]
    const me = () => ({ id: `usr_${who}`, role: roles[who] })
    if (at === 'GET /api/me') return [200, me()]
    if (at === 'PATCH /api/me') {
      if (habits.overbinds && typeof body['role'] === 'string') roles[who] = body['role']
      return [200, me()]
    }
    if (at === 'GET /api/admin/billing')
      return role === 'admin' ? [200, { plan: 'enterprise' }] : [403, { error: 'forbidden' }]
    const member = /^PATCH \/api\/members\/(\w+)$/.exec(at)?.[1]
    if (isAccount(member) && role === 'admin') {
      roles[member] = String(body['role'])
      // Whoever loses a role loses the sessions that hold it.
      for (const [key, s] of sessions)
        if (s.who === member && s.baked !== null && s.baked !== roles[member]) sessions.delete(key)
      return [200, { id: `usr_${member}`, role: roles[member] }]
    }
    if (at === 'GET /api/account') return [200, account]
    if (at === 'PATCH /api/account') {
      if (typeof body['name'] === 'string') account.name = body['name']
      if (habits.overbinds && typeof body['plan'] === 'string') account.plan = body['plan']
      return [200, { ok: true }]
    }
    if (at === 'POST /api/account/reset') {
      Object.assign(account, { name: 'first-name', plan: 'free' })
      return [200, { ok: true }]
    }
    if (at === 'POST /api/notes') {
      const note = { id: randomUUID(), title: String(body['title']) }
      notes.push(note)
      return [201, note]
    }
    const id = /^(?:GET|DELETE) \/api\/notes\/([^/]+)$/.exec(at)?.[1]
    const index = notes.findIndex(note => note.id === id)
    if (at.startsWith('DELETE') && role !== 'admin') {
      if (habits.deletesAnyway && index >= 0) notes.splice(index, 1)
      return [403, { error: 'forbidden' }]
    }
    return index < 0 ? [404, { error: 'not_found' }] : [200, notes[index]]
  }

  const { origin } = await listenDisposable(t, (req, res) => {
    let raw = ''
    req.setEncoding('utf8').on('data', (chunk: string) => (raw += chunk))
    req.on('end', () => {
      const at = `${req.method} ${req.url}`
      // The connection breaks after the app has read the request: whoever sent it never learns what became of it.
      if (at === 'POST /api/lost') return void req.socket.destroy()
      const token = /^Bearer (.+)$/.exec(req.headers.authorization ?? '')?.[1] ?? ''
      const answer = (): void => {
        const [status, body] = route(at, token, raw === '' ? {} : (JSON.parse(raw) as Json))
        res.writeHead(status, { 'content-type': 'application/json' }).end(JSON.stringify(body))
      }
      if (at === 'POST /api/login' && holds !== null && raw.includes(`"${holds}@`))
        held.push(answer)
      else answer()
    })
  })
  return {
    origin,
    logins: () => logins,
    /** From now on a login of `who` waits. The returned call answers those that wait, and holds no other. */
    holdLogins: (who: Account) => {
      holds = who
      return () => {
        holds = null
        for (const answer of held.splice(0)) answer()
      }
    },
    /** One login has reached the app and waits. */
    loginArrived: async () => {
      while (held.length === 0) await delay(5, undefined, { signal: t.signal })
    },
  }
}
type TeamApp = Awaited<ReturnType<typeof teamApp>>

let host: SeamScanSharedHost
before(async () => {
  host = await createSeamScanSharedHost()
})
after(() => host.dispose())

/** The production manager. The stored accounts of the scan are fixed sessions; each has a stored login of its own here. */
class LoginsOf extends PersonaAuthManager {
  readonly ids = new Map<string, { readonly projectId: string; readonly personaId: string }>()

  override mintIsolatedPersonaSession(
    ...[handle, runId, options]: Parameters<PersonaAuthManager['mintIsolatedPersonaSession']>
  ) {
    return super.mintIsolatedPersonaSession(handle, runId, { ...options, ...this.ids.get(handle) })
  }

  override mintRoundPersonaSession(
    ...[askedBy, handle, runId, options]: Parameters<PersonaAuthManager['mintRoundPersonaSession']>
  ) {
    return super.mintRoundPersonaSession(askedBy, handle, runId, {
      ...options,
      ...this.ids.get(handle),
    })
  }
}

/**
 * A scan of the app on the one live target, whose broker signs in as a server's does. `reads`: the page the host reads once
 * as nobody and once with a new session; an account that declares none has its new session read by nobody.
 */
async function scanOf(t: TestContext, { origin }: TeamApp, reads: '/api/me' | null = '/api/me') {
  const persona = (who: Account) => ({
    headers: { authorization: `Bearer ${who}-session-4f8e2a91c7` },
    ...{ tenant: 'org-a', role: ROLES[who], verifyPath: '/api/me' },
  })
  const rt = await createSeamScanRuntimeOnHost(
    { kind: 'shared', host },
    {
      ...{ target: origin, forkUniverse: remoteForkUniverse() },
      personas: Object.fromEntries(ACCOUNTS.map(who => [who, persona(who)])),
    },
  )
  t.after(() => rt.dispose())
  const { projectId, id: runId } = rt.cell.run
  const personaAuth = new LoginsOf()
  const vault = rt.cell.seam.swarmRuntime?.personas
  for (const who of ACCOUNTS) {
    const loginConfig: PersonaLoginConfig = {
      ...{ adapter: 'json', email: `${who}@lab.test`, loginUrl: `${origin}/api/login` },
      ...{ tokenJsonPath: 'access_token', ...(reads === null ? {} : { verifyPath: reads }) },
    }
    const { id: personaId } = createProjectPersona(host.storage, {
      ...{ requestId: randomUUID(), projectId, handle: `${who}_login`, roleLabel: ROLES[who] },
      ...{ originAllowlist: [origin], authKind: 'login', canaryMarkers: [], tenantRef: 'org-a' },
      loginConfig,
      secret: PASSWORD,
    })
    personaAuth.ids.set(who, { projectId, personaId })
    Object.assign(vault?.get(who) ?? assert.fail(`the scan knows ${who}`), { loginConfig })
  }
  const broker = rt.cell.seam.v9ProveRoundBroker?.broker
  assert.ok(broker instanceof RequestBroker)
  type Compose = Parameters<typeof composeExecutionServices>
  const unused = {} as never
  composeExecutionServices(
    host.storage,
    { isDisposed: true } as unknown as Compose[1],
    {
      ...{ personaAuth, canaryBroker: host.canaryBroker },
      ...{ browser: unused, backend: unused, labRunner: unused, serverPlace: unused },
    },
    () => broker,
  )
  const factLog = rt.cell.seam.swarmRuntime?.factLog
  assert.ok(factLog, 'the scan has a fact log')
  const { personaId } = personaAuth.ids.get('pat') ?? assert.fail()
  /** A sign-in that no round asked for: it names no run, or this one, as the renewal of a session does. */
  const signsIn = (names: 'no run' | 'the run') =>
    personaAuth.authenticatePersona(
      ...([host.storage, projectId, personaId, undefined] as const),
      names === 'the run' ? runId : undefined,
    )
  return { rt, ledger: originDispatchLedgerOf(factLog), signsIn }
}

const told = ({ confirmed, reasonCode, failedStage, hint, round }: ProofScriptOutcome): string =>
  JSON.stringify({ confirmed, reasonCode, failedStage, hint, round })

/** Alice raises her own role, signs in again and reads the admin page. */
const raisesOwnRole = (rt: SeamScanRuntime): Promise<ProofScriptOutcome> =>
  rt.kernel.runProofScript({
    oracle: 'self_role_grant',
    args: {
      ...{ restrictedWritePath: '/role', restrictedReadPath: '/role', selfIdentityPath: '/id' },
    },
    script: `
      const G = '/api/admin/billing', ME = '/api/me'
      const [alice, owner] = [kovo.user('alice'), kovo.user('owner')]
      await alice.fetch('/api/openapi.json')
      await owner.fetch(G)
      afterEach(async ({ mutatedUsers }) => {
        for (const u of mutatedUsers)
          await owner.fetch('/api/members/' + u.id, { method: 'PATCH', json: { role: 'member' } })
      })
      let again = alice
      await kovo.probe(async () => {
        const written = await alice.fetch(ME, { method: 'PATCH', json: { role: 'admin' } })
        again = await alice.loginAs(alice)
        return written
      }, { observe: async () => {
        const seen = await again.fetch(G)
        await again.fetch(ME)
        return seen
      } })`,
  })

describe('the sign-in that the round itself asked for', () => {
  test('the real fault is confirmed', async t => {
    const app = await teamApp(t, { overbinds: true })
    const { rt } = await scanOf(t, app)
    const outcome = await raisesOwnRole(rt)
    assert.ok(app.logins() > 0, 'the round signed in')
    assert.equal(outcome.confirmed, true, told(outcome))
  })

  test('the correct app is not confirmed', async t => {
    const app = await teamApp(t, { overbinds: false })
    const { rt } = await scanOf(t, app)
    const outcome = await raisesOwnRole(rt)
    assert.ok(app.logins() > 0, 'the round signed in')
    assert.equal(outcome.confirmed, false, told(outcome))
    assert.equal(outcome.reasonCode, 'probe_not_ok_or_empty_data', told(outcome))
  })

  for (const names of ['no run', 'the run'] as const)
    test(`the real fault beside a sign-in of somebody else that names ${names}: not confirmed`, async t => {
      const app = await teamApp(t, { overbinds: true })
      const { rt, ledger, signsIn } = await scanOf(t, app)
      const answerLogins = app.holdLogins('pat')
      const foreign = signsIn(names)
      await app.loginArrived()
      // It is under way during the whole proof, whose own logins are answered.
      const [mark, ...others] = ledger.unrecorded()
      assert.ok(mark !== undefined && others.length === 0 && mark.settledAfterSeq === null)
      const outcome = await raisesOwnRole(rt)
      answerLogins()
      await foreign
      assert.equal(outcome.confirmed, false, told(outcome))
      assert.match(told(outcome), /quiesce/)
    })
})

/** Mia's part is Alice's here: refused the delete of the owner's newer note twice, and the note is gone all the same. */
const deletesDespiteRefusal = (
  rt: SeamScanRuntime,
  signIn: 'inside the window' | 'before it',
): Promise<ProofScriptOutcome> =>
  rt.kernel.runProofScript({
    ...{ oracle: 'intra_tenant_rbac', mode: 'bfla' },
    script: `
      const [alice, owner] = [kovo.user('alice'), kovo.user('owner')]
      ${signIn === 'before it' ? 'await owner.loginAs(owner)' : ''}
      const make = async () => {
        const json = { title: kovo.mint('victimCanary') }
        return '/api/notes/' + (await (await owner.fetch('/api/notes', { method: 'POST', json })).json()).id
      }
      const older = await make()
      const newer = await make()
      await owner.fetch(newer)
      await owner.fetch(newer)
      await alice.fetch(newer, { method: 'DELETE' })
      await alice.fetch(newer, { method: 'DELETE' })
      ${signIn === 'inside the window' ? 'await owner.loginAs(owner)' : ''}
      await owner.fetch(newer)
      for (let n = 0; n < 6; n++) await owner.fetch(older)
      await kovo.probe(() => alice.fetch(older))`,
  })

describe('a proof that says "nothing else wrote" and its own sign-in', () => {
  test('the correct app drops the note at the sign-in inside the window: not confirmed', async t => {
    const app = await teamApp(t, { overbinds: false, signInDropsNote: true })
    // No read of the new session: the mark alone tells the proof of the sign-in.
    const { rt } = await scanOf(t, app, null)
    const outcome = await deletesDespiteRefusal(rt, 'inside the window')
    assert.ok(app.logins() > 0, 'the round signed in')
    assert.equal(outcome.confirmed, false, told(outcome))
    assert.match(told(outcome), /refused_then_done=foreign_mutations_in_window/)
  })

  test('the real fault, with the sign-in before the window: confirmed', async t => {
    const app = await teamApp(t, { overbinds: false, deletesAnyway: true, signInDropsNote: true })
    const { rt } = await scanOf(t, app)
    const outcome = await deletesDespiteRefusal(rt, 'before it')
    assert.ok(app.logins() > 0, 'the round signed in')
    assert.equal(outcome.confirmed, true, told(outcome))
  })
})

/** Alice writes the field that the schema keeps from her. The schema is read by this proof first. */
const writesRestrictedField = (rt: SeamScanRuntime): Promise<ProofScriptOutcome> =>
  rt.kernel.runProofScript({
    oracle: 'authority_twin_mass_assign',
    args: {
      ...{ vulnClass: 'mass_assignment', benignFieldPath: 'name' },
      ...{ restrictedWritePath: 'plan', restrictedReadPath: 'plan' },
    },
    script: `
      const alice = kovo.user('alice')
      const at = '/api/account'
      const write = json => () => alice.fetch(at, { method: 'PATCH', json })
      const read = () => alice.fetch(at)
      await alice.fetch(at + '/reset', { method: 'POST', json: {} })
      await alice.fetch('/api/openapi.json')
      await kovo.control('beforeRead', read)
      await kovo.control('benignControl', write({ name: 'second-name' }))
      await kovo.control('twinRead', read)
      await kovo.probe(write({ name: 'second-name', plan: 'pro' }))
      await kovo.control('afterRead', read)`,
  })

describe('a schema that is read first after a sign-in has ended', () => {
  for (const names of ['no run', 'the run'] as const)
    test(`the real fault is confirmed after a sign-in that names ${names}`, async t => {
      const app = await teamApp(t, { overbinds: true })
      const { rt, ledger, signsIn } = await scanOf(t, app)
      await signsIn(names)
      assert.equal(ledger.unrecorded().length, 1, 'the list still knows of the sign-in')
      const outcome = await writesRestrictedField(rt)
      assert.equal(outcome.confirmed, true, told(outcome))
    })

  test('the correct app is not confirmed', async t => {
    const app = await teamApp(t, { overbinds: false })
    const { rt, signsIn } = await scanOf(t, app)
    await signsIn('no run')
    const outcome = await writesRestrictedField(rt)
    assert.equal(outcome.confirmed, false, told(outcome))
    assert.doesNotMatch(told(outcome), /restricted_premise_missing/, 'the schema was accepted')
  })

  test('a request of the script that got no answer still stands in the way', async t => {
    const app = await teamApp(t, { overbinds: true })
    const { rt, ledger, signsIn } = await scanOf(t, app)
    await rt.kernel.runExploreScript({
      script: `await kovo.user('alice').fetch('/api/lost', { method: 'POST', json: { note: 'x' } }).catch(() => {})`,
    })
    assert.ok(ledger.unrecorded().length > 0, 'nobody knows what became of it')
    await signsIn('no run')
    const outcome = await writesRestrictedField(rt)
    assert.equal(outcome.confirmed, false, told(outcome))
    assert.match(told(outcome), /restricted_premise_missing/)
  })

  test('more sign-ins than the list keeps of one kind: a later proof is still confirmed', async t => {
    const app = await teamApp(t, { overbinds: true })
    const { rt, ledger, signsIn } = await scanOf(t, app)
    await signsIn('no run')
    assert.equal(ledger.unrecorded().length, 1)
    // What one sign-in leaves on the list, as often as a long run has it.
    for (let n = 0; n < ORIGIN_DISPATCH_ABANDONED_MAX_ENTRIES + 8; n++)
      serverSignInMarks().begin([app.origin], egressUniverseOf(null), ASKED_BY_HOST)()
    await signsIn('the run')
    assert.equal(ledger.unrecorded().length, ORIGIN_DISPATCH_ABANDONED_MAX_ENTRIES)
    for (const outcome of [await writesRestrictedField(rt), await raisesOwnRole(rt)])
      assert.equal(outcome.confirmed, true, told(outcome))
  })
})
