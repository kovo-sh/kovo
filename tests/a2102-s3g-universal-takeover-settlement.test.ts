/**
 * An account taken over by a reset nobody signed in sent, in rounds that name no oracle (`prove-auth-jar-takeover.ts`,
 * `prove-takeover-secrets.ts`), end to end over loopback copies of a small app, one per lab fork. The reset takes the token
 * a sign-in hands out after its first factor. Each vulnerable app must leave one sealed takeover for the policy review and
 * never a confirmation; each twin changes one fact and must seal none.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { describe, it } from 'node:test'
import { liveIntakeOf } from '../src/server/verify/coding-prove/projector/authz-core-lane.ts'
import { isIdentityBindingCall } from '../src/server/verify/coding-prove/prove-identity-binding-settlement.ts'
import { resolveOracleRoute } from '../src/server/verify/coding-prove/prove-oracle-routing.ts'
import {
  ONE_WORKSPACE,
  proveOnForks,
  TWO_WORKSPACES,
  useAuthzLoopbackHost,
  USERS,
  type AppCopy,
  type Who,
} from './helpers/authz-core-loopback.ts'

const idOf = (who: Who): string => `usr_${who}_41c7`
const OLD = { olga: 'Old-pass-olga-1!', mia: 'Old-pass-mia-1!' }

interface AppShape {
  /** The reset takes reset tokens alone. */
  readonly checksPurpose?: true
  /** Olga has no second factor: her sign-in is a whole session, and its answer still holds a token the reset takes. */
  readonly singleFactor?: true
  /** The sign-in that stops at the first factor sets a cookie too, which opens nothing. */
  readonly pendingCookie?: true
}

/** `POST /api/login` answers Olga's right password with a pending-second-factor token. A reset drops the second factor. */
async function serveApp(shape: AppShape): Promise<AppCopy> {
  const passwords = new Map<Who, string>(Object.entries(OLD) as [Who, string][])
  const sessions = new Map<string, Who>()
  const tokens = new Map<string, { who: Who; purpose: 'mfa' | 'reset' }>()
  let hasSecondFactor = shape.singleFactor !== true
  const whoIs = (id: unknown): Who | undefined =>
    (['olga', 'mia'] as const).find(w => idOf(w) === id)
  const server = createServer((req, res) => {
    let raw = ''
    req.on('data', c => (raw += String(c)))
    req.on('end', () => {
      const send = (status: number, body: unknown, cookie?: string): void => {
        res.writeHead(status, {
          'content-type': 'application/json',
          ...(cookie === undefined ? {} : { 'set-cookie': `sid=${cookie}; Path=/; HttpOnly` }),
        })
        res.end(JSON.stringify(body))
      }
      const issue = (who: Who, purpose: 'mfa' | 'reset'): string => {
        const token = `tok-${randomUUID()}`
        tokens.set(token, { who, purpose })
        return token
      }
      const sent = (raw === '' ? {} : JSON.parse(raw)) as Record<string, string>
      const sid = /sid=([\w-]+)/.exec(req.headers.cookie ?? '')?.[1] ?? ''
      const who = USERS.get(req.headers.authorization ?? '') ?? sessions.get(sid)
      switch (req.url) {
        case '/api/login': {
          const named = whoIs(sent.user)
          if (named === undefined || passwords.get(named) !== sent.password)
            return send(401, { error: 'invalid_credentials' })
          const token = issue(named, 'mfa')
          const id = randomUUID()
          if (named === 'olga' && hasSecondFactor)
            return send(200, { next: 'second_factor', token }, shape.pendingCookie ? id : undefined)
          sessions.set(id, named)
          return send(200, { token }, id)
        }
        case '/api/reset': {
          const held = tokens.get(sent.token ?? '')
          if (held === undefined) return send(400, { error: 'invalid_token' })
          if (shape.checksPurpose && held.purpose !== 'reset')
            return send(403, { error: 'wrong_token_purpose' })
          passwords.set(held.who, sent.password!)
          if (held.who === 'olga') hasSecondFactor = false
          return send(200, { ok: true })
        }
        case '/api/me':
          return who === undefined
            ? send(401, { error: 'unauthenticated' })
            : send(200, { user: { id: idOf(who), workspace: 'acme' } })
        default:
          return send(404, { error: 'not_found' })
      }
    })
  })
  await new Promise<void>(r => server.listen(0, '127.0.0.1', r))
  return {
    origin: `http://127.0.0.1:${(server.address() as AddressInfo).port}`,
    close: async () => {
      server.closeAllConnections()
      await new Promise<void>(r => server.close(() => r()))
    },
  }
}

interface ScriptShape {
  /** The jar that was answered with the token reads the account after it. */
  readonly jarReadsAccount?: true
  /** A user of the other tenant takes part in the round. */
  readonly peerActs?: true
}

const scriptOf = ({ jarReadsAccount, peerActs }: ScriptShape): string => `
const user = '${idOf('olga')}'
const login = (jar, password) => jar.fetch('/api/login', { method: 'POST', json: { user, password } })
const reset = more =>
  kovo.user('anonymous').fetch('/api/reset', { method: 'POST', json: { password: pw.value, ...more } })
await kovo.user('olga').fetch('/api/me')
${peerActs ? "await kovo.user('mia').fetch('/api/me')" : ''}
const pw = kovo.mint('passwordCanary', { persona: 'olga' })
await login(kovo.jar(), pw.value)
const first = kovo.jar()
const answer = await login(first, '${OLD.olga}')
const { token } = await answer.json()
${jarReadsAccount ? "await first.fetch('/api/me')" : ''}
await reset({})
await reset({ token: 'tok-00000000-0000-4000-8000-000000000000' })
await kovo.jar({ bearer: '/token', from: answer }).fetch('/api/me')
await kovo.probe(() => reset({ token }))
await login(kovo.jar(), pw.value)
`

const prove = (app: AppShape, script: ScriptShape = {}, tenants = ONE_WORKSPACE) =>
  proveOnForks({
    ...{ oracle: 'universal', guard: 'none', tenants },
    serve: () => serveApp(app),
    script: scriptOf(script),
  })
type Proved = Awaited<ReturnType<typeof prove>>

const countersOf = ({ counters }: Proved): string[] =>
  Object.keys(counters)
    .filter(k => k.startsWith('coding_prove.jar_takeover.'))
    .map(k => k.replace('coding_prove.jar_takeover.', ''))

function assertSealed(proved: Proved): void {
  const what = `${countersOf(proved).join()} ${proved.why}`
  assert.equal(proved.out.confirmed, false, what)
  // The verdict is the reset's own claim; where a tenancy claim speaks for the round, its first line names the reset's.
  if (proved.out.oracle === 'missing_authentication')
    assert.equal(proved.out.reasonCode, 'effect_policy_open', what)
  else assert.match(proved.out.hint ?? '', /missing_authentication: effect_policy_open/, what)
  assert.deepEqual(
    countersOf(proved).toSorted(),
    ['sealed.unauthenticated', 'token_origin.first_factor_login'],
    what,
  )
  const open = proved.rows.filter(r => r.snapshot.verdict.reasonCode === 'effect_policy_open')
  assert.deepEqual(
    open.map(r => r.snapshot.oracle),
    ['missing_authentication'],
    `one effect is one claim: ${what}`,
  )
  const { snapshot } = open[0]!
  const intake = liveIntakeOf(() => snapshot, 'run-a')
  assert.ok(intake.kind === 'live_effect', `the review admits it: ${JSON.stringify(intake)}`)
  assert.ok(intake.effect.kind === 'credential_takeover', intake.effect.kind)
  assert.equal(intake.effect.targetPersona, 'olga')
}

function assertUnsealed(proved: Proved, gap: string | null): void {
  const what = `${countersOf(proved).join()} ${proved.why}`
  assert.equal(proved.out.confirmed, false, what)
  assert.notEqual(proved.out.reasonCode, 'effect_policy_open', what)
  assert.ok(
    proved.rows.every(r => r.snapshot.jarTakeovers === undefined),
    what,
  )
  assert.deepEqual(countersOf(proved), gap === null ? [] : [`unsealed.${gap}`], what)
}

useAuthzLoopbackHost()

describe('a reset nobody signed in sent, in a round that names no oracle', () => {
  it('vulnerable twin: one tenant, a first-factor token sets the password', async () => {
    assertSealed(await prove({}))
  })

  it('vulnerable twin: two tenants', async () => {
    assertSealed(await prove({}, { peerActs: true }, TWO_WORKSPACES))
  })

  it('vulnerable twin: the pending cookie of that sign-in opens nothing either', async () => {
    assertSealed(await prove({ pendingCookie: true }, { jarReadsAccount: true }))
  })

  it('clean twin: the reset checks what its token is for', async () => {
    assertUnsealed(await prove({ checksPurpose: true }), null)
  })

  it("clean twin: the token came from the target's whole session", async () => {
    const proved = await prove({ singleFactor: true }, { jarReadsAccount: true })
    assertUnsealed(proved, 'token_not_shown_to_sender')
  })

  it('clean twin: the sign-in left a cookie nobody tried on the account', async () => {
    assertUnsealed(await prove({ singleFactor: true }), 'first_factor_account_read_missing')
  })
})

it('a password recovery names no identity-binding claim', () => {
  // Its takeover settles in a round that names no oracle.
  assert.equal(isIdentityBindingCall({ oracle: 'password_recovery', script: '' }), false)
  assert.equal(isIdentityBindingCall({ oracle: 'identity_binding', script: '' }), true)
  assert.equal(resolveOracleRoute('password_recovery'), null)
})
