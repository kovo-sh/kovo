/**
 * Kovo proves the lab's credential checks with an account it makes and removes, whatever the app did to its own (`packages/cli/src/lab-supabase-check-account.mjs`). A stand-in database hears the SQL and a stand-in gateway
 * lets the account in only while it exists. That nothing in the app shows it afterwards is held against the real Postgres and Auth
 * in `lab-supabase-docker.test.ts`. No Docker, no network.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import { probeLabSupabase } from '../packages/cli/src/lab-supabase-checks.mjs'
import { supabaseProbe } from '../packages/cli/src/lab-supabase.mjs'
import { booted } from './helpers/lab-supabase-booted.mjs'
import {
  checkAccountDatabase,
  databaseAnswer,
  gatewayStdout,
} from './helpers/lab-supabase-gateway.ts'
import { block, lab, NOW, override } from './helpers/lab-supabase-repo.mjs'

const EMAIL = 'kovo-credential-check@kovo.test'
const ok = (stdout = '') => ({ code: 0, stdout, stderr: '' })

/**
 * The checks of a lab with that `supabase` block. `appAccounts`: those of the app that can sign in; `told` and `failing`: see
 * `checkAccountDatabase`; `tamper`: changes a gateway answer; `refusal`: what the app's hook answers to the
 * sign-in of Kovo's own account, null when it lets that one in. `state.waited`: how long the checks slept.
 */
async function prove(
  t,
  more,
  { appAccounts = [], tamper = a => a, refusal = null, ...database } = {},
) {
  const world = lab(t, block({ accounts: [], ...more }))
  const { supabase } = override(world)
  const probe = supabaseProbe(world.repo, supabase)
  const state = Object.assign(checkAccountDatabase(database), { argv: [] })
  const engine = {
    kovoProject: 'kovo',
    compose: async () => assert.fail('the checks never run compose'),
    docker: async (args, options) => {
      state.argv.push(args.join(' '))
      if (args[0] === 'ps') return ok('db0001\n')
      if (args.includes('db0001')) return state.answer(args, options?.input) ?? databaseAnswer(args)
      const signedIn = {
        ...probe.keys,
        now: NOW,
        accounts: [...appAccounts, ...state.accounts],
        emailSignIn: more.auth === undefined,
      }
      const answers = JSON.parse(gatewayStdout(signedIn, options.input))
      const { requests } = JSON.parse(String(options.input))
      const own = requests.map(
        r => r.path.startsWith('/auth/v1/token') && JSON.parse(r.body).email === EMAIL,
      )
      const hooked = answers.map((a, i) =>
        refusal !== null && own[i] && a.status === 200 ? refusal : a,
      )
      return ok(JSON.stringify(hooked.map(tamper)))
    },
  }
  let now = NOW
  const clock = { now: () => now, sleep: async ms => void (now += ms) }
  const where = { kovoId: 'kovo0001', project: 'kovo-lab-app-a', deadline: NOW + 5_000 }
  const proof = await probeLabSupabase(clock, engine, { ...where, ...probe })
  return { proof, state: Object.assign(state, { waited: now - NOW }) }
}

test('an empty list needs no spare account: Kovo makes one, checks with it, and removes it', async t => {
  const { proof, state } = await prove(t, {})
  assert.equal(proof.kind, 'proven', JSON.stringify(proof))
  assert.ok(
    proof.checks.some(c => c.tried.startsWith('the account Kovo made for this check with a wrong')),
  )
  assert.equal(state.made, 1)
  assert.deepEqual(state.accounts, [])
  // One that a check cut short left behind goes first.
  assert.ok(state.sql[0].includes('delete from auth.users') && state.sql.at(-1) === state.sql[0])
  const [password] = state.sql.flatMap(sql => /crypt\('(\w+)'/.exec(sql)?.[1] ?? [])
  assert.match(password, /^\w{48}$/)
  assert.ok(!`${state.argv.join('\n')}${JSON.stringify(proof)}`.includes(password))
})

test('the account goes away also when a check fails', async t => {
  const { proof, state } = await prove(t, {}, { tamper: a => ({ ...a, status: 200 }) })
  assert.equal(proof.kind, 'failed')
  assert.equal(state.made, 1)
  assert.deepEqual(state.accounts, [])
})

test('an app that would keep a trace gets none, and the message asks for a listed account', async t => {
  const told = 'the trigger each_session on auth.sessions\n'
  const { proof, state } = await prove(t, {}, { told })
  assert.equal(proof.kind, 'failed')
  assert.equal(proof.fixBy, 'compose_file')
  assert.match(
    proof.hint,
    /the trigger each_session on auth\.sessions\. List one test account there/,
  )
  assert.equal(state.made, 0)
})

test('only the Auth hooks that a sign-in by password runs are asked about', async t => {
  const on = name => `pg-functions://postgres/public/${name}`
  const hooks = { customAccessToken: on('claims'), beforeUserCreated: on('invited') }
  const world = lab(t, block({ accounts: [], auth: { hooks } }))
  const { account } = supabaseProbe(world.repo, override(world).supabase)
  assert.deepEqual(account, { kind: 'own', hooks: [on('claims')], listed: [] })
})

test('an account that cannot be made or removed is said, and is no mistake in the lab file', async t => {
  const unmade = await prove(t, {}, { failing: /insert into auth\.users/ })
  assert.equal(unmade.proof.fixBy, 'kovo')
  assert.match(unmade.proof.hint, /could not make the account .* ERROR: {2}no.*Listing one account/)
  let removals = 0
  const failing = { test: sql => sql.includes('delete from auth.users') && ++removals === 2 }
  const { proof } = await prove(t, {}, { failing })
  assert.equal(proof.kind, 'failed')
  assert.match(proof.hint, /could not remove the account kovo-credential-check@kovo\.test/)
})

test('an app without sign-in by password needs no account at all', async t => {
  const { proof, state } = await prove(t, { auth: { email: { enableSignup: false } } })
  assert.equal(proof.kind, 'proven', JSON.stringify(proof))
  assert.equal(state.made, 0)
})

const ADA = { email: 'ada@app-a.test', password: 'lab-ada' }
const LISTED = { ...ADA, id: '11111111-1111-4111-8111-111111111111' }

test("the app may have removed the lab file's first account, or changed its password: the check stands on its own", async t => {
  for (const appAccounts of [[], [{ ...LISTED, password: 'changed by the app' }], [LISTED]]) {
    const { proof, state } = await prove(t, { accounts: [ADA] }, { appAccounts })
    assert.equal(proof.kind, 'proven', JSON.stringify(proof))
    assert.ok(!proof.checks.some(c => c.tried.includes(ADA.email)))
    assert.deepEqual([state.made, state.accounts], [1, []])
  }
})

test('a boot and a restart come up after the app removed every account, and neither brings one back', async t => {
  const { boot, restore, state } = await booted(t, { supabase: { accounts: [ADA] } })
  state.appAccounts = []
  for (const start of [boot, restore]) {
    const ready = await start()
    assert.equal(ready.kind, 'ready', JSON.stringify(ready))
    assert.deepEqual([state.appAccounts, state.checkAccount.accounts], [[], []])
  }
})

test('a stack that lets a wrong password in fails the check with an account of its own too', async t => {
  const tamper = a => (a.code === 'invalid_credentials' ? { ...a, status: 200, code: null } : a)
  const { proof } = await prove(t, { accounts: [ADA] }, { tamper })
  assert.equal(proof.kind, 'failed')
  assert.match(proof.hint, /did not refuse the account Kovo made for this check with a wrong/)
})

test('where the app would hear of an account of Kovo, or none can be made, the listed one is used', async t => {
  for (const database of [
    { told: 'the trigger each_session on auth.sessions\n' },
    { failing: /insert into auth\.users/ },
  ]) {
    const options = { appAccounts: [LISTED], ...database }
    const { proof, state } = await prove(t, { accounts: [ADA] }, options)
    assert.equal(proof.kind, 'proven', JSON.stringify(proof))
    assert.ok(proof.checks.some(c => c.tried.includes(`the seeded account ${ADA.email} with a`)))
    assert.deepEqual([state.made, state.accounts], [0, []])
  }
})

const REFUSED = { status: 403, code: 'unknown', userId: null }
const HOOK_FAILED = { status: 500, code: 'unexpected_failure', userId: null }
const BOB = { email: 'bob@app-a.test', password: 'lab-bob' }

test("where the app refuses Kovo's account, the first listed one that signs in is enough, and none waits for the deadline", async t => {
  for (const refusal of [REFUSED, HOOK_FAILED]) {
    const options = { refusal, appAccounts: [LISTED] }
    const { proof, state } = await prove(t, { accounts: [BOB, ADA] }, options)
    assert.equal(proof.kind, 'proven', JSON.stringify(proof))
    assert.ok(proof.checks.some(c => c.tried.includes(`the seeded account ${ADA.email} with a`)))
    assert.deepEqual([state.made, state.accounts, state.waited], [1, [], 0])
  }
})

test('when no account signs in, the message has one sentence for each, and the account of Kovo is gone', async t => {
  const { proof, state } = await prove(t, { accounts: [ADA] }, { refusal: REFUSED })
  assert.equal(proof.kind, 'failed')
  assert.equal(proof.fixBy, 'kovo', 'the app has no hook to blame')
  assert.match(
    proof.hint,
    /\. The account Kovo made for this check signing in: .* answered 403 unknown\. /,
  )
  assert.match(
    proof.hint,
    /\. The seeded account ada@app-a\.test signing in: .* answered 400 invalid_credentials\.$/,
  )
  assert.deepEqual(state.accounts, [])
  const told = 'the trigger each_session on auth.sessions\n'
  const visible = await prove(t, { accounts: [ADA] }, { told })
  assert.match(
    visible.proof.hint,
    /would leave a trace in this app: the trigger each_session on auth\.sessions\. The seeded/,
  )
})

test('the hook is named as one possible reason, and only one that a sign-in by password runs', async t => {
  const on = name => `pg-functions://postgres/public/${name}`
  const hooks = { customAccessToken: on('claims'), beforeUserCreated: on('invited') }
  const { proof } = await prove(
    t,
    { accounts: [], auth: { hooks } },
    { tamper: a => (a.userId ? REFUSED : a) },
  )
  assert.equal(proof.fixBy, 'compose_file')
  assert.match(proof.hint, /public\/claims\) runs at every sign-in and is one possible reason/)
  assert.ok(!proof.hint.includes('invited'))
})

test('a forged credential that is accepted ends the check: no other account is tried', async t => {
  const tamper = a => (a.code === 'PGRST301' ? { ...a, status: 200, code: null } : a)
  const carol = { email: 'carol@app-a.test', password: 'lab-carol' }
  const options = { refusal: REFUSED, appAccounts: [LISTED, { ...carol, id: LISTED.id }], tamper }
  const { proof } = await prove(t, { accounts: [ADA, carol] }, options)
  assert.equal(proof.kind, 'failed')
  assert.match(proof.hint, /did not refuse a service_role token/)
  assert.ok(!JSON.stringify(proof).includes(carol.email))
})

test('an account that could not be removed fails the check, also when the app refused it', async t => {
  let removals = 0
  const failing = { test: sql => sql.includes('delete from auth.users') && ++removals === 2 }
  const { proof } = await prove(
    t,
    { accounts: [ADA] },
    { failing, refusal: REFUSED, appAccounts: [LISTED] },
  )
  assert.equal(proof.kind, 'failed')
  assert.match(proof.hint, /could not remove the account kovo-credential-check@kovo\.test/)
})
