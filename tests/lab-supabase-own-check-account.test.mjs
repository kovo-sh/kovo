/**
 * `supabase.accounts: []`: the app's own seed makes every account, and Kovo proves the lab's credential checks with an account it
 * makes and removes (`packages/cli/src/lab-supabase-check-account.mjs`). A stand-in database hears the SQL and a stand-in gateway
 * lets the account in only while it exists. That nothing in the app shows it afterwards is held against the real Postgres and Auth
 * in `lab-supabase-docker.test.ts`. No Docker, no network.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import { probeLabSupabase } from '../packages/cli/src/lab-supabase-checks.mjs'
import { supabaseProbe } from '../packages/cli/src/lab-supabase.mjs'
import { booted } from './helpers/lab-supabase-booted.mjs'
import { databaseAnswer, gatewayStdout } from './helpers/lab-supabase-gateway.ts'
import { block, lab, NOW, override } from './helpers/lab-supabase-repo.mjs'

const EMAIL = 'kovo-credential-check@kovo.test'
const ok = (stdout = '') => ({ code: 0, stdout, stderr: '' })
const fail = stderr => ({ code: 1, stdout: '', stderr })

/**
 * The checks of a lab with that `supabase` block. `state.account`: Kovo's account while it is in the database; `told`: what of the
 * app would hear of it; `failing`: the SQL the database refuses; `tamper`: changes a gateway answer.
 */
async function prove(t, more, { told = '', failing = /$^/, tamper = a => a } = {}) {
  const world = lab(t, block({ accounts: [], ...more }))
  const { supabase } = override(world)
  const probe = supabaseProbe(world.repo, supabase)
  const state = { account: null, made: 0, sql: [], argv: [] }
  const database = sql => {
    state.sql.push(sql)
    if (failing.test(sql)) return fail('psql:<stdin>:3: ERROR:  no')
    if (sql.includes('pg_trigger')) return ok(told)
    if (sql.includes('insert into auth.users')) {
      const [, password] = /crypt\('(\w+)'/.exec(sql)
      const [, id] = /'([\w-]{36})', 'authenticated'/.exec(sql)
      state.account = { email: EMAIL, password, id }
      state.made++
    }
    if (sql.includes('delete from auth.users')) state.account = null
    return ok()
  }
  const engine = {
    kovoProject: 'kovo',
    compose: async () => assert.fail('the checks never run compose'),
    docker: async (args, options) => {
      state.argv.push(args.join(' '))
      if (args[0] === 'ps') return ok('db0001\n')
      if (args.includes('supabase_admin') && args.includes('psql'))
        return database(String(options.input))
      if (args.includes('db0001')) return databaseAnswer(args)
      const nobody = { email: '', password: '', id: '' }
      const signedIn = {
        ...probe.keys,
        now: NOW,
        account: state.account ?? nobody,
        emailSignIn: more.auth === undefined,
      }
      const answers = JSON.parse(gatewayStdout(signedIn, options.input))
      return ok(JSON.stringify(answers.map(tamper)))
    },
  }
  let now = NOW
  const clock = { now: () => now, sleep: async ms => void (now += ms) }
  const where = { kovoId: 'kovo0001', project: 'kovo-lab-app-a', deadline: NOW + 5_000 }
  return { proof: await probeLabSupabase(clock, engine, { ...where, ...probe }), state }
}

test('an empty list needs no spare account: Kovo makes one, checks with it, and removes it', async t => {
  const { proof, state } = await prove(t, {})
  assert.equal(proof.kind, 'proven', JSON.stringify(proof))
  assert.ok(
    proof.checks.some(c => c.tried.startsWith('the account Kovo made for this check with a wrong')),
  )
  assert.equal(state.made, 1)
  assert.equal(state.account, null)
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
  assert.equal(state.account, null)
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
  assert.deepEqual(account, { kind: 'own', hooks: [on('claims')] })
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

test('clean twin: a listed account is used, and none is made', async t => {
  const account = { email: 'ada@app-a.test', password: 'lab-ada' }
  const { state } = await booted(t, { supabase: { accounts: [account] } })
  assert.ok(
    !state.calls.some(
      cmd => cmd.includes('supabase_admin -d postgres') && cmd.includes('ON_ERROR_STOP'),
    ),
  )
})
