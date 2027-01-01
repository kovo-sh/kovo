/**
 * An app whose Auth hook refuses a sign-in without a member row, and whose listed account has one: the lab's credential checks
 * must still pass (`packages/cli/src/lab-supabase-checks.mjs`). Kovo's own account never has the row, as no trigger of the app
 * runs when it is made; the hook is marked stable, so Kovo does not count it among what would keep a trace. The hook's two
 * refusals are the ones the pinned Auth image gave. No Docker, no network.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import { probeLabSupabase } from '../packages/cli/src/lab-supabase-checks.mjs'
import { supabaseProbe } from '../packages/cli/src/lab-supabase.mjs'
import {
  checkAccountDatabase,
  databaseAnswer,
  gatewayStdout,
} from './helpers/lab-supabase-gateway.ts'
import { block, lab, NOW, override } from './helpers/lab-supabase-repo.mjs'

const ADA = { email: 'ada@app-a.test', password: '[redacted]' }
const HOOK = 'pg-functions://postgres/public/add_tenant'
/** What Auth answers when the hook has no member row for the user. */
const REFUSALS = {
  'returns an error': { status: 403, code: 'unknown', userId: null },
  'returns null claims': { status: 500, code: 'unexpected_failure', userId: null },
}
const ok = (stdout = '') => ({ code: 0, stdout, stderr: '' })

/** The checks of the lab. `members`: the emails with a member row; `tamper`: changes a gateway answer. */
async function prove(t, refusal, { members, tamper = a => a }) {
  const world = lab(t, block({ accounts: [ADA], auth: { hooks: { customAccessToken: HOOK } } }))
  const probe = supabaseProbe(world.repo, override(world).supabase)
  // `told` stays empty: the hook is stable, and the app has no other trigger on Auth's tables that would hear of the account.
  const database = checkAccountDatabase()
  const listed = { ...ADA, id: '11111111-1111-4111-8111-111111111111' }
  const engine = {
    kovoProject: 'kovo',
    compose: async () => assert.fail('the checks never run compose'),
    docker: async (args, options) => {
      if (args[0] === 'ps') return ok('db0001\n')
      if (args.includes('db0001'))
        return database.answer(args, options?.input) ?? databaseAnswer(args)
      const accounts = [listed, ...database.accounts]
      const stack = { ...probe.keys, now: NOW, accounts, emailSignIn: true }
      const { requests } = JSON.parse(String(options.input))
      const answers = JSON.parse(gatewayStdout(stack, options.input)).map((answer, i) => {
        const { path, body } = requests[i]
        const signedIn = path.startsWith('/auth/v1/token') && answer.status === 200
        return tamper(signedIn && !members.includes(JSON.parse(body).email) ? refusal : answer)
      })
      return ok(JSON.stringify(answers))
    },
  }
  let now = NOW
  const clock = { now: () => now, sleep: async ms => void (now += ms) }
  const where = { kovoId: 'kovo0001', project: 'kovo-lab-app-a', deadline: NOW + 5_000 }
  return probeLabSupabase(clock, engine, { ...where, ...probe })
}

for (const [what, refusal] of Object.entries(REFUSALS)) {
  test(`the listed account proves the lab where the app's hook ${what} for one without a member row`, async t => {
    const proof = await prove(t, refusal, { members: [ADA.email] })
    assert.equal(proof.kind, 'proven', proof.hint)
  })

  test(`clean twin: a hook that ${what} for the listed account too fails the check`, async t => {
    const proof = await prove(t, refusal, { members: [] })
    assert.equal(proof.kind, 'failed')
    assert.equal(proof.fixBy, 'compose_file')
    assert.match(proof.hint, /The app's own Auth hook \(.*add_tenant\) runs at every sign-in/)
  })
}

test('clean twin: a stack that takes forged tokens fails the check, whichever account signs in', async t => {
  const tamper = a => (/^PGRST30\d$/.test(a.code ?? '') ? { ...a, status: 200, code: null } : a)
  const everyone = [ADA.email, 'kovo-credential-check@kovo.test']
  const proof = await prove(t, REFUSALS['returns an error'], { members: everyone, tamper })
  assert.equal(proof.kind, 'failed')
  assert.match(proof.hint, /did not refuse a service_role token signed with the Supabase CLI's/)
})
