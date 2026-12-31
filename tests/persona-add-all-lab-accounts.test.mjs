/**
 * `kovo persona add --all-lab-accounts` (hermetic: the real CLI, a fake Kovo server that stores personas, temp dirs): one
 * command adds every account `.kovo/lab.json` lists, a second run adds only what is missing, one that fails stops none of
 * the others, and no password reaches the arguments, the output or an error.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { runCli } from '../packages/cli/src/cli.mjs'
import { labProjectName } from '../packages/cli/src/lab-boot.mjs'
import { planLabIdp, readLabSignIn } from '../packages/cli/src/lab-idp.mjs'
import { readLabSupabase } from '../packages/cli/src/lab-supabase-config.mjs'
import * as wire from '../packages/cli/src/wire.mjs'
import { listenDisposable } from './helpers/disposable.ts'
import { repeatedFacts } from './helpers/envelope-repeats.ts'
import { withMimic } from './helpers/lab-mimic-sign-in.mjs'

const PROJECT = '11111111-1111-4111-8111-111111111111'
const APP = 'http://app-a-web:3000'
const PASSWORDS = ['pw-ada-81f', 'pw-bob-22c', 'pw-eve-93d', 'pw-gus-07e']
const [ADA, BOB, EVE, GUS] = PASSWORDS
const LAB = {
  supabase: {
    accounts: [
      {
        ...{ email: 'Ada@app-a.test', password: ADA },
        persona: { tenant: 'org-a', privilege: 'admin', role: 'Boss' },
      },
      {
        ...{ email: 'bob@app-a.test', password: BOB, appMetadata: { role: 'admin' } },
        persona: { handle: 'bobby', tenant: 'org-a', privilege: 'member' },
      },
    ],
  },
  signIn: {
    google: { redirectUris: ['/auth/google/callback'] },
    accounts: [
      { email: 'ada@app-b.test', password: EVE, persona: { tenant: 'org-b' } },
      { email: 'gus@app-a.test', password: GUS, provider: 'google' },
    ],
    mail: [{ email: 'mia@app-a.test', via: 'mail-code', hint: 'Your code is' }],
  },
}

/**
 * A booted lab whose file is `lab`; `refuse` maps a handle to the server's words when it is registered. `add(flags, json, one)`: `one` is
 * the only account to add, by its own address and password.
 */
async function labOf(t, lab, refuse = new Map()) {
  const root = mkdtempSync(join(tmpdir(), 'kovo-all-accounts-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const [home, repo] = [join(root, 'home'), join(root, 'app-a')]
  mkdirSync(join(repo, '.kovo'), { recursive: true })
  mkdirSync(join(home, 'labs'), { recursive: true })
  const write = value => writeFileSync(join(repo, '.kovo', 'lab.json'), JSON.stringify(value))
  write(lab)
  const record = { projectId: PROJECT, origin: APP, hostPorts: [] }
  writeFileSync(join(home, 'labs', `${labProjectName(repo)}.json`), JSON.stringify(record))
  const names = new Map(Object.keys(wire.SERVER_FNS).map(name => [wire.serverFnId(name), name]))
  const personas = []
  const registered = []
  const { origin: url } = await listenDisposable(t, async (req, res) => {
    let body = ''
    for await (const chunk of req) body += chunk
    const name = names.get(new URL(req.url, 'http://x').pathname.split('/').at(-1))
    let answer = { result: { assets: [{ origin: APP, thirdParty: false }], personas } }
    if (name === 'registerPersona') {
      const { data } = wire.decodePayload(JSON.parse(body))
      if (refuse.has(data.handle)) answer = { error: { message: refuse.get(data.handle) } }
      else {
        registered.push(data)
        personas.push({ ...data, id: `id-${data.handle}`, secret: undefined, signInCheck: null })
        answer = { result: { id: `id-${data.handle}`, handle: data.handle } }
      }
    } else assert.equal(name, 'projectData', 'nothing else is changed')
    res.writeHead(200, { 'content-type': 'application/json' })
    res.end(JSON.stringify(wire.encodePayload(answer).t))
  })
  const add = async (flags = [], json = true, one = null) => {
    const at = ['--url', url, '--token', 'a'.repeat(64), '--dir', home, ...(json ? ['--json'] : [])]
    const which =
      one === null
        ? ['--all-lab-accounts']
        : ['--kind', 'login', '--email', one.email, '--secret-stdin']
    const argv = ['persona', 'add', ...which, ...flags, ...at]
    let out = ''
    const code = await runCli(argv, {
      ...{ env: {}, homedir: home, cwd: repo, sleep: async () => {} },
      ...{ stdout: s => (out += s), stderr: s => (out += s) },
      personaIo: {
        readStdin: async () =>
          one === null ? assert.fail('no password is read') : { kind: 'text', text: one.password },
        prompt: async () => assert.fail('no password is asked for'),
        fetch: async () => assert.fail('no other service is called'),
      },
    })
    for (const password of PASSWORDS) {
      assert.ok(!argv.join(' ').includes(password))
      assert.ok(!out.includes(password), out)
    }
    if (!json) return { code, out }
    const env = JSON.parse(out)
    assert.deepEqual(repeatedFacts(env), [], out)
    return { code, env, rows: env.data.accounts, out }
  }
  return { add, write, personas, registered, repo }
}

const results = rows => rows.map(r => [r.email, r.handle, r.result])

test('one command adds every account of the lab file, as its own entry says', async t => {
  const lab = await labOf(t, LAB)
  const { code, env, rows } = await lab.add(['--login-url', `${APP}/login`])
  assert.equal(code, 0, env.data.message)
  assert.deepEqual(results(rows), [
    ['ada@app-b.test', 'ada', 'added'],
    ['gus@app-a.test', 'gus', 'added'],
    ['mia@app-a.test', 'mia', 'added'],
    ['Ada@app-a.test', 'ada-app-a-test', 'added'],
    ['bob@app-a.test', 'bobby', 'added'],
  ])
  const sent = Object.fromEntries(lab.registered.map(r => [r.handle, r]))
  assert.deepEqual([sent.ada.secret, sent.ada.loginConfig.signInVia], [EVE, 'sso'])
  assert.deepEqual([sent.gus.secret, sent.gus.loginConfig.signInVia], [GUS, 'google'])
  assert.deepEqual(
    [sent.mia.loginConfig.signInVia, sent.mia.loginConfig.mailHint],
    ['mail-code', 'Your code is'],
  )
  const boss = sent['ada-app-a-test']
  assert.deepEqual(
    [boss.secret, boss.tenantRef, boss.privilege, boss.roleLabel, boss.loginConfig.signInVia],
    [ADA, 'org-a', 'admin', 'Boss', undefined],
  )
  assert.deepEqual([sent.bobby.tenantRef, sent.bobby.privilege], ['org-a', 'member'])
  for (const { loginConfig, originAllowlist } of lab.registered) {
    assert.equal(loginConfig.loginUrl, `${APP}/login`)
    assert.deepEqual(originAllowlist, [APP])
  }
  // Kovo reads no tenant or role out of the app's own words.
  assert.match(env.data.message, /no tenant or privilege for gus, mia:/)
  assert.match(env.remediation[0].command, /^kovo persona test ada gus mia ada-app-a-test bobby /)
})

test('a second run adds only what is missing and changes nothing else', async t => {
  const [ada, bob] = LAB.supabase.accounts
  const lab = await labOf(t, { supabase: { accounts: [ada] } })
  assert.deepEqual(results((await lab.add()).rows), [['Ada@app-a.test', 'ada', 'added']])
  const before = structuredClone(lab.personas)
  const moved = { ...ada, password: 'pw-ada-81f', persona: { ...ada.persona, tenant: 'org-z' } }
  lab.write({ supabase: { accounts: [moved, bob] } })
  const { code, env, rows } = await lab.add()
  assert.equal(code, 0)
  assert.deepEqual(results(rows), [
    ['Ada@app-a.test', 'ada', 'already_there'],
    ['bob@app-a.test', 'bobby', 'added'],
  ])
  assert.deepEqual([rows[0].tenantRef, rows[0].differs], ['org-a', ['tenant']])
  assert.ok(env.remediation.some(r => r.command?.startsWith('kovo persona remove ada ')))
  assert.deepEqual(lab.personas.slice(0, 1), before)
  assert.equal(lab.registered.length, 2)
  const third = await lab.add()
  assert.deepEqual([third.code, lab.registered.length], [0, 2])
  assert.deepEqual(
    third.rows.map(r => r.result),
    ['already_there', 'already_there'],
  )
})

test('one account the server refuses stops none of the others, and its password stays hidden', async t => {
  const refuse = new Map([['ada-app-a-test', `the secret ${ADA} is not accepted`]])
  const lab = await labOf(t, LAB, refuse)
  const { code, env, rows } = await lab.add()
  assert.deepEqual([code, env.status], [1, 'error'])
  assert.deepEqual(
    rows.map(r => r.result),
    ['added', 'added', 'added', 'failed', 'added'],
  )
  assert.match(rows[3].reason, /the secret \[redacted\] is not accepted/)
  assert.match(env.data.message, /^Added 4 of the 5 accounts.*Not added: Ada@app-a\.test/)
  const human = await lab.add([], false)
  assert.match(human.out, /Not added: Ada@app-a\.test \(.*\[redacted\] is not accepted/)
  refuse.clear()
  const again = await lab.add()
  assert.equal(again.code, 0)
  assert.deepEqual(
    again.rows.filter(r => r.result === 'added').map(r => r.handle),
    ['ada-app-a-test'],
  )
})

test('an address both signIn and supabase list is one account, with the labels of either', async t => {
  const lab = await labOf(t, {
    signIn: {
      google: { redirectUris: ['/cb'] },
      accounts: [{ email: 'ada@app-a.test', password: GUS }],
    },
    supabase: LAB.supabase,
  })
  const { rows } = await lab.add()
  assert.deepEqual(
    rows.map(r => [r.handle, r.tenantRef, r.privilege]),
    [
      ['ada', 'org-a', 'admin'],
      ['bobby', 'org-a', 'member'],
    ],
  )
  assert.deepEqual(
    [lab.registered[0].secret, lab.registered[0].loginConfig.signInVia],
    [GUS, 'sso'],
  )
})

test('two accounts with one handle: the second is refused by name, not renamed', async t => {
  const persona = { handle: 'ada' }
  const accounts = [
    { email: 'a@app-a.test', password: ADA, persona },
    { email: 'b@app-a.test', password: BOB, persona },
  ]
  const { rows } = await (await labOf(t, { supabase: { accounts } })).add()
  assert.deepEqual(
    rows.map(r => r.result),
    ['added', 'failed'],
  )
  assert.match(rows[1].reason, /handle ada.*persona\.handle/)
})

test('a flag of one account, an empty lab file and a wrong `persona` add nothing', async t => {
  const lab = await labOf(t, {})
  const none = await lab.add()
  assert.equal(none.code, 8)
  assert.equal(
    none.env.data.message,
    '.kovo/lab.json lists no accounts: --all-lab-accounts adds those of `signIn.accounts`, `signIn.mail`, `supabase.accounts`, ' +
      '`firebase.accounts`, `neon.auth.accounts` and `workos.accounts`. Add any other account by itself.',
  )
  const one = await lab.add(['--tenant', 'org-a'])
  assert.equal(one.code, 8)
  assert.match(one.out, /--tenant is about one account/)
  const [ada] = LAB.supabase.accounts
  lab.write({ supabase: { accounts: [{ ...ada, persona: { privilege: 'boss' } }] } })
  const wrong = await lab.add()
  assert.equal(wrong.code, 1)
  assert.match(wrong.out, /supabase\.accounts\[0\]\.persona\.privilege must be one of viewer/)
  assert.equal(lab.registered.length, 0)
})

test('`persona` is for Kovo alone: neither the sign-in fake nor Supabase Auth is given it', async t => {
  const { repo } = await labOf(t, LAB)
  const signIn = readLabSignIn(repo)
  assert.equal(signIn.kind, 'on')
  writeFileSync(
    join(repo, '.kovo', '.env'),
    'KOVO_GOOGLE_CLIENT_ID=a\nKOVO_GOOGLE_CLIENT_SECRET=b\n',
  )
  assert.ok(!JSON.stringify(planLabIdp(repo, signIn, [APP]).accounts).includes('persona'))
  const supabase = readLabSupabase(repo, signIn, ['app-a-supabase'])
  assert.equal(supabase.kind, 'on', supabase.reason)
  assert.ok(!JSON.stringify(supabase.accounts).includes('persona'))
})

test('the accounts of the firebase block are added as password accounts; a disabled one is left out', async t => {
  const persona = { tenant: 'org-a', privilege: 'admin' }
  const accounts = [
    { email: 'Ada@app-a.test', password: ADA, id: 'ada', persona },
    { email: 'bob@app-a.test', password: BOB },
    { email: 'gone@app-a.test', password: EVE, disabled: true },
  ]
  const firebase = { projectId: 'app-a', webKey: `AIza${'Ab1_-'.repeat(7)}`, accounts }
  const lab = await labOf(t, { firebase })
  const { code, rows } = await lab.add()
  assert.equal(code, 0)
  assert.deepEqual(results(rows), [
    ['Ada@app-a.test', 'ada', 'added'],
    ['bob@app-a.test', 'bob', 'added'],
  ])
  const [ada, bob] = lab.registered
  assert.deepEqual([ada.secret, ada.tenantRef, ada.privilege], [ADA, 'org-a', 'admin'])
  assert.deepEqual([bob.secret, bob.loginConfig.signInVia], [BOB, undefined])
  lab.write({ firebase: { ...firebase, accounts: [{ ...accounts[0], persona: { boss: true } }] } })
  assert.match((await lab.add()).out, /firebase\.accounts\[0\]\.persona has \\?"boss/)
})

test('the accounts of the neon block are added as password accounts', async t => {
  const persona = { tenant: 'org-a', privilege: 'admin' }
  const accounts = [
    { email: 'Ada@app-a.test', password: ADA, persona },
    { email: 'bob@app-a.test', password: BOB, role: 'admin' },
  ]
  const auth = { organizations: true, accounts }
  const lab = await labOf(t, { neon: { database: 'postgres://app:lab@db:5432/app', auth } })
  const { code, rows } = await lab.add()
  assert.equal(code, 0)
  assert.deepEqual(results(rows), [
    ['Ada@app-a.test', 'ada', 'added'],
    ['bob@app-a.test', 'bob', 'added'],
  ])
  const [ada] = lab.registered
  assert.deepEqual([ada.secret, ada.tenantRef, ada.privilege], [ADA, 'org-a', 'admin'])
})

test("the accounts of the lab's WorkOS are added with their tenant, and sign in on its page", async t => {
  const persona = { tenant: 'org-a', privilege: 'owner' }
  const accounts = [
    { email: 'ada@app-a.test', password: ADA, persona },
    { email: 'bob@app-a.test', password: BOB, persona: { tenant: 'org-b' } },
  ]
  const lab = await labOf(t, { workos: { redirectUris: ['/callback'], accounts } })
  const { code, rows } = await lab.add()
  assert.equal(code, 0)
  assert.deepEqual(results(rows), [
    ['ada@app-a.test', 'ada', 'added'],
    ['bob@app-a.test', 'bob', 'added'],
  ])
  assert.deepEqual(
    lab.registered.map(one => [
      ...[one.secret, one.tenantRef, one.privilege, one.loginConfig.signInVia],
    ]),
    [
      [ADA, 'org-a', 'owner', 'sso'],
      [BOB, 'org-b', null, 'sso'],
    ],
  )
})

test('the accounts of a second sign-in service are added, for the own form of the app or for the page of the lab', async t => {
  const accounts = [
    { email: 'Ada@app-a.test', password: ADA, persona: { tenant: 'org-a', privilege: 'admin' } },
    { email: 'bob@app-a.test', password: BOB, persona: { tenant: 'org-a', privilege: 'member' } },
  ]
  for (const [signInVia, stored, ada] of [
    ['form', undefined, EVE],
    ['sso', 'sso', ADA],
  ])
    await t.test(signInVia, async t => {
      withMimic(t, signInVia)
      // An address that another block lists too: the page of the lab goes first, with the password it knows.
      const supabase = { accounts: [{ email: 'ada@app-a.test', password: EVE }] }
      const lab = await labOf(t, { supabase, mimic: { host: 'api.mimic.test', accounts } })
      const { code, env, rows } = await lab.add()
      assert.equal(code, 0, env.data.message)
      assert.deepEqual(
        rows.map(({ handle, result, tenantRef, privilege }) => [
          ...[handle, result, tenantRef, privilege],
        ]),
        [
          ['ada', 'added', 'org-a', 'admin'],
          ['bob', 'added', 'org-a', 'member'],
        ],
      )
      assert.deepEqual(
        lab.registered.map(({ secret, loginConfig }) => [secret, loginConfig.signInVia]),
        [
          [ada, stored],
          [BOB, stored],
        ],
      )

      // One added by itself signs in there too, unless the command says otherwise.
      lab.personas.length = 0
      const one = { email: 'BOB@app-a.test', password: BOB }
      const alone = await lab.add(['--handle', 'bob'], true, one)
      assert.equal(alone.code, 0, alone.out)
      assert.equal(lab.registered.at(-1).loginConfig.signInVia, stored)
      const because = /sign-in provider, because `mimic\.accounts` in \.kovo\/lab\.json lists it/
      assert.equal(because.test(alone.env.data.message), signInVia === 'sso')
      const byForm = ['--handle', 'bob-form', '--sign-in-via', 'form']
      assert.equal((await lab.add(byForm, true, one)).code, 0)
      assert.equal(lab.registered.at(-1).loginConfig.signInVia, undefined)

      lab.write({})
      assert.match(
        (await lab.add()).out,
        /`firebase\.accounts`, `neon\.auth\.accounts`, `workos\.accounts` and `mimic\.accounts`\./,
      )
      lab.write({ mimic: { accounts: 'x' } })
      const before = lab.registered.length
      assert.match((await lab.add()).out, /mimic\.accounts must be a list/)
      const unread = await lab.add(['--handle', 'bob-again'], true, one)
      assert.equal(/mimic\.accounts must be a list/.test(unread.out), signInVia === 'sso')
      assert.equal(lab.registered.length, signInVia === 'sso' ? before : before + 1)
    })
})
