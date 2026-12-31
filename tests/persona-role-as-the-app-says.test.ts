/**
 * `kovo persona test` shows whom the app itself says each account is (the CLI, the server's check and a loopback app; only the
 * transport between CLI and server is a stand-in):
 *   - one short line per account in the app's own words, next to the labels it was added with, so swapped roles show;
 *   - a warning when accounts with different labels get the same answer about themselves, apart from what names each of them;
 *   - a page that does not show who is signed in is said to, with the way to name one that does;
 *   - no secret, and nothing a signed-out visitor gets too, is in the answer.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { pathToFileURL } from 'node:url'
import { appSays } from '../src/server/boundary/auth/what-the-app-says.ts'
import { testPersonaAuth } from '../src/server/boundary/auth/persona-auth-probe.ts'
import { createProjectPersona, listProjectPersonas } from '../src/server/boundary/custody/vault.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import { Store } from '../src/server/store.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { repeatedFacts } from './helpers/envelope-repeats.ts'
import { withEnv } from './helpers/with-env.ts'

const load = (file: string) =>
  import(pathToFileURL(join(import.meta.dirname, '..', 'packages', 'cli', 'src', file)).href)
const { runCli } = await load('cli.mjs')
const wire = await load('wire.mjs')

type Privilege = 'member' | 'admin' | 'owner'
/** How an account is added, and what the app answers it. */
interface Account {
  readonly tenant: string
  readonly privilege: Privilege
  readonly answer: object | string
}

const tokenOf = (handle: string) => `tok_${handle}_9fK2mQ7xLp4RzW8s`
const reply = (body: object | string) =>
  typeof body === 'string'
    ? ({ type: 'text/html', text: body } as const)
    : ({ type: 'application/json', text: JSON.stringify(body) } as const)

/** `kovo persona test` of `accounts`, each a token account, on `path`. */
async function personaTest(
  t: TestContext,
  accounts: Record<string, Account>,
  options: { readonly json?: boolean; readonly signedOut?: object | string } = {},
) {
  const { json = true, signedOut } = options
  const { origin } = await listenDisposable(t, (req, res) => {
    const known = Object.keys(accounts).find(
      handle => req.headers.authorization === `Bearer ${tokenOf(handle)}`,
    )
    const body = known === undefined ? signedOut : accounts[known]!.answer
    const { type, text } = reply(body ?? { error: 'sign in' })
    res.writeHead(body === undefined ? 401 : 200, { 'content-type': type }).end(text)
  })
  const env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
  t.after(() => env[Symbol.dispose]())
  const dir = mkdtempSync(join(tmpdir(), 'kovo-app-says-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const storage = new Store(dir)
  t.after(() => storage.close())
  const { id: projectId } = storage.createProject({
    ...{ requestId: randomUUID(), name: 'App A', seeds: [origin], environment: 'local-lab' },
  })
  for (const [handle, { tenant, privilege }] of Object.entries(accounts))
    createProjectPersona(storage, {
      ...{ requestId: randomUUID(), projectId, handle, roleLabel: privilege, privilege },
      ...{ secret: tokenOf(handle), authKind: 'bearer', originAllowlist: [origin] },
      ...{ canaryMarkers: [], tenantRef: tenant },
    })
  const broker = new RequestBroker({ rejectUnauthorized: false })
  const names = new Map(Object.keys(wire.SERVER_FNS).map(name => [wire.serverFnId(name), name]))
  const { origin: url } = await listenDisposable(t, async (req, res) => {
    let text = ''
    for await (const chunk of req) text += chunk
    const name = names.get(new URL(req.url!, 'http://x').pathname.split('/').at(-1)!)
    const result =
      name === 'testPersonaAuthAction'
        ? await testPersonaAuth(storage, broker, wire.decodePayload(JSON.parse(text)).data)
        : { personas: listProjectPersonas(storage, projectId) }
    res.writeHead(200, { 'content-type': 'application/json' })
    res.end(JSON.stringify(wire.encodePayload({ result }).t))
  })
  let stdout = ''
  const at = ['--project', projectId, '--url', url, '--token', 'a'.repeat(64), '--dir', dir]
  const named = ['--verify-path', '/api/me', ...(json ? ['--json'] : [])]
  await runCli(['persona', 'test', ...Object.keys(accounts), ...at, ...named], {
    ...{ env: {}, homedir: dir, cwd: dir, sleep: async () => {} },
    ...{ stdout: (chunk: string) => (stdout += chunk), stderr: () => {} },
  })
  for (const handle of Object.keys(accounts)) assert.ok(!stdout.includes(tokenOf(handle)), stdout)
  if (!json) return { stdout, message: stdout, lines: [], fixes: [], status: '' }
  const { status, data, remediation } = JSON.parse(stdout)
  assert.deepEqual(repeatedFacts(JSON.parse(stdout)), [], stdout)
  const lines: (string | undefined)[] =
    data.checks?.map((c: { appSays?: string }) => c.appSays) ?? []
  return { stdout, message: data.message as string, lines, fixes: remediation, status }
}

const user = (id: number, name: string, role: string, org = 'Org A') => ({
  ...{ id, email: `${name}@app-a.test`, name, role, org: { name: org } },
})
const SAME = /get the same answer about themselves/

test('swapped roles in the test data show next to the labels the accounts were added with', async t => {
  const { lines, message, status } = await personaTest(t, {
    ada: { tenant: 'org-a', privilege: 'admin', answer: user(1, 'ada', 'MEMBER') },
    bob: { tenant: 'org-a', privilege: 'member', answer: user(2, 'bob', 'ADMIN') },
  })
  assert.equal(status, 'ok')
  assert.match(lines[0]!, /^ada \(added as org-a, admin\): .*role: MEMBER/)
  assert.match(lines[1]!, /^bob \(added as org-a, member\): .*role: ADMIN/)
  for (const line of lines) assert.ok(line!.length < 200 && !line!.includes('\n'), String(line))
  assert.match(message, /Compare what the app says of each account with how you added it/)
  assert.doesNotMatch(message, SAME)
})

test('one account alone gets its line too', async t => {
  const { message, fixes } = await personaTest(t, {
    ada: { tenant: 'org-a', privilege: 'owner', answer: user(1, 'ada', 'viewer') },
  })
  assert.match(message, /The app says of ada \(added as org-a, owner\): .*role: viewer/)
  assert.deepEqual(fixes, [])
})

test('accounts with different roles and the same answer but for their names are warned about', async t => {
  const { message, fixes, status } = await personaTest(t, {
    ada: { tenant: 'org-a', privilege: 'admin', answer: user(1, 'ada', 'member') },
    bob: { tenant: 'org-a', privilege: 'member', answer: user(2, 'bob', 'member') },
  })
  assert.equal(status, 'ok', 'both do sign in')
  assert.match(
    message,
    /ada \(added as org-a, admin\) and bob \(added as org-a, member\) get the same answer.*\/api\/me, apart from .*\(id, email, name\)/,
  )
  assert.match(fixes[0].command, /persona test ada bob .*--verify-path '\/<path>'/)
})

test('so are accounts of different tenants that the app puts in one', async t => {
  const { message } = await personaTest(t, {
    ada: { tenant: 'org-a', privilege: 'member', answer: user(1, 'ada', 'member') },
    bob: { tenant: 'org-b', privilege: 'member', answer: user(2, 'bob', 'member') },
  })
  assert.match(message, SAME)
  const apart = await personaTest(t, {
    ada: { tenant: 'org-a', privilege: 'member', answer: user(1, 'ada', 'member') },
    bob: { tenant: 'org-b', privilege: 'member', answer: user(2, 'bob', 'member', 'Org B') },
  })
  assert.doesNotMatch(apart.message, SAME)
})

test('a display name that is nothing like the handle is no difference once three accounts show it', async t => {
  const as = (id: number, handle: string, name: string, role: string, org?: string) => ({
    ...{ ...user(id, handle, role, org), name },
  })
  const { message } = await personaTest(t, {
    ada: { tenant: 'org-a', privilege: 'admin', answer: as(1, 'ada', 'Grace Hopper', 'member') },
    bob: { tenant: 'org-a', privilege: 'member', answer: as(2, 'bob', 'Alan Turing', 'member') },
    cy: { tenant: 'org-b', privilege: 'member', answer: as(3, 'cy', 'Edsger D', 'member', 'B') },
  })
  assert.match(message, /ada \(.*\) and bob \([^)]*\) get the same answer/)
})

test('a first page with name, role and company in one text tells two accounts apart', async t => {
  const as = (privilege: 'admin' | 'member', name: string, role: string) => ({
    ...{ tenant: 'acme', privilege },
    answer: `<title>App A</title><header>${name}@app-a.test (${role}, Acme)</header><main>Orders</main>`,
  })
  const { lines, message, fixes } = await personaTest(t, {
    ada: as('admin', 'ada', 'Admin'),
    bob: as('member', 'bob', 'Member'),
  })
  assert.match(lines[0]!, /^ada .*\(Admin, Acme\)/)
  assert.match(lines[1]!, /^bob .*\(Member, Acme\)/)
  assert.doesNotMatch(message, SAME)
  assert.deepEqual(fixes, [])
  const wrong = await personaTest(t, {
    ada: as('admin', 'ada', 'Member'),
    bob: as('member', 'bob', 'Member'),
  })
  assert.match(wrong.message, SAME)
})

test('two accounts that are the same user are told so', async t => {
  const answer = { email: 'root@app-a.test', user: { login: 'root' }, role: 'admin' }
  // Without an id the page cannot be compared by it: only the whole answer tells.
  const plain = await personaTest(t, {
    root: { tenant: 'org-a', privilege: 'admin', answer },
    bob: { tenant: 'org-b', privilege: 'member', answer },
  })
  assert.match(
    plain.message,
    /root \(added as org-a, admin\) and bob \(added as org-b, member\) get the same answer about themselves from GET \S+\/api\/me\. /,
  )
  // With one, the duplicate advice says it, once.
  const byId = await personaTest(t, {
    ada: { tenant: 'org-a', privilege: 'admin', answer: { id: 7, ...answer } },
    bob: { tenant: 'org-b', privilege: 'member', answer: { id: 7, ...answer } },
  })
  assert.match(byId.message, /Same account as another persona: ada, bob/)
  assert.doesNotMatch(byId.message, SAME)
})

test('an account named like its role is not taken for its own name', async t => {
  const { message } = await personaTest(t, {
    admin: { tenant: 'org-a', privilege: 'admin', answer: user(1, 'admin', 'admin') },
    member: { tenant: 'org-a', privilege: 'member', answer: user(2, 'member', 'member') },
  })
  assert.doesNotMatch(message, SAME)
})

test('a page that greets the account names it, although its tenant has the same name in it', async t => {
  const page = (name: string) => `<h1>App A</h1><p>Signed in as ${name}</p>`
  const { lines, message } = await personaTest(t, {
    ada: { tenant: 'user-ada', privilege: 'member', answer: page('ada') },
    bob: { tenant: 'user-bob', privilege: 'member', answer: page('bob') },
  })
  assert.match(lines[0]!, /^ada \(added as user-ada, member\): .*"Signed in as ada"/)
  assert.match(lines[1]!, /^bob \(added as user-bob, member\): .*"Signed in as bob"/)
  assert.doesNotMatch(message, /does not show who is signed in/)
})

test('a tenant that has the name of the account in it still tells two accounts apart', async t => {
  const { message } = await personaTest(t, {
    ada: {
      tenant: 'user-ada',
      privilege: 'member',
      answer: { ...user(1, 'ada', 'member'), org: 'user-ada' },
    },
    bob: {
      tenant: 'user-bob',
      privilege: 'member',
      answer: { ...user(2, 'bob', 'member'), org: 'user-bob' },
    },
  })
  assert.doesNotMatch(message, SAME)
})

test('a profile page whose fields hold the address names the account, but no hidden or password field does', async t => {
  const page = (fields: string) => `<title>App A</title><form><label>Email</label>${fields}</form>`
  const holding = (as: string) => (name: string) =>
    page(`<input ${as} name="email" value="${name}&#64;app-a.test">`)
  const test = (answer: (name: string) => string) =>
    personaTest(t, {
      ada: { tenant: 'org-a', privilege: 'member', answer: answer('ada') },
      bob: { tenant: 'org-a', privilege: 'member', answer: answer('bob') },
    })
  for (const as of ['type="email"', 'type="TEXT" disabled', '']) {
    const { lines, message } = await test(holding(as))
    assert.match(lines[0]!, /^ada \(.*"Email", "ada@app-a\.test"/)
    assert.doesNotMatch(message, /does not show who is signed in/)
  }
  for (const as of ['type="hidden"', 'type="password"', 'type="email" hidden']) {
    const { stdout, message } = await test(holding(as))
    assert.match(message, /does not show who is signed in/, as)
    assert.doesNotMatch(stdout, /ada@|ada&/)
  }
})

test('a page that says nothing about the user is said to, with how to name one that does', async t => {
  for (const answer of [
    { ok: true },
    '<title>App A</title><h1>Welcome back</h1><p>3 open tasks</p>',
  ]) {
    const { lines, message, fixes } = await personaTest(t, {
      ada: { tenant: 'org-a', privilege: 'admin', answer },
      bob: { tenant: 'org-b', privilege: 'member', answer },
    })
    assert.deepEqual(lines, [undefined, undefined])
    assert.match(
      message,
      /\/api\/me does not show who is signed in, so check yourself that ada and bob have/,
    )
    assert.doesNotMatch(message, SAME)
    assert.match(fixes[0].message, /Name a path that shows who is signed in/)
  }
})

test('a page tells what stands next to the name, without scripts and what everybody sees', async t => {
  const page = (name: string, role: string) =>
    `<title>App A</title><script>var secret = 'x'</script><nav>Home</nav>
     <div class="user"><b>${name.toUpperCase()} Lovelace</b><i>${role} &amp; reviewer</i><a>Sign out</a></div>`
  const { stdout } = await personaTest(
    t,
    { ada: { tenant: 'org-a', privilege: 'admin', answer: page('ada', 'Editor') } },
    { json: false, signedOut: '<title>App A</title><nav>Home</nav><a>Sign in</a>' },
  )
  assert.match(
    stdout,
    /The app says of ada \(added as org-a, admin\): "ADA Lovelace", "Editor & reviewer", "Sign out"/,
  )
  assert.doesNotMatch(stdout, /var secret|"Home"|"App A"/)
})

test('a value that may be a secret is never shown, and dates say nothing', async t => {
  const hidden = 'Zk4nQ8vT2xR6bM1cYw7p'
  const answer = { ...user(1, 'ada', 'admin'), calendar: hidden, joined: '2026-12-28T10:00:00Z' }
  const { stdout } = await personaTest(
    t,
    {
      ada: { tenant: 'org-a', privilege: 'admin', answer: { ...answer, echo: tokenOf('ada') } },
      bob: { tenant: 'org-a', privilege: 'member', answer: user(2, 'bob', 'member') },
    },
    { json: false },
  )
  assert.ok(!stdout.includes(hidden) && !stdout.includes('2026-12-28T10'), stdout)
  assert.match(stdout, /\nada \(added as org-a, admin\): .*role: admin/)
})

/** What the app says of an account in `said`, as Kovo would show it; null for what it holds back. */
function shownOf(said: string, redirectPath: string | null = null): (string | null)[] {
  const persona = {
    ...{ id: 'p-1', handle: 'ada', roleLabel: 'member', authKind: 'bearer', headerName: null },
    ...{ originAllowlist: [], canaryMarkers: [], secret: 'pass' },
  } as unknown as ResolvedPersona
  const answer = (body: object, leadsTo: string | null) => ({
    ...{ status: 200, redirectPath: leadsTo, throttled: null },
    body: { kind: 'complete', text: JSON.stringify(body) } as const,
  })
  const seen = { account: [answer({ said }, redirectPath)], nobody: [answer({}, null)] } as const
  const { facts } = appSays(seen, persona, 'application/json')
  return facts.map(fact => fact.text)
}

test('an address with a part that may be a secret is held back, wherever that part stands', () => {
  const token = 'Zk4nQ8vT2xR6bM1cYw7p'
  const base64 = 'Zk4nQ8vT/2xR6bM1+cYw7pLd9=='
  for (const address of [
    `https://app-a.test/calendar/${token}/feed.ics`,
    `https://app-a.test:3000/calendar/${token}.ics`,
    `webcal://app-a.test/${token}`,
    `/invite/${token}`,
    `https://app-a.test/join?team=blue&code=${token}`,
    `https://app-a.test/join?${token}`,
    `https://app-a.test/join?code=${base64}`,
    `https://app-a.test/join?code=${encodeURIComponent(base64)}`,
    `https://app-a.test/files/${encodeURIComponent(base64)}/raw`,
    `https://app-a.test/join#${token}`,
    `https://app-a.test/#/join/${token}`,
    `https://app-a.test/#code=${token}&team=blue`,
    `https://${token}@app-a.test/feed`,
    `https://ada:short@app-a.test/feed`,
    `https://${token}.hooks.app-a.test/in`,
    `https://app-a.test/login?next=https://app-a.test/invite/${token}`,
    `https://app-a.test/login?next=${encodeURIComponent(`/invite/${token}?team=blue`)}`,
    `https://app-a.test/login?next=${encodeURIComponent(encodeURIComponent(`/invite/${token}`))}`,
    `mailto:in-${token}@app-a.test`,
    `Your calendar: (https://app-a.test/calendar/${token}), keep it`,
  ])
    assert.deepEqual(shownOf(address), [null], address)
  assert.deepEqual(shownOf('ok', `/invite/${token}?s=1`), [null, 'ok'])
})

test('an ordinary address is shown whole', () => {
  for (const address of [
    'https://app-a.test/org-a/settings',
    'http://localhost:3000/org-a/settings/members?page=2&sort=name#top',
    'https://app-1.preview.app-a.test:8443/teams/42/home',
    'https://ada@app-a.test/avatars/ada%20l.png',
    'https://app-a.test/login?next=%2Forg-a%2Fhome%3Ftab%3D2',
    '/org-a/projects/17/edit',
    'bob@app-1.staging.app-a.test',
    'Team page: https://app-a.test/teams/blue, 100% done',
  ])
    assert.deepEqual(shownOf(address), [address])
})

test('the name of a field is judged like a value', async t => {
  const token = 'Zk4nQ8vT2xR6bM1cYw7p'
  const as = (role: string) => ({
    ...{
      email: 'ada@app-a.test',
      invites: { [token]: role },
      [`https://app-a.test/i/${token}`]: 1,
    },
    ...{ [tokenOf('ada')]: 'mine', team: { address1: { street_name: 'Elm' } } },
  })
  for (const json of [true, false]) {
    const { stdout } = await personaTest(
      t,
      {
        ada: { tenant: 'org-a', privilege: 'admin', answer: as('editor') },
        bob: { tenant: 'org-a', privilege: 'member', answer: as('viewer') },
      },
      { json },
    )
    assert.ok(!stdout.includes(token), stdout)
    assert.match(stdout, /ada \(added as org-a, admin\): .*invites\.\[hidden\]: editor/)
    // Keys that are plain one by one stay, however long they are together.
    assert.match(stdout, /team\.address1\.street_name: Elm/)
  }
})

test("a field that is named by the account's sign-in name shows its handle, on one line", () => {
  const persona = {
    ...{ id: 'p-1', handle: 'ada', roleLabel: 'member', authKind: 'login', headerName: null },
    ...{ originAllowlist: [], canaryMarkers: [], secret: 'pass' },
    loginConfig: { adapter: 'browser_session', email: 'Ada.Lovelace@app-a.test' },
  } as unknown as ResolvedPersona
  const text = JSON.stringify({
    roles: { 'ada.lovelace@app-a.test': 'owner', '[persona:ada:secret]': 'lead' },
    ...{ '[redacted]': 'x', 'two\n\u001b[2Jlines': 'y' },
  })
  const answerOf = (text: string) => ({
    ...{ status: 200, redirectPath: null, throttled: null },
    body: { kind: 'complete', text } as const,
  })
  const { facts } = appSays(
    { account: [answerOf(text)], nobody: [answerOf('{}')] },
    persona,
    'application/json',
  )
  assert.deepEqual(
    facts.map(({ name, text }) => [name, text]),
    [
      ['roles.ada', 'owner'],
      ['roles.ada', 'lead'],
      ['[hidden]', 'x'],
      ['two [2Jlines', 'y'],
    ],
  )
})

test('the sign-in name shows as the handle, and only what stays the same and nobody else gets counts', () => {
  const persona = {
    ...{ id: 'p-1', handle: 'billing-1', roleLabel: 'member', authKind: 'login', headerName: null },
    ...{ originAllowlist: [], canaryMarkers: [], secret: 'pass' },
    loginConfig: { adapter: 'browser_session', email: 'Ada.Lovelace@app-a.test' },
  } as unknown as ResolvedPersona
  const answer = (body: object, redirectPath: string | null = null) => ({
    ...{
      status: 200,
      redirectPath,
      body: { kind: 'complete', text: JSON.stringify(body) } as const,
    },
    throttled: null,
  })
  const me = (request: number) => ({
    // The broker has taken the sign-in name out where the app writes it as Kovo typed it.
    ...{ email: '[persona:billing-1:secret]', login: 'ada.lovelace@app-a.test', request },
    ...{ name: 'Ada Lovelace', role: 'owner', region: 'eu', token: '[redacted]' },
  })
  const { facts } = appSays(
    {
      account: [answer(me(1), '/org-a/home?s=1'), answer(me(2), '/org-a/home?s=1')],
      nobody: [answer({ region: 'eu' })],
    },
    persona,
    'application/json',
  )
  assert.deepEqual(
    facts.map(({ name, text, own }) => [name, text, own]),
    [
      ['address', '/org-a/home', false],
      ['email', 'billing-1', true],
      ['login', 'billing-1', true],
      ['name', 'Ada Lovelace', true],
      ['role', 'owner', false],
    ],
  )
})

/** What Kovo reads of olga, the owner, in a JSON answer: each fact as `name=text`, and whether the page only lists others. */
function readOf(json: object | string, signedOut: object = {}) {
  const persona = {
    ...{ id: 'p-1', handle: 'olga', roleLabel: 'owner', authKind: 'login', headerName: null },
    ...{ originAllowlist: [], canaryMarkers: [], secret: 'pass', privilege: 'owner' },
    loginConfig: { adapter: 'browser_session', email: 'olga@app-a.test' },
  } as unknown as ResolvedPersona
  const answer = (body: object | string) => ({
    ...{ status: 200, redirectPath: null, throttled: null },
    body: { kind: 'complete', text: reply(body).text } as const,
  })
  const seen = { account: [answer(json)], nobody: [answer(signedOut)] } as const
  const { facts, listsOthers } = appSays(seen, persona, reply(json).type)
  return {
    facts: facts.map(({ name, text }) => (name === null ? text : `${name}=${text}`)),
    listsOthers,
  }
}

const person = (name: string, role: string) => ({
  ...{ name, email: `${name}@app-a.test`, team: { role } },
})
const [OLGA, MAX, PIA] = [person('olga', 'owner'), person('max', 'manager'), person('pia', 'cook')]
const OLGA_SAYS = ['name=olga', 'email=olga', 'team.role=owner']

test("of a list of people only the account's own entry counts, wherever it stands", () => {
  for (const list of [
    [OLGA, MAX, PIA],
    [MAX, PIA, OLGA],
  ]) {
    assert.deepEqual(readOf(list), { facts: OLGA_SAYS, listsOthers: false })
    const { facts } = readOf({ members: list })
    assert.deepEqual(
      facts,
      OLGA_SAYS.map(fact => `members.${fact}`),
    )
  }
  assert.deepEqual(readOf([MAX, PIA]), { facts: [], listsOthers: true })
  // The id is the team's, not that of whoever is signed in.
  const team = readOf({ id: 't-1', name: 'Bright Bakery', members: [MAX, PIA] })
  assert.deepEqual(team, { facts: ['id=t-1', 'name=Bright Bakery'], listsOthers: true })
})

test("of a table or list in a page only the account's own row counts, wherever it stands", () => {
  const cells = (name: string, role: string) => [name, `${name}@app-a.test`, role]
  const [olga, max, pia] = [cells('olga', 'Owner'), cells('max', 'Manager'), cells('pia', 'Cook')]
  const table = (rows: string[][], end = '</tr>') =>
    `<table><thead><tr><th>Name<th>Email<th>Role</tr></thead><tbody>${rows
      .map(row => `<tr>${row.map(cell => `<td>${cell}</td>`).join('')}${end}`)
      .join('')}</tbody></table>`
  const list = (rows: string[][]) =>
    `<ul>${rows.map(row => `<li>${row.map(cell => `<b>${cell}</b>`).join(' ')}`).join('')}</ul>`
  const page = (people: string) => `<h1>Team</h1>${people}<p>3 seats</p>`
  const own = { facts: ['Team', 'olga', 'olga', 'Owner', '3 seats'], listsOthers: false }
  for (const rows of [
    [olga, max, pia],
    [max, pia, olga],
  ])
    for (const people of [table(rows), table(rows, ''), list(rows)])
      assert.deepEqual(readOf(page(people)), own, people)
  for (const people of [table([max, pia]), list([max, pia])]) {
    const none = { facts: ['Team', '3 seats'], listsOthers: true }
    assert.deepEqual(readOf(page(people)), none, people)
  }
  // A table inside the row of another one is judged by itself.
  const nested = `<table><tr><td>Menu</td></tr><tr><td>${table([max, olga])}</td></tr></table>`
  assert.deepEqual(readOf(nested).facts, ['olga', 'olga', 'Owner'])
})

test('a page keeps what is no list of people: labels with their values, and a menu', () => {
  const row = (label: string, value: string) => `<tr><td>${label}</td><td>${value}</td></tr>`
  const labels = row('Email', 'olga@app-a.test') + row('Role', 'Owner')
  const boss = row('Reports to', 'max@app-a.test')
  const { facts } = readOf(`<table>${labels}${boss}</table>`)
  assert.deepEqual(facts, ['Email', 'olga', 'Role', 'Owner'])
  const menu = readOf('<ul><li>Orders</li><li>Settings</li></ul><p>olga</p><i>Owner</i>')
  assert.deepEqual(menu.facts, ['Orders', 'Settings', 'olga', 'Owner'])
})

const items = (...texts: string[]) => `<ul>${texts.map(text => `<li>${text}</li>`).join('')}</ul>`

test('a list with the account in one item and its role in another tells two accounts apart', async t => {
  const added = (privilege: Privilege, name: string, role: string) => ({
    ...{ tenant: 'org-a', privilege, answer: items(`${name}@app-a.test`, role, 'Acme') },
  })
  const { lines, message, fixes } = await personaTest(t, {
    ada: added('admin', 'ada', 'Chief'),
    bob: added('member', 'bob', 'Cook'),
  })
  assert.match(lines[0]!, /"Chief"/)
  assert.match(lines[1]!, /"Cook"/)
  assert.doesNotMatch(message, SAME)
  assert.deepEqual(fixes, [])
  // The same role for both is still warned about.
  const same = await personaTest(t, {
    ada: added('admin', 'ada', 'Cook'),
    bob: added('member', 'bob', 'Cook'),
  })
  assert.match(same.message, SAME)
})

test('the role stays beside an item or row with only the account, however that one names it', () => {
  for (const page of [
    items('Owner', 'Signed in as olga'),
    items('<b>olga</b> <i>olga@app-a.test</i>', 'Owner'),
    items('<b>O</b> <b>olga</b> <i>olga@app-a.test</i>', '<b>Role</b> <i>Owner</i>'),
    '<table><tr><td>olga@app-a.test</td></tr><tr><td>Owner</td></tr></table>',
  ])
    assert.ok(readOf(page).facts.includes('Owner'), page)
})

test('the role stays in an account table with links or buttons to change each value', () => {
  const press = ['<a href="/edit">Edit</a>', '<button>Change</button>']
  const row = (...cells: string[]) => `<tr>${cells.map(cell => `<td>${cell}</td>`).join('')}</tr>`
  for (const end of [...press, press.join(' '), press.join('</td><td>')]) {
    for (const rows of [
      row('Name', 'olga', end) + row('Role', 'Owner', end),
      row(end, 'olga') + row(end, 'Owner'),
      // The name is a link too, and HTML lets a link end where the row does.
      row('Name', '<a href="/me">olga</a>', end) + row('Role', 'Owner', '<a href="/edit">Edit'),
    ]) {
      const { facts } = readOf(`<table>${rows}</table>`)
      assert.ok(facts.includes('Owner'), rows)
    }
    // Several people: a row that says the role of the account itself, also where the whole of it is one link.
    const own = readOf(`<table>${row('max', 'Manager', end)}${row('olga', 'Owner', end)}</table>`)
    assert.ok(own.facts.includes('Owner') && !own.facts.includes('Manager'), end)
    const link = (name: string, role: string) => `<a href="/u"><b>${name}</b> <i>${role}</i></a>`
    const linked = readOf(items(link('max', 'Manager') + end, link('olga', 'Owner') + end))
    assert.ok(linked.facts.includes('Owner') && !linked.facts.includes('Manager'), end)
  }
})

test('beside a role in a button or link nothing of another member is read, and settings rows keep the role', () => {
  const button = (text: string) => `<button>${text}</button>`
  const link = (text: string) => `<a href="/role">${text}</a>`
  const table = (...rows: string[][]) =>
    `<table>${rows.map(row => `<tr>${row.map(cell => `<td>${cell}</td>`).join('')}</tr>`).join('')}</table>`
  const list = (...rows: string[][]) =>
    items(...rows.map(row => row.map(cell => `<b>${cell}</b>`).join(' ')))
  const says = (page: string, ...facts: string[]) =>
    assert.deepEqual(readOf(page).facts, facts, page)
  for (const show of [table, list])
    for (const press of [button, link]) {
      const [olga, max] = [
        ['olga', press('Owner')],
        ['max', press('Manager')],
      ]
      says(show(max, olga), 'olga', 'Owner')
      says(show(olga, max), 'olga', 'Owner')
      // A third member with the role of the account, or with that of the other one.
      for (const role of ['Owner', 'Manager'])
        says(show(max, ['pia', press(role)], olga), 'olga', 'Owner')
      // Rows of different length, and a button that no other row has.
      says(show([...max, press('Remove')], olga, ['pia']), 'olga', 'Owner')
      says(show(['olga', press('Log out')], ['Owner']), 'olga', 'Log out', 'Owner')
      // The same in every row is something to press.
      const change = press('Change')
      const settings = show(['Name', 'olga', change], ['Role', 'Owner', change])
      says(settings, 'Name', 'olga', 'Change', 'Role', 'Owner')
      // A button beside a plain text of the other row says nothing.
      const signedIn = show(['Signed in as olga', press('Log out')], ['Role', 'Chief'])
      says(signedIn, 'Signed in as olga', 'Log out', 'Role', 'Chief')
      const address = (row: string[]) => [row[0]!, `${row[0]}@app-a.test`, row[1]!]
      says(show(address(max), address(olga)), 'olga', 'olga', 'Owner')
    }
  // Cells that are empty, hold more than one text, or are missing in the other row.
  says(
    table(['<i>M</i> max', '', button('Manager')], ['olga', '', button('Owner')]),
    'olga',
    'Owner',
  )
  const apart = table(['Name', 'olga', button('Change')], ['Role', 'Owner', '', button('Reset')])
  says(apart, 'Name', 'olga', 'Change', 'Role', 'Owner', 'Reset')
})

test('a role that is itself a button or link tells the account from the other members', () => {
  const cell = (text: string) => `<td>${text}</td>`
  const table = (...rows: string[][]) =>
    `<table><tr><th>Name<th>Role</tr>${rows.map(row => `<tr>${row.map(cell).join('')}</tr>`).join('')}</table>`
  const list = (...rows: string[][]) => items(...rows.map(row => row.join(' ')))
  const button = (role: string) => `<button><span>${role}</span></button>`
  const link = (role: string) => `<a href="/role">${role}</a>`
  for (const show of [table, list])
    for (const press of [button, link])
      for (const end of [[], ['<button>Remove</button>']]) {
        const row = (name: string, role: string) => [`<b>${name}</b>`, press(role), ...end]
        // Somebody else may have the same role.
        const [max, olga, pia] = [row('max', 'Cook'), row('olga', 'Cook'), row('pia', 'Owner')]
        const initials = [max, olga, pia].map(([name = '', ...rest], at) => [
          ...[`<i>${'MOP'[at]}</i>`, name, ...rest],
        ])
        for (const rows of [[max, olga, pia], [olga, pia], initials]) {
          const page = show(...rows)
          const { facts } = readOf(page)
          assert.ok(facts.includes('olga') && facts.includes('Cook'), page)
          for (const other of ['max', 'pia', 'Owner']) assert.ok(!facts.includes(other), page)
        }
      }
  // Where a label says what the value is, each value may have a button of its own.
  const own = table(
    ['Name', 'olga', button('Edit name')],
    ['Password', button('Change password')],
    ['Role', 'Owner'],
  )
  assert.ok(readOf(own).facts.includes('Owner'))
})

const pressButton = (text: string) => `<button>${text}</button>`
const pressLink = (text: string) => `<a href="/x">${text}</a>`

test('the role stays in an account menu, beside links and buttons that say different things', () => {
  for (const press of [pressLink, pressButton])
    for (const name of ['olga', '<i>O</i> <b>olga</b>'])
      for (const rest of [['Settings'], ['Settings', 'Sign out']]) {
        const page = items(`${name} ${press('View profile')}`, 'Owner', ...rest.map(press))
        const { facts } = readOf(page)
        assert.ok(facts.includes('Owner'), page)
      }
})

test('one page does not tell members with a role to press from values with a button each; two accounts do', async t => {
  const added = (privilege: Privilege, answer: string) => ({ tenant: 'org-a', privilege, answer })
  const test = (ada: string, bob: string) =>
    personaTest(t, { ada: added('admin', ada), bob: added('member', bob) })
  const compare = async (press: (text: string) => string) => {
    const menu = (name: string, role: string) =>
      items(`${name} ${press('View profile')}`, role, press('Sign out'))
    const values = (name: string, role: string) =>
      items(`${name} ${press('Edit name')}`, `${role} ${press('Edit role')}`)
    const own = [menu, values].map(async page => {
      const [differ, same] = await Promise.all([
        test(page('ada', 'Chief'), page('bob', 'Cook')),
        test(page('ada', 'Cook'), page('bob', 'Cook')),
      ])
      assert.doesNotMatch(differ.message, SAME)
      assert.deepEqual(differ.fixes, [])
      // The same role for both is still warned about.
      assert.match(same.message, SAME)
    })
    // Both see one list of members, each with itself first.
    const members = (roles: Record<string, string>, first: string) => {
      const others = Object.keys(roles).filter(name => name !== first)
      return items(...[first, ...others].map(name => `${name} ${press(roles[name]!)}`))
    }
    const good = { ada: 'Chief', bob: 'Cook', pia: 'Waiter' }
    const wrong = { ...good, ada: 'Cook' }
    const [{ lines, message, fixes }, same] = await Promise.all([
      test(members(good, 'ada'), members(good, 'bob')),
      test(members(wrong, 'ada'), members(wrong, 'bob')),
      ...own,
    ])
    assert.match(lines[0]!, /"Chief"/)
    assert.doesNotMatch(lines[0]!, /bob|pia|Cook|Waiter/)
    assert.doesNotMatch(message, SAME)
    assert.deepEqual(fixes, [])
    assert.match(same.message, SAME)
  }
  await Promise.all([pressButton, pressLink].map(compare))
})

test('beside an item with only the account, somebody with an address is still left out', () => {
  const single = items('max@app-a.test (Manager)', 'olga@app-a.test', 'Owner')
  assert.deepEqual(readOf(single).facts, ['olga', 'Owner'])
  const both = (name: string) => `<b>${name}</b> <i>${name}@app-a.test</i>`
  assert.deepEqual(readOf(items(both('max'), both('olga'), both('pia'))).facts, ['olga', 'olga'])
  // An item that says more of the account than its name is one of several people, with or without addresses.
  const people = items('<b>max</b> <i>Manager</i>', '<b>olga</b> <i>Owner</i>')
  assert.deepEqual(readOf(people).facts, ['olga', 'Owner'])
})

test('colleagues inside the record of the account are left out, its own roles and memberships stay', () => {
  const me = { name: 'olga', email: 'olga@app-a.test', role: 'owner' }
  const own = ['name=olga', 'email=olga', 'role=owner']
  const without = [
    { name: 'max', role: 'manager' },
    { name: 'pia', role: 'cook' },
  ]
  for (const colleagues of [[MAX, PIA], without])
    assert.deepEqual(readOf({ ...me, colleagues }), { facts: own, listsOthers: false })
  const has = {
    roles: [{ id: 'r-1', name: 'Administrator' }],
    memberships: [{ role: 'lead', team: { name: 'Bright Bakery' } }],
    scopes: ['read', 'write'],
  }
  const kept = [
    ...['roles.id=r-1', 'roles.name=Administrator', 'memberships.role=lead'],
    ...['memberships.team.name=Bright Bakery', 'scopes=read', 'scopes=write'],
  ]
  assert.deepEqual(readOf({ ...me, ...has }).facts, [...own, ...kept])
  // Also where the record of the account is itself an entry of a list.
  assert.deepEqual(
    readOf({ users: [{ ...me, ...has }] }).facts,
    [...own, ...kept].map(fact => `users.${fact}`),
  )
})

test("a page that lists people without the account is said to, with nobody's role", async t => {
  const { message, fixes } = await personaTest(t, {
    olga: { tenant: 'Bright Bakery', privilege: 'owner', answer: [MAX, PIA] },
  })
  assert.match(
    message,
    /\/api\/me lists several people or things and does not tell who is signed in, so check yourself that olga has/,
  )
  assert.doesNotMatch(message, /manager|cook|The app says of/)
  assert.match(fixes[0].message, /Name a path that shows who is signed in/)
})

test('roles and memberships stay in a record that has only the id of the account', async t => {
  // The id of a role may be the same number as that of the user.
  const as = (id: number, role: string) => ({
    ...{ id, roles: [{ id, name: role }] },
    memberships: [{ role, team: { name: 'Bright Bakery' } }],
  })
  const added = (privilege: Privilege, answer: object) => ({ tenant: 'org-a', privilege, answer })
  for (const wrap of [(me: object) => me, (me: object) => ({ data: me })]) {
    const { lines, message, fixes } = await personaTest(t, {
      ada: added('admin', wrap(as(1, 'chief'))),
      bob: added('member', wrap(as(2, 'cook'))),
    })
    assert.match(lines[0]!, /roles\.name: chief/)
    assert.match(lines[1]!, /roles\.name: cook/)
    assert.doesNotMatch(message, SAME)
    assert.deepEqual(fixes, [])
  }
  // An account called like its role is not known by its name, and a display name tells nothing of the role.
  const three = await personaTest(t, {
    admin: added('admin', { ...as(1, 'chief'), name: 'Grace Hopper' }),
    member: added('member', { ...as(2, 'cook'), name: 'Alan Turing' }),
    cy: added('member', { ...as(3, 'waiter'), name: 'Edsger D' }),
  })
  assert.doesNotMatch(three.message, SAME)
  // The same roles are still warned about.
  const same = await personaTest(t, {
    ada: added('admin', as(1, 'cook')),
    bob: added('member', { ...as(2, 'cook'), roles: [{ id: 1, name: 'cook' }] }),
  })
  assert.match(same.message, SAME)
})

test('colleagues beside the id of the account are left out, and an id that everybody gets is nobody', () => {
  const me = { id: 'u-1', title: 'Baker', role: 'owner' }
  const colleagues = [
    { title: 'Cook', role: 'manager' },
    { ...MAX, title: 'Waiter' },
  ]
  const roles = [{ name: 'Administrator' }]
  assert.deepEqual(readOf({ ...me, roles, colleagues }).facts, [
    ...['id=u-1', 'title=Baker', 'role=owner', 'roles.name=Administrator'],
  ])
  const plans = [{ name: 'Basic' }, { name: 'Plus' }]
  const page = { id: 'app-a', plans }
  assert.deepEqual(readOf(page, { id: 'app-a' }), { facts: [], listsOthers: true })
})
