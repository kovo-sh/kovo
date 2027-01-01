/**
 * The Clerk app that Kovo creates for a lab, with an app that uses Clerk's organizations or its hosted page: every test account
 * joins the organization of its tenant, Clerk learns the lab's address, an app whose Clerk library is too old is told before
 * anything is created, and a lab without internet says that Clerk is out of reach. The user's own Clerk instance keeps its
 * settings. The real CLI and boot run over a fake Clerk that answers as github.com/clerk/openapi-specs describes, a fake engine
 * and a fake Kovo server: no Docker, no network.
 */
import assert from 'node:assert/strict'
import { existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import test from 'node:test'
import { runCli } from '../packages/cli/src/cli.mjs'
import {
  labAlias,
  labBoot,
  LAB_COMPOSE_FILE,
  labProjectName,
} from '../packages/cli/src/lab-boot.mjs'
import { labRestore } from '../packages/cli/src/lab-restore.mjs'
import { noteClerkStarted, prepareLabClerk } from '../packages/cli/src/lab-clerk.mjs'
import { withoutForgottenUsers } from '../packages/cli/src/lab-clerk-events.mjs'
import {
  checkVendorFakes,
  chooseVendor,
  settleLabVendors,
} from '../packages/cli/src/lab-vendors.mjs'
import * as wire from '../packages/cli/src/wire.mjs'
import { listenDisposable } from './helpers/disposable.ts'
import { withEgressFakes } from './helpers/lab-egress-engine.ts'

const PROJECT = '11111111-1111-4111-8111-111111111111'
const API = 'https://api.clerk.com'
const CLAIM = 'https://dashboard.clerk.com/apps/claim?token=made-up-claim-token'
const keyPair = name => ({
  host: `${name}.clerk.accounts.dev`,
  pk: `pk_test_${Buffer.from(`${name}.clerk.accounts.dev$`).toString('base64')}`,
  sk: `sk_test_MadeUp${name.replaceAll('-', '')}A1b2C3d4E5f6`,
})
const KOVO = keyPair('kovo-made-44')
const OWN = keyPair('own-keys-34')
const OWN_ENV = `CLERK_SECRET_KEY=${OWN.sk}\nNEXT_PUBLIC_CLERK_PUBLISHABLE_KEY=${OWN.pk}\n`
const ok = (stdout = '') => ({ code: 0, stdout, stderr: '' })
const noInternet = async () => {
  throw new Error('fetch failed')
}

const noGit = async () => assert.fail('a plain folder never runs git')

/**
 * One Clerk instance with its users, organizations and memberships. `most`: the members it allows in each organization;
 * `listsWhileOff`: with its organizations off it lists nobody's memberships, instead of refusing to.
 */
function fakeClerk({ most = 5, organizationsOn = true, listsWhileOff = false } = {}) {
  const state = { users: [], organizations: [], memberships: [], instance: {}, calls: [] }
  const roles = ['org:admin', 'org:member', 'org:manager']
  const json = (status, body) => new Response(JSON.stringify(body), { status })
  const refuse = (status, code, message) => json(status, { errors: [{ code, message }] })
  const page = (rows, query) => {
    const [limit, offset] = [Number(query.get('limit') ?? 10), Number(query.get('offset') ?? 0)]
    return json(200, { data: rows.slice(offset, offset + limit), total_count: rows.length })
  }
  const organization = ({ id, name }) => ({ object: 'organization', id, name })
  const answer = (method, url, body) => {
    const [, kind, id, more, user] = url.pathname.split('/').slice(1)
    const route = `${method} ${kind}${id === undefined ? '' : '/:id'}${more === undefined ? '' : `/${more}`}${user === undefined ? '' : '/:user'}`
    switch (route) {
      case 'POST accountless_applications':
        return json(200, { publishable_key: KOVO.pk, secret_key: KOVO.sk, claim_url: CLAIM })
      case 'GET instance/:id':
        return json(200, { object: 'organization_settings', enabled: organizationsOn })
      case 'PATCH instance/:id':
        return json(200, { object: 'organization_settings', enabled: true })
      case 'PATCH instance':
        Object.assign(state.instance, body)
        return new Response(null, { status: 204 })
      case 'GET users':
        return json(
          200,
          state.users.filter(u => u.email === url.searchParams.get('email_address')),
        )
      case 'POST users': {
        const [email] = body.email_address
        if (state.users.some(u => u.email === email))
          return refuse(422, 'form_identifier_exists', 'That email address is taken.')
        const user = { id: `user_${state.users.length + 1}`, email }
        state.users.push(user)
        return json(200, user)
      }
      case 'PATCH users/:id':
        return json(200, { id })
      case 'GET organizations':
        return page(state.organizations.toReversed().map(organization), url.searchParams)
      case 'POST organizations': {
        const made = { id: `org_${state.organizations.length + 1}`, name: body.name }
        state.organizations.push(made)
        return json(200, organization(made))
      }
      case 'GET organizations/:id': {
        const members_count = state.memberships.filter(m => m.org === id).length
        const found = organization(state.organizations.find(o => o.id === id))
        return json(200, { ...found, members_count, max_allowed_memberships: most })
      }
      case 'GET users/:id/organization_memberships': {
        if (!organizationsOn && !listsWhileOff)
          return refuse(403, 'made_up_off_code', 'Organizations are off.')
        const mine = state.memberships.filter(m => m.user === id)
        return page(
          mine.map(m => ({ role: m.role, organization: { id: m.org } })),
          url.searchParams,
        )
      }
      case 'POST organizations/:id/memberships':
        if (state.memberships.filter(m => m.org === id).length >= most)
          return refuse(403, 'made_up_limit_code', 'You have reached your limit.')
        state.memberships.push({ org: id, user: body.user_id, role: body.role })
        return json(200, { role: body.role, organization: { id } })
      case 'GET organization_roles':
        return page(
          roles.map(key => ({ object: 'role', key })),
          url.searchParams,
        )
      case 'PATCH organizations/:id/memberships/:user': {
        const member = state.memberships.find(m => m.org === id && m.user === user)
        return json(200, Object.assign(member, body))
      }
      default:
        return assert.fail(`Clerk has no such call: ${route}`)
    }
  }
  const fetch = async (address, init) => {
    const url = new URL(address)
    if (url.origin === API) {
      const body = init.body?.startsWith('{') ? JSON.parse(init.body) : null
      const key = init.headers.Authorization
      state.calls.push({ call: `${init.method} ${url.pathname}${url.search}`, key, body })
      return answer(init.method, url, body)
    }
    assert.equal(url.pathname, '/v1/environment', `not a call of Clerk's: ${address}`)
    const attributes = { email_address: { enabled: true }, password: { enabled: true } }
    return json(200, { user_settings: { attributes } })
  }
  /** `ada+clerk_test@example.com org-a org:admin` for each membership. */
  const members = () =>
    state.memberships.map(m => {
      const { email } = state.users.find(u => u.id === m.user)
      return `${email} ${state.organizations.find(o => o.id === m.org).name} ${m.role}`
    })
  const writes = () => state.calls.filter(c => !c.call.startsWith('GET ')).map(c => c.call)
  return { ...state, state, fetch, members, writes }
}

/** A lab repo that runs Clerk in test mode. `files`: more files of the repo; `more`: of its `lab.json`. */
function labRepo(t, { uses = ['users', 'organizations'], files = {}, more = {} } = {}) {
  const root = mkdtempSync(join(tmpdir(), 'kovo-clerk-orgs-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const [home, repo] = [join(root, 'home'), join(root, 'app-a')]
  const manifest = { vendors: { clerk: { uses, use: 'test', decidedBy: 'user' } }, ...more }
  const all = {
    '.kovo/lab.json': JSON.stringify(manifest),
    [LAB_COMPOSE_FILE]: 'services: {}\n',
    ...files,
  }
  for (const [name, text] of Object.entries(all)) {
    mkdirSync(dirname(join(repo, name)), { recursive: true })
    writeFileSync(join(repo, name), text)
  }
  mkdirSync(join(home, 'labs'), { recursive: true })
  const project = labProjectName(repo)
  const app = `http://${labAlias(project, 'web')}:3000`
  const prepare = fetch => {
    const vendors = [{ vendor: 'clerk', use: 'test' }]
    return prepareLabClerk({ fetch, now: () => 0, git: noGit }, { home, project, repo, vendors })
  }
  return { root, home, repo, project, app, prepare }
}

/** The booted lab with a Kovo server that keeps personas; `tested`: its answer to a sign-in check. */
async function bootedLab(t, clerk, options = {}) {
  const lab = labRepo(t, options)
  const tested = options.tested
  const record = { projectId: PROJECT, origin: lab.app, restore: null, hostPorts: [] }
  writeFileSync(join(lab.home, 'labs', `${lab.project}.json`), JSON.stringify(record))
  const keys = await lab.prepare(clerk.fetch)
  assert.notEqual(keys.kind, 'failed')
  noteClerkStarted(lab.home, lab.project, keys)
  clerk.calls.length = 0
  const personas = []
  const answer = (name, data) => {
    switch (name) {
      case 'projectData':
        return { assets: [{ origin: lab.app, thirdParty: false }], personas }
      case 'registerLabSignInProvider':
        return { id: PROJECT, origin: `https://${KOVO.host}` }
      case 'registerPersona': {
        const id = `id-${data.handle}`
        personas.push({ ...data, id, secret: undefined, signInCheck: null })
        return { id, handle: data.handle }
      }
      case 'removePersona':
        personas.splice(
          personas.findIndex(p => p.id === data.personaId),
          1,
        )
        return { id: data.personaId }
      case 'testPersonaAuthAction':
        return typeof tested === 'function' ? tested(data) : tested
      default:
        return assert.fail(`unexpected call ${name}`)
    }
  }
  const names = new Map(Object.keys(wire.SERVER_FNS).map(name => [wire.serverFnId(name), name]))
  const { origin: url } = await listenDisposable(t, async (req, res) => {
    let body = ''
    for await (const chunk of req) body += chunk
    const at = new URL(req.url, 'http://x')
    const payload = JSON.parse(body || at.searchParams.get('payload') || 'null')
    const name = names.get(at.pathname.split('/').at(-1))
    if (name === undefined || name === 'personaCheckProgress') return res.writeHead(404).end('{}')
    const data = payload === null ? undefined : wire.decodePayload(payload).data
    res.writeHead(200, { 'content-type': 'application/json' })
    res.end(JSON.stringify(wire.encodePayload({ result: answer(name, data) }).t))
  })
  const persona = async (argv, fetch = clerk.fetch) => {
    let [stdout, stderr] = ['', '']
    await runCli(['persona', ...argv, '--json'], {
      env: { KOVO_HOME: lab.home, KOVO_URL: url, KOVO_TOKEN: 'a'.repeat(64) },
      ...{ homedir: lab.root, cwd: lab.repo, platform: 'linux', sleep: async () => {} },
      runner: async () => ({ code: 127, stdout: '', stderr: 'no such program' }),
      ...{ stdout: s => (stdout += s), stderr: s => (stderr += s), setup: {} },
      personaIo: {
        readStdin: async () => ({ kind: 'text', text: 'pw-made-up' }),
        prompt: async () => assert.fail('no secret is prompted'),
        fetch,
      },
    })
    for (const secret of [KOVO.sk, KOVO.pk, OWN.sk, OWN.pk, CLAIM, 'pw-made-up'])
      assert.ok(!`${stdout}${stderr}`.includes(secret), 'no key, claim link or password is shown')
    const envelope = JSON.parse(stdout)
    return { ...envelope, message: envelope.data.message }
  }
  /** `kovo persona add --create-in-clerk` for `<handle>@example.com`. */
  const add = (handle, tenant, privilege) =>
    persona([
      ...['add', '--handle', handle, '--kind', 'login', '--email', `${handle}@example.com`],
      ...(tenant === null ? [] : ['--tenant', tenant]),
      ...(privilege === null ? [] : ['--privilege', privilege]),
      '--create-in-clerk',
    ])
  return { ...lab, personas, persona, add }
}

test('each account joins the organization of its tenant with the role of its privilege, and nobody becomes one by accident', async t => {
  const clerk = fakeClerk()
  const lab = await bootedLab(t, clerk)
  const first = await lab.add('ada', 'org-a', 'owner')
  assert.equal(first.status, 'ok', first.message)
  assert.match(
    first.message,
    /It is org:admin of the Clerk organization "org-a", which Kovo created\./,
  )
  const second = await lab.add('bob', 'org-a', 'member')
  assert.match(second.message, /It is org:member of the Clerk organization "org-a"\./)
  await lab.add('eve', 'org-b', 'admin')
  await lab.add('gus', 'org-b', null)

  assert.deepEqual(
    clerk.organizations.map(o => o.name),
    ['org-a', 'org-b'],
  )
  assert.deepEqual(clerk.members(), [
    'ada+clerk_test@example.com org-a org:admin',
    'bob+clerk_test@example.com org-a org:member',
    'eve+clerk_test@example.com org-b org:admin',
    'gus+clerk_test@example.com org-b org:member',
  ])
  const made = clerk.calls.filter(c => c.call === 'POST /v1/organizations')
  assert.deepEqual(
    made.map(c => c.body),
    [{ name: 'org-a' }, { name: 'org-b' }],
    'only the name: `created_by` would make that user an administrator',
  )
  for (const { key } of clerk.calls) assert.equal(key, `Bearer ${KOVO.sk}`)
})

test('an account that is in its organization already changes nothing there, also when added again', async t => {
  const clerk = fakeClerk()
  const lab = await bootedLab(t, clerk)
  await lab.add('ada', 'org-a', 'admin')
  const before = clerk.members()
  lab.personas.length = 0
  clerk.calls.length = 0
  const again = await lab.add('ada', 'org-a', 'member')
  assert.equal(again.status, 'ok', again.message)
  assert.match(
    again.message,
    /in the Clerk organization "org-a" already, as org:admin, not org:member as its privilege says/,
  )
  assert.deepEqual(clerk.members(), before)
  assert.deepEqual(
    clerk.writes(),
    ['POST /v1/users', 'PATCH /v1/users/user_1'],
    'only its password',
  )
})

test('an organization beyond the first page of the list is found, not made twice', async t => {
  const clerk = fakeClerk()
  const lab = await bootedLab(t, clerk)
  clerk.organizations.push({ id: 'org_first', name: 'org-a' })
  for (let n = 0; n < 100; n++) clerk.organizations.push({ id: `org_x${n}`, name: `other-${n}` })
  await lab.add('ada', 'org-a', 'admin')
  assert.deepEqual(clerk.members(), ['ada+clerk_test@example.com org-a org:admin'])
  assert.equal(clerk.organizations.length, 101)
})

test('the sixth member of an organization is refused in plain words, and its persona is not kept', async t => {
  const clerk = fakeClerk()
  const lab = await bootedLab(t, clerk)
  for (const handle of ['a1', 'a2', 'a3', 'a4', 'a5']) await lab.add(handle, 'org-a', 'member')
  const sixth = await lab.add('a6', 'org-a', 'member')
  assert.equal(sixth.status, 'error')
  assert.match(
    sixth.message,
    /The Clerk organization "org-a" is full: it has 5 members, and this Clerk app allows 5 in each\..*made_up_limit_code.*Kovo removed the persona/s,
  )
  assert.equal(clerk.members().length, 5)
  assert.deepEqual(
    lab.personas.map(p => p.handle),
    ['a1', 'a2', 'a3', 'a4', 'a5'],
  )
  const outsider = await lab.add('a6', 'org-b', 'member')
  assert.equal(outsider.status, 'ok', outsider.message)
})

test('without organizations in the lab file nobody joins one; without a tenant the answer says what that means', async t => {
  const plain = fakeClerk()
  await (await bootedLab(t, plain, { uses: ['users'] })).add('ada', 'org-a', 'admin')
  assert.deepEqual(plain.writes(), ['POST /v1/users'])

  const clerk = fakeClerk()
  const none = await (await bootedLab(t, clerk)).add('ada', null, null)
  assert.equal(none.status, 'ok')
  assert.match(none.message, /Without --tenant it is in no Clerk organization/)
  assert.deepEqual(clerk.writes(), ['POST /v1/users'])
})

const LISTED = {
  signIn: {
    mail: [
      {
        ...{ email: 'ada+clerk_test@example.com', via: 'mail-code' },
        persona: { handle: 'ada', tenant: 'org-a', privilege: 'admin' },
      },
      {
        ...{ email: 'eve@example.com', via: 'mail-code' },
        persona: { handle: 'eve', tenant: 'org-b' },
      },
    ],
  },
}

test('accounts that Clerk has already join theirs with --all-lab-accounts, also those added before, and a second run writes nothing', async t => {
  const clerk = fakeClerk()
  const lab = await bootedLab(t, clerk, { more: LISTED })
  clerk.users.push({ id: 'user_1', email: 'ada+clerk_test@example.com' })
  const first = await lab.persona(['add', '--all-lab-accounts'])
  assert.equal(first.status, 'ok', first.message)
  assert.match(
    first.message,
    /In Clerk, Kovo made ada a member of the organization of its tenant\./,
  )
  assert.deepEqual(clerk.members(), ['ada+clerk_test@example.com org-a org:admin'])
  assert.equal(clerk.organizations.length, 1, 'none for an account that Clerk does not have')

  // The other one signs up later: its persona is there already.
  clerk.users.push({ id: 'user_2', email: 'eve@example.com' })
  await lab.persona(['add', '--all-lab-accounts'])
  assert.deepEqual(clerk.members().slice(1), ['eve@example.com org-b org:member'])

  clerk.calls.length = 0
  const third = await lab.persona(['add', '--all-lab-accounts'])
  assert.equal(third.status, 'ok')
  assert.deepEqual(clerk.writes(), [])
})

test('--all-lab-accounts gives an account that is there the Clerk role it was added with', async t => {
  const clerk = fakeClerk()
  const lab = await bootedLab(t, clerk, { more: LISTED })
  const email = 'ada+clerk_test@example.com'
  await lab.persona([
    ...['add', '--handle', 'ada', '--kind', 'login', '--email', email, '--tenant', 'org-a'],
    ...['--create-in-clerk', '--clerk-role', 'org:manager'],
  ])
  assert.deepEqual(clerk.members(), [`${email} org-a org:manager`])
  clerk.memberships[0].role = 'org:member'
  const run = await lab.persona(['add', '--all-lab-accounts'])
  assert.match(run.message, /In Clerk, Kovo gave ada the role it was added with/)
  assert.deepEqual(clerk.members(), [`${email} org-a org:manager`])
})

test('one account of the lab file that Clerk refuses stops none of the others', async t => {
  const clerk = fakeClerk({ most: 1 })
  const [ada, eve] = LISTED.signIn.mail
  const both = [ada, { ...eve, persona: { handle: 'eve', tenant: 'org-a' } }]
  const lab = await bootedLab(t, clerk, { more: { signIn: { mail: both.toReversed() } } })
  clerk.users.push({ id: 'user_1', email: ada.email }, { id: 'user_2', email: eve.email })
  const run = await lab.persona(['add', '--all-lab-accounts'])
  assert.equal(run.status, 'error')
  const [first, second] = run.data.accounts
  assert.equal(first.result, 'added')
  assert.equal(second.result, 'failed')
  assert.match(second.reason, /"org-a" is full: it has 1 members/)
})

test('an account with its own password that Clerk has already joins its organization when it is added alone', async t => {
  const clerk = fakeClerk()
  const lab = await bootedLab(t, clerk)
  clerk.users.push({ id: 'user_1', email: 'ada@example.com' })
  const added = await lab.persona([
    ...['add', '--handle', 'ada', '--kind', 'login', '--email', 'ada@example.com'],
    ...['--tenant', 'org-a', '--privilege', 'owner', '--secret-stdin'],
  ])
  assert.equal(added.status, 'ok', added.message)
  assert.deepEqual(clerk.members(), ['ada@example.com org-a org:admin'])
})

test("in the user's own instance only an account that Kovo creates joins an organization, and no setting changes", async t => {
  const clerk = fakeClerk()
  const lab = await bootedLab(t, clerk, { files: { '.env.local': OWN_ENV }, more: LISTED })
  clerk.users.push({ id: 'user_1', email: 'ada+clerk_test@example.com' })
  await lab.persona(['add', '--all-lab-accounts'])
  assert.deepEqual(clerk.calls, [], 'who belongs where in that instance is for the user to say')
  const created = await lab.add('gus', 'org-c', 'member')
  assert.equal(created.status, 'ok', created.message)
  assert.deepEqual(clerk.members(), ['gus+clerk_test@example.com org-c org:member'])
  for (const { key, call } of clerk.calls) {
    assert.equal(key, `Bearer ${OWN.sk}`)
    assert.doesNotMatch(call, /^PATCH \/v1\/instance/)
  }
})

/**
 * A boot of the lab until it is ready, over an engine that runs one container `web`. `left`: the volumes and containers that an
 * earlier boot left; `personas`: what the server has.
 */
async function boot(lab, fetch, { left = [], personas = [] } = {}) {
  const network = `${lab.project}_default`
  const model = {
    name: lab.project,
    services: { web: { image: 'web:1', expose: ['3000'], networks: { default: null } } },
    networks: { default: { name: network } },
  }
  const calls = []
  const engine = withEgressFakes({
    kovoProject: 'kovo',
    compose: async args => {
      calls.push(args)
      if (args.includes('config')) return ok(JSON.stringify(model))
      const row = JSON.stringify({ Service: 'web', State: 'running', Health: '' })
      return ok(args.includes('ps') ? row : '')
    },
    docker: async args => {
      calls.push(args)
      const cmd = args.join(' ')
      if (left.some(kind => cmd.startsWith(kind))) return ok('left-over\n')
      if (cmd.includes('.State.OOMKilled'))
        return ok('left-over web false 0 0001-01-01T00:00:00Z\n')
      if (cmd.startsWith('ps -q --filter'))
        return ok(cmd.includes(`compose.project=${lab.project}`) ? 'ctr-web\n' : 'kovo0000f00d\n')
      if (cmd.includes('.Config.Env')) return ok('["KOVO_ALLOW_LOCAL_LAB=1"]\n')
      if (cmd.includes('.NetworkSettings.Networks'))
        return ok(cmd.includes('ctr-web') ? `{"${network}":{"IPAddress":"10.9.0.2"}}` : '{}')
      if (args[0] === 'exec' && args[2] === 'node') return ok('200\n')
      return ok(args[0] === 'exec' && args[2] === 'id' ? '10001\n' : '')
    },
  })
  const assets = [{ origin: lab.app, thirdParty: false }]
  const answers = {
    workspaceData: {
      ...{ openRuns: [], projects: [{ id: PROJECT, environment: 'local-lab', seeds: [lab.app] }] },
    },
    projectData: { project: { seeds: [lab.app], defaultScope: [lab.app] }, assets, personas },
    registerLabVendorRoutes: { hosts: [] },
    registerLabSignInProvider: { id: PROJECT, origin: `https://${KOVO.host}` },
  }
  const host = {
    ...{ cwd: lab.repo, now: () => 0, sleep: async () => {}, platform: 'linux' },
    runner: async () => assert.fail('a plain folder never runs git'),
  }
  const input = {
    ...{ repo: lab.repo, home: lab.home, engine, onProgress: () => {} },
    labSource: async () => ({ kind: 'host', path: lab.repo }),
    rpc: async name => answers[name] ?? assert.fail(`unexpected call ${name}`),
  }
  const result = await labBoot(host, {
    ...{ ...input, composeFile: LAB_COMPOSE_FILE, fetch },
    ...{ service: 'web', port: 3000, knownProjectId: PROJECT, learnBuildHosts: false },
    enableLocalLab: async () => assert.fail('already enabled'),
  })
  const restore = (/** @type {typeof fetch} */ fetch) => labRestore(host, { ...input, fetch })
  for (const secret of [KOVO.sk, KOVO.pk, OWN.sk, OWN.pk, CLAIM])
    assert.ok(!JSON.stringify([result, calls]).includes(secret), 'no key in the result or on argv')
  return { result, calls, restore }
}

test("a boot tells the Clerk app Kovo created the lab's address, for its hosted sign-in page", async t => {
  const clerk = fakeClerk()
  const lab = labRepo(t)
  const { result } = await boot(lab, clerk.fetch)
  assert.equal(result.kind, 'ready', JSON.stringify(result))
  assert.deepEqual(clerk.instance, { development_origin: result.origin })
  assert.equal(result.origin, lab.app)
  assert.ok(!result.warnings.some(w => w.code === 'clerk_origin_not_set'))
})

test('a boot whose Clerk refuses the address is ready, and the warning says what does not work', async t => {
  const clerk = fakeClerk()
  const refuses = async (url, init) =>
    url === `${API}/v1/instance` ? new Response('{}', { status: 422 }) : clerk.fetch(url, init)
  const { result, restore } = await boot(labRepo(t), refuses)
  assert.equal(result.kind, 'ready', JSON.stringify(result))
  const { message } = result.warnings.find(w => w.code === 'clerk_origin_not_set')
  assert.match(message, /HTTP 422.*hosted page cannot come back.*page of the app itself is not/)

  // The next start tries again, whichever it is.
  const told = ({ warnings }) => warnings.filter(w => w.code === 'clerk_origin_not_set')
  assert.deepEqual(
    told(await restore(refuses)).map(w => w.message),
    [message],
  )
  assert.deepEqual(told(await restore(clerk.fetch)), [])
  assert.deepEqual(clerk.instance, { development_origin: result.origin })
})

test("a boot on the user's own keys asks and changes nothing at Clerk, typed or from the app's env files", async t => {
  const refuse = async url => assert.fail(`no call to the user's instance: ${url}`)
  for (const file of ['.kovo/.env', '.env.local']) {
    // An old library is no obstacle there: the user's own Clerk app takes it.
    const files = { [file]: OWN_ENV, 'yarn.lock': '"@clerk/nextjs@^5.0.0":\n  version "5.7.1"\n' }
    const { result } = await boot(labRepo(t, { files }), refuse)
    assert.equal(result.kind, 'ready', `${file}: ${JSON.stringify(result)}`)
  }
})

const LOCKFILES = {
  'package-lock.json': version =>
    JSON.stringify({
      lockfileVersion: 3,
      packages: {
        '': { dependencies: { '@clerk/nextjs': '^7.0.0' } },
        'node_modules/@clerk/nextjs': { version },
      },
    }),
  'npm-shrinkwrap.json': version =>
    JSON.stringify({ lockfileVersion: 1, dependencies: { '@clerk/nextjs': { version } } }),
  'pnpm-lock.yaml': version =>
    `packages:\n\n  '@clerk/nextjs@${version}':\n    resolution: {}\n\nsnapshots:\n\n  '@clerk/nextjs@${version}(next@15.0.0)':\n    dependencies: {}\n`,
  'apps/web/pnpm-lock.yaml': version =>
    `packages:\n\n  /@clerk/nextjs/${version}_next@13.0.0:\n    dev: false\n`,
  'yarn.lock': version =>
    `"@clerk/nextjs@^7.0.0", "@clerk/nextjs@^7.1.0":\n  version "${version}"\n  resolved "x"\n`,
  'web/yarn.lock': version =>
    `"@clerk/nextjs@npm:^7.0.0":\n  version: ${version}\n  resolution: "x"\n`,
  'bun.lock': version =>
    `{\n  "packages": {\n    "@clerk/nextjs": ["@clerk/nextjs@${version}", "", {}, "sha512-x"],\n  }\n}\n`,
}

test('an app whose lockfile names an old Clerk library is told so before anything is created or started', async t => {
  const refuse = async url => assert.fail(`no call to Clerk: ${url}`)
  for (const [file, text] of Object.entries(LOCKFILES))
    for (const version of ['4.31.8', '5.7.1', '6.39.0']) {
      const lab = labRepo(t, { files: { [file]: text(version) } })
      const { result, calls } = await boot(lab, refuse)
      assert.equal(result.kind, 'failed', file)
      assert.equal(result.stage, 'validate')
      assert.equal(result.fixBy, 'this_computer')
      assert.ok(result.hint.includes(`@clerk/nextjs ${version} in ${file}`), result.hint)
      assert.match(result.hint, /Nothing was created or started\./)
      assert.deepEqual(
        result.fixes.map(f => f.command),
        ['kovo lab vendor clerk --use test'],
      )
      assert.match(result.fixes[0].text, /^The user runs this in their own terminal/)
      assert.ok(!calls.some(args => args.includes('up')))
      assert.ok(!existsSync(join(lab.home, 'labs', `${lab.project}.clerk`, 'app.json')))
    }
})

const wants = (range, list = 'dependencies') =>
  JSON.stringify({ name: 'app-a', [list]: { '@clerk/nextjs': range } })
/** What a `package.json` may ask for, and whether it allows only versions that a new Clerk app refuses. */
const RANGES = {
  old: [
    ...[
      '6.1.0',
      '=6.1.0',
      'v5.7.1',
      '^6.1.0',
      '~6.1',
      '6',
      '6.x',
      '<7',
      '<7.0.0',
      '<=6.39.0',
      '^6.0.0-beta.1',
    ],
    ...['>=5 <7', '>= 5.0.0 < 7.0.0', '5.0.0 - 6.9.9', '^5.0.0 || ^6.0.0'],
  ],
  silent: [
    ...[
      '>=6',
      '>6.1.0',
      'latest',
      '*',
      'x',
      '',
      '^7.0.0',
      '7.1.0',
      '<7.1.0',
      '<=7',
      '^6.0.0 || ^7.0.0',
      '6 - 7',
    ],
    ...['workspace:*', 'catalog:', 'npm:@clerk/nextjs@6.1.0', 'github:clerk/javascript'],
  ],
}

test('without a lockfile that names it, a package.json that allows only an old Clerk library is told so', async t => {
  const refuse = async url => assert.fail(`no call to Clerk: ${url}`)
  for (const range of RANGES.old) {
    const lab = labRepo(t, { files: { 'apps/web/package.json': wants(range) } })
    const { result } = await boot(lab, refuse)
    assert.equal(result.kind, 'failed', range)
    assert.ok(
      result.hint.includes(`(@clerk/nextjs ${range} in apps/web/package.json)`),
      result.hint,
    )
    assert.match(result.hint, /Nothing was created or started\./)
  }
  const goesOn = [
    ...RANGES.silent.map(range => ({ 'package.json': wants(range) })),
    // The lockfile says what is installed, whatever the range allows; another app of the repo is new enough.
    { 'package.json': wants('^6.1.0'), 'yarn.lock': LOCKFILES['yarn.lock']('7.0.0') },
    { 'package.json': wants('6.1.0'), 'web/package.json': wants('^7.0.0', 'devDependencies') },
    { 'package.json': wants('6.1.0', 'peerDependencies') },
    { 'package.json': '<<<' },
  ]
  for (const files of goesOn) {
    const prepared = await labRepo(t, { files }).prepare(fakeClerk().fetch)
    assert.equal(prepared.kind, 'kovo_app', JSON.stringify(files))
  }
})

test('the question about Clerk promises an app of Kovo only to an app whose library works with one', async t => {
  const noKey = async () => ({ kind: 'no_tty' })
  const ask = async (files, uses = ['users', 'frontend_api']) => {
    const { repo } = labRepo(t, { files })
    writeFileSync(join(repo, '.kovo/lab.json'), JSON.stringify({ vendors: { clerk: { uses } } }))
    const { questions } = await settleLabVendors(repo, noGit)
    const unserved = await checkVendorFakes(repo, [{ vendor: 'clerk', use: 'fake' }], [], noGit)
    const { message } = await chooseVendor(repo, 'clerk', 'test', noKey, noGit)
    const option = questions[0].options.find(o => o.use === 'test')
    return {
      question: questions[0].question,
      all: [questions[0].question, unserved.questions[0].question, option.text, message],
    }
  }
  const old = { 'package.json': wants('^6.1.0') }
  for (const [files, named] of [
    [old, '@clerk/nextjs ^6.1.0 in package.json'],
    [{ 'yarn.lock': LOCKFILES['yarn.lock']('5.7.1') }, '@clerk/nextjs 5.7.1 in yarn.lock'],
  ]) {
    const { question, all } = await ask(files)
    assert.match(question, /Clerk test mode \(on the user's own Clerk development keys\), or turn/)
    for (const said of all) {
      assert.match(said, /needs the user's own Clerk development keys, because .*library is old/)
      assert.ok(said.includes(named), said)
      assert.ok(said.includes('`kovo lab vendor clerk --use test`'), said)
      assert.doesNotMatch(said, /no Clerk account|Kovo creates/)
    }
  }
  const [unnamed] = (await ask(old, ['other'])).all
  assert.match(unnamed, /needs the user's own Clerk development keys/)
  assert.doesNotMatch(unnamed, /no Clerk account/)
  for (const files of [
    { 'package.json': wants('^7.0.0') },
    { 'package.json': wants('latest') },
    {},
  ]) {
    const { question } = await ask(files)
    assert.match(
      question,
      /no Clerk account or user setup needed now: the app's own development keys, else an app Kovo creates/,
    )
    assert.doesNotMatch(question, /library/)
  }
})

test('a new library, no lockfile, or one that says nothing of Clerk goes on', async t => {
  const cases = Object.entries(LOCKFILES).map(([file, text]) => ({ [file]: text('7.15.3') }))
  // One app of a monorepo is new enough, and only the image build knows which one the lab runs.
  const mixed = {
    'yarn.lock': LOCKFILES['yarn.lock']('6.1.0'),
    'web/yarn.lock': LOCKFILES['web/yarn.lock']('7.0.0'),
  }
  for (const files of [
    ...cases,
    mixed,
    {},
    { 'package-lock.json': '{}' },
    { 'package-lock.json': '<<<' },
  ]) {
    const prepared = await labRepo(t, { files }).prepare(fakeClerk().fetch)
    assert.equal(prepared.kind, 'kovo_app', JSON.stringify(files))
  }
})

const UNANSWERED = {
  ...{ outcome: 'failed', origin: null, path: null, status: null },
  authHint: 'The identity provider did not answer',
  signIn: {
    ...{ step: 'open_sign_in', url: null, httpStatus: 502, pageLoad: 'failed', inputs: null },
    ...{ errorResponses: [], blockedRequests: [], providerControl: null, notRunning: null },
    cause: { kind: 'page_unanswered', pageLoad: 'failed' },
  },
}

test("without internet a failed sign-in names Clerk's address and the connection, not the app's log", async t => {
  const clerk = fakeClerk()
  const lab = await bootedLab(t, clerk, { tested: UNANSWERED })
  await lab.add('ada', 'org-a', 'admin')
  await lab.add('bob', 'org-a', 'member')

  const offline = await lab.persona(['test', 'ada', 'bob'], noInternet)
  assert.equal(offline.status, 'error')
  assert.ok(offline.message.includes(`https://${KOVO.host} does not answer`), offline.message)
  assert.equal(offline.remediation.length, 1)
  const [fix] = offline.remediation
  assert.match(fix.message, /internet connection/)
  assert.ok(fix.message.includes(`https://${KOVO.host}`))
  assert.match(fix.command, /persona test ada bob/)
  assert.doesNotMatch(JSON.stringify(offline), /lab logs/)

  const online = await lab.persona(['test', 'ada', 'bob'])
  assert.match(
    JSON.stringify(online.remediation),
    /lab logs/,
    'with Clerk in reach nothing changes',
  )
})

/** The app's answer to a finished sign-in at Clerk whose session it does not take. */
const REFUSED = {
  ...{ outcome: 'expired', path: '/api/me', status: 401, signIn: null },
  authHint: 'HTTP 401: the session was refused',
}
const refusedAt = origin => ({ ...REFUSED, origin })
/** A lab whose app refuses every session. */
async function refusingLab(t, clerk, options) {
  const lab = await bootedLab(t, clerk, { ...options, tested: () => refusedAt(lab.app) })
  return lab
}
const commands = envelope => envelope.remediation.map(r => r.command)
const TODAY =
  /refused the session\. .*The sign-in itself worked, so the sign-in page and the secret are not the problem/

test('a refused session of an account that Clerk has in no organization names that cause and how the account joins one', async t => {
  const clerk = fakeClerk()
  const lab = await refusingLab(t, clerk, { uses: ['users'] })
  await lab.add('ada', 'org-a', 'admin')
  await lab.add('bob', 'org-b', null)
  assert.deepEqual(clerk.members(), [])

  const one = await lab.persona(['test', 'ada'])
  assert.equal(one.status, 'error')
  assert.match(
    one.message,
    /Clerk says that this user belongs to no organization\. If the app uses Clerk's organizations, that is the likely cause/,
  )
  assert.doesNotMatch(one.message, /expired/)
  const [boot, remove, add, token] = one.remediation
  assert.match(
    boot.message,
    /add `organizations` to `uses` of `vendors\.clerk` in \.kovo\/lab\.json, then boot the lab again/,
  )
  assert.match(boot.command, /^kovo lab boot --repo /)
  assert.match(remove.command, /^kovo persona remove ada /)
  assert.equal(
    add.command,
    `kovo persona add --project ${PROJECT} --handle ada --kind login --email ada+clerk_test@example.com --tenant org-a --privilege admin --create-in-clerk --json`,
  )
  assert.match(token.message, /^If the app does not use them/)

  const both = await lab.persona(['test', 'ada', 'bob'])
  assert.match(both.message, /ada, bob signed in, but .*these users belong to no organization/)
  assert.equal(commands(both).filter(c => c?.startsWith('kovo lab boot')).length, 1)
  assert.equal(commands(both).filter(c => c?.startsWith('kovo persona add')).length, 2)

  // The printed steps, done: the lab file lists organizations, and the account is added again.
  writeFileSync(
    join(lab.repo, '.kovo/lab.json'),
    JSON.stringify({
      vendors: { clerk: { uses: ['users', 'organizations'], use: 'test', decidedBy: 'user' } },
    }),
  )
  const listed = await lab.persona(['test', 'ada'])
  assert.match(
    listed.message,
    /belongs to no organization\. That is the likely cause: a new Clerk app/,
  )
  assert.deepEqual(commands(listed), [remove.command, add.command])
  for (const command of commands(listed)) {
    const done = await lab.persona(command.split(' ').slice(2))
    assert.equal(done.status, 'ok', done.message)
  }
  assert.deepEqual(clerk.members(), ['ada+clerk_test@example.com org-a org:admin'])
  const joined = await lab.persona(['test', 'ada'])
  assert.match(
    joined.message,
    TODAY,
    'one that belongs to an organization gets the words of before',
  )
  assert.match(joined.remediation[0].message, /add a token account/)
})

test('a refused session keeps its words when Clerk does not answer, does not know the account, or refuses to say', async t => {
  const clerk = fakeClerk()
  const lab = await refusingLab(t, clerk, { uses: ['users'] })
  await lab.add('ada', 'org-a', 'admin')
  const apiSilent = async (url, init) =>
    url.startsWith(API) ? noInternet() : clerk.fetch(url, init)
  const forbidden = async (url, init) =>
    url.startsWith(API) ? new Response('{}', { status: 403 }) : clerk.fetch(url, init)
  for (const fetch of [apiSilent, forbidden])
    assert.match((await lab.persona(['test', 'ada'], fetch)).message, TODAY)
  clerk.users.length = 0
  assert.match((await lab.persona(['test', 'ada'])).message, TODAY)
})

test('only a Clerk that says its organizations are on makes the missing one the cause; off or not said, the words stay', async t => {
  const settings = `${API}/v1/instance/organization_settings`
  const unsaid = [
    async () => new Response('{}', { status: 403 }),
    async () => new Response('{}', { status: 200 }),
    noInternet,
  ]
  for (const files of [{}, { '.env.local': OWN_ENV }])
    for (const listsWhileOff of [true, false]) {
      const off = fakeClerk({ organizationsOn: false, listsWhileOff })
      const lab = await refusingLab(t, off, { uses: ['users'], files })
      await lab.add('ada', 'org-a', 'admin')
      const refused = await lab.persona(['test', 'ada'])
      assert.match(refused.message, TODAY)
      assert.doesNotMatch(JSON.stringify(refused), /organization/)
    }
  const clerk = fakeClerk()
  const lab = await refusingLab(t, clerk, { uses: ['users'] })
  await lab.add('ada', 'org-a', 'admin')
  assert.match((await lab.persona(['test', 'ada'])).message, /belongs to no organization/)
  for (const answer of unsaid) {
    const fetch = (url, init) => (url === settings ? answer() : clerk.fetch(url, init))
    assert.match((await lab.persona(['test', 'ada'], fetch)).message, TODAY)
  }
})

test('a boot on new data names the accounts that the app has forgotten and what tells it again; no other boot does', async t => {
  const HOOKED = {
    ...{ uses: ['users', 'webhooks'], use: 'test', decidedBy: 'user' },
    ...{ webhookSecretEnv: 'CLERK_WEBHOOK_SECRET', webhookUrl: 'http://web:3000/api/hook' },
  }
  const { webhookUrl: _none, ...unhooked } = HOOKED
  const account = (handle, email, more = {}) => ({
    ...{ id: `id-${handle}`, handle, authKind: 'login', roleLabel: 'admin', tenantRef: 'org-a' },
    ...{ privilege: 'admin', loginConfig: { adapter: 'browser_session', email }, ...more },
  })
  const ada = account('ada', 'ada+clerk_test@example.com')
  const bob = account('bob', 'bob+clerk_test@example.com', { tenantRef: null })
  const eve = account('eve', 'eve@example.com')
  const forgotten = async (clerk, options) => {
    const lab = labRepo(t, { more: { vendors: { clerk } } })
    const { result } = await boot(lab, fakeClerk().fetch, options)
    assert.equal(result.kind, 'ready', JSON.stringify(result))
    const said = result.warnings.filter(w => w.code === 'clerk_users_not_in_app')
    assert.deepEqual(
      withoutForgottenUsers(result.warnings),
      result.warnings.filter(w => !said.includes(w)),
    )
    return said.map(w => w.message)
  }
  const [said, ...more] = await forgotten(HOOKED, { personas: [ada, bob, eve] })
  assert.deepEqual(more, [])
  assert.match(
    said,
    /^The lab's data is new, .*no user for ada, bob, although Kovo still has these/,
  )
  const add = `kovo persona add --project ${PROJECT} --handle`
  assert.ok(
    said.includes(
      `\`${add} ada --kind login --email ada+clerk_test@example.com --tenant org-a --privilege admin --create-in-clerk --json\``,
    ),
    said,
  )
  assert.match(said, /--handle bob --kind login --email bob\+clerk_test@example\.com --privilege/)
  assert.doesNotMatch(said, /eve/)

  assert.deepEqual(await forgotten(unhooked, { personas: [ada] }), [])
  assert.deepEqual(await forgotten(HOOKED, { personas: [eve] }), [])
  assert.deepEqual(await forgotten(HOOKED), [])
  for (const left of [['volume ls'], ['ps -aq']])
    assert.deepEqual(await forgotten(HOOKED, { personas: [ada], left }), [], left[0])
})

test("an account with its own password is added again with that password; in the user's instance the user makes it a member", async t => {
  for (const [files, expected] of [
    [{}, /--email ada@example\.com --tenant '<tenant>' --secret-stdin --json$/],
    [{ '.env.local': OWN_ENV }, null],
  ]) {
    const clerk = fakeClerk()
    const lab = await refusingLab(t, clerk, { files })
    clerk.users.push({ id: 'user_1', email: 'ada@example.com' })
    await lab.persona([
      'add',
      '--handle',
      'ada',
      '--kind',
      'login',
      '--email',
      'ada@example.com',
      '--secret-stdin',
    ])
    const { remediation } = await lab.persona(['test', 'ada'])
    const last = remediation.at(-1)
    if (expected === null) {
      assert.equal(last.command, null)
      assert.match(
        last.message,
        /^Ask the user to make ada@example\.com a member of an organization/,
      )
      continue
    }
    assert.match(last.command, expected)
    assert.match(last.message, /pass its password on stdin.*replace <tenant>/)
  }
})

test("without internet an account is not added, and the answer names Clerk's address, the connection and the same command", async t => {
  const clerk = fakeClerk()
  const lab = await bootedLab(t, clerk)
  const account = [
    '--handle',
    'ada',
    '--kind',
    'login',
    '--email',
    'ada@example.com',
    '--tenant',
    'org-a',
  ]
  for (const [secret, undone] of [
    ['--create-in-clerk', 'Kovo removed the persona it had just added'],
    ['--secret-stdin', 'No persona was added'],
  ]) {
    const offline = await lab.persona(['add', ...account, secret], noInternet)
    assert.equal(offline.status, 'error')
    assert.ok(
      offline.message.includes(`Clerk at ${API} does not answer this computer`),
      offline.message,
    )
    assert.ok(
      offline.message.includes(`${undone}. Check this computer's internet connection`),
      offline.message,
    )
    assert.match(offline.message, /answers, then run the same command again\.$/)
    assert.doesNotMatch(offline.message, /refused/)
    assert.deepEqual(commands(offline), [
      `kovo persona add --project ${PROJECT} ${account.join(' ')} ${secret} --json`,
    ])
    assert.equal(offline.remediation[0].message, 'Run again', 'it is the same command')
    assert.deepEqual(lab.personas, [])
  }
  // Clerk goes silent only once it has the user: the same command then finishes the account.
  const later = async (url, init) =>
    url.includes('/organizations') ? noInternet() : clerk.fetch(url, init)
  const half = await lab.persona(['add', ...account, '--create-in-clerk'], later)
  assert.match(half.message, /does not answer this computer/)
  const again = await lab.persona(commands(half)[0].split(' ').slice(2))
  assert.equal(again.status, 'ok', again.message)
  assert.deepEqual(clerk.members(), ['ada+clerk_test@example.com org-a org:member'])

  const all = await bootedLab(t, clerk, { more: LISTED })
  const { data } = await all.persona(['add', '--all-lab-accounts'], noInternet)
  assert.ok(data.accounts[0].reason.startsWith(`Clerk at ${API} does not answer this computer`))
})

test('a boot without internet goes on with the app it has, and says who cannot sign in and why', async t => {
  const lab = labRepo(t, { uses: ['users'] })
  assert.equal((await lab.prepare(fakeClerk().fetch)).kind, 'kovo_app')
  const offline = await lab.prepare(noInternet)
  assert.equal(offline.kind, 'kovo_app')
  const notes = offline.notes.join('. ')
  assert.ok(notes.includes(`https://${KOVO.host} does not answer this computer`), notes)
  assert.match(notes, /internet connection/)
  assert.doesNotMatch(notes, /claim/)
})
