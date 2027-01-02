/**
 * An app that fills its users table from Clerk's signed events hears of the accounts Kovo makes: Clerk cannot reach into a lab, so
 * `kovo persona add --create-in-clerk` sends the event itself, signed as Standard Webhooks and Svix describe it.
 *
 * The real CLI runs over a fake Clerk, a fake Kovo server and a small app that checks the signature by itself, from the open
 * description, with none of Kovo's code. `docker exec` runs the command's own script on this machine, where the name `web` of the lab
 * leads to that app. No Docker, no Clerk, no real home directory.
 */
import assert from 'node:assert/strict'
import { createHmac, timingSafeEqual } from 'node:crypto'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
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
import { forgottenClerkUsers } from '../packages/cli/src/lab-clerk-events.mjs'
import { recordStart } from '../packages/cli/src/lab-folders.mjs'
import { settleLabVendors } from '../packages/cli/src/lab-vendors.mjs'
import * as wire from '../packages/cli/src/wire.mjs'
import { listenDisposable } from './helpers/disposable.ts'
import { withEgressFakes } from './helpers/lab-egress-engine.ts'
import { spawnAsync } from './helpers/spawn-async.ts'

const PROJECT = '11111111-1111-4111-8111-111111111111'
const INSTANCE = 'ins_made_up'
const HOST = 'own-keys-34.clerk.accounts.dev'
const PK = `pk_test_${Buffer.from(`${HOST}$`).toString('base64')}`
const SK = 'sk_test_MadeUpOwnKeysA1b2C3d4E5f6'
const KEYS = `CLERK_SECRET_KEY=${SK}\nNEXT_PUBLIC_CLERK_PUBLISHABLE_KEY=${PK}\n`
const HOOK = 'http://web:3000/api/webhooks/clerk'
const WEBHOOKS = {
  uses: ['users', 'webhooks'],
  webhookSecretEnv: 'CLERK_WEBHOOK_SECRET',
  webhookUrl: HOOK,
}
const EMAIL = 'ada+clerk_test@example.com'
const ADA = [
  '--handle',
  'ada',
  '--kind',
  'login',
  '--email',
  'ada@example.com',
  '--tenant',
  'org-a',
]
const ADD = ['add', ...ADA, '--create-in-clerk']
const ok = (stdout = '') => ({ code: 0, stdout, stderr: '' })
const noGit = async () => assert.fail('a plain folder never runs git')

/**
 * The rules of the open description (standardwebhooks.com and docs.svix.com/receiving/verifying-payloads/how-manual), written out:
 * why a receiver refuses the request, or null.
 */
function refusal(secret, headers, body, now = Date.now()) {
  const [id, at, given] = ['id', 'timestamp', 'signature'].map(name => headers[`svix-${name}`])
  if (!id || !at || !given) return 'Missing required headers'
  if (!/^\d+$/.test(at) || Math.abs(now / 1000 - Number(at)) > 5 * 60)
    return 'Timestamp out of tolerance'
  const key = Buffer.from(secret.split('_')[1], 'base64')
  const wanted = createHmac('sha256', key).update(`${id}.${at}.${body}`).digest()
  const good = given.split(' ').some(part => {
    const [version, signature] = part.split(',')
    const bytes = Buffer.from(signature ?? '', 'base64')
    return version === 'v1' && bytes.length === wanted.length && timingSafeEqual(bytes, wanted)
  })
  return good ? null : 'No matching signature found'
}

/**
 * The lab's app: a table of users and one of who is in which team, that only Clerk's events fill. `secret`: what it checks with;
 * `answer`: what it says instead; `refuses`: the type of event it has no use for.
 */
async function usersApp(t) {
  const app = {
    ...{ secret: '', answer: null, refuses: null },
    ...{ users: new Map(), teams: new Map(), events: [], requests: [] },
  }
  const { origin } = await listenDisposable(t, async (req, res) => {
    let body = ''
    for await (const chunk of req) body += chunk
    app.requests.push({ method: req.method, path: req.url, headers: req.headers, body })
    const say = (status, text) => void res.writeHead(status).end(text)
    if (app.answer !== null) return say(...app.answer)
    if (req.url !== '/api/webhooks/clerk') return say(404, 'Not found')
    const why = refusal(app.secret, req.headers, body)
    if (why !== null) return say(400, why)
    const event = JSON.parse(body)
    if (event.type === app.refuses) return say(422, 'no such event')
    app.events.push(event)
    const { data } = event
    if (event.type.startsWith('user.'))
      app.users.set(data.id, data.email_addresses[0].email_address)
    if (event.type.startsWith('organizationMembership.'))
      app.teams.set(data.public_user_data.user_id, `${data.organization.id} ${data.role}`)
    return say(200, 'ok')
  })
  return Object.assign(app, { origin })
}

/** One Clerk instance. `state.instance`: its answer about itself; `state.made`: the bodies of the roles it was asked to make. */
function fakeClerk() {
  const state = {
    ...{ users: [], organizations: [], memberships: [], roles: ['org:admin', 'org:member'] },
    ...{ calls: [], made: [], instance: [200, { object: 'instance', id: INSTANCE }] },
  }
  const json = (status, body) => new Response(JSON.stringify(body), { status })
  const fetch = async (address, init) => {
    const url = new URL(address)
    assert.equal(
      url.origin,
      'https://api.clerk.com',
      `not a call to Clerk's Backend API: ${address}`,
    )
    assert.equal(init.headers.Authorization, `Bearer ${SK}`)
    const body = init.body === undefined ? null : JSON.parse(init.body)
    state.calls.push(`${init.method} ${url.pathname}`)
    const id = url.pathname.split('/')[3]
    const user = state.users.find(u => u.id === id)
    const list = rows => json(200, { data: rows, total_count: rows.length })
    const [, , kind, , more, member] = url.pathname.split('/')
    if (kind === 'organization_roles') {
      // The first version of the API has no such address.
      assert.ok(init.headers['Clerk-API-Version'] >= '2024-10-01')
      if (init.method === 'GET') return list(state.roles.map(key => ({ object: 'role', key })))
      state.made.push(body)
      state.roles.push(body.key)
      return json(200, { object: 'role', key: body.key })
    }
    if (more === 'organization_memberships')
      return list(state.memberships.filter(m => m.public_user_data.user_id === id))
    if (more === 'memberships') {
      const mine = m => m.organization.id === id
      if (init.method === 'GET') {
        const asked = url.searchParams.get('user_id')
        return list(state.memberships.filter(m => mine(m) && m.public_user_data.user_id === asked))
      }
      if (!state.roles.includes(body.role)) return json(404, { errors: [{ code: 'no_role' }] })
      if (init.method === 'PATCH') {
        const found = state.memberships.find(m => mine(m) && m.public_user_data.user_id === member)
        return json(200, Object.assign(found, { role: body.role }))
      }
      const joined = {
        ...{ object: 'organization_membership', id: `orgmem_${state.memberships.length + 1}` },
        ...{ role: body.role, permissions: [], public_metadata: {} },
        organization: state.organizations.find(o => o.id === id),
        public_user_data: { user_id: body.user_id, first_name: null, last_name: null },
      }
      state.memberships.push(joined)
      return json(200, joined)
    }
    if (kind === 'organizations') {
      if (init.method === 'GET' && id === undefined) return list(state.organizations)
      if (init.method === 'GET')
        return json(
          200,
          state.organizations.find(o => o.id === id),
        )
      const made = { object: 'organization', id: `org_${state.organizations.length + 1}` }
      state.organizations.push({ ...made, name: body.name, slug: body.name, public_metadata: {} })
      return json(200, state.organizations.at(-1))
    }
    if (url.pathname === '/v1/instance') return json(...state.instance)
    if (init.method === 'GET' && id !== undefined) return json(200, user)
    if (init.method === 'GET') {
      const email = url.searchParams.get('email_address')
      return json(
        200,
        state.users.filter(u => u.email_addresses[0].email_address === email),
      )
    }
    if (init.method === 'PATCH')
      return json(200, Object.assign(user, { updated_at: user.updated_at + 1 }))
    const [email_address] = body.email_address
    if (state.users.some(u => u.email_addresses[0].email_address === email_address))
      return json(422, { errors: [{ code: 'form_identifier_exists', message: 'taken' }] })
    const made = {
      ...{
        object: 'user',
        id: `user_${state.users.length + 1}`,
        first_name: null,
        last_name: null,
      },
      email_addresses: [{ object: 'email_address', id: 'idn_1', email_address }],
      ...{ primary_email_address_id: 'idn_1', password_enabled: true, public_metadata: {} },
      ...{ created_at: 1_798_000_000_000, updated_at: 1_798_000_000_000 },
    }
    state.users.push(made)
    // What a create answers is not what the user is once it is complete.
    return json(200, { ...made, first_name: 'half made' })
  }
  return { ...state, state, fetch }
}

/**
 * A lab whose app is `app`, booted and with Clerk in test mode on the user's own keys, or in the Clerk app that Kovo made
 * (`kovoApp`). `clerk`: `vendors.clerk` of its lab file.
 */
async function lab(t, { clerk = WEBHOOKS, kovoApp = false } = {}) {
  const root = mkdtempSync(join(tmpdir(), 'kovo-clerk-events-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const [home, repo] = [join(root, 'home'), join(root, 'app-a')]
  mkdirSync(join(home, 'labs'), { recursive: true })
  mkdirSync(join(repo, '.kovo'), { recursive: true })
  const write = (name, text) => writeFileSync(join(repo, '.kovo', name), text)
  const config = vendor =>
    write(
      'lab.json',
      JSON.stringify({ vendors: { clerk: { ...vendor, use: 'test', decidedBy: 'user' } } }),
    )
  config(clerk)
  write('lab.compose.yml', 'services: {}\n')
  write('.env', kovoApp ? '' : KEYS)
  // What a boot does with the lab file.
  const settled = await settleLabVendors(repo, noGit)
  const secret = /^CLERK_WEBHOOK_SECRET=(.*)$/m.exec(
    readFileSync(join(repo, '.kovo/.env'), 'utf8'),
  )?.[1]
  const [project, app, fake] = [labProjectName(repo), await usersApp(t), fakeClerk()]
  app.secret = secret ?? ''
  if (kovoApp) {
    const made = { claimUrl: 'https://dashboard.clerk.com/made-up', createdAt: '2026-01-01' }
    mkdirSync(join(home, 'labs', `${project}.clerk`))
    writeFileSync(
      join(home, 'labs', `${project}.clerk`, 'app.json'),
      JSON.stringify({ publishableKey: PK, secretKey: SK, organizations: true, ...made }),
    )
  }
  const origin = `http://${labAlias(project, 'web')}:3000`
  const record = { projectId: PROJECT, origin, restore: null, hostPorts: [] }
  writeFileSync(join(home, 'labs', `${project}.json`), JSON.stringify(record))

  const personas = []
  const answer = (name, data) => {
    switch (name) {
      case 'projectData':
        return { assets: [{ origin, thirdParty: false }], personas }
      case 'registerLabSignInProvider':
        return { id: PROJECT, origin: `https://${HOST}` }
      case 'registerPersona': {
        assert.ok(!personas.some(p => p.handle === data.handle), 'the server takes a handle once')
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
    const data = payload === null ? undefined : wire.decodePayload(payload).data
    const result = answer(names.get(at.pathname.split('/').at(-1)), data)
    res.writeHead(200, { 'content-type': 'application/json' })
    res.end(JSON.stringify(wire.encodePayload({ result }).t))
  })
  /** The sandbox: which services run, how far its clock is off, and every command it got. */
  const engine = { running: ['web', 'kovo-ext'], skewMs: 0, commands: [] }
  const runner = async (_program, argv, options = {}) => {
    engine.commands.push(argv)
    const words = argv.join(' ')
    if (argv.includes('info')) return ok(`${new Date(Date.now() + engine.skewMs).toISOString()}\n`)
    if (argv.includes('ps')) {
      assert.ok(words.includes(`compose.project=${project}`), words)
      const service = engine.running.find(name => words.endsWith(`compose.service=${name}`))
      return ok(service === undefined ? '' : `ctr-${service}\n`)
    }
    const at = argv.indexOf('exec')
    assert.deepEqual(argv.slice(at, at + 5), ['exec', '-i', 'ctr-kovo-ext', 'node', '-e'], words)
    // The name `web`, as the lab's network resolves it.
    const request = JSON.parse(options.input.toString())
    const input = JSON.stringify({
      ...request,
      url: request.url.replace('http://web:3000', app.origin),
    })
    const script = { cwd: root, input: Buffer.from(input), signal: t.signal }
    const { status, stdout, stderr } = await spawnAsync(
      t,
      process.execPath,
      argv.slice(at + 4),
      script,
    )
    return { code: status, stdout, stderr }
  }
  const persona = async (argv, how = ['--json']) => {
    let [stdout, stderr] = ['', '']
    const code = await runCli(['persona', ...argv, ...how], {
      env: { KOVO_HOME: home, KOVO_URL: url, KOVO_TOKEN: 'a'.repeat(64) },
      ...{ homedir: root, cwd: repo, platform: 'linux', sleep: async () => {}, runner },
      ...{ stdout: s => (stdout += s), stderr: s => (stderr += s), setup: {} },
      personaIo: {
        readStdin: async () => ({ kind: 'text', text: 'pw-made-up' }),
        prompt: async () => assert.fail('no secret is prompted'),
        fetch: fake.fetch,
      },
    })
    const shown = [stdout, stderr, JSON.stringify(engine.commands)].join('\n')
    for (const hidden of [
      SK,
      PK,
      ...(secret === undefined ? [] : [secret, secret.slice('whsec_'.length)]),
    ])
      assert.ok(!shown.includes(hidden), 'no key or secret in the answer or on a command line')
    if (how.length === 0) return { code, stdout, stderr }
    const envelope = JSON.parse(stdout)
    return { ...envelope, code, message: envelope.data.message }
  }
  return {
    repo,
    home,
    project,
    app,
    clerk: fake.state,
    engine,
    secret,
    settled,
    personas,
    persona,
    config,
    origin,
  }
}

/** What a real boot of the lab says of users the app lacks. `onNewData`: no volume and no container of it is there before. */
async function bootNote(made, onNewData) {
  const result = await boot(made, onNewData, 'ready')
  assert.equal(result.kind, 'ready', JSON.stringify(result))
  const said = result.warnings.filter(({ code }) => code === 'clerk_users_not_in_app')
  return said.map(({ message }) => ` ${message}`).join('')
}

/**
 * A real boot of the lab. `end`: `refused` before it makes anything, at the `seed`, at the `health` check, or `killed` while its
 * containers start: then nothing of it runs on, and the answer is null.
 */
async function boot({ repo, home, project, personas, origin }, onNewData, end) {
  // The record of this test's lab says nothing of the folder.
  recordStart(home, project, repo, LAB_COMPOSE_FILE)
  const network = `${project}_default`
  const model = {
    ...{ name: project, networks: { default: { name: network } } },
    services: { web: { image: 'web:1', expose: ['3000'], networks: { default: null } } },
  }
  if (end === 'seed') {
    const labels = { 'sh.kovo.one-shot': 'true' }
    model.services.seed = { image: 'seed:1', labels, networks: { default: null } }
  }
  const killed = Promise.withResolvers()
  const engine = withEgressFakes({
    kovoProject: 'kovo',
    compose: async args => {
      if (args.includes('config')) return ok(JSON.stringify(model))
      if (args.includes('up') && end === 'killed') {
        killed.resolve(null)
        return new Promise(() => {})
      }
      if (end === 'seed' && args.includes('up'))
        return {
          code: 1,
          stdout: '',
          stderr: 'service "seed" didn\'t complete successfully: exit 1',
        }
      if (end === 'seed' && args.includes('ps'))
        return ok(JSON.stringify({ Service: 'seed', State: 'exited', ExitCode: 1, Health: '' }))
      const row = { Service: 'web', State: 'running', Health: '' }
      return ok(args.includes('ps') ? JSON.stringify(row) : '')
    },
    docker: async args => {
      const cmd = args.join(' ')
      if (!onNewData && cmd.startsWith('volume ls')) return ok('left-over\n')
      if (cmd.startsWith('ps -q --filter'))
        return ok(cmd.includes(`compose.project=${project}`) ? 'ctr-web\n' : 'kovo0000f00d\n')
      if (cmd.includes('.Config.Env')) return ok('["KOVO_ALLOW_LOCAL_LAB=1"]\n')
      if (cmd.includes('.NetworkSettings.Networks'))
        return ok(cmd.includes('ctr-web') ? `{"${network}":{"IPAddress":"10.9.0.2"}}` : '{}')
      if (args[0] === 'exec' && args[2] === 'node')
        return end === 'health' ? { code: 1, stdout: '', stderr: 'ECONNREFUSED' } : ok('200\n')
      return ok(args[0] === 'exec' && args[2] === 'id' ? '10001\n' : '')
    },
  })
  const seeds = { seeds: [origin], defaultScope: [origin] }
  const answers = {
    projectData: { project: seeds, assets: [{ origin, thirdParty: false }], personas },
    workspaceData: {
      ...{ openRuns: [], projects: [{ id: PROJECT, environment: 'local-lab', seeds: [origin] }] },
    },
    registerLabVendorRoutes: { hosts: [] },
    registerLabSignInProvider: { id: PROJECT, origin: `https://${HOST}` },
  }
  let now = 0
  const sleep = async ms => void (now += ms)
  const ctx = { cwd: repo, now: () => now, sleep, platform: 'linux', runner: noGit }
  const ended = labBoot(ctx, {
    ...{ repo, home, engine, composeFile: LAB_COMPOSE_FILE, service: 'web', port: 3000 },
    // As without setup: only the server knows the project of a lab that has no record.
    ...{ knownProjectId: null, learnBuildHosts: false, onProgress: () => {} },
    fetch: async () => assert.fail("the user's own keys need no call to Clerk"),
    labSource: async () => ({ kind: 'host', path: repo }),
    rpc: async name => {
      if (end === 'refused') throw new Error('the server is off')
      return answers[name] ?? assert.fail(name)
    },
    enableLocalLab: async () => assert.fail('already enabled'),
  })
  return Promise.race([ended, killed.promise])
}
const types = app => app.events.map(event => event.type)
const again = envelope =>
  envelope.remediation.find(r => /sends the app `user\.created`/.test(r.message))

test('a new account sends the app one signed `user.created` with what Clerk says of the user', async t => {
  const { app, clerk, persona, engine } = await lab(t)
  const before = Date.now()
  const added = await persona(ADD)
  assert.equal(added.status, 'ok', added.message)
  assert.equal(app.requests.length, 1)
  const [{ method, path, headers }] = app.requests
  assert.deepEqual(
    [method, path, headers['content-type']],
    ['POST', '/api/webhooks/clerk', 'application/json'],
  )
  const [{ timestamp, ...event }] = app.events
  assert.deepEqual(event, {
    data: clerk.users[0],
    object: 'event',
    type: 'user.created',
    instance_id: INSTANCE,
  })
  assert.ok(timestamp >= before && timestamp <= Date.now(), 'milliseconds, as Clerk has it')
  assert.equal(app.users.get('user_1'), EMAIL)
  assert.deepEqual(added.data.webhooks, {
    ...{ state: 'delivered', endpoints: 1 },
    deliveries: [
      {
        ...{
          event: headers['svix-id'],
          type: 'user.created',
          url: HOOK,
          state: 'delivered',
          attempts: 1,
        },
        answer: { kind: 'http', status: 200, body: 'ok', bodyChars: 2 },
      },
    ],
  })
  assert.equal(added.data.clerkUserId, 'user_1')
  assert.match(
    added.message,
    /Kovo created the Clerk user ada\+clerk_test@example\.com .* in your own/,
  )
  assert.match(added.message, /the app answered HTTP 200\. That only says that the app took it/)
  assert.equal(engine.commands.filter(argv => argv.includes('exec')).length, 1)
  assert.equal(again(added), undefined)

  await persona([
    'add',
    '--handle',
    'bob',
    '--kind',
    'login',
    '--email',
    'bob@example.com',
    '--create-in-clerk',
  ])
  assert.deepEqual(types(app), ['user.created', 'user.created'], 'one for each account')
  assert.notEqual(app.requests[0].headers['svix-id'], app.requests[1].headers['svix-id'])
})

test('the receiver of this test refuses what a receiver has to refuse', async t => {
  const { app, secret, persona } = await lab(t)
  await persona(ADD)
  const [{ headers, body }] = app.requests
  const other = `whsec_${Buffer.alloc(24, 7).toString('base64')}`
  assert.equal(refusal(secret, headers, body), null)
  assert.match(refusal(other, headers, body), /signature/)
  assert.match(refusal(secret, headers, body.replace('user_1', 'user_2')), /signature/)
  assert.match(refusal(secret, {}, body), /headers/)
  assert.match(refusal(secret, headers, body, Date.now() + 6 * 60_000), /Timestamp/)
})

test('a user Clerk had already gets a new password and the app `user.updated`', async t => {
  const { app, persona, personas } = await lab(t)
  await persona(ADD)
  await persona(['remove', 'ada'])
  assert.deepEqual(personas, [])
  const added = await persona(ADD)
  assert.equal(added.status, 'ok', added.message)
  assert.deepEqual(types(app), ['user.created', 'user.updated'])
  assert.match(
    added.message,
    /Clerk had the user ada\+clerk_test@example\.com \(.*user_1\) already, and Kovo gave it a new password\. It is in your own Clerk/,
  )
  assert.doesNotMatch(added.message, /Kovo created/)
  assert.match(
    added.message,
    /If the app does not have it.*run the same command again: it sends `user\.created`/,
  )
})

test('after the data of the lab was made anew, the same command sends `user.created` again and changes nothing else', async t => {
  const { app, clerk, persona, personas } = await lab(t)
  await persona(ADD)
  const stored = structuredClone(personas)
  app.users.clear()
  clerk.calls.length = 0
  const told = await persona(ADD)
  assert.equal(told.status, 'ok', told.message)
  assert.match(told.message, /is in project .* already, and stays as it is\./)
  assert.deepEqual(types(app), ['user.created', 'user.created'])
  assert.equal(app.users.get('user_1'), EMAIL)
  assert.deepEqual(personas, stored)
  assert.ok(
    clerk.calls.every(call => call.startsWith('GET ')),
    'Clerk is only asked',
  )
  assert.equal(told.data.webhooks.state, 'delivered')

  // An account that Clerk no longer has.
  clerk.users.length = 0
  const gone = await persona(ADD)
  assert.equal(gone.status, 'error')
  assert.match(gone.message, /Clerk has no user .* any more/)
  assert.match(gone.remediation[0].command, /^kovo persona remove ada /)
  assert.equal(app.events.length, 2)
})

test('an event the app refuses is an error with the usual causes and the command to send it again; the account stays', async t => {
  const { app, secret, persona, personas, clerk } = await lab(t)
  app.secret = `whsec_${Buffer.alloc(24, 7).toString('base64')}`
  const refused = await persona(ADD)
  assert.equal(refused.status, 'error')
  assert.equal(refused.code, 1)
  assert.match(
    refused.message,
    /^Added persona ada .*The account itself stays.*user\.created: HTTP 400 No matching signature found/,
  )
  assert.match(
    refused.message,
    /not the address \(port and path\) of .*another secret than CLERK_WEBHOOK_SECRET.*a field that the event lacks/,
  )
  assert.equal(refused.data.webhooks.state, 'failed')
  assert.equal(refused.data.webhooks.deliveries[0].answer.status, 400)
  assert.deepEqual([personas.length, clerk.users.length, app.events.length], [1, 1, 0])

  app.secret = secret
  const { command } = again(refused)
  assert.equal(
    command,
    `kovo persona add --project ${PROJECT} ${ADA.join(' ')} --create-in-clerk --json`,
  )
  const sent = await persona(command.split(' ').slice(2, -1))
  assert.equal(sent.status, 'ok', sent.message)
  assert.deepEqual(types(app), ['user.created'])
  assert.deepEqual([personas.length, clerk.users.length], [1, 1])
})

test('what the app answers is shown without the secrets of the lab, and cut after its start', async t => {
  const { app, secret, persona } = await lab(t)
  app.answer = [
    500,
    `key ${secret} or ${secret.slice('whsec_'.length)}, ${SK}. ${'x'.repeat(2000)}`,
  ]
  const { data } = await persona(ADD)
  const [{ answer }] = data.webhooks.deliveries
  assert.match(answer.body, /^key \[CLERK_WEBHOOK_SECRET\] or \[webhook secret\], \[/)
  assert.ok(answer.body.length < answer.bodyChars)
  app.answer = [500, `key ${secret}`]
  const { stdout, stderr } = await persona(ADD, [])
  assert.match(`${stdout}${stderr}`, /HTTP 500 key \[CLERK_WEBHOOK_SECRET\]/)
})

test('an HTML page as the answer is shown as its status and title, without markup', async t => {
  const { app, secret, persona } = await lab(t)
  const page = title =>
    `<!DOCTYPE html>\n<html><head><style>x{}</style>${title}</head><body>${'<p>y</p>'.repeat(200)}</body></html>`
  for (const [title, shown] of [
    ['<title>\n 404: Not\n found</title>', '[HTML page: 404: Not found]'],
    [`<title>${secret}</title>`, '[HTML page: [CLERK_WEBHOOK_SECRET]]'],
    ['', '[HTML page without a title]'],
  ]) {
    app.answer = [404, page(title)]
    const { data, message } = await persona(ADD)
    const [{ answer }] = data.webhooks.deliveries
    assert.equal(answer.body, shown)
    assert.ok(answer.bodyChars > 600, 'the whole length')
    assert.ok(message.includes(`user.created: HTTP 404 ${shown}. Common causes`), message)
    assert.doesNotMatch(message, /<|style/)
  }
  app.answer = [400, 'no <html> here']
  const plain = await persona(ADD)
  assert.equal(plain.data.webhooks.deliveries[0].answer.body, 'no <html> here')
})

test("the signature has the time of the lab's engine, not of this computer", async t => {
  const { engine, app, persona } = await lab(t)
  engine.skewMs = -60 * 60_000
  await persona(ADD)
  const at = Number(app.requests[0].headers['svix-timestamp'])
  assert.ok(Math.abs(at - (Date.now() - 60 * 60_000) / 1000) < 60)
})

test('an app that does not run, and a Clerk that does not name its instance, are said; the account stays', async t => {
  const { engine, app, clerk, persona, personas } = await lab(t)
  engine.running = []
  const off = await persona(ADD)
  assert.equal(off.status, 'error')
  assert.match(
    off.message,
    /The account itself stays, but .*no running web container.*kovo lab boot --json/,
  )
  assert.deepEqual(off.data.webhooks, { state: 'failed', endpoints: 1, deliveries: [] })
  assert.equal(personas.length, 1)
  assert.ok(again(off))

  engine.running = ['web', 'kovo-ext']
  clerk.instance.splice(0, 2, 404, {})
  const sent = await persona(ADD)
  assert.equal(sent.status, 'ok', sent.message)
  assert.ok(!('instance_id' in app.events[0]), 'Kovo makes up no field')
  assert.match(sent.message, /the event has no `instance_id`/)
})

test('without an address in the lab file nothing is sent, and nothing else changes', async t => {
  const { webhookUrl: _none, ...clerk } = WEBHOOKS
  const { app, persona, engine, secret, settled } = await lab(t, { clerk })
  const added = await persona(ADD)
  assert.equal(added.status, 'ok', added.message)
  assert.equal(added.data.webhooks, undefined)
  assert.deepEqual([app.requests.length, engine.commands.length], [0, 0])
  assert.match(secret, /^whsec_/)
  assert.deepEqual(settled.vendors[0].untested, ['webhooks'])
  assert.match(
    settled.vendors[0].note,
    /webhooks not tested \(Clerk cannot deliver webhooks into the lab\)/,
  )
})

test('the secret is made once, as Svix writes one, and a lab file without it stops before an account is made', async t => {
  const { repo, home, secret, settled, persona, config, clerk, personas } = await lab(t)
  assert.equal(Buffer.from(/^whsec_([A-Za-z0-9+/]{32})$/.exec(secret)[1], 'base64').length, 24)
  assert.ok(!JSON.stringify(settled).includes(secret))
  await settleLabVendors(repo, noGit)
  assert.ok(
    readFileSync(join(repo, '.kovo/.env'), 'utf8').includes(`CLERK_WEBHOOK_SECRET=${secret}\n`),
  )
  assert.deepEqual(settled.vendors[0].untested, [
    "webhooks on deletions, sessions, invitations and changes made in Clerk's own dashboard",
  ])
  assert.match(
    settled.vendors[0].note,
    /Clerk cannot deliver webhooks into the lab, and Kovo sends the app only what it does itself .*`user\.created` and `user\.updated`, .*`organization\.created`, `organizationMembership\.created` and `organizationMembership\.updated`/,
  )
  assert.ok(home)

  config({ ...WEBHOOKS, webhookSecretEnv: 'ANOTHER_SECRET' })
  const refused = await persona(ADD)
  assert.equal(refused.status, 'error')
  assert.match(refused.message, /No account was added or changed/)
  assert.equal(refused.remediation[0].command, 'kovo lab boot --json')
  assert.deepEqual([clerk.calls, personas], [[], []])
})

test('the lab file names only what fits: a setting of Clerk, whole, and an address inside the lab', async t => {
  const { repo } = await lab(t)
  const settle = async vendors => {
    writeFileSync(join(repo, '.kovo/lab.json'), JSON.stringify({ vendors }))
    const settled = await settleLabVendors(repo, noGit)
    assert.equal(settled.kind, 'invalid', JSON.stringify(vendors))
    return settled.reason
  }
  for (const webhookUrl of ['/api/webhooks', 'ftp://web/x', 'http://me:pw@web:3000/', 7])
    assert.match(
      await settle({ clerk: { ...WEBHOOKS, webhookUrl } }),
      /webhookUrl must be the address of/,
    )
  const { webhookSecretEnv: _none, ...unsigned } = WEBHOOKS
  assert.match(await settle({ clerk: unsigned }), /webhookUrl needs webhookSecretEnv/)
  assert.match(
    await settle({ clerk: { ...WEBHOOKS, uses: ['users'] } }),
    /needs "webhooks" in vendors\.clerk\.uses/,
  )
  const stripe = { uses: ['webhooks'], webhookUrl: HOOK }
  assert.match(await settle({ stripe }), /vendors\.stripe\.webhookUrl does not apply to Stripe/)
})

test('a boot refuses an address that is no service of the lab file, and shows no secret it just made', async t => {
  for (const [host, reason] of [
    [
      'hooks.example.com',
      /names hooks\.example\.com, which is no service of the lab file.*only to a service of the lab: web\./,
    ],
    ['web', null],
  ]) {
    const { repo, home, project, config } = await lab(t)
    config({ ...WEBHOOKS, webhookUrl: `http://${host}:3000/api/webhooks/clerk` })
    // A lab that was never booted: this boot makes its secret.
    rmSync(join(home, 'labs', `${project}.json`))
    writeFileSync(join(repo, '.kovo/.env'), KEYS)
    const secretNow = () =>
      /^CLERK_WEBHOOK_SECRET=(.*)$/m.exec(readFileSync(join(repo, '.kovo/.env'), 'utf8'))[1]
    const model = {
      ...{ name: project, networks: { default: { name: `${project}_default` } } },
      services: { web: { image: 'web:1', expose: ['3000'], networks: { default: null } } },
    }
    const engine = withEgressFakes({
      kovoProject: 'kovo',
      compose: async args => {
        if (args.includes('config')) return ok(JSON.stringify(model))
        // The app prints its settings and ends.
        if (args.includes('logs')) return ok(`loaded ${secretNow()} now\n`)
        const row = { Service: 'web', State: 'exited', ExitCode: 1, Health: '' }
        if (args.includes('ps')) return ok(JSON.stringify(row))
        return args.includes('up')
          ? { code: 1, stdout: '', stderr: `loaded ${secretNow()} now` }
          : ok()
      },
      docker: async args => ok(args.join(' ').startsWith('ps -q --filter') ? 'kovo0000f00d\n' : ''),
    })
    const ctx = { cwd: repo, now: () => 0, sleep: async () => {}, platform: 'linux', runner: noGit }
    const result = await labBoot(ctx, {
      ...{ repo, home, engine, composeFile: LAB_COMPOSE_FILE, service: 'web', port: 3000 },
      ...{ knownProjectId: PROJECT, learnBuildHosts: false, onProgress: () => {} },
      fetch: async () => assert.fail("the user's own keys need no call to Clerk"),
      labSource: async () => ({ kind: 'host', path: repo }),
      rpc: async name =>
        name === 'workspaceData' ? { openRuns: [], projects: [] } : assert.fail(name),
      enableLocalLab: async () => assert.fail('not reached'),
    })
    assert.equal(result.kind, 'failed', JSON.stringify(result))
    if (reason === null)
      assert.ok(
        JSON.stringify(result).includes('[CLERK_WEBHOOK_SECRET from .kovo/.env]'),
        JSON.stringify(result),
      )
    else assert.match(result.hint, reason)
    assert.ok(!JSON.stringify(result).includes(secretNow()))
  }
})

const BOB = [
  ...['add', '--handle', 'bob', '--kind', 'login', '--email', 'bob@example.com'],
  '--create-in-clerk',
]

test('boots name the users the app has forgotten until the app took `user.created` for each, or its data is new again', async t => {
  const made = await lab(t)
  const { app, secret, persona, home, project } = made
  await persona(ADD)
  await persona(BOB)
  const record = () => JSON.parse(readFileSync(join(home, 'labs', `${project}.json`), 'utf8'))

  // The lab ran on the app's own keys before, and on those the user typed once all of it has started.
  const keysNote = join(home, 'labs', `${project}.clerk`, 'local-keys.json')
  mkdirSync(dirname(keysNote), { recursive: true })
  writeFileSync(keysNote, '{"dir":"."}')
  assert.match(
    await bootNote(made, true),
    /^ The lab's data is new, .*no user for ada, bob, although/,
  )
  assert.equal(existsSync(keysNote), false)
  assert.deepEqual(record().untoldUsers, { kind: 'personas', ids: ['id-ada', 'id-bob'] })
  const LATER =
    /^ The lab's data was made anew at an earlier boot, so unless its seed adds them, the app has no user for ada, bob, although/
  assert.match(await bootNote(made, false), LATER)
  assert.match(await bootNote(made, false), LATER)

  // An event the app refuses tells it of nobody.
  app.secret = `whsec_${Buffer.alloc(24, 7).toString('base64')}`
  assert.equal((await persona(ADD)).status, 'error')
  assert.match(await bootNote(made, false), LATER)

  app.secret = secret
  assert.equal((await persona(ADD)).status, 'ok')
  assert.match(await bootNote(made, false), /no user for bob, although Kovo still has this account/)
  assert.equal((await persona(BOB)).status, 'ok')
  assert.equal(await bootNote(made, false), '')
  assert.deepEqual(record().untoldUsers, { kind: 'none' })

  assert.match(await bootNote(made, true), /no user for ada, bob, although/)
  // An account that is gone from Kovo is nobody the app has to know.
  await persona(['remove', 'ada'])
  assert.match(await bootNote(made, false), /no user for bob, although/)
})

for (const end of ['seed', 'health', 'killed'])
  for (const wasRemoved of [false, true])
    test(`users forgotten with the data are named after a first boot that ended at: ${end}${wasRemoved ? ', of a lab without a record' : ''}`, async t => {
      const made = await lab(t)
      const { persona, home, project } = made
      await persona(ADD)
      await persona(BOB)
      // `kovo lab down` removes the record with the data.
      if (wasRemoved) rmSync(join(home, 'labs', `${project}.json`))
      const failed = await boot(made, true, end)
      if (end === 'killed') assert.equal(failed, null)
      else assert.equal(failed.kind, 'failed', JSON.stringify(failed))
      if (end === 'health') assert.equal(failed.stage, 'health')
      if (end === 'seed') assert.equal(failed.services[0].name, 'seed')
      // The next one may fail as well.
      await boot(made, false, end)
      const LATER =
        /^ The lab's data was made anew at an earlier boot, .*no user for ada, bob, although/
      assert.match(await bootNote(made, false), LATER)
      assert.match(await bootNote(made, false), LATER)
      assert.equal((await persona(ADD)).status, 'ok')
      assert.match(await bootNote(made, false), /no user for bob, although/)
      assert.equal((await persona(BOB)).status, 'ok')
      assert.equal(await bootNote(made, false), '')
    })

test('a boot that fails on old data, or before it made anything, changes nothing of who was told', async t => {
  const made = await lab(t)
  await made.persona(ADD)
  const file = join(made.home, 'labs', `${made.project}.json`)
  const before = readFileSync(file, 'utf8')
  for (const [onNewData, end] of [
    ...['refused', 'seed', 'health', 'killed'].map(how => [false, how]),
    [true, 'refused'],
  ]) {
    const result = await boot(made, onNewData, end)
    assert.ok(result === null || result.kind === 'failed', JSON.stringify(result))
    assert.equal(readFileSync(file, 'utf8'), before, end)
    assert.equal(await bootNote(made, false), '')
    writeFileSync(file, before)
  }
})

test('a lab whose file asks for the events only after a failed first boot has its forgotten users named too', async t => {
  const made = await lab(t)
  await made.persona(ADD)
  const { webhookUrl: _none, ...noAddress } = WEBHOOKS
  made.config(noAddress)
  await boot(made, true, 'health')
  made.config(WEBHOOKS)
  assert.match(
    await bootNote(made, false),
    /made anew at an earlier boot, .*no user for ada, although/,
  )
})

test('an account the app was told of after a failed first boot is not named by the next one', async t => {
  const made = await lab(t)
  await made.persona(ADD)
  await made.persona(BOB)
  await boot(made, true, 'health')
  assert.equal((await made.persona(ADD)).status, 'ok')
  assert.match(await bootNote(made, false), /no user for bob, although/)
})

test('accounts that Kovo could not read at the boot on new data are named by the next one, without those told meanwhile', async t => {
  const made = await lab(t)
  await made.persona(ADD)
  await made.persona(BOB)
  const noAnswer = async () => Promise.reject(new Error('no answer'))
  const unread = await forgottenClerkUsers({ platform: 'linux' }, noAnswer, {
    ...{ repo: made.repo, projectId: PROJECT, isNew: true, recorded: { kind: 'all' } },
  })
  assert.match(unread.warnings[0].message, /is new, and Kovo could not read which accounts/)
  const file = join(made.home, 'labs', `${made.project}.json`)
  const record = JSON.parse(readFileSync(file, 'utf8'))
  writeFileSync(file, JSON.stringify({ ...record, untoldUsers: unread.untold }))
  assert.equal((await made.persona(ADD)).status, 'ok')
  assert.match(await bootNote(made, false), /no user for bob, although/)
})

const TEAMS = { ...WEBHOOKS, uses: [...WEBHOOKS.uses, 'organizations'] }
const IN_ORDER = ['user.created', 'organization.created', 'organizationMembership.created']
/** Takes the events so far, so that the next check sees only new ones. */
const sentNow = app => types({ events: app.events.splice(0) })
const states = envelope => envelope.data.webhooks.deliveries.map(({ type, state }) => [type, state])

test('the app hears of a new organization and its members in the order of Clerk, of one that was there only the member, and on new data of all again', async t => {
  const made = await lab(t, { clerk: TEAMS })
  const { app, clerk, persona } = made
  const added = await persona(ADD)
  assert.equal(added.status, 'ok', added.message)
  assert.deepEqual(types(app), IN_ORDER)
  assert.deepEqual(
    app.events.map(event => event.data),
    [clerk.users[0], clerk.organizations[0], clerk.memberships[0]],
    'each with what Clerk says of it, and nothing else',
  )
  for (const { instance_id, object } of app.events)
    assert.deepEqual([instance_id, object], [INSTANCE, 'event'])
  assert.deepEqual(
    states(added),
    IN_ORDER.map(type => [type, 'delivered']),
  )
  assert.equal(new Set(added.data.webhooks.deliveries.map(d => d.event)).size, 3)
  const inOrgA = { id: 'org_1', name: 'org-a', role: 'org:member' }
  assert.deepEqual(added.data.clerkOrganization, inOrgA)
  assert.match(
    added.message,
    /It is org:member of the Clerk organization "org-a", which Kovo created\. The id of that organization is org_1\./,
  )
  assert.match(
    added.message,
    /\(`user\.created`, `organization\.created` and `organizationMembership\.created` to .*answered HTTP 200\. .*now knows the user and its organization\./,
  )
  assert.doesNotMatch(added.message, /Clerk had this/)

  sentNow(app)
  const second = await persona([...BOB, '--tenant', 'org-a', '--privilege', 'admin'])
  assert.deepEqual(sentNow(app), ['user.created', 'organizationMembership.created'])
  assert.match(second.message, /Clerk had this organization before\. .*`organization\.created` too/)
  assert.deepEqual(second.data.clerkOrganization, { ...inOrgA, role: 'org:admin' })

  const said = await bootNote(made, true)
  assert.match(
    said,
    /sends the app `user\.created`, and `organization\.created` and `organizationMembership\.created`/,
  )
  app.teams.clear()
  clerk.calls.length = 0
  for (const [, command] of said.matchAll(/`kovo ([^`]*--create-in-clerk --json)`/g)) {
    const told = await persona(command.split(' ').slice(1, -1))
    assert.equal(told.status, 'ok', told.message)
    assert.match(told.message, /in the Clerk organization "org-a" already, as org:\w+\. The id of/)
    assert.deepEqual(sentNow(app), IN_ORDER, 'all of it, though Clerk had it')
  }
  assert.deepEqual(
    [...app.teams],
    [
      ['user_1', 'org_1 org:member'],
      ['user_2', 'org_1 org:admin'],
    ],
  )
  assert.ok(
    clerk.calls.every(call => call.startsWith('GET ')),
    'Clerk is only asked',
  )
  assert.equal(await bootNote(made, false), '')

  // Somebody took the account out of the organization at Clerk.
  clerk.memberships.shift()
  const alone = await persona(ADD)
  assert.deepEqual(sentNow(app), ['user.created'])
  assert.match(alone.message, /Clerk does not have it in an organization "org-a"/)
  assert.equal(alone.data.clerkOrganization, undefined)
})

test('an app that refuses the event about an organization still gets the one about the member, and the answer names the refused one', async t => {
  const { app, persona, personas } = await lab(t, { clerk: TEAMS })
  app.refuses = 'organization.created'
  const added = await persona(ADD)
  assert.equal(added.status, 'error')
  assert.deepEqual(states(added), [
    ['user.created', 'delivered'],
    ['organization.created', 'failed'],
    ['organizationMembership.created', 'delivered'],
  ])
  assert.equal(added.data.webhooks.state, 'failed')
  assert.equal(app.teams.get('user_1'), 'org_1 org:member')
  assert.equal(personas.length, 1, 'the account stays')
  assert.match(
    added.message,
    /did not take 1 of the 3 events Kovo sent it\. organization\.created: HTTP 422 no such event\. Common causes.*no use for events about organizations, that it refuses them does no harm/,
  )
  assert.match(
    again(added).message,
    /`organization\.created` and `organizationMembership\.created`/,
  )
})

test("in the Clerk app Kovo made, a role of the app's own is made once and given also to an account that is in the organization already", async t => {
  const { app, clerk, persona, personas } = await lab(t, { clerk: TEAMS, kovoApp: true })
  await persona(ADD)
  assert.deepEqual(clerk.made, [], 'without the option no role is asked for')
  assert.equal(personas[0].loginConfig.clerkRole, undefined)
  await persona(['remove', 'ada'])
  sentNow(app)

  const manager = [...ADD, '--clerk-role', 'org:manager']
  const changed = await persona(manager)
  assert.equal(changed.status, 'ok', changed.message)
  assert.deepEqual(clerk.made, [
    { name: 'manager', key: 'org:manager', include_in_initial_role_set: true },
  ])
  assert.deepEqual(sentNow(app), ['user.updated', 'organizationMembership.updated'])
  assert.equal(app.teams.get('user_1'), 'org_1 org:manager')
  assert.match(
    changed.message,
    /created the role org:manager in the lab's Clerk app\. It has no permissions\. It was in .* already, as org:member, and Kovo made it org:manager\. The id of that organization is org_1\./,
  )
  assert.equal(changed.data.clerkOrganization.role, 'org:manager')
  assert.equal(personas[0].loginConfig.clerkRole, 'org:manager')

  const found = await persona([...BOB, '--tenant', 'org-b', '--clerk-role', 'org:manager'])
  assert.deepEqual(sentNow(app), IN_ORDER)
  assert.match(found.message, /It is org:manager of the Clerk organization "org-b", which Kovo/)
  assert.doesNotMatch(found.message, /created the role/)
  assert.equal(clerk.made.length, 1)
})

test("in the user's own Clerk instance only a role that exists is used, and nobody's role changes; new data keeps the option in the command", async t => {
  const made = await lab(t, { clerk: TEAMS })
  const { app, clerk, persona, personas } = made
  const manager = [...ADD, '--clerk-role', 'org:manager']
  const missing = await persona(manager)
  assert.equal(missing.status, 'error')
  assert.match(
    missing.message,
    /own Clerk instance has no role org:manager, .*Its roles are org:admin, org:member\. .*No persona was added/,
  )
  assert.deepEqual([clerk.made, clerk.users, personas, app.requests], [[], [], [], []])

  clerk.roles.push('org:manager')
  const added = await persona(manager)
  assert.equal(added.data.clerkOrganization.role, 'org:manager', added.message)
  const [, command] = /`kovo ([^`]*)`/.exec(await bootNote(made, true))
  assert.match(command, / --tenant org-a --clerk-role org:manager --create-in-clerk --json$/)
  sentNow(app)
  assert.equal((await persona(command.split(' ').slice(1, -1))).status, 'ok')
  assert.deepEqual(sentNow(app), IN_ORDER)

  await persona(['remove', 'ada'])
  const kept = await persona([...ADD, '--clerk-role', 'org:admin'])
  assert.deepEqual(sentNow(app), ['user.updated'])
  assert.equal(clerk.memberships[0].role, 'org:manager')
  assert.match(kept.message, /as org:manager, not org:admin: Kovo changes no member of the user's/)
})

test('a role that no organization can have is refused before anything is made', async t => {
  const { clerk, persona, personas } = await lab(t)
  const role = ['--clerk-role', 'org:manager']
  for (const [argv, why] of [
    [[...ADD, '--clerk-role', 'manager'], /such as org:manager/],
    [[...BOB, ...role], /with --create-in-clerk and --tenant/],
    [['add', ...ADA, '--secret-stdin', ...role], /with --create-in-clerk and --tenant/],
    [[...ADD, ...role], /does not list `organizations`/],
  ]) {
    const refused = await persona(argv)
    assert.notEqual(refused.code, 0)
    assert.match(refused.message, why)
  }
  assert.deepEqual([clerk.calls, personas], [[], []])
})
