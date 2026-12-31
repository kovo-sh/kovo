/**
 * The data address of a real lab, with accounts that the app's own JSON login signs in: the check of that login (`persona-auth-json.ts`)
 * and the login made for a single round (`isolated-mint-target.ts`, `mintedSessionToIsolatedResult`) ask the lab's Firestore there,
 * and what arrived is read from the log of that server. One lab goes through it: the boot registers the address on the real store, the
 * accounts sign in and ask, strangers try the port, a boot without Firestore takes the address out again, and `kovo lab down` ends it.
 *
 * Runs only under `KOVO_REQUIRE_DOCKER_TESTS=1`, and then fails without an engine. It downloads two pinned images and Google's emulator
 * (140 MB, kept in a volume). A container stands in for Kovo's server; the manager runs here and asks through it.
 */
import assert from 'node:assert/strict'
import { execFile } from 'node:child_process'
import { randomBytes, randomUUID } from 'node:crypto'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { connect } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test, { type TestContext } from 'node:test'
import { promisify } from 'node:util'
import { addressesOf, idToken, jwt, rpc, store } from './helpers/lab-data-address-review.ts'
import { strangerOwned } from './helpers/owner-labels.ts'
import {
  buildPersonaHeader,
  createProjectPersona,
  resolveRunPersonas,
} from '../src/server/boundary/custody/vault.ts'
import { PersonaAuthManager } from '../src/server/boundary/auth/persona-auth.ts'
import { CANONICAL_LOGIN } from '../src/server/broker-session-isolation.ts'
import { requireCanonicalOrigin } from '../src/server/core/ports/floor-and-load.ts'

const { GATE_IMAGE }: any = await import('../packages/cli/src/node-image.mjs' as string)
const { labBoot, labDown, labProjectName, LAB_COMPOSE_FILE }: any = await import(
  '../packages/cli/src/lab-boot.mjs' as string
)

const PROJECT = 'app-a-lab'
const WEB_KEY = `AIza${'Ab1_-'.repeat(7)}`
const ACCOUNTS = ['ada', 'bob'].map(id => ({
  ...{ id, email: `${id}@app-a.test`, password: `lab-${id}-pass-1` },
}))
const DOCUMENTS = `/v1/projects/${PROJECT}/databases/(default)/documents`
const RULES = `rules_version = '2';
service cloud.firestore {
  match /databases/{database}/documents {
    match /users/{id} { allow read, write: if request.auth != null && request.auth.uid == id; }
  }
}
`
/** Its login asks the lab's Firebase and hands the ID token on; `strange-` accounts get a token that some other project made. */
const APP = `const strange = ${JSON.stringify(idToken('strange', { aud: 'app-b', iss: 'https://securetoken.google.com/app-b' }))}
require('node:http').createServer(async (req, res) => {
  let raw = ''
  for await (const part of req) raw += part
  const say = (status, body) => res.writeHead(status, { 'content-type': 'application/json' }).end(JSON.stringify(body))
  if (req.url !== '/script-login') return say(req.headers.authorization ? 200 : 401, {})
  const { email, password } = JSON.parse(raw)
  if (email.startsWith('strange-')) return say(200, { access_token: strange })
  const answer = await fetch('https://identitytoolkit.googleapis.com/v1/accounts:signInWithPassword?key=${WEB_KEY}', {
    method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ email, password, returnSecureToken: true }),
  })
  const { idToken } = await answer.json()
  if (answer.status !== 200) return say(401, {})
  // Each user has a document, written with the user's own token as the app would.
  const id = email.split('@')[0]
  await fetch('https://firestore.googleapis.com${DOCUMENTS}/users/' + id, {
    method: 'PATCH', headers: { authorization: 'Bearer ' + idToken, 'content-type': 'application/json' },
    body: JSON.stringify({ fields: { of: { stringValue: id } } }),
  })
  say(200, { access_token: idToken })
}).listen(3000)`
/** Hands connections on, from where Kovo's server is. */
const RELAY = `const net = require('node:net'); const [host, port, at] = process.argv.slice(1)
net.createServer(from => {
  const to = net.connect(port, host)
  for (const [a, b] of [[from, to], [to, from]]) a.pipe(b).on('error', () => a.destroy())
}).listen(at)`

type Res = { code: number; stdout: string; stderr: string }
const execFileAsync = promisify(execFile)
function docker(args: string[], { input }: { input?: Buffer } = {}): Promise<Res> {
  const running = execFileAsync('docker', args, { maxBuffer: Infinity })
  running.child.stdin?.on('error', () => {}).end(input)
  return running.then(
    ({ stdout, stderr }) => ({ code: 0, stdout, stderr }),
    error => ({ code: Number(error.code) || 1, stdout: error.stdout, stderr: error.stderr }),
  )
}
const did = async (...args: string[]) => {
  const res = await docker(args)
  assert.equal(res.code, 0, `docker ${args.slice(0, 3).join(' ')}: ${res.stderr}`)
  return res.stdout.trim()
}

async function startLab(t: TestContext) {
  const base = mkdtempSync(join(tmpdir(), 'kovo-data-address-lab-'))
  const repo = join(base, `app-${randomBytes(4).toString('hex')}`)
  const home = join(base, 'home')
  const project: string = labProjectName(repo)
  const server = `${project}-server`
  const label = 'com.docker.compose.project'
  t.after(async () => {
    const mine = async (...list: string[]) =>
      (await docker([...list, '--filter', `label=${label}=${project}`])).stdout
        .split(/\s+/)
        .filter(Boolean)
    await docker(['rm', '-f', '-v', server, ...(await mine('ps', '-aq'))])
    for (const kind of ['volume', 'network'])
      for (const name of await mine(kind, 'ls', '-q')) await docker([kind, 'rm', name])
    await docker(['volume', 'rm', server])
    await docker(['rmi', '-f', server])
    rmSync(base, { recursive: true, force: true })
  })
  const ext = `for (const port of [8080, 8081, 2525]) process.getBuiltinModule("node:net").createServer(s => s.destroy()).listen(port)`
  const image = join(base, 'server')
  mkdirSync(image)
  const make = `RUN mkdir -p /app/scripts && echo '${ext}' > /app/scripts/lab-ext.ts`
  writeFileSync(join(image, 'Dockerfile'), `FROM ${GATE_IMAGE}\n${make}`)
  await did('build', '-q', '-t', server, image)
  await did(
    ...['run', '-d', ...strangerOwned, '--init', '--name', server],
    ...['--label', `${label}=${server}`, '--label', 'com.docker.compose.service=kovo'],
    ...['-e', 'KOVO_ALLOW_LOCAL_LAB=1', '-v', `${server}:/data`],
    ...['-p', '127.0.0.1::8088', '-p', '127.0.0.1::8089', server, 'sleep', '1800'],
  )
  mkdirSync(join(repo, '.kovo'), { recursive: true })
  const service = (command: string[]) => ({ image: GATE_IMAGE, init: true, user: '1000', command })
  const services = {
    web: { ...service(['node', '-e', APP]), expose: ['3000'] },
    other: service(['sleep', '1800']),
  }
  writeFileSync(join(repo, LAB_COMPOSE_FILE), JSON.stringify({ services }))
  writeFileSync(join(repo, 'firestore.rules'), RULES)
  const write = (firestore: object) => {
    const firebase = { projectId: PROJECT, webKey: WEB_KEY, accounts: ACCOUNTS, ...firestore }
    writeFileSync(join(repo, '.kovo/lab.json'), JSON.stringify({ firebase }))
  }
  const sleep = (ms: number) => new Promise(done => setTimeout(done, ms))
  const engine = {
    ...{ kovoProject: server, docker },
    compose: (args: string[], options = {}) => docker(['compose', ...args], options),
    sandbox: { homedir: base, env: {}, sleep, now: Date.now },
  }
  const PROJECT_CALLS = ['workspaceData', 'projectData', 'createProject', 'addProjectAsset']
  const real = [...PROJECT_CALLS, 'removeProjectAsset', 'registerLabGateway']
  const input = {
    ...{ repo, home, engine, fetch, knownProjectId: null, learnBuildHosts: false, force: false },
    ...{ sameApp: null, labSource: async () => ({ kind: 'host', path: repo }) },
    rpc: async (name: string, data: unknown) =>
      real.includes(name) ? rpc(name, data) : { hosts: [] },
    onProgress: () => {},
  }
  const boot = async () => {
    const started = Date.now()
    const ready = await labBoot(
      {
        ...{ cwd: repo, now: Date.now, sleep, platform: process.platform, env: {} },
        runner: async () => ({ code: 1, stdout: '', stderr: 'no git here' }),
      },
      { ...input, composeFile: LAB_COMPOSE_FILE, service: 'web', port: 3000, env: {} },
    )
    assert.equal(ready.kind, 'ready', JSON.stringify(ready))
    t.diagnostic(`a boot of the lab took ${((Date.now() - started) / 1000).toFixed(1)} s`)
    return ready
  }
  const container = (name: string) => `${project}-${name}-1`
  return {
    ...{ project, server, boot, write, container },
    down: () => labDown(engine, home, project, 'remove'),
    /** A program of one service of the app, or of another container. */
    inside: (name: string, script: string) => did('exec', name, 'node', '-e', script),
  }
}

test(
  'a real lab: the check of a script login and the login of one round send its data address the token of the account',
  { skip: process.env.KOVO_REQUIRE_DOCKER_TESTS !== '1' && 'set KOVO_REQUIRE_DOCKER_TESTS=1' },
  async t => {
    const lab = await startLab(t)
    lab.write({ firestore: { rules: 'firestore.rules' } })
    const ready = await lab.boot()
    const { projectId, origin: app } = ready
    const data = addressesOf(projectId).find(origin => origin !== app) ?? assert.fail('no address')
    assert.match(data, /^http:\/\/app-[0-9a-f]+-[0-9a-f]+-firestore:8080$/)
    assert.deepEqual(addressesOf(projectId), [app, data].sort())

    // The manager runs here, so its requests to the lab go through the container that stands in for Kovo's server.
    const ways = new Map<string, string>()
    for (const [origin, at] of [
      [data, 8088],
      [app, 8089],
    ] as const) {
      const { hostname, port } = new URL(origin)
      await did('exec', '-d', lab.server, 'node', '-e', RELAY, hostname, port, String(at))
      const published = /:(\d+)$/m.exec(await did('port', lab.server, String(at)))?.[1]
      ways.set(origin, `http://127.0.0.1:${published}`)
    }
    const send = (url: string, init: RequestInit = {}) => {
      const { origin, pathname, search } = new URL(url)
      return fetch(`${ways.get(origin) ?? assert.fail(url)}${pathname}${search}`, init)
    }
    for (const origin of [app, data])
      for (let i = 0; (await send(`${origin}/`).catch(() => null)) === null; i++) {
        assert.ok(i < 100, 'the relay did not start')
        await new Promise(done => setTimeout(done, 100))
      }

    const manager = new PersonaAuthManager({
      resolveHost: async () => ['127.0.0.1'],
      fetchImpl: async (input, init) =>
        send(input instanceof Request ? input.url : String(input), init),
    })
    t.after(() => manager.stopAll())
    /** What the Firestore server says of each read of a document since the last time: who asked, and the status. */
    let seen = 0
    const arrived = async () => {
      const { stdout, stderr } = await docker(['logs', lab.container('kovo-firestore')])
      const reads = [...`${stdout}\n${stderr}`.matchAll(/call="get" who=(\w+) status=(\d+)/g)]
      const lines = reads.map(([, who, status]) => `${who} ${status}`)
      const more = lines.slice(seen)
      seen = lines.length
      return more
    }
    const add = (handle: string, own = handle) =>
      createProjectPersona(store(), {
        ...{ requestId: randomUUID(), projectId, handle, roleLabel: 'Member', authKind: 'login' },
        ...{ originAllowlist: [app, data], secret: `lab-${handle}-pass-1`, canaryMarkers: [] },
        loginConfig: {
          ...{ adapter: 'json', email: `${handle}@app-a.test`, loginUrl: `${app}/script-login` },
          ...{ verifyOrigin: data, verifyPath: `${DOCUMENTS}/users/${own}` },
        },
      }).id
    const [ada, bob] = [add('ada'), add('bob')]
    /**
     * A login, again when its two decoys were refused in two ways: `lab-data-address-review-port.test.ts` has a test of that. What
     * arrived is then that of the last one.
     */
    let drifted = 0
    const steady = async <T>(login: () => Promise<T>): Promise<T> => {
      for (;;)
        try {
          return await login()
        } catch (error) {
          if (!/baseline drifted/.test(String(error))) throw error
          drifted += 1
          await arrived()
        }
    }
    const mint = (handle: string, personaId: string, origin: string) =>
      steady(() =>
        manager.mintIsolatedPersonaSession(handle, undefined, {
          ...{ storage: store(), projectId, personaId, origin, universe: CANONICAL_LOGIN },
        }),
      )
    /** Nobody first, then the token once between two decoys that a login believes no token without. */
    const assertLogin = async () => {
      const lines = (await arrived()).map(line => line.replace(/^refused 40[13]$/, 'refused'))
      assert.deepEqual(lines, ['visitor 403', 'refused', 'user 200', 'refused'])
    }
    const readAs = async (headers: Record<string, string>, id: string) =>
      (await send(`${data}${DOCUMENTS}/users/${id}`, { headers })).status
    await arrived()

    // The login that a run keeps: its own check asks Firestore with the token it just got.
    for (const id of [ada, bob]) {
      await steady(() => manager.authenticatePersona(store(), projectId, id))
      await assertLogin()
    }
    const personas = resolveRunPersonas(store(), projectId, [ada, bob])
    for (const [handle, other] of [
      ['ada', 'bob'],
      ['bob', 'ada'],
    ] as const) {
      const persona = personas.get(handle) ?? assert.fail(handle)
      const headers = buildPersonaHeader(persona, requireCanonicalOrigin(data)) ?? assert.fail()
      assert.deepEqual(Object.keys(headers), ['Authorization'])
      assert.deepEqual([await readAs(headers, handle), await readAs(headers, other)], [200, 403])
    }
    assert.equal(await readAs({}, 'ada'), 403)
    await arrived()

    // The login of a single round, at both addresses.
    for (const [handle, id, other] of [
      ['ada', ada, 'bob'],
      ['bob', bob, 'ada'],
    ] as const) {
      const there = await mint(handle, id, data)
      await assertLogin()
      assert.ok(there.kind === 'minted', JSON.stringify(there))
      const { headers } = there.session
      assert.deepEqual(Object.keys(headers), ['Authorization'])
      assert.deepEqual([await readAs(headers, handle), await readAs(headers, other)], [200, 403])
      assert.deepEqual(await arrived(), ['user 200', 'user 403'])
      assert.equal((await mint(handle, id, app)).kind, 'minted')
      await assertLogin()
    }

    // A login that ends with the token of another project: the check goes without it, and there is no login for a round there.
    const strange = add('strange-eve', 'ada')
    await assert.rejects(mint('strange-eve', strange, data), /none could be confirmed/)
    const hers = await arrived()
    assert.ok(hers.length > 0 && hers.every(line => line === 'visitor 403'), hers.join())
    t.diagnostic(`${drifted} logins failed because their two decoys were refused in two ways`)

    // Strangers at the port: it is published nowhere, and closed to a container that is not of the lab and to this computer.
    const firestore = lab.container('kovo-firestore')
    assert.equal(await did('port', firestore), '')
    const format = '{{range .NetworkSettings.Networks}}{{.IPAddress}} {{end}}'
    const ips = (await did('inspect', '-f', format, firestore)).split(' ').filter(Boolean)
    assert.ok(ips.length > 0)
    const attempt = `Promise.all(${JSON.stringify(ips)}.map(host => new Promise(done => {
      const to = require('node:net').connect({ host, port: 8080, timeout: 3000 })
      for (const what of ['connect', 'timeout', 'error']) to.on(what, () => { to.destroy(); done(what) })
    }))).then(all => console.log(all.join()))`
    const outside = await did('run', '--rm', ...strangerOwned, GATE_IMAGE, 'node', '-e', attempt)
    assert.ok(!outside.includes('connect'), `another container: ${outside}`)
    const here = ips.map(
      host =>
        new Promise<string>(done => {
          const to = connect({ host, port: 8080, timeout: 3000 })
          for (const what of ['connect', 'timeout', 'error'])
            to.on(what, () => {
              to.destroy()
              done(what)
            })
        }),
    )
    assert.ok(!(await Promise.all(here)).includes('connect'), 'this computer')
    // In the lab: the port answers, and neither the emulator's word nor a made-up token opens it.
    const forged = jwt({
      aud: PROJECT,
      iss: `https://securetoken.google.com/${PROJECT}`,
      sub: 'ada',
    })
    const tried = `(async () => { for (const token of ['owner', ${JSON.stringify(forged)}])
      console.log((await fetch('${data}${DOCUMENTS}/users/ada', { headers: { authorization: 'Bearer ' + token } })).status) })()`
    assert.equal(await lab.inside(lab.container('other'), tried), '401\n403')

    // Firestore is switched off: the address goes, and what the accounts have at the app stays.
    lab.write({})
    const off = await lab.boot()
    assert.equal(off.projectId, projectId)
    assert.deepEqual(addressesOf(projectId), [app])
    const warning = off.warnings.find((one: any) => one.code === 'old_gateway_removed')
    assert.ok(warning?.message.includes(data), JSON.stringify(off.warnings))
    assert.equal((await lab.down()).kind, 'down')
    assert.deepEqual(addressesOf(projectId), [app], 'the project keeps the address of the app')
  },
)
