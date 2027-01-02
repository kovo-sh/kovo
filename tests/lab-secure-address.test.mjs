/**
 * A lab whose `.kovo/lab.json` has `"secureAddress": true` is opened at `http://<service>.<app>-<8 hex digits>.localhost`, which
 * browsers take for a secure address. The CLI makes that name and the Kovo server reads it. It leads to the container only while that
 * runs; else to the computer that asks, where Kovo's own server is. A lab that switches gets another project.
 */
import assert from 'node:assert/strict'
import { once } from 'node:events'
import { mkdirSync, mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import {
  addressFormOf,
  isOtherForm,
  labAlias,
  labHost,
  labHosts,
  labProjectName,
} from '../packages/cli/src/lab-engine.mjs'
import { aliasesOverride, withLabNames } from '../packages/cli/src/lab-entry.mjs'
import { firestoreGateway } from '../packages/cli/src/lab-firestore.mjs'
import { diagnoseReach, probeOrigin } from '../packages/cli/src/lab-network.mjs'
import { changedProjectWarnings, registerLabProject } from '../packages/cli/src/lab-register.mjs'
import { isPlainName } from '../packages/cli/src/lab-shared-names.mjs'
import { recordStanding } from '../packages/cli/src/lab-standing.mjs'
import { standingFile } from '../packages/cli/src/lab-state.mjs'
import { secureLabAppOf } from '../src/server/core/ports/floor-and-load.ts'
import { listenDisposable, spawnDisposable } from './helpers/disposable.ts'

const project = 'kovo-lab-shop-0123abcd'
const PLAIN = 'http://shop-0123abcd-web:3000'
const SECURE = 'http://web.shop-0123abcd.localhost:3000'

test('the server knows every secure name the CLI makes, and a lab without the setting has its one name alone', () => {
  assert.deepEqual(labHosts({ project, form: 'plain' }, 'web'), ['shop-0123abcd-web'])
  assert.deepEqual(labHosts({ project, form: 'secure' }, 'web'), [
    'shop-0123abcd-web',
    'web.shop-0123abcd.localhost',
  ])
  const folders = ['/x/Shop', '/x/-_-', `/x/${'a'.repeat(39)}--b`, '/x/xn--shop', '/x/0123abcd']
  const services = ['web', 'My_API.v2', '__', 'xn--web', 'a'.repeat(63), `${'b'.repeat(80)}-c`]
  for (const lab of folders.map(labProjectName))
    for (const service of services) {
      const [alias, secure] = labHosts({ project: lab, form: 'secure' }, service)
      assert.equal(alias, labAlias(lab, service))
      assert.equal(secureLabAppOf(secure), lab.slice('kovo-lab-'.length), secure)
      assert.ok(secure.split('.')[0].length <= 63)
      const origin = `http://${secure}:3000`
      assert.equal(new URL(origin).origin, origin)
      assert.deepEqual([addressFormOf(origin), isPlainName(lab, origin)], ['secure', false])
    }
  // Two labs with a `web` each stay apart.
  assert.ok(isPlainName('kovo-lab-shop-89abcdef', SECURE))
  assert.equal(addressFormOf(PLAIN), 'plain')
  assert.deepEqual([isOtherForm(PLAIN, SECURE), isOtherForm(SECURE, PLAIN)], [true, true])
  for (const other of [PLAIN, 'http://shop-89abcdef-web:3000', 'http://api:3000', 'none'])
    assert.equal(isOtherForm(PLAIN, other), false, other)
})

test('what Compose gets for a lab without the setting is what it always got', () => {
  const target = { service: 'web', network: { key: 'default' }, alias: 'shop-0123abcd-web' }
  const model = {
    services: { web: { networks: { default: null } }, db: { networks: { default: null } } },
  }
  const named = form =>
    withLabNames(aliasesOverride([target]), model, s => labHosts({ project, form }, s))
  assert.equal(
    named('plain'),
    '{"services":{"web":{"networks":{"default":{"aliases":["shop-0123abcd-web"]}}},' +
      '"db":{"networks":{"default":{"aliases":["shop-0123abcd-db"]}}}}}',
  )
  assert.match(named('secure'), /\["shop-0123abcd-db","db\.shop-0123abcd\.localhost"\]/)
})

test("an answer of the asking computer is not the lab's: a stopped app is down", async t => {
  let asked = 0
  const { port } = await listenDisposable(t, (_, res) => {
    asked += 1
    res.end('Kovo itself')
  })
  // What `docker exec` runs inside the Kovo container, run here.
  const engine = {
    docker: async args => {
      const { child } = spawnDisposable(t, process.execPath, args.slice(3))
      const said = { stdout: '', stderr: '' }
      for (const from of ['stdout', 'stderr'])
        child[from].on('data', chunk => (said[from] += chunk))
      const [code] = await once(child, 'close')
      return { code, ...said }
    },
  }
  const clock = { now: () => 0, sleep: async () => {} }
  const probe = host =>
    probeOrigin(clock, engine, 'kovo', `http://${host}:${port}`, 0, { kind: 'none' })
  const [byName, control] = await Promise.all([probe('localhost'), probe('127.0.0.1')])
  assert.deepEqual(byName, { kind: 'failed', reason: 'ENOTFOUND' })
  // An address needs no lookup, so the same script does reach that server.
  assert.deepEqual([control, asked], [{ kind: 'answered', status: 200 }, 1])
})

test('a name that leads to the asking computer leads nowhere in the lab', async () => {
  const reach = addresses =>
    diagnoseReach(
      {
        docker: async args => {
          const cmd = args.join(' ')
          const stdout = cmd.startsWith('ps')
            ? 'ctr-web'
            : cmd.startsWith('inspect')
              ? '{"lab":{"IPAddress":"10.9.0.2"}}'
              : JSON.stringify(addresses)
          return { code: 0, stdout, stderr: '' }
        },
      },
      { kovoId: 'kovo', project, service: 'web', network: 'lab', alias: new URL(SECURE).hostname },
    )
  for (const here of [['127.0.0.1'], ['127.0.0.1', '::1'], ['::ffff:127.0.0.1']]) {
    const { kind, resolved } = await reach(here)
    assert.deepEqual([kind, resolved], ['resolves_elsewhere', []])
  }
  assert.equal((await reach(['10.9.0.2'])).kind, 'resolves_to_app')
  assert.deepEqual((await reach(['10.9.0.2', '127.0.0.1'])).kind, 'resolves_elsewhere')
})

/** A Kovo server with these projects, each `[id, seed, ...other origins]`. */
function server(...given) {
  const projects = given.map(([id, seed], at) => ({
    id,
    environment: 'local-lab',
    seeds: [seed],
    createdAt: at,
  }))
  const assets = new Map(given.map(([id, ...origins]) => [id, origins.map(origin => ({ origin }))]))
  const calls = []
  const rpc = async (name, data) => {
    calls.push(name)
    if (name === 'workspaceData') return { projects }
    if (name === 'projectData')
      return {
        project: projects.find(p => p.id === data.projectId),
        assets: assets.get(data.projectId),
      }
    if (name === 'createProject') return { id: 'made' }
    if (name === 'addProjectAsset') return assets.get(data.projectId).push({ origin: data.origin })
    return assert.fail(name)
  }
  return {
    calls,
    register: (known, origin) => registerLabProject(rpc, known, origin, 'shop', { kind: 'none' }),
  }
}

test('a lab that switches gets a new project, and its old one when it switches back', async () => {
  const plain = ['old', PLAIN, 'http://shop-0123abcd-api:4000']
  const oldGateway = { kind: 'none' }
  const of = { oldGateway, taken: 'whole' }
  const made = { kind: 'changed', projectId: 'made', before: 'old', isNew: true, ...of }
  assert.deepEqual(await server(plain).register('old', SECURE), made)
  // After `kovo lab down` nothing on this computer names the project.
  assert.deepEqual(await server(plain).register(null, SECURE), made)
  const back = { kind: 'changed', projectId: 'old', before: 'new', isNew: false, ...of }
  assert.deepEqual(await server(plain, ['new', SECURE]).register('new', PLAIN), back)

  const same = projectId => ({ kind: 'registered', projectId, ...of })
  assert.deepEqual(await server(plain, ['new', SECURE]).register('new', SECURE), same('new'))
  // Another port or service is no other form: the project stays, and gets the address.
  const moved = server(plain)
  assert.deepEqual(await moved.register('old', 'http://shop-0123abcd-app:80'), same('old'))
  assert.deepEqual(moved.calls, ['workspaceData', 'projectData', 'addProjectAsset'])
  // A lab of another folder, and a project that has no address of a lab yet.
  assert.deepEqual(
    await server(['x', 'http://shop-89abcdef-web:3000']).register(null, SECURE),
    same('made'),
  )
  assert.deepEqual(await server(['x', 'https://app-a.example']).register('x', SECURE), same('x'))
})

test("a secure lab's Firestore has an address of the same form, so another port of the app keeps the project", async () => {
  const gateway = firestoreGateway('app-a', name => labHost({ project, form: 'secure' }, name))
  assert.equal(gateway.origin, 'http://firestore.shop-0123abcd.localhost:8080')
  const moved = await server(['p', SECURE, gateway.origin]).register(
    'p',
    SECURE.replace('3000', '4000'),
  )
  assert.deepEqual([moved.kind, moved.projectId], ['registered', 'p'])
})

test('the boot says so, and what fits the accounts of the project it has now', t => {
  const ctx = { platform: 'linux' }
  const notAsked = () => assert.fail('the lab file is read only for a changed project')
  const same = { kind: 'registered', projectId: 'p' }
  assert.deepEqual(changedProjectWarnings(ctx, same, notAsked), [])
  const said = (isNew, lists = true) => {
    const changed = { kind: 'changed', projectId: 'p2', before: 'p1', isNew }
    return changedProjectWarnings(ctx, changed, () => lists)[0]
  }
  assert.equal(said(true).code, 'lab_project_changed')
  assert.match(said(true).message, /made a new project for it \(p2\).*project before \(p1\)/)
  assert.match(said(true).message, /`kovo persona add --all-lab-accounts --project p2 --json`/)
  assert.match(said(true).message, /To add the accounts here, run `kovo persona add --all-lab/)
  // Turned back, the accounts are there: only what the lab file lists since then is missing.
  assert.match(said(false).message, /uses the project again that it had at this address \(p2\)/)
  assert.match(said(false).message, /The accounts and findings it had at this address are in it/)
  assert.match(said(false).message, /Only for accounts that .* lists since then, run `kovo persona/)
  assert.doesNotMatch(said(false).message, /To add the accounts here|--login-url/)
  // A lab file without accounts: the command would only fail.
  for (const isNew of [true, false])
    assert.doesNotMatch(said(isNew, false).message, /--all-lab-accounts/)
  assert.match(said(true, false).message, /add each one with its own `kovo persona add` again/)
  assert.match(said(false, false).message, /are in it as before\.$/)

  // A later "healthy" is about the lab as it stands.
  const home = mkdtempSync(join(tmpdir(), 'kovo-secure-address-'))
  t.after(() => rmSync(home, { recursive: true, force: true }))
  mkdirSync(join(home, 'labs'))
  const kept = { code: 'lab_address_added', message: 'x' }
  const result = { kind: 'ready', buildHosts: { kind: 'not_built' }, warnings: [said(true), kept] }
  recordStanding(home, '/x/shop', { buildHosts: 'null' }, result, { names: [], others: '' })
  const file = standingFile(home, labProjectName('/x/shop'))
  assert.deepEqual(JSON.parse(readFileSync(file, 'utf8')).result.warnings, [kept])
})
