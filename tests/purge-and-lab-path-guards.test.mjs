// Two guards that compare paths as the system follows them: what `kovo uninstall --purge` may delete, and what the lab file of an app
// nobody trusts may reach. Hermetic: temp folders, and only the checks themselves run. Nothing here purges or builds.
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, realpathSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { labComposeViolations } from '../packages/cli/src/lab-compose-policy.mjs'
import { purgeTarget } from '../packages/cli/src/uninstall.mjs'

/** A home with Kovo's folder, an app in `code/shop`, and a private key that is not the app's. */
function computer(t) {
  const top = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-guards-')))
  t.after(() => rmSync(top, { recursive: true, force: true }))
  const home = join(top, 'Home')
  const repo = join(home, 'code', 'shop')
  for (const dir of [join(home, '.kovo'), join(home, '.ssh'), join(repo, 'cfg')])
    mkdirSync(dir, { recursive: true })
  writeFileSync(join(home, '.ssh', 'key'), 'made up')
  writeFileSync(join(repo, 'cfg', 'own'), 'made up')
  symlinkSync(join(home, '.ssh', 'key'), join(repo, 'cfg', 'key'))
  symlinkSync(home, join(top, 'link-to-home'))
  return { top, home, repo }
}

test('a purge refuses the home, what contains it and the root, however they are written', t => {
  const { top, home } = computer(t)
  const ways = [
    home,
    `${home}/`,
    `${home}//`,
    `${home}/.kovo/..`,
    join(top, 'link-to-home'),
    top,
    '/',
    '//',
    '/./',
  ]
  for (const way of ways) assert.equal(purgeTarget(way, home, 'linux').kind, 'refused', way)
  for (const way of [join(home, '.kovo'), `${home}/.kovo/`])
    assert.deepEqual(purgeTarget(way, home, 'linux'), {
      kind: 'dedicated',
      real: join(home, '.kovo'),
    })
})

test('a purge refuses the home in other letter case where the system does not tell them apart', t => {
  const { top, home } = computer(t)
  const other = join(top, 'HOME')
  for (const platform of ['darwin', 'win32'])
    assert.equal(purgeTarget(other, home, platform).kind, 'refused', platform)
})

/** The settings of the lab file that the policy refuses. */
function refused(repo, service, more = {}) {
  const model = { name: 'lab', services: { web: { image: 'web', ...service } }, ...more }
  return labComposeViolations(model, { root: repo, hostRoot: repo, project: 'lab', text: '' }).map(
    ({ path }) => path,
  )
}

test('a lab build may not use the network or the ssh keys of this computer', t => {
  const { repo } = computer(t)
  const build = { context: repo, dockerfile: 'Dockerfile' }
  assert.deepEqual(refused(repo, { build }), [])
  for (const [key, value] of Object.entries({
    network: 'host',
    ssh: ['default'],
    extra_hosts: ['a=1.2.3.4'],
    a_newer_key: 'x',
  }))
    assert.deepEqual(refused(repo, { build: { ...build, [key]: value } }), [
      `services.web.build.${key}`,
    ])
  assert.deepEqual(refused(repo, { build: { ...build, dockerfile: '/etc/Dockerfile' } }), [
    'services.web.build.dockerfile',
  ])
})

test('a link in the app that leads out of it is refused as a secret and as a mount', t => {
  const { repo } = computer(t)
  const secrets = file => ({ secrets: { key: { name: 'lab_key', file: join(repo, 'cfg', file) } } })
  const mount = file => ({
    volumes: [{ type: 'bind', source: join(repo, 'cfg', file), target: '/key' }],
  })
  assert.deepEqual(refused(repo, {}, secrets('own')), [])
  assert.deepEqual(refused(repo, {}, secrets('key')), ['secrets.key'])
  assert.deepEqual(refused(repo, mount('own')), [])
  assert.deepEqual(refused(repo, mount('key')), ['services.web.volumes'])
})
