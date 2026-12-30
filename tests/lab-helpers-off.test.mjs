// After a restart of the computer Docker starts an app with a restart policy again, and leaves off what Kovo added to its lab: the
// network gate, the mail catcher, the stand-ins, Supabase. The app answers then, but reaches none of them. Setup starts what is off
// before it says that Kovo is ready, status names it and changes nothing, and a lab that Kovo keeps off stays off.
// Hermetic: the real CLI, liveness check and live proof run over a fake docker program and temp dirs.
import assert from 'node:assert/strict'
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import test from 'node:test'
import { labProjectName } from '../packages/cli/src/lab-boot.mjs'
import { labHelpers } from '../packages/cli/src/lab-helpers.mjs'
import { markStoppedByUser, recordStart } from '../packages/cli/src/lab-folders.mjs'
import { oneShotServices } from '../packages/cli/src/lab-oneshot.mjs'
import { readLabRecord } from '../packages/cli/src/lab-record.mjs'
import { harness } from './helpers/cli-setup-harness.ts'
import { booted, MANIFEST } from './helpers/lab-supabase-booted.mjs'

const ok = (stdout = '') => ({ code: 0, stdout, stderr: '' })
const bad = stderr => ({ code: 1, stdout: '', stderr })
const COMPLETED = { condition: 'service_completed_successfully' }
const PROVEN = ['inspect']

/** What the last start recorded: an app, a stand-in that its lab file names, and what Kovo added. */
const SERVICES = {
  web: { depends_on: { 'kovo-trust': COMPLETED, 'supabase-buckets': COMPLETED } },
  worker: {},
  emulate: { labels: { 'sh.kovo.emulate-seed': 'sha256:1' } },
  'supabase-db': {},
  'supabase-buckets': {},
  'kovo-ext': {},
  'kovo-egress': {},
  'kovo-trust': {},
}
const ENDED = ['kovo-trust', 'supabase-buckets']

/** A finished setup with that lab. `lab` is what each container does now. */
async function finished(t, { recorded = true } = {}) {
  const h = harness(t)
  const first = ['setup', '--json', '--runtime', 'native', '--skip-model-key', '--app-current']
  const done = await h.cli(first)
  assert.equal(done.data.complete, true, done.stdout)
  const project = labProjectName(h.repo)
  const restore = {
    ...{ args: ['-p', project], override: JSON.stringify({ services: SERVICES }), service: 'web' },
    ...{ alias: 'repo-web', network: `${project}_default`, root: h.repo },
    composeFile: '.kovo/lab.compose.yml',
  }
  mkdirSync(join(h.repo, '.kovo'), { recursive: true })
  writeFileSync(join(h.repo, restore.composeFile), 'services: { web: { image: app-a } }\n')
  mkdirSync(join(h.home, 'labs'), { recursive: true })
  const record = { projectId: 'project-1', origin: 'http://web:3000', restore, hostPorts: [] }
  writeFileSync(join(h.home, 'labs', `${project}.json`), JSON.stringify(record))
  if (recorded) recordStart(h.home, project, h.repo, restore.composeFile)

  const lab = { restores: 0, containers: new Map([['kovo', { Status: 'running', at: 't0' }]]) }
  for (const name of Object.keys(SERVICES))
    lab.containers.set(name, { Status: ENDED.includes(name) ? 'exited' : 'running', at: 't0' })
  const isOn = name => lab.containers.get(name).Status === 'running'
  const stop = (...names) => names.forEach(name => (lab.containers.get(name).Status = 'exited'))
  const commands = []
  const answer = args => {
    const line = args.join(' ')
    commands.push(args[0])
    const running = Object.keys(SERVICES).filter(isOn)
    if (args[0] === 'ps' && line.includes('.service=kovo')) return ok('kovo\n')
    if (args[0] === 'ps' && line.includes('--format {{.ID}} '))
      return ok(running.map(name => `${name} ${name}\n`).join(''))
    if (line.startsWith('ps -q --filter '))
      return ok(
        running.filter(name => !line.includes('.service=') || line.endsWith(`=${name}`)).join('\n'),
      )
    if (args[0] === 'inspect' && line.includes('{{json .State}}'))
      return ok(
        args
          .slice(5)
          .map(id => lab.containers.get(id))
          .map(({ Status, at }) => `${JSON.stringify({ Status, StartedAt: at })}\n`)
          .join(''),
      )
    if (args[0] === 'exec') return isOn('web') ? ok('200') : bad('ENOTFOUND')
    if (args[0] === 'compose' && line.includes(' config ')) return ok('{"services":{"web":{}}}')
    if (['info', '--version', 'compose', 'ps'].includes(args[0]))
      return ok(args[0] === 'ps' ? '' : '29')
    return assert.fail(`Unexpected docker ${line}`)
  }
  const runner = async (cmd, args) => {
    if (cmd === 'docker') return answer(args)
    if (cmd === 'git') return bad('not a git repository')
    return ok({ id: '1000', uname: 'x86_64' }[cmd] ?? '')
  }
  /** The restore starts what is off, and what runs goes on. */
  const labRestore = async () => {
    lab.restores++
    for (const [name, one] of lab.containers)
      if (one.Status !== 'running' && !ENDED.includes(name))
        Object.assign(one, { Status: 'running', at: 't1' })
    return {
      ...{ kind: 'ready', origin: record.origin, projectId: 'project-1', services: [] },
      ...{
        blockedHosts: [],
        baseImageRegistries: [],
        vendors: [],
        buildHosts: { kind: 'not_built' },
      },
    }
  }
  const call = async command => {
    commands.length = 0
    const setup = { labLive: undefined, liveProof: undefined, labRestore }
    const result = await h.cli([command, '--json'], { runner, setup })
    return { ...result, commands: [...commands] }
  }
  return { ...h, project, lab, stop, isOn, call, proof: join(h.home, 'run', 'live-proof.json') }
}

const HELPERS = ['kovo-egress', 'kovo-ext', 'supabase-db', 'emulate']

test('status names the helpers that are off and starts none; setup starts them before it says ready', async t => {
  const { call, lab, stop, isOn } = await finished(t)
  stop('kovo-egress', 'kovo-ext')
  const status = await call('status')
  assert.equal(status.data.complete, false, status.stdout)
  assert.deepEqual(status.data.live, { kind: 'lab_part_off', off: ['kovo-egress', 'kovo-ext'] })
  assert.match(status.data.message, /The lab app runs, but .* off: kovo-egress, kovo-ext /)
  assert.equal(status.data.next.command, 'kovo setup --json')
  assert.equal(status.envelope.remediation[0].command, 'kovo setup --json')
  assert.deepEqual([lab.restores, isOn('kovo-egress')], [0, false], 'status changes nothing')

  const setup = await call('setup')
  assert.equal(setup.data.complete, true, setup.stdout)
  assert.deepEqual([lab.restores, HELPERS.filter(name => !isOn(name))], [1, []])
  assert.equal(lab.containers.get('web').at, 't0', 'the app ran on')
  assert.equal((await call('status')).data.complete, true)
})

for (const name of HELPERS)
  test(`a lab whose ${name} alone is off is not whole, also right after a proof was recorded`, async t => {
    const { call, lab, stop, isOn } = await finished(t)
    assert.equal((await call('status')).data.complete, true)
    assert.deepEqual((await call('status')).commands, PROVEN)
    stop(name)
    for (let i = 0; i < 2; i++)
      assert.deepEqual((await call('status')).data.live, { kind: 'lab_part_off', off: [name] })
    assert.equal((await call('setup')).data.complete, true)
    assert.deepEqual([lab.restores, isOn(name)], [1, true])
  })

test('a whole lab is not started again, and its answer costs as many calls of Docker as before', async t => {
  const { call, lab } = await finished(t)
  // `kovo-trust` and `supabase-buckets` have ended, as they should.
  const full = await call('setup')
  assert.equal(full.data.complete, true, full.stdout)
  t.diagnostic(`full check: ${full.commands.length} (${full.commands.join(', ')})`)
  for (const command of ['setup', 'status', 'setup'])
    assert.deepEqual((await call(command)).commands, PROVEN)
  assert.equal(lab.restores, 0)
})

test('a proof that an older Kovo recorded while helpers were off does not count', async t => {
  const { call, stop, proof } = await finished(t)
  await call('status')
  stop('kovo-egress')
  const { containers, ...rest } = JSON.parse(readFileSync(proof, 'utf8'))
  const left = containers.filter(({ id }) => id !== 'kovo-egress')
  writeFileSync(proof, JSON.stringify({ ...rest, schema: 'kovo.live-proof/v1', containers: left }))
  assert.equal((await call('status')).data.live?.kind, 'lab_part_off')
})

test('an app that is off too is a lab that is down', async t => {
  const { call, stop } = await finished(t)
  stop('web', 'kovo-egress')
  assert.deepEqual((await call('status')).data.live, { kind: 'lab_down' })
})

test('the helpers of a lab that the user stopped, or whose folder is unclear, stay off', async t => {
  const byUser = await finished(t)
  markStoppedByUser(byUser.home, byUser.project)
  const unclear = await finished(t, { recorded: false })
  for (const [{ call, lab, stop }, kind] of [
    [byUser, 'lab_stopped'],
    [unclear, 'lab_folder_unclear'],
  ]) {
    stop('kovo-egress')
    assert.equal((await call('status')).data.live?.kind, kind)
    await call('setup')
    assert.equal(lab.restores, 0, kind)
  }
})

test('every service that Kovo adds to a lab is either one that has to run or one that ends', async t => {
  const { home, repo } = await booted(t, MANIFEST)
  const { override } = readLabRecord(home, labProjectName(repo)).restore
  const services = JSON.parse(override.replaceAll(/!reset |!override /g, '')).services
  const [stays, ends] = [labHelpers(override), oneShotServices({ services })]
  for (const name of Object.keys(services).filter(name => name !== 'web'))
    assert.notEqual(stays.includes(name), ends.has(name), name)
  assert.ok(!stays.includes('web') && stays.includes('supabase-kong') && ends.has('kovo-trust'))
})
