/**
 * What the lab copy gate leaves when it ends, against a real engine: a gate that is stopped in the middle of a freeze, one
 * whose state is gone, and one whose journal is damaged. The lab goes on each time, and the next gate clears up
 * (`lab-copy-gate-docker.test.ts` has the rest).
 *
 * Gate: only with `KOVO_REQUIRE_DOCKER_TESTS=1`, where a missing daemon or image fails.
 *
 * @landing-docker-images node:24-bookworm-slim
 */
import assert from 'node:assert/strict'
import { execFile } from 'node:child_process'
import { mkdirSync, rmSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { after, before, describe, test } from 'node:test'
import { promisify } from 'node:util'
import { COPY_LABEL, GATE_LABEL } from '../src/server/runtime/lab-copy-gate/workshop.ts'
import {
  Rig,
  docker,
  expectKind,
  inspect,
  named,
  skip,
  stateNow,
} from './helpers/lab-copy-gate-rig.ts'
import { strangerOwned } from './helpers/owner-labels.ts'

const { endStandstill, labsStandingStill } = await import(
  '../packages/cli/src/lab-standstill.mjs' as string
)

/** Bytes no engine can pack, so an image of them takes seconds. */
const FILL = `for (let i = 0; i < 12; i++)
  require('node:fs').appendFileSync('/root/big', require('node:crypto').randomBytes(1e8))`

/** Docker as the CLI calls it: an exit code, never a throw. */
const cliDocker = (args: string[]): Promise<{ code: number; stdout: string; stderr: string }> =>
  promisify(execFile)('docker', args).then(
    said => ({ code: 0, ...said }),
    ({ stdout, stderr }: { stdout: string; stderr: string }) => ({ code: 1, stdout, stderr }),
  )

describe('what the lab copy gate leaves', { skip }, () => {
  let rig: Rig
  before(async () => {
    rig = await Rig.open([])
  })
  after(() => rig?.close())

  const journalFile = (): string => join(rig.root, 'state', 'journal.json')
  /** Everything of the engine that carries the gate's label for `lab`. */
  const labelled = async (lab: string): Promise<string[]> => {
    const filter = ['--filter', `label=${COPY_LABEL}=${lab}`]
    const lists = await Promise.all([
      docker('ps', '--all', '--format', '{{.Names}}', ...filter),
      docker('volume', 'ls', '--format', '{{.Name}}', ...filter),
      docker('network', 'ls', '--format', '{{.Name}}', ...filter),
      docker('image', 'ls', '--format', '{{.Repository}}', ...filter),
    ])
    return lists.flatMap(list => list.split('\n')).filter(name => name !== '')
  }

  test('a gate that is stopped while it makes an image lets the lab go on, also when its state goes too', async t => {
    const app = await rig.idle('stopped')
    await docker('exec', app, 'node', '-e', FILL)
    const lab = rig.record('stopped', app)
    const cutOff = rig.ask({ kind: 'freeze', lab }).catch(() => null)
    await rig.becomes(app, 'paused', cutOff)
    while (!rig.journal(lab).made.some(({ name }) => name.endsWith('-app')))
      assert.equal(await stateNow(app), 'paused', 'the freeze is over before its image began')
    const from = performance.now()
    // Docker's own patience is ten seconds; whoever waits less must find the lab running too.
    const stopping = docker('stop', '--time', '2', rig.gate)
    t.diagnostic(
      `runs again ${await rig.becomes(app, 'running')} ms after the gate was told to stop`,
    )
    await stopping
    t.diagnostic(`the gate is gone after ${Math.round(performance.now() - from)} ms`)
    await cutOff
    rmSync(journalFile())
    assert.equal(await stateNow(app), 'running')
    await docker('start', rig.gate)
    await rig.listening(2)
    await rig.drop(lab, [app])
  })

  test('a lab whose gate was killed while it stood still is named, and the next `kovo setup` lets it go on', async () => {
    // Labels as compose gives them, by which Kovo finds the containers of a lab and its gate.
    const lab = `kovo-lab-${rig.tag}`
    const app = await rig.idle('killed', ['--label', `com.docker.compose.project=${lab}`])
    const users = await rig.idle('users', ['--label', 'com.docker.compose.project=my-app'])
    await docker('exec', app, 'node', '-e', FILL)
    rig.record('killed', app, [], [], lab)
    const home = join(rig.root, 'home')
    mkdirSync(join(home, 'labs'), { recursive: true })
    writeFileSync(join(home, 'kovo-cli.json'), JSON.stringify({ labCopyGate: true }))
    writeFileSync(join(home, 'labs', `${lab}.json`), JSON.stringify({ projectId: 'killed' }))
    const engineOf = () => ({ docker: cliDocker, kovoProject: rig.tag })
    const ctx = { now: () => Date.now() }

    const cutOff = rig.ask({ kind: 'freeze', lab }).catch(() => null)
    await rig.becomes(app, 'paused', cutOff)
    await docker('kill', rig.gate)
    await cutOff
    await docker('pause', users)
    assert.equal(await stateNow(app), 'paused', 'nobody lets it go on by itself')
    const [named, ...more] = await labsStandingStill(ctx, engineOf, home)
    assert.match(named?.what ?? '', new RegExp(`the lab of ${lab} stands still`))
    assert.deepEqual(more, [])
    const [said] = await endStandstill(ctx, engineOf, home)
    assert.match(said ?? '', /^Kovo let the lab of .* go on/)
    assert.deepEqual([await stateNow(app), await stateNow(users)], ['running', 'paused'])
    assert.deepEqual(await labsStandingStill(ctx, engineOf, home), [])
    await docker('start', rig.gate)
    await rig.listening(3)
    await docker('rm', '--force', users)
    await rig.drop(lab, [app])
  })

  test('a gate without its journal finds what it made by its labels, and takes nothing of anybody else', async () => {
    const app = await rig.idle('lost', ['--volume', `${rig.tag}-lost:/data`])
    const js = `new (require('node:sqlite').DatabaseSync)('/data/a.db').exec('CREATE TABLE a (b)')
      require('node:http').createServer((q, s) => s.end('ok')).listen(3000)`
    await docker('exec', '--detach', app, 'node', '-e', js)
    while (!(await docker('exec', app, 'ls', '/data')).includes('a.db'));
    const lab = rig.record('lost', app)
    const { frozen } = expectKind(await rig.ask({ kind: 'freeze', lab }), 'frozen')
    const made = rig.journal(lab).made.map(({ name }) => name)
    assert.deepEqual((await labelled(lab)).sort(), made.sort(), 'all of it carries the label')

    const other = 'cd'.repeat(16)
    const labels = (gate: string): string[] =>
      [`${COPY_LABEL}=${lab}`, `${GATE_LABEL}=${gate}`].flatMap(label => ['--label', label])
    const [anothers, renamed] = [`kovo-copy-${other}-data0`, `${rig.tag}-by-hand`]
    await docker('volume', 'create', ...strangerOwned, ...labels(`${rig.tag}-other`), anothers)
    await docker('volume', 'create', ...strangerOwned, ...labels(rig.reachNetwork), renamed)

    // Paused by a gate nobody has a word of.
    await docker('kill', '--signal', 'KILL', rig.gate)
    await docker('pause', app)
    rmSync(journalFile())
    const before = (await gateLog()).length
    await docker('start', rig.gate)
    await rig.becomes(app, 'running')
    while (!(await gateLog()).slice(before).includes('"listening"'))
      assert.equal(await stateNow(await inspect(rig.gate, '{{.Id}}')), 'running')
    assert.deepEqual(await named(frozen), [])
    assert.deepEqual((await labelled(lab)).sort(), [anothers, renamed].sort())
    await docker('volume', 'rm', anothers, renamed)
    await rig.drop(lab, [app])
  })

  test('a damaged journal, and a thing that cannot be removed, keep no lab still and no gate from its work', async () => {
    const app = await rig.idle('damaged', ['--volume', `${rig.tag}-damaged:/data`])
    const js = `new (require('node:sqlite').DatabaseSync)('/data/a.db').exec('CREATE TABLE a (b)')`
    await docker('exec', app, 'node', '-e', js)
    const lab = rig.record('damaged', app)
    const { frozen } = expectKind(await rig.ask({ kind: 'freeze', lab }), 'frozen')
    // Somebody else's container holds one of the volumes.
    const holder = await rig.idle('holder', ['--volume', `kovo-copy-${frozen}-data0:/held`])
    await docker('kill', '--signal', 'KILL', rig.gate)
    await docker('pause', app)
    writeFileSync(journalFile(), '{"paused":["')
    const before = (await gateLog()).length
    await docker('start', rig.gate)
    await rig.becomes(app, 'running')
    while (!(await gateLog()).slice(before).includes('"listening"'))
      assert.equal(await stateNow(await inspect(rig.gate, '{{.Id}}')), 'running')
    assert.deepEqual(await named(frozen), [`kovo-copy-${frozen}-data0`])
    const again = expectKind(await rig.ask({ kind: 'freeze', lab }), 'frozen')
    assert.notEqual(again.frozen, frozen)
    await docker('rm', '--force', holder)
    await docker('volume', 'rm', `kovo-copy-${frozen}-data0`)
    await rig.drop(lab, [app])
  })

  const gateLog = (): Promise<string> => docker('logs', rig.gate)
})
