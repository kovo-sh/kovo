// @linux-only: the cases of a Linux computer run Kovo's real Linux host code, which reads /proc
// While Kovo is off since `kovo down`, every command that needs its server says that and what starts it, and starts nothing. The
// logs of a lab that is off are not worth a start either, and `kovo lab down` leaves the machine as it found it. Over ssh, the step
// for the OpenRouter key says what the key is for.
import assert from 'node:assert/strict'
import { mkdirSync, rmSync } from 'node:fs'
import { join } from 'node:path'
import test from 'node:test'
import { detectActiveScans } from '../packages/cli/src/active-scans.mjs'
import { labProjectName } from '../packages/cli/src/lab-boot.mjs'
import { writeLabRecord } from '../packages/cli/src/lab-record.mjs'
import { createMcpServer } from '../packages/cli/src/mcp.mjs'
import { browserSignIn, waitingResult } from '../packages/cli/src/openrouter-signin.mjs'
import { resolveConnection } from '../packages/cli/src/rpc.mjs'
import { VM_ENGINE } from '../packages/cli/src/runtime/linux-vm-runtime.mjs'
import { KOVO_ENGINE_SOURCE } from '../packages/cli/src/runtime/macos-host.mjs'
import { loadSetupState, saveSetupState } from '../packages/cli/src/setup-state.mjs'
import { resolveStackConfig } from '../packages/cli/src/stack.mjs'
import { createContext } from '../packages/cli/src/util.mjs'
import { PROJECT, SYSTEMS } from './helpers/kovo-machines.mjs'

const PROJECT_ID = '11111111-1111-4111-8111-111111111111'
const RUN_ID = '22222222-2222-4222-8222-222222222222'
const TOKEN = 'a'.repeat(64)
const ENGINES = { Linux: VM_ENGINE, macOS: KOVO_ENGINE_SOURCE, Windows: 'wsl-kovo' }

/** The computer restarted: no mark of `kovo down`, and the sandbox step names the engine, as every real one does. */
function restarted(home, system) {
  rmSync(join(home, 'run', 'machine.stopped-by-down'), { force: true })
  const state = loadSetupState(home, 0)
  const runtime = { ...state.steps.runtime, details: { engine: ENGINES[system] } }
  saveSetupState(home, { ...state, steps: { ...state.steps, runtime } })
}

for (const [system, { make, machine, skip }] of Object.entries(SYSTEMS)) {
  /** A computer with a booted lab; `cli` is signed in. */
  const withLab = async t => {
    const pc = make(t)
    await pc.world.ready?.()
    const repo = join(pc.homedir, 'shop')
    mkdirSync(join(repo, '.kovo'), { recursive: true })
    const project = labProjectName(repo)
    const restore = {
      ...{ args: ['-f', 'lab.compose.yml'], override: 'o.yml', service: 'web', network: 'n' },
      ...{ alias: 'shop-web', root: repo, composeFile: '.kovo/lab.compose.yml' },
    }
    const record = { projectId: PROJECT_ID, origin: 'http://web:3000', restore, hostPorts: [] }
    writeLabRecord(pc.home, project, { ...record, database: { kind: 'none' } })
    pc.world.containers.set(`${project}-web-1`, { [PROJECT]: project })
    const cli = (...args) => pc.cliIn({ KOVO_TOKEN: TOKEN }, ...args)
    return { ...pc, repo, project, cli }
  }
  const off = `Kovo is off since \`kovo down\`, and so is ${machine}`

  test(
    `${system}: every command that asks the server says that Kovo is off, and starts nothing`,
    { skip },
    async t => {
      const { cli, world, repo, home, homedir, platform } = await withLab(t)
      const inProject = ['--project', PROJECT_ID]
      const refused = await cli('persona', 'list', ...inProject, '--json')
      assert.match(refused.said, /Cannot reach Kovo at .*ECONNREFUSED/, 'control: Kovo is on')
      assert.equal((await cli('down')).code, 0)
      world.did.length = 0
      for (const args of [
        ['persona', 'list', ...inProject],
        ['persona', 'test', 'dave', ...inProject],
        ['persona', 'remove', 'dave', ...inProject],
        ['lab', 'mail', '--repo', repo],
        ['lab', 'address', 'http://api:3001', '--repo', repo],
        ['runs', 'list'],
        ['runs', 'inspect', RUN_ID],
        ['runs', 'export', RUN_ID],
        ['runs', 'stop', RUN_ID],
        ['scan', '--origin', 'http://web:3000'],
        ['login', '--token', TOKEN],
      ]) {
        for (const json of [[], ['--json']]) {
          const answer = await cli(...args, ...json)
          const what = `kovo ${[...args, ...json].join(' ')}: ${answer.said}`
          assert.equal(answer.code, 1, what)
          assert.ok(answer.said.includes(off), what)
          assert.match(answer.said, /kovo (setup|up)\b/, what)
          assert.doesNotMatch(answer.said, /ECONNREFUSED|Cannot reach/, what)
          assert.equal(world.on, false, what)
        }
      }
      const persona = (await cli('persona', 'list', ...inProject, '--json')).envelope
      assert.equal(persona.remediation[0].command, 'kovo setup --json')
      const mail = (await cli('lab', 'mail', '--repo', repo, '--json')).envelope
      assert.equal(mail.remediation[0].command, 'kovo setup --json')

      // Another server is not the one that is off.
      const other = await cli('runs', 'list', '--url', 'http://127.0.0.1:9000', '--json')
      assert.match(other.said, /Cannot reach Kovo at http:\/\/127\.0\.0\.1:9000/)
      assert.deepEqual(world.did, [])

      const ctx = createContext({
        ...{ env: { KOVO_TOKEN: TOKEN }, homedir, cwd: homedir, platform: platform },
        request: async () => {
          throw Object.assign(new Error('refused'), { code: 'ECONNREFUSED' })
        },
        runner: world.runner,
      })
      // Nor does the look for scans: without its machine no server runs.
      const scans = await detectActiveScans(ctx, resolveStackConfig(ctx, home))
      assert.deepEqual([scans, world.on, world.did], [{ checked: true, active: [] }, false, []])
      const mcp = createMcpServer({ ctx, conn: resolveConnection(ctx, { home }) })
      const ask = (id, method, params) => mcp.handle({ jsonrpc: '2.0', id, method, params })
      await ask(1, 'initialize', { protocolVersion: '2025-06-18', capabilities: {} })
      const called = await ask(2, 'tools/call', { name: 'kovo_list_findings', arguments: {} })
      assert.ok(JSON.stringify(called).includes(off), JSON.stringify(called))
    },
  )

  test(
    `${system}: kovo lab logs of a lab that is off says so and starts nothing`,
    { skip },
    async t => {
      const { cli, world, repo, home } = await withLab(t)
      assert.equal((await cli('down')).code, 0)
      world.did.length = 0
      const down = await cli('lab', 'logs', '--repo', repo, '--json')
      assert.equal(down.code, 0, down.said)
      assert.ok(down.said.includes(off), down.said)
      assert.deepEqual(down.envelope.data.logs, [])
      assert.equal(down.envelope.remediation[0].command, 'kovo setup --json')
      assert.deepEqual([world.on, world.did], [false, []])

      // The computer restarted: nobody ran `kovo down`, and the machine is off all the same.
      restarted(home, system)
      const after = await cli('lab', 'logs', '--repo', repo)
      assert.equal(after.code, 0, after.said)
      assert.match(after.said, /(virtual machine|WSL distro) is off, and Kovo and its labs with it/)
      assert.doesNotMatch(after.said, /since `kovo down`/)
      assert.deepEqual([world.on, world.did], [false, []])
    },
  )

  test(`${system}: kovo lab down leaves the machine as it found it`, { skip }, async t => {
    const { cli, world, repo, home } = await withLab(t)
    const on = await cli('lab', 'down', '--repo', repo, '--json')
    assert.equal(on.code, 0, on.said)
    assert.equal(world.on, true, 'it was on')
    assert.doesNotMatch(on.said, /off again/)

    assert.equal((await cli('down')).code, 0)
    for (const since of ['down', 'restart']) {
      if (since === 'restart') restarted(home, system)
      world.did.length = 0
      const down = await cli('lab', 'down', '--repo', repo, '--json')
      assert.equal(down.code, 0, down.said)
      assert.equal(world.did[0], 'the machine started', since)
      assert.equal(world.did.at(-1), 'the machine stopped', since)
      assert.equal(world.on, false, since)
      assert.ok(down.envelope.data.message.includes(`${machine} was off before, and is off again.`))
      // Only `kovo down` is called that.
      const logs = await cli('logs', '--json')
      if (since === 'down') assert.ok(logs.said.includes(off), logs.said)
    }
  })

  test(
    `${system}: a machine kovo lab down cannot stop again is a warning, and the lab is removed`,
    { skip },
    async t => {
      const { cli, world, repo } = await withLab(t)
      assert.equal((await cli('down')).code, 0)
      world.containers.set('my-registry', { [PROJECT]: 'mine' })
      const down = await cli('lab', 'down', '--repo', repo, '--json')
      assert.equal(down.code, 0, down.said)
      assert.equal(world.on, true)
      assert.match(
        down.envelope.warnings[0].message,
        /still runs and uses memory, because .*my-registry/,
      )
      assert.doesNotMatch(down.envelope.data.message, /off again/)
    },
  )
}

test('over ssh, the key step says what the key pays for, in the sentence of the browser sign-in', async t => {
  const { homedir, home } = SYSTEMS.macOS.make(t)
  const ctx = createContext({ env: { SSH_TTY: '/dev/pts/1' }, homedir, platform: 'linux' })
  const options = { sink: 'staged', conn: null, forceBrowser: false, inChat: false }
  const { kind, reason } = await browserSignIn(ctx, home, options)
  assert.equal(kind, 'remote')
  const why = /Kovo needs access to an AI model.*?only a scan does\./
  assert.match(reason, /bills your own OpenRouter account: setting up needs no credit/)
  assert.equal(
    why.exec(reason)?.[0],
    why.exec(waitingResult('https://openrouter.test', true).reason)?.[0],
  )
  assert.ok(reason.indexOf('Kovo needs access') < reason.indexOf('Create a key at'))
})
