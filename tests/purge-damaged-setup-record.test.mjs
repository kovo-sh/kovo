// `kovo uninstall --purge` without stack files and without a docker program, when `setup-state.json` cannot be read. The damaged file
// says nothing about where Kovo ran, so it does not block the uninstall. What can be read still does: a setup file that is whole, or the
// record of the last start. The real CLI over temp homes; every command is a fake: no Docker, Colima or network.
import assert from 'node:assert/strict'
import { existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { runCli } from '../packages/cli/src/cli.mjs'
import { usersDockerLeft } from '../packages/cli/src/sandbox-left.mjs'
import { initialSetupState, saveSetupState } from '../packages/cli/src/setup-state.mjs'
import { createContext } from '../packages/cli/src/util.mjs'
import { failed, ok, put } from './helpers/kovo-machines.mjs'

const ENGINE = 'Docker Desktop'
const DAMAGED = {
  'cut off': '{"version": 1, "steps": {',
  'of an unsupported version': JSON.stringify({ ...initialSetupState(0), version: 999 }),
}

/** A computer whose search for docker programs prints `found`, and where Kovo was set up in the Docker of the user's. */
function computer(t, platform, found) {
  const homedir = mkdtempSync(join(tmpdir(), 'kovo-damaged-'))
  t.after(() => rmSync(homedir, { recursive: true, force: true }))
  const home = join(homedir, '.kovo')
  mkdirSync(home)
  const first = initialSetupState(0)
  const done = details => ({ status: 'done', at: '2026-12-29T10:00:00.000Z', details })
  const steps = { ...first.steps, preflight: done({}), runtime: done({ engine: ENGINE }) }
  saveSetupState(home, { ...first, steps })
  const runner = async (cmd, argv) => {
    if (cmd === 'sh' && argv.join().includes('KOVO_DOCKER=')) return ok(`KOVO_DOCKER=${found}\n`)
    return failed('not here', 127)
  }
  t.mock.method(globalThis, 'fetch', () => assert.fail('no download expected'))
  const deps = {
    env: { PATH: join(homedir, 'no-programs'), KOVO_DISABLE_UPDATE_CHECK: '1' },
    ...{ homedir, cwd: homedir, platform, runner, sleep: async () => {} },
    request: async () => {
      throw Object.assign(new Error('refused'), { code: 'ECONNREFUSED' })
    },
  }
  const purge = async () => {
    let said = ''
    const say = text => (said += text)
    const code = await runCli(['uninstall', '--purge', '--json'], {
      ...deps,
      stdout: say,
      stderr: say,
    })
    return { code, said }
  }
  const damage = text => writeFileSync(join(home, 'setup-state.json'), text)
  const started = () =>
    put(
      join(home, 'run', 'stack-started.json'),
      JSON.stringify({
        fingerprint: 'x',
        engine: ENGINE,
        host: `unix://${homedir}/.docker/run/docker.sock`,
      }),
    )
  return { home, purge, damage, started, ctx: createContext(deps) }
}

const APP = '/Applications/Docker.app'

for (const [what, text] of Object.entries(DAMAGED)) {
  test(`a setup file ${what} does not block a purge`, async t => {
    const pc = computer(t, 'darwin', APP)
    pc.damage(text)
    const { code, said } = await pc.purge()
    assert.equal(code, 0, said)
    assert.equal(existsSync(pc.home), false)
  })

  test(`a setup file ${what}: the record of the last start still names a Docker that is only off`, async t => {
    const pc = computer(t, 'darwin', APP)
    pc.damage(text)
    pc.started()
    const { code, said } = await pc.purge()
    assert.notEqual(code, 0, said)
    assert.match(said, /does not answer/)
    assert.match(said, /Start that Docker/)
    assert.ok(existsSync(join(pc.home, 'setup-state.json')))
  })

  test(`a setup file ${what} says nothing on any system`, async t => {
    for (const platform of ['darwin', 'linux', 'win32']) {
      const pc = computer(t, platform, APP)
      pc.damage(text)
      assert.equal(await usersDockerLeft(pc.ctx, pc.home), null, platform)
      pc.started()
      assert.equal((await usersDockerLeft(pc.ctx, pc.home))?.kind, 'reused_down', platform)
    }
  })
}

test('clean twin: a setup file that can be read still refuses the purge while that Docker is off', async t => {
  const pc = computer(t, 'darwin', APP)
  const { code, said } = await pc.purge()
  assert.notEqual(code, 0, said)
  assert.match(said, /does not answer/)
  assert.ok(existsSync(join(pc.home, 'setup-state.json')))
})
