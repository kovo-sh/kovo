/**
 * 0.0.5 was updated to this version, which left the database alone. Then a later version was tried, whose server
 * Docker never started. The user has this version again and takes its update back, while Docker does not let one lab go; and once more, as
 * the answer says. The real commands of both versions, on the stand-in computer of `helpers/lab-computer.mjs`.
 */
import assert from 'node:assert/strict'
import { cpSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { pathToFileURL } from 'node:url'
import { writeState } from '../packages/cli/src/stack-files.mjs'
import { readState } from '../packages/cli/src/util.mjs'
import { SYSTEMS } from './helpers/kovo-machines.mjs'
import { labComputer } from './helpers/lab-computer.mjs'
import { withJobs } from './helpers/lab-jobs.mjs'

const MB = 1024 * 1024
const OLDER = { kind: 'release', tag: 'v0.0.5' }
const LATER = '0.0.9'
const ok = stdout => ({ code: 0, stdout, stderr: '' })
const failed = stderr => ({ code: 1, stdout: '', stderr })

/** 0.0.5 ran here with a lab that rests; its database has the form that this version and the later one have too. */
async function computer(t) {
  const pc = await labComputer(t, SYSTEMS.macOS.make)
  pc.labs.remove(pc.deskProject)
  pc.labs.up(pc.deskProject, 256 * MB)
  pc.labs.stop(pc.deskProject)
  writeState(pc.home, { tag: OLDER.tag, server: { pinned: OLDER, running: {} } })
  const { world } = pc
  Object.assign(world, { isLater: false, refuses: false })
  const { runner } = world
  const look = { kind: 'database', form: 7, reads: 7, refusal: null, copy: null, older: null }
  const key = { modelKey: 'there', modelsWithKey: [] }
  world.runner = async (cmd, args, options) => {
    if (args.includes('run') && args.at(-1) === 'look')
      return ok(`${JSON.stringify({ ...look, ...key })}\n`)
    assert.ok(!(args.includes('run') && args.at(-1) === 'back'), 'the database is left alone')
    if (args.includes('{{json .State}}'))
      return ok('{"Running":true,"Restarting":true,"StartedAt":"2026-12-31T00:00:00Z"}\n')
    if (args.includes('stop') && args.at(-1) === 'kovo-kovo-1') return ok('')
    if (world.isLater && args.includes('{{json .Config.Labels}}'))
      return ok(JSON.stringify({ 'org.opencontainers.image.version': `v${LATER}` }))
    // Docker does not start the later one: its port is taken.
    if (world.isLater && args.includes('up') && args.includes('-d'))
      return failed('Bind for 127.0.0.1:8000 failed: port is already allocated')
    const isBack = args.includes('--memory-swap') && args[args.indexOf('--memory-swap') + 1] !== '1'
    if (isBack && world.refuses) return failed('no space left')
    return runner(cmd, args, options)
  }
  withJobs(pc)
  return pc
}

/** The command line of the later version, for the same Kovo home and Docker. */
async function laterCli(t, pc) {
  const folder = mkdtempSync(join(tmpdir(), 'kovo-later-'))
  t.after(() => rmSync(folder, { recursive: true, force: true }))
  const cli = join(folder, 'cli')
  cpSync(join(import.meta.dirname, '..', 'packages', 'cli'), cli, { recursive: true })
  const manifest = join(cli, 'package.json')
  const stamped = { ...JSON.parse(readFileSync(manifest, 'utf8')), version: LATER }
  writeFileSync(manifest, JSON.stringify(stamped))
  const { runCli } = await import(pathToFileURL(join(cli, 'src', 'cli.mjs')).href)
  return async (...args) => {
    let said = ''
    const code = await runCli(args, {
      env: { PATH: join(pc.homedir, 'no-programs'), KOVO_DISABLE_UPDATE_CHECK: '1' },
      ...{ homedir: pc.homedir, cwd: pc.homedir, platform: pc.platform, runner: pc.world.runner },
      sleep: async () => {},
      readTextFile: () => {
        throw Object.assign(new Error('no such file'), { code: 'ENOENT' })
      },
      request: async () => {
        throw Object.assign(new Error('refused'), { code: 'ECONNREFUSED' })
      },
      stdout: text => (said += text),
      stderr: text => (said += text),
    })
    return { code, said }
  }
}

const commands = envelope => (envelope.remediation ?? []).map(({ command }) => command)
const back = pc => pc.cli('upgrade', '--back', '--yes', '--json')

test('this version worked, and a later one never started: --back once more names 0.0.5, as the first try', async t => {
  const pc = await computer(t)
  pc.world.healthy = true
  await pc.cli('up', '--timeout', '1', '--json')
  pc.world.healthy = false
  const later = await laterCli(t, pc)
  pc.world.isLater = true
  const tried = await later('up', '--timeout', '1', '--json')
  assert.notEqual(tried.code, 0, tried.said)
  assert.equal(readState(pc.home).tag, `v${LATER}`, tried.said)
  pc.world.isLater = false

  pc.world.refuses = true
  const first = await back(pc)
  t.diagnostic(`1st: ${first.said}`)
  assert.equal(first.envelope.status, 'ok', first.said)
  assert.match(first.said, / is not ready .* run `kovo upgrade --back/)
  const install = ['npx @kovo-sh/cli@0.0.5 up']
  assert.deepEqual(commands(first.envelope), install, first.said)
  pc.world.refuses = false
  const again = await back(pc)
  t.diagnostic(`2nd: ${again.said}`)
  assert.equal(again.envelope.status, 'ok', again.said)
  assert.deepEqual(commands(again.envelope), install, again.said)
  assert.doesNotMatch(again.envelope.data.message, /v0\.0\.6/)
})
