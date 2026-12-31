/**
 * Which repo `kovo lab boot|down` acts on (hermetic: fake engine via the setup harness, temp dirs only):
 *   - the git repo holding the cwd beats the setup-selected app when it has a `.kovo/` lab
 *   - an explicit `--repo` wins over both
 *   - with no `.kovo/` lab in the cwd repo, the setup-selected app is used, and the envelope says so
 *   - the setup-selected app taken from inside another git repo is said first, with the command for the current folder
 *   - every `kovo lab …` remediation keeps `--repo` when the call resolved to a repo other than the setup app
 */
import assert from 'node:assert/strict'
import { mkdirSync } from 'node:fs'
import { join, resolve } from 'node:path'
import test from 'node:test'
import { pathToFileURL } from 'node:url'
import { harness } from './helpers/cli-setup-harness.ts'

const PKG_SRC = join(resolve(import.meta.dirname, '..'), 'packages', 'cli', 'src')
const state: any = await import(pathToFileURL(join(PKG_SRC, 'setup-state.mjs')).href)

const failed = {
  kind: 'failed',
  stage: 'health',
  fixBy: 'compose_file',
  services: [{ name: 'web', healthy: false, logTail: ['Error: boom'] }],
  hint: 'web is not running.',
  blockedHosts: [],
  baseImageRegistries: [],
}

/** A harness whose setup picked `first` (with a lab) while the cwd is the harness repo. */
function world(t: test.TestContext, cwdLab: boolean) {
  const h = harness(t)
  const first = join(h.repo, '..', 'first')
  mkdirSync(join(first, '.git'), { recursive: true })
  mkdirSync(join(first, '.kovo'), { recursive: true })
  mkdirSync(join(h.repo, '.git'), { recursive: true })
  if (cwdLab) mkdirSync(join(h.repo, '.kovo'), { recursive: true })
  const s = state.initialSetupState(0)
  s.app = { kind: 'repo', path: first }
  state.saveSetupState(h.home, s)
  const booted: string[] = []
  const labBoot = async (_ctx: unknown, input: Record<string, any>) => {
    booted.push(input.repo)
    return failed
  }
  return { h, first, booted, labBoot }
}

const labCommands = (envelope: any) =>
  envelope.remediation.map((r: any) => r.command).filter((c: string) => c?.startsWith('kovo lab '))

test('lab boot: the cwd repo with a .kovo/ lab beats the setup-selected app, and its remediation keeps --repo', async t => {
  const { h, booted, labBoot } = world(t, true)
  const out = await h.cli(['lab', 'boot', '--json'], { setup: { labBoot } })
  assert.deepEqual(booted, [h.repo])
  assert.equal(out.envelope?.status, 'lab_boot_failed')
  assert.deepEqual(out.data.labRepo, { source: 'cwd', path: h.repo })
  const commands = labCommands(out.envelope)
  assert.ok(commands.length > 0)
  for (const c of commands) assert.ok(c.startsWith(`kovo lab boot --repo ${h.repo} `), c)
})

test('lab boot: an explicit --repo wins over the cwd lab and the setup app', async t => {
  const { h, first, booted, labBoot } = world(t, true)
  const other = join(h.repo, '..', 'other')
  mkdirSync(join(other, '.kovo'), { recursive: true })
  const out = await h.cli(['lab', 'boot', '--json', '--repo', other], { setup: { labBoot } })
  assert.deepEqual(booted, [other])
  assert.notEqual(other, first)
  assert.deepEqual(out.data.labRepo, { source: 'flag', path: other })
  for (const c of labCommands(out.envelope)) assert.ok(c.includes(`--repo ${other}`), c)
})

test('lab boot: without a .kovo/ lab in the cwd repo it falls back to the setup app and reports it', async t => {
  const { h, first, booted, labBoot } = world(t, false)
  const out = await h.cli(['lab', 'boot', '--json'], { setup: { labBoot } })
  assert.deepEqual(booted, [first])
  assert.deepEqual(out.data.labRepo, { source: 'setup_app', path: first })
  // The setup app is what a bare call resolves to, so its remediation needs no --repo.
  for (const c of labCommands(out.envelope)) assert.ok(!c.includes('--repo'), c)
})

test('lab down: a cwd lab is the one removed, and the retry remediation keeps --repo', async t => {
  const { h } = world(t, true)
  const removed: string[] = []
  const out = await h.cli(['lab', 'down', '--json'], {
    setup: {
      labDown: async (_engine: unknown, _home: string, project: string) => {
        removed.push(project)
        return { kind: 'failed', reason: 'engine busy' }
      },
    },
  })
  assert.equal(removed.length, 1)
  assert.deepEqual(out.data.labRepo, { source: 'cwd', path: h.repo })
  assert.deepEqual(labCommands(out.envelope), [`kovo lab down --repo ${h.repo} --json`])
})

const plan = ['lab', 'boot', '--plan', '--service', 'web', '--port', '3000']

test('lab boot --plan: in another repo without a lab it gives no address, and its next step answers for this one', async t => {
  const { h, first } = world(t, false)
  const below = join(h.repo, 'src')
  mkdirSync(below)
  for (const [cwd, named] of [
    [h.repo, '.'],
    [below, h.repo],
  ]) {
    const out = await h.cli([...plan, '--json'], { cwd })
    assert.deepEqual(out.data.labRepo, { source: 'setup_app', path: first })
    const command = `kovo lab boot --plan --service web --port 3000 --repo ${named} --json`
    const says =
      `This is about ${first}, the app chosen in setup, and not about the current folder, which is in another git ` +
      `repository (${h.repo}). So Kovo gives no address and saved nothing. Lab folder: `
    assert.ok(out.data.message.startsWith(says), out.data.message)
    // Nothing of the other app that an agent could take for its own.
    assert.deepEqual([out.data.origin, out.data.supabase], [undefined, undefined])
    assert.deepEqual(
      out.envelope?.remediation.map(fix => fix.command),
      [command],
    )
    const here = await h.cli(command.split(' ').slice(1), { cwd })
    assert.equal(here.data.labRepo.path, h.repo)
    const other = await h.cli([...plan, '--repo', first, '--json'], { cwd })
    assert.notEqual(here.data.origin, other.data.origin)
    assert.ok(here.data.message.startsWith('Kovo will open the lab at '), here.data.message)
  }
})

test('lab boot --plan: nothing is put first in the chosen app, in another repo with a lab, outside any repo, or in the repo around the app', async t => {
  const { h, first } = world(t, true)
  const outside = join(h.repo, '..', 'plain')
  const inFirst = join(first, 'src')
  for (const dir of [outside, inFirst]) mkdirSync(dir)
  const check = async (cwd: string, path: string) => {
    const out = await h.cli([...plan, '--json'], { cwd })
    assert.equal(out.data.labRepo.path, path)
    assert.ok(out.data.message.startsWith('Kovo will open the lab at '), out.data.message)
  }
  await check(first, first)
  // The service and the port stay those it was told last.
  const again = await h.cli(['lab', 'boot', '--plan', '--json'], { cwd: first })
  assert.deepEqual([again.data.service, again.data.port], ['web', 3000])
  await check(inFirst, first)
  await check(h.repo, h.repo)
  await check(outside, first)
  // The chosen app is one folder of a bigger repo, and the caller stands beside it.
  const big = join(h.repo, '..', 'big')
  const web = join(big, 'web')
  for (const dir of [join(big, '.git'), web, join(big, 'api')]) mkdirSync(dir, { recursive: true })
  const s = state.initialSetupState(0)
  s.app = { kind: 'repo', path: web }
  state.saveSetupState(h.home, s)
  await check(join(big, 'api'), web)
  await check(big, web)
})

test('lab boot, stop, down and vendor in another repo say first which app they changed', async t => {
  const { h, first, labBoot } = world(t, false)
  const labDown = async () => ({ kind: 'done', removed: ['web'] })
  const ran = async () => ({ code: 0, stdout: '', stderr: '' })
  const sandbox = {
    homedir: h.home,
    env: {},
    now: () => 0,
    sleep: async () => {},
    err: () => {},
    runner: ran,
  }
  const labEngine = () => ({ docker: ran, compose: ran, sandbox })
  const calls = [
    { args: ['boot'], here: 'boot --repo . --json' },
    { args: ['stop'], here: 'stop --app-folder . --json' },
    { args: ['down', '--purge'], here: 'down --purge --repo . --json' },
    { args: ['vendor', 'resend', '--use', 'off'], here: 'vendor resend --use off --repo . --json' },
  ]
  for (const { args, here } of calls) {
    const out = await h.cli(['lab', ...args, '--json'], { setup: { labBoot, labDown, labEngine } })
    assert.equal(out.data.labRepo?.path, first, out.stdout)
    assert.ok(out.data.message.startsWith(`This is about ${first}, `), out.data.message)
    assert.ok(
      out.data.message.includes(`For that one, run \`kovo lab ${here}\`. `),
      out.data.message,
    )
  }
})
