/**
 * Which repo `kovo lab boot|down` acts on (hermetic: fake engine via the setup harness, temp dirs only):
 *   - the git repo holding the cwd beats the setup-selected app when it has a `.kovo/` lab
 *   - an explicit `--repo` wins over both
 *   - with no `.kovo/` lab in the cwd repo, the setup-selected app is used, and the envelope says so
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
