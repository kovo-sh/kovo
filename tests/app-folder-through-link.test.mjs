// One folder is one app, whatever path leads to it: on Fedora Silverblue `/home` is a link to `/var/home`, so the same app has two
// paths. Kovo keeps the path it knew first, and with it the lab, the test accounts and the results.
import assert from 'node:assert/strict'
import { mkdirSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import test from 'node:test'
import { gitTopLevel } from '../packages/cli/src/app-pick.mjs'
import { labProjectName } from '../packages/cli/src/lab-engine.mjs'
import { rememberLabFolder } from '../packages/cli/src/lab-folders.mjs'
import { labForCwd, resolveProject } from '../packages/cli/src/project-resolve.mjs'
import { exportRunToRepo } from '../packages/cli/src/run-export.mjs'
import { harness } from './helpers/cli-setup-harness.ts'
import { idleSandbox } from './helpers/idle-sandbox.ts'
import { recordStartedLab } from './helpers/started-lab.mjs'

const PROJECT = '11111111-2222-4333-8444-555555555555'
const SETUP = ['setup', '--json', '--skip-model-key']

/** A computer whose home folder has a second path, through a link. `h.repo` is the app's folder, `linked` the same one. */
function computer(t) {
  const h = harness(t)
  // The real choice of a folder, not the harness's fixed one.
  Object.assign(h.setup, { resolveChoice: undefined, listCandidates: undefined })
  h.setup.restLab = async (_ctx, _docker, _home, project) => {
    h.calls.push(`stop_lab:${project}`)
    return { kind: 'stopped' }
  }
  // Docker answers, and has no container of a lab.
  h.setup.labEngine = () => ({
    docker: async () => ({ code: 0, stdout: '', stderr: '' }),
    sandbox: idleSandbox(h.home),
  })
  mkdirSync(join(h.repo, '.git'))
  mkdirSync(join(h.repo, '.kovo'))
  mkdirSync(join(h.repo, 'src'))
  const link = join(dirname(h.repo), 'var-home')
  symlinkSync(dirname(h.repo), link)
  const linked = join(link, 'repo')
  const state = () => JSON.parse(readFileSync(h.stateFile, 'utf8'))
  return { ...h, linked, state }
}

/** The record a boot of the lab in `repo` leaves. */
function recordLab(home, repo, projectId = PROJECT) {
  const project = labProjectName(repo)
  const restore = {
    ...{ args: ['-f', 'lab.yml'], override: 'o.yml', service: 'web', network: 'n', alias: 'web' },
    ...{ root: repo, composeFile: '.kovo/compose.lab.yml' },
  }
  mkdirSync(join(home, 'labs'), { recursive: true })
  const record = { projectId, origin: 'http://web:3000', restore, hostPorts: [] }
  recordStartedLab(home, project, repo, record)
}

const ctxAt = cwd => ({ cwd, platform: 'linux', now: () => Date.now() })

test('choosing the app again by its other path changes nothing', async t => {
  const h = computer(t)
  const first = await h.cli([...SETUP, '--app-folder', h.repo])
  assert.equal(first.data.complete, true, first.stdout)
  const before = h.state()
  h.calls.length = 0
  for (const [args, cwd] of [
    [['--app-folder', h.linked], h.repo],
    [['--app-current'], h.linked],
  ]) {
    const again = await h.cli([...SETUP, ...args], { cwd })
    assert.equal(again.data.complete, true, again.stdout)
    assert.doesNotMatch(again.data.message, /Kovo now tests/)
    assert.deepEqual(h.state().app, before.app)
    assert.equal(h.state().leftLabs, undefined)
  }
  assert.ok(
    !h.calls.some(call => call.startsWith('stop_lab') || call === 'lab_boot'),
    h.calls.join(),
  )
})

test('lab commands from the other path act on the lab that is there', async t => {
  const h = computer(t)
  await h.cli([...SETUP, '--app-folder', h.repo])
  recordLab(h.home, h.repo)
  for (const [args, cwd] of [
    [[], h.linked],
    [['--repo', h.linked], h.home],
  ]) {
    h.calls.length = 0
    // The harness's boot checks that it gets the path the lab was booted by.
    const booted = await h.cli(['lab', 'boot', '--force', '--json', ...args], { cwd })
    assert.equal(booted.envelope.status, 'ok', booted.stdout)
    assert.deepEqual(h.calls, ['lab_boot'])
    assert.equal(booted.data.labRepo.path, h.repo)
  }
  assert.equal(h.state().labBoots, undefined, 'no second app was booted')
})

test('test accounts, scans and results from the other path belong to the project that is there', async t => {
  const h = computer(t)
  await h.cli([...SETUP, '--app-folder', h.repo])
  recordLab(h.home, h.repo)
  for (const cwd of [h.linked, join(h.linked, 'src')]) {
    const found = await resolveProject(ctxAt(cwd), h.home)
    assert.deepEqual(found, {
      kind: 'lab',
      projectId: PROJECT,
      lab: { repo: h.repo, name: labProjectName(h.repo) },
    })
    assert.equal(labForCwd(h.home, cwd)?.projectId, PROJECT)
  }
  // Setup tests another app by now, so only the current folder says which one this run was of.
  writeFileSync(
    h.stateFile,
    JSON.stringify({ ...h.state(), app: { kind: 'folder', path: h.home } }),
  )
  const written = await exportRunToRepo({
    live: { kind: 'given', findings: [], sourceOnly: 0 },
    reproductions: { kind: 'given', found: [] },
    ...{ home: h.home, cwd: h.linked, nowMs: Date.now(), endedAt: null, reportable: [] },
    ...{ sarifContent: '{}', repo: { kind: 'auto' }, dashboardUrl: 'http://127.0.0.1:8000' },
    runData: { run: { id: PROJECT, projectId: PROJECT }, findings: [] },
  })
  assert.equal(written.kind, 'written', JSON.stringify(written))
  assert.ok(written.dir.startsWith(join(h.repo, '.kovo')), written.dir)
})

// Whether its lab still belongs to that folder, the user says for a lab of an older Kovo.
for (const [when, know, status] of [
  [
    'by a Kovo that wrote its folder down',
    h => {
      recordLab(h.home, h.repo)
      rememberLabFolder(h.home, labProjectName(h.repo), h.repo)
    },
    'ok',
  ],
  [
    'by an older Kovo, whose record alone has the folder',
    h => {
      recordLab(h.home, h.repo)
      rmSync(join(h.home, 'labs', `${labProjectName(h.repo)}.started-in`))
    },
    'needs_human',
  ],
])
  test(`an app registered ${when} keeps its path when setup gets the other one first`, async t => {
    const h = computer(t)
    know(h)
    const at = await h.cli(['lab', 'boot', '--force', '--json'], { cwd: h.linked })
    assert.equal(at.data.labRepo.path, h.repo, at.stdout)
    // The harness's boot refuses any other path.
    const chosen = await h.cli([...SETUP, '--app-folder', h.linked])
    assert.equal(chosen.envelope.status, status, chosen.stdout)
    assert.deepEqual(h.state().app, { kind: 'repo', path: h.repo })
  })

test('clean twin: two apps that an older Kovo made of one folder both keep their lab', async t => {
  const h = computer(t)
  const other = PROJECT.replaceAll('1', '9')
  recordLab(h.home, h.repo)
  recordLab(h.home, h.linked, other)
  assert.equal((await resolveProject(ctxAt(h.repo), h.home)).projectId, PROJECT)
  assert.equal((await resolveProject(ctxAt(h.linked), h.home)).projectId, other)
})

test('clean twin: another folder of the same name is another app, also where the first one is gone', async t => {
  const h = computer(t)
  await h.cli([...SETUP, '--app-folder', h.repo])
  recordLab(h.home, h.repo)
  recordLab(h.home, join(h.home, 'gone', 'repo'))
  const copy = join(h.home, 'copy', 'repo')
  mkdirSync(join(copy, '.git'), { recursive: true })
  assert.equal(labForCwd(h.home, copy), null)
  const changed = await h.cli([...SETUP, '--app-folder', copy])
  assert.match(changed.data.message, /Kovo now tests .* instead of/)
  assert.equal(h.state().app.path, copy)
  assert.deepEqual(
    h.calls.filter(call => call.startsWith('stop_lab')),
    [`stop_lab:${labProjectName(h.repo)}`],
  )
})

test('one app of a big repository: --app-current and the lab commands take its folder once it has a lab file', async t => {
  const h = computer(t)
  const shop = join(h.repo, 'examples', 'shop')
  mkdirSync(join(shop, '.kovo'), { recursive: true })
  const taken = async () => {
    const said = await h.cli(
      ['lab', 'boot', '--plan', '--service', 'web', '--port', '3000', '--json'],
      {
        cwd: shop,
        setup: { gitTopLevel },
      },
    )
    await h.cli([...SETUP, '--app-current'], { cwd: shop, setup: { gitTopLevel } })
    return [said.data.labRepo.path, h.state().app]
  }
  assert.deepEqual(await taken(), [h.repo, { kind: 'repo', path: h.repo }])
  // The root is the chosen app now: the same option means the folder from here on.
  writeFileSync(join(shop, '.kovo', 'lab.compose.yml'), 'services: {}\n')
  assert.deepEqual(await taken(), [shop, { kind: 'folder', path: shop }])
})
