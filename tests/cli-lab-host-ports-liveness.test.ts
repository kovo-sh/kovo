/**
 * Lab host ports on the Kovo VM survive a reboot: the lab job records the ports it forwarded to host 127.0.0.1, and
 * `labLive` reads a recorded port that no longer accepts as a down lab, so setup restores (and re-publishes) it instead
 * of reporting ready. Hermetic: fake engine, fake port check, temp Kovo home (no Docker, VM or network).
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import test, { type TestContext } from 'node:test'
import { pathToFileURL } from 'node:url'

const PKG_SRC = join(resolve(import.meta.dirname, '..'), 'packages', 'cli', 'src')
const load = (rel: string): Promise<any> => import(pathToFileURL(join(PKG_SRC, rel)).href)
const lab = await load('lab-boot.mjs')
const restore = await load('lab-restore.mjs')
const setupJobs = await load('setup-jobs.mjs')
const jobs = await load('background-job.mjs')

type Res = { code: number; stdout: string; stderr: string }
const ok = (stdout = ''): Res => ({ code: 0, stdout, stderr: '' })
const time = { now: () => 1_000_000, sleep: async () => {} }

function labHome(t: TestContext) {
  const user = mkdtempSync(join(tmpdir(), 'kovo-lab-ports-'))
  t.after(() => rmSync(user, { recursive: true, force: true }))
  const home = join(user, '.kovo')
  const repo = join(user, 'shop')
  const project = lab.labProjectName(repo)
  mkdirSync(join(home, 'labs'), { recursive: true })
  writeFileSync(
    join(home, 'labs', `${project}.json`),
    JSON.stringify({
      projectId: 'project-1',
      origin: `http://${lab.labAlias(project, 'web')}:3000`,
    }),
  )
  return { home, repo, project }
}

/** Kovo's container is found and every origin probe answers. */
const answeringEngine = {
  kovoProject: 'kovo',
  compose: async () => assert.fail('a liveness check never runs compose'),
  docker: async (args: string[]) => {
    if (args[0] === 'ps') return ok('kovo0\n')
    if (args[0] === 'exec') return ok('200\n')
    return assert.fail(`unexpected docker ${args.join(' ')}`)
  },
}

test('the lab job records the forwarded host ports, and labLive reads a closed recorded port as down', async t => {
  const { home, repo, project } = labHome(t)
  const checked: number[] = []
  const open = (ports: number[]) => async (port: number) => (
    checked.push(port),
    ports.includes(port)
  )

  assert.deepEqual(await restore.labLive(time, answeringEngine, home, repo, open([])), {
    kind: 'live',
  })
  assert.deepEqual(checked, [], 'no recorded port, nothing to check (native engine)')

  const ready = { kind: 'ready', origin: 'http://x:3000', projectId: 'project-1', services: [] }
  const deps = {
    labRestore: async () => ready,
    labEngine: () => answeringEngine,
    publishLabPorts: async () => ({
      kind: 'ports',
      ports: [
        { kind: 'forwarded', port: 3000, url: 'http://127.0.0.1:3000' },
        { kind: 'not_forwarded', port: 5432, reason: 'bound to 10.0.0.5' },
      ],
    }),
  }
  await setupJobs.runJobTask(time, home, 'lab', { kind: 'lab_restore', repo }, deps, 1)
  assert.equal(jobs.readJob(home, 'lab')?.result?.hostPorts?.ports?.length, 2)
  assert.deepEqual(lab.readLabRecord(home, project).hostPorts, [3000])

  assert.deepEqual(await restore.labLive(time, answeringEngine, home, repo, open([3000])), {
    kind: 'live',
  })
  assert.deepEqual(await restore.labLive(time, answeringEngine, home, repo, open([])), {
    kind: 'down',
    reason: 'The lab port 127.0.0.1:3000 is no longer forwarded from the Kovo VM.',
  })
  assert.deepEqual(checked, [3000, 3000])
})

test('a lab record written before host ports were recorded reads as no recorded ports', t => {
  const { home, project } = labHome(t)
  assert.deepEqual(lab.readLabRecord(home, project).hostPorts, [])
  lab.recordLabHostPorts(home, 'kovo-lab-missing-0', [3000])
  assert.equal(lab.readLabRecord(home, 'kovo-lab-missing-0'), null, 'no record, nothing written')
})
