// An answer that only names a scan as over (beside other work), or a `kovo scan` that ran out of time, writes none of its files. The
// `kovo wait <id>` after it writes the SARIF, the markdown and the copy in the repo, once: from then on those files are the user's.
import assert from 'node:assert/strict'
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import test from 'node:test'
import { JOB_SCHEMA, publishJob } from '../packages/cli/src/background-job.mjs'
import { labProjectName } from '../packages/cli/src/lab-engine.mjs'
import { recordScan } from '../packages/cli/src/scan-record.mjs'
import { initialSetupState, saveSetupState, SETUP_STEPS } from '../packages/cli/src/setup-state.mjs'
import { isTold } from '../packages/cli/src/told.mjs'
import { decodePayload, encodePayload, SERVER_FNS, serverFnId } from '../packages/cli/src/wire.mjs'
import { harness } from './helpers/cli-setup-harness.ts'

const TOKEN = 'a'.repeat(64)
const RUN = '22222222-2222-4222-8222-222222222222'
const PROJECT = '11111111-1111-4111-8111-111111111111'
const URL_ = 'http://127.0.0.1:8000'
const ORIGIN = 'http://web:3000'
/** Above every pid there is. */
const GONE = 2 ** 30
const EDITED = 'changed by the user'

const runOf = (status, more = {}) => ({
  run: {
    ...{ id: RUN, projectId: PROJECT, status, budgetUsd: 25, spentUsd: 3 },
    ...{ phase: status === 'complete' ? 'complete' : 'investigation', ...more },
  },
  ...{ approvals: [], findings: [] },
  reports: [{ id: PROJECT, version: 1, createdAt: Date.now() }],
})

/** Setup is over, the repo's lab holds PROJECT, and Kovo's server has the run `world.run`. */
function labWithServer(t) {
  const h = harness(t)
  const state = initialSetupState(Date.now())
  const at = new Date().toISOString()
  for (const step of SETUP_STEPS) state.steps[step] = { status: 'done', at, details: {} }
  mkdirSync(join(h.home, 'labs'), { recursive: true })
  const app = { kind: 'repo', path: h.repo }
  saveSetupState(h.home, { ...state, app, driver: { kind: 'agent', since: at } })
  const lab = JSON.stringify({ projectId: PROJECT, origin: ORIGIN })
  writeFileSync(join(h.home, 'labs', `${labProjectName(h.repo)}.json`), lab)

  const names = new Map(Object.keys(SERVER_FNS).map(name => [serverFnId(name), name]))
  const world = { run: runOf('complete') }
  const answers = {
    workspaceData: () => ({ projects: [], recentRuns: [], openRuns: [] }),
    runData: () => world.run,
    exportSarifAction: () => ({ filename: 'a.sarif', content: '{"version":"2.1.0","runs":[]}' }),
    downloadReportMarkdown: () => ({ filename: 'a.md', content: '# Report' }),
    listVerificationLeadsAction: () => ({
      judgedAssessments: [],
      tierCounts: { tier3SourceEvidenced: 0 },
    }),
    findingReproductionsAction: () => [],
    projectData: () => ({ assets: [{ origin: ORIGIN, thirdParty: false }] }),
    createRun: () => ({ id: RUN }),
    commandRun: ({ action }) => {
      world.run = runOf(action === 'stop' ? 'stopped' : 'running')
      return { id: RUN }
    },
  }
  const request = async (url, { method, body }) => {
    const { pathname, searchParams } = new URL(url)
    if (pathname === '/_kovo/auth/pairing-link') {
      const link = { url: `${URL_}/?bootstrap=${TOKEN}`, expiresAt: null }
      return { status: 200, headers: {}, text: JSON.stringify(link) }
    }
    const payload = method === 'GET' ? searchParams.get('payload') : body
    const { data } = decodePayload(JSON.parse(payload))
    const answer = { result: answers[names.get(pathname.split('/').at(-1))](data) }
    const text = JSON.stringify(encodePayload(answer).t)
    return { status: 200, headers: { 'content-type': 'application/json' }, text }
  }
  const online = { env: { KOVO_TOKEN: TOKEN }, request, pollMs: 1 }
  const files = {
    sarif: join(h.repo, 'out.sarif'),
    markdown: join(h.repo, 'out.md'),
    report: join(h.repo, '.kovo', 'runs', RUN, 'report.md'),
  }
  const isThere = () => Object.values(files).map(path => existsSync(path))
  const waitForRun = () => h.cli(['wait', RUN, '--json'], online)
  return { h, world, online, files, isThere, waitForRun }
}

/** The next `kovo wait <id>` writes every file, and the one after it leaves them as the user has changed them. */
async function writesOnce({ files, isThere, waitForRun }) {
  const { report, ...reports } = files
  assert.deepEqual(isThere(), [false, false, false], 'the first answer wrote no file')
  const first = await waitForRun()
  assert.deepEqual(first.data.reports, reports, first.stdout)
  assert.equal(first.data.export.report, report)
  assert.deepEqual(isThere(), [true, true, true])

  for (const path of Object.values(files)) writeFileSync(path, EDITED)
  const again = await waitForRun()
  assert.deepEqual([again.data.reports, again.data.export.report], [reports, report])
  for (const path of Object.values(files)) assert.equal(readFileSync(path, 'utf8'), EDITED)
}

test('a scan that an answer about a job only named as over still gets its files from `kovo wait <id>`, once', async t => {
  const lab = labWithServer(t)
  const { h, files, online } = lab
  recordScan(h.home, RUN, URL_, {
    ...{ failOn: 'low', projectId: PROJECT, target: { kind: 'local_lab' }, personas: null },
    ...{ budget: { kind: 'preset', preset: 'quick', usd: 10 } },
    ...{ sarif: files.sarif, markdown: files.markdown },
  })
  const record = join(h.home, 'scans', `${RUN}.json`)
  const made = JSON.parse(readFileSync(record, 'utf8'))
  writeFileSync(record, JSON.stringify({ ...made, pid: GONE, identity: null }))
  publishJob(h.home, 'start', {
    ...{ schema: JOB_SCHEMA, pid: process.pid, identity: null, startedAt: Date.now() },
    ...{
      task: { kind: 'start' },
      kind: 'finished',
      result: { kind: 'ready', origin: URL_, note: null },
    },
  })

  const named = await h.cli(['wait', '--json'], online)
  assert.match(named.data.message, new RegExp(`Run ${RUN} is over\\.`))
  const next = named.envelope.remediation.map(({ command }) => command)
  assert.ok(next.includes(`kovo wait ${RUN} --json`), next.join('\n'))
  await writesOnce(lab)
})

test('a scan that `kovo scan --timeout` has stopped still gets its files from `kovo wait <id>`, once', async t => {
  const lab = labWithServer(t)
  const { h, world, files, online } = lab
  world.run = runOf('waiting', { phase: 'review', candidates: [{ id: PROJECT, origin: ORIGIN }] })
  let late = 0
  const args = ['--project', PROJECT, '--budget', 'quick', '--timeout', '10', '--json']
  const out = await h.cli(['scan', ...args, '--sarif', files.sarif, '--markdown', files.markdown], {
    ...online,
    now: () => Date.now() + late,
    sleep: async () => void (late += 11_000),
  })
  assert.match(out.data.message, new RegExp(`timed out after 10s; run ${RUN} was stopped`))
  const end = { thing: `scan:${RUN}`, mark: 'over stopped 0 0' }
  assert.ok(isTold(h.home, end), 'that answer told the end')
  await writesOnce(lab)
})
