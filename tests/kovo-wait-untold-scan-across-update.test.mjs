// An update of the CLI between the end of a scan and the next `kovo wait`. Whether an answer has told that end is known from the told marks,
// not from the time of the update: a result that nobody has told is still news, and one that was told is not told again.
import assert from 'node:assert/strict'
import { existsSync, mkdirSync, readFileSync, statSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import test from 'node:test'
import { labProjectName } from '../packages/cli/src/lab-engine.mjs'
import { recordScan } from '../packages/cli/src/scan-record.mjs'
import { initialSetupState, saveSetupState, SETUP_STEPS } from '../packages/cli/src/setup-state.mjs'
import { forgetTold } from '../packages/cli/src/told.mjs'
import { INSTALL_DIR } from '../packages/cli/src/version.mjs'
import { encodePayload, SERVER_FNS, serverFnId } from '../packages/cli/src/wire.mjs'
import { harness } from './helpers/cli-setup-harness.ts'

const RUN = '11111111-2222-4333-8444-555555555555'
const PROJECT = '99999999-2222-4333-8444-555555555555'
const URL_ = 'http://127.0.0.1:8000'
const TOKEN = 'a'.repeat(64)
/** Above every pid that Linux gives out. */
const GONE = 2 ** 22 + 1
const NOTHING = /There is nothing to wait for now\. /
const PASSED = new RegExp(`^Run ${RUN} passed`)
const MINUTE = 60_000
const updatedAt = statSync(join(INSTALL_DIR, 'package.json')).ctimeMs

/** A finished setup, and a server with one run that is over, whose last report is of `createdAt`. */
function world(t, createdAt) {
  const h = harness(t)
  const state = initialSetupState(Date.now())
  const done = { status: 'done', at: new Date().toISOString(), details: {} }
  for (const step of SETUP_STEPS) state.steps[step] = done
  const app = { kind: 'repo', path: h.repo }
  mkdirSync(join(h.home, 'labs'), { recursive: true })
  saveSetupState(h.home, { ...state, app, driver: { kind: 'agent', since: done.at } })
  const lab = JSON.stringify({ projectId: PROJECT, origin: 'http://web:3000' })
  writeFileSync(join(h.home, 'labs', `${labProjectName(h.repo)}.json`), lab)

  const run = { id: RUN, projectId: PROJECT, status: 'complete', phase: 'complete' }
  const reports = [{ id: PROJECT, version: 1, createdAt }]
  const answers = {
    workspaceData: { projects: [], recentRuns: [], openRuns: [] },
    runData: {
      run: { ...run, budgetUsd: 25, spentUsd: 3 },
      ...{ approvals: [], findings: [], reports },
    },
    exportSarifAction: { filename: 'a.sarif', content: '{"version":"2.1.0","runs":[]}' },
    listVerificationLeadsAction: { judgedAssessments: [], tierCounts: { tier3SourceEvidenced: 0 } },
    findingReproductionsAction: [],
    projectData: { assets: [{ origin: 'http://web:3000', thirdParty: false }] },
  }
  const names = new Map(Object.keys(SERVER_FNS).map(name => [serverFnId(name), name]))
  const request = async url => {
    const { pathname } = new URL(url)
    const isLink = pathname === '/_kovo/auth/pairing-link'
    const link = { url: `${URL_}/?bootstrap=${TOKEN}`, expiresAt: null }
    const result = answers[names.get(pathname.split('/').at(-1))]
    const body = isLink ? link : encodePayload({ result }).t
    const headers = { 'content-type': 'application/json' }
    return { status: 200, headers, text: JSON.stringify(body) }
  }
  const wait = async (...args) => {
    const sleep = async () => assert.fail('it waits for nothing')
    const more = { env: { KOVO_TOKEN: TOKEN }, request, pollMs: 1, sleep }
    const out = await h.cli(['wait', ...args, '--json'], more)
    assert.equal(out.code, 0, out.stderr)
    return out.data
  }
  return { h, wait, report: join(h.repo, '.kovo', 'runs', RUN, 'report.md') }
}

/** `kovo scan` made the run, and was cut off before it answered. */
function cutOff(h, sarif) {
  recordScan(h.home, RUN, URL_, {
    ...{ failOn: 'low', projectId: PROJECT, budget: { kind: 'preset', preset: 'quick', usd: 10 } },
    ...{ target: { kind: 'local_lab' }, personas: null, sarif, markdown: null },
  })
  const file = join(h.home, 'scans', `${RUN}.json`)
  const record = JSON.parse(readFileSync(file, 'utf8'))
  writeFileSync(file, JSON.stringify({ ...record, pid: GONE, identity: null }))
}

for (const [when, createdAt] of [
  ['before', updatedAt - MINUTE],
  ['after', updatedAt + MINUTE],
])
  for (const args of [[], [RUN]])
    test(`a scan that ended ${when} the update and was never told is told once, with its files (kovo wait ${args})`, async t => {
      const { h, wait, report } = world(t, createdAt)
      const sarif = join(h.repo, 'out.sarif')
      cutOff(h, sarif)
      const first = await wait(...args)
      assert.match(first.message, PASSED)
      assert.deepEqual([first.export.report, first.reports], [report, { sarif }])

      // Told now: no news, and an answer by its id leaves the user's files alone.
      assert.match((await wait()).message, NOTHING)
      for (const file of [sarif, report]) writeFileSync(file, 'changed by the user')
      assert.match((await wait(RUN)).message, PASSED)
      for (const file of [sarif, report])
        assert.equal(readFileSync(file, 'utf8'), 'changed by the user')
    })

test('of a run without a record nobody may have noted the answer: only one that ended since the update gets its files', async t => {
  for (const [createdAt, isNews] of [
    [updatedAt - MINUTE, false],
    [updatedAt + MINUTE, true],
  ]) {
    const { wait, report } = world(t, createdAt)
    const data = await wait(RUN)
    assert.match(data.message, PASSED)
    assert.equal(data.export.kind, isNews ? 'written' : 'skipped')
    assert.equal(existsSync(report), isNews)
  }
})

test('an end that an earlier Kovo told, without a mark for the files, leaves the files to the user after the update', async t => {
  const { h, wait, report } = world(t, updatedAt - MINUTE)
  const sarif = join(h.repo, 'out.sarif')
  cutOff(h, sarif)
  await wait()
  forgetTold(h.home, `scan_files:${RUN}`)
  for (const file of [sarif, report]) writeFileSync(file, 'changed by the user')
  const again = await wait(RUN)
  assert.deepEqual([again.export.report, again.reports], [report, { sarif }])
  for (const file of [sarif, report])
    assert.equal(readFileSync(file, 'utf8'), 'changed by the user')
})
