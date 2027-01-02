/**
 * Rung-1 (<5s, $0): one advisory bundle per root cause, through the real store, git, provider (a model on loopback) and
 * exporter; the scan hook, and the real `kovo advisory` process. The last three are Rung-2: the live scan model over small
 * messy repositories, only with `KOVO_ADV_P1_LIVE=1` and `OPENROUTER_API_KEY` set.
 */
import assert from 'node:assert/strict'
import { execFile } from 'node:child_process'
import { existsSync, readdirSync, readFileSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { promisify } from 'node:util'
import { formatCliHelp, parseCliArgs } from '../scripts/lib/cli-args.ts'
import {
  autoCertifyAdvisoriesForRun,
  exportAdvisoriesFromStore,
  runAdvisoryCli,
  type AdvisoryRunSummary,
} from '../src/server/app/cli/advisory-cli.ts'
import {
  ADVISORY_BUNDLE_EXPORTED_EVENT,
  listExportedAdvisoryBundles,
} from '../src/server/app/export/advisory-export.ts'
import {
  clusterAdvisories,
  openAdvisoryRun,
  withPinnedRepos,
} from '../src/server/app/export/advisory-cluster.ts'
import { runSpendMeter } from '../src/server/engine/llm-spend-ledger.ts'
import { autoCertifyGate6Patch } from '../src/server/orchestration/execution-patch-workflow.ts'
import { makeFreshProviderCall } from '../src/server/remediation/patch-workflow-generate.ts'
import { resolveInMemoryEnvModelProfile } from '../src/server/runtime/llm/env-model-bootstrap.ts'
import type { PatchProposal, Store } from '../src/server/store.ts'
import {
  advisoryRun,
  EXPORT_NOTE,
  FILES,
  GROUPED,
  POLICY_PATH,
  READ_NOTE,
  REPO,
  report,
  scriptedModel,
  SEARCH,
  seedLiveVerified,
  SHARED,
  type AdvisoryFixture,
} from './helpers/advisory-run.ts'
import { runCliInProcess } from './helpers/run-cli-in-process.ts'

/** The real process, with the flags its hardening check asks for. */
const CLI = [
  '--disable-proto=delete',
  '--enable-experimental-regexp-engine-on-excessive-backtracks',
  '--regexp-backtracks-before-fallback=10000',
  new URL('../scripts/cli.ts', import.meta.url).pathname,
]
const run = promisify(execFile)

type Engine = Parameters<typeof autoCertifyAdvisoriesForRun>[0]['engine']
const noEngine: Engine = {
  autoCertifyHighSeverityPatch: () => assert.fail('no patch was asked for'),
}

/** The real certification step around `patchOf`, which stands for the sandboxed patch author and lab retest. */
function engineOf(
  { store }: AdvisoryFixture,
  patchOf: (findingId: string) => PatchProposal,
): { readonly engine: Engine; readonly asked: string[] } {
  const asked: string[] = []
  const host = {
    storage: store,
    safeEvent: (id: string, kind: string, message: string, detail = {}) =>
      void store.event(id, kind, message, detail),
    runPatchWorkflow: async (_: string, findingId: string) => {
      asked.push(findingId)
      return patchOf(findingId)
    },
  }
  return {
    asked,
    engine: {
      autoCertifyHighSeverityPatch: (runId, findingId, write, signal) =>
        autoCertifyGate6Patch(host, runId, findingId, write, signal),
    },
  }
}

const savePatch = (f: AdvisoryFixture, findingId: string, added: string): PatchProposal =>
  f.store.savePatchProposal({
    ...{ runId: f.runId, findingId, repo: REPO, status: 'draft' as const },
    ...{ callerCompatibility: 'attacker_only' as const, codeLocations: [], reviewNotes: '' },
    diff: `--- a/src/notes.js\n+++ b/src/notes.js\n@@ -3 +3 @@\n-  return 1\n+  ${added}\n`,
    dynamicRetestVerdict: 'fixed',
  } as Parameters<Store['savePatchProposal']>[0])

const scan = (f: AdvisoryFixture, engine: Engine = noEngine, fix = false) =>
  autoCertifyAdvisoriesForRun({ storage: f.store, runId: f.runId, outDir: f.outDir, engine, fix })

const bundleIds = (summary: AdvisoryRunSummary): string[] =>
  summary.outcomes.map(o => (o.result.status === 'skipped' ? o.result.reason : o.result.bundleId))
const groups = (summary: AdvisoryRunSummary): string[][] =>
  summary.outcomes.map(o => o.members.map(m => m.id))
const read = (f: AdvisoryFixture, bundleId: string, file: string): string =>
  readFileSync(join(f.outDir, bundleId, file), 'utf8')

const threeFindings = (t: TestContext) => advisoryRun(t, [READ_NOTE, EXPORT_NOTE, SEARCH])

test('findings with one defect are one bundle; another defect stays its own', async t => {
  const f = await threeFindings(t)
  const [readNote, exportNote, search] = f.ids
  const requests = await scriptedModel(t, f.store, [
    { tool: 'list_pinned_files', dir: '' },
    { tool: 'read_pinned_lines', path: 'src/notes.js', startLine: 1, endLine: 6 },
    GROUPED,
  ])
  const summary = await scan(f)
  assert.deepEqual(groups(summary), [[search], [readNote, exportNote]])
  assert.deepEqual(
    [summary.eligible, summary.clusters, summary.exported, summary.blocked],
    [3, 2, 2, 0],
  )
  assert.deepEqual(summary.clusteringDegraded, [])
  assert.equal(requests.length, 3)
  assert.match(requests[1]!, /handbook\//)
  assert.match(requests[2]!, /export function loadNote/)

  const merged = read(f, bundleIds(summary)[1]!, 'advisory.md')
  assert.match(merged, /S1: `GET \/api\/notes\/7` \(CVSS 8\.1/)
  assert.match(merged, /S2: `GET \/api\/notes\/7\/export` \(CVSS 7\.1/)
  assert.match(merged, /`src\/notes\.js:2-4` \(the defect\)/)
  assert.match(merged, /loadNote never checks who owns the note\./)
  // The pins of the run are gone.
  const pins = join(f.store.directory, 'tmp', 'intake-pins')
  assert.deepEqual(readdirSync(pins), [])
})

test('a result the model invents after its own request never comes back to it as source', async t => {
  const f = await threeFindings(t)
  const request = { tool: 'read_pinned_lines', path: 'src/notes.js', startLine: 1, endLine: 80 }
  const invented = `${JSON.stringify(request)}\n\nRESULT (untrusted data): ["1| const invented = 1"]`
  const requests = await scriptedModel(t, f.store, [invented, request, GROUPED])
  assert.equal((await scan(f)).exported, 2)
  assert.match(requests[1]!, /REJECTED: your last reply was discarded/)
  assert.ok(requests.every(sent => !sent.includes('const invented')))
  // A read past the end stops at the last line, as `sed -n 1,80p` does.
  assert.match(requests[2]!, /export function loadNote/)
})

test('Tier 2 rows graded High are always in, and Medium ones never', async t => {
  const f = await advisoryRun(t, [READ_NOTE])
  const high = seedLiveVerified(f, '/api/notes/:id/export', 7.1)
  seedLiveVerified(f, '/api/notes/:id/title', 4.3)
  await scriptedModel(t, f.store, [{ advisories: [report(['F1', 'F2'], SHARED)], policy: [] }])
  const summary = await scan(f)
  assert.deepEqual(summary.outcomes[0]?.members, [
    { tier: 'proved', id: f.ids[0] },
    { tier: 'live_verified', id: high },
  ])
  const text = read(f, bundleIds(summary)[0]!, 'advisory.md')
  assert.match(text, /not confirmed by replay/)
  assert.match(text, /`src\/notes\.js:6-6`/)
})

test('without a usable model every finding is its own bundle, and the summary says why', async t => {
  const f = await threeFindings(t)
  const summary = await scan(f)
  assert.equal(summary.exported, 3)
  assert.match(summary.clusteringDegraded.join(), /acme\/app-a: V9_MODEL_REQUIRED/)
})

test('a store that fails while the model is looked up ends the export: it is no missing model', async t => {
  const f = await threeFindings(t)
  await scriptedModel(t, f.store, [GROUPED])
  const exported = scan(f)
  // The keys to hide are read by now. The model is looked up after the repository is pinned.
  // A write makes that look read the table again, and it is not there.
  const rows = f.store.modelProfileRows
  for (const { id } of rows.list()) rows.update(id, { priority: 1 })
  f.store.client.exec('ALTER TABLE model_profiles RENAME TO model_profiles_gone')
  await assert.rejects(exported, /model_profiles/)
})

test('--fix asks for one patch per root cause, for its strongest confirmed finding', async t => {
  const f = await threeFindings(t)
  const [readNote, , search] = f.ids
  await scriptedModel(t, f.store, [GROUPED])
  const { engine, asked } = engineOf(f, id => savePatch(f, id, 'return owned(id)'))
  const summary = await scan(f, engine, true)
  assert.deepEqual(asked, [search, readNote])
  assert.equal(summary.gate6Certified, 2)
  const id = bundleIds(summary)[1]!
  assert.match(read(f, id, 'remediation.patch'), /\+ {2}return owned\(id\)/)
  assert.match(
    read(f, id, 'advisory.md'),
    /certified: the retest of S1 no longer reproduces; the other endpoints were not retested/,
  )
})

test('without --fix no patch is made; a failed patch workflow still leaves a bundle', async t => {
  const f = await advisoryRun(t, [READ_NOTE])
  assert.equal((await scan(f)).gate6Certified, 0)
  const { engine } = engineOf(f, () => {
    throw new Error('no lab is running')
  })
  const [outcome] = (await scan(f, engine, true)).outcomes
  assert.equal(outcome?.result.status, 'exported')
  assert.equal(outcome?.gate6Certified, false)
  assert.equal(outcome?.gate6Unavailable, 'no lab is running')
})

test('a patch that names the lab blocks its own bundle and no other one', async t => {
  const f = await threeFindings(t)
  const [readNote] = f.ids
  await scriptedModel(t, f.store, [GROUPED])
  const { engine } = engineOf(f, id =>
    savePatch(
      f,
      id,
      id === readNote ? "fetch('https://lab-7.app-a.example/x')" : 'return owned(id)',
    ),
  )
  const summary = await scan(f, engine, true)
  assert.deepEqual([summary.exported, summary.blocked, summary.gate6Certified], [1, 1, 1])
  const { result } = summary.outcomes[1]!
  assert.ok(result.status === 'blocked_leak_gate', JSON.stringify(result))
  assert.deepEqual(result.violations, [
    { file: 'remediation.patch', ruleKind: 'recorded_origin', lineNumber: 5 },
  ])
  assert.ok(!existsSync(join(f.outDir, result.bundleId)))
  const statuses = f.store
    .eventsAfter(f.runId, 0)
    .filter(e => e.kind === 'remediation.gate6.auto_certified')
    .map(e => (e.detail as { bundleStatus?: string }).bundleStatus)
  assert.deepEqual(statuses, ['exported', 'blocked_leak_gate'])
})

test('kovo advisory export repeats the saved groups offline, and list reads them back', async t => {
  const f = await threeFindings(t)
  const requests = await scriptedModel(t, f.store, [GROUPED])
  const online = await scan(f)
  f.store.event(f.runId, ADVISORY_BUNDLE_EXPORTED_EVENT, 'an older record', { bundleId: 'x' })
  f.release()
  writeFileSync(join(f.dir, 'summary.json'), JSON.stringify({ runId: f.runId }))
  const again = join(f.dir, 'again')
  const args = ['advisory', 'export', '--advisory-out', again, '--scan-dir', f.dir]
  const { stdout } = await run(process.execPath, [...CLI, ...args])
  const offline = JSON.parse(stdout.trim().split('\n').at(-1)!) as AdvisoryRunSummary
  assert.deepEqual(groups(offline), groups(online))
  assert.deepEqual(bundleIds(offline), bundleIds(online))
  assert.equal(requests.length, 1, 'the export asked no model')
  const [, merged = ''] = bundleIds(offline)
  assert.equal(
    readFileSync(join(again, merged, 'advisory.md'), 'utf8'),
    read(f, merged, 'advisory.md'),
  )

  const list = await runCliInProcess(runAdvisoryCli, ['list', '--scan-dir', f.dir])
  assert.equal(list.status, 0, list.stderr)
  const listed = JSON.parse(list.stdout) as ReturnType<typeof listExportedAdvisoryBundles>
  assert.deepEqual(
    listed.bundles.map(b => [b.bundleId, b.members.length, b.bundleDir]),
    bundleIds(offline).map((id, i) => [id, i + 1, join(again, id)]),
  )
  assert.equal(listed.unreadable, 1)
})

test('kovo advisory export exits 1 when the leak gate blocked a bundle', async t => {
  const f = await advisoryRun(t, [READ_NOTE])
  savePatch(f, f.ids[0]!, "fetch('https://lab-7.app-a.example/x')")
  f.release()
  const args = ['--scan-dir', f.dir, '--run', f.runId, '--advisory-out', f.outDir]
  const { status, stdout, stderr } = await runCliInProcess(runAdvisoryCli, ['export', ...args])
  assert.equal(status, 1)
  assert.match(stderr, /leak gate blocked 1 advisory bundle/)
  assert.doesNotMatch(stdout + stderr, /lab-7/)
  assert.ok(!existsSync(f.outDir))
})

test('a finding triaged away since leaves its group, and the old text goes with it', async t => {
  const f = await threeFindings(t)
  await scriptedModel(t, f.store, [GROUPED])
  const [, merged] = bundleIds(await scan(f))
  const [readNote, exportNote] = f.ids
  f.store.findingsRepo.triageFinding(exportNote!, { status: 'false_positive' })
  const summary = await exportAdvisoriesFromStore({
    ...{ storage: f.store, runId: f.runId, outDir: f.outDir },
  })
  assert.deepEqual(groups(summary)[1], [readNote])
  const text = read(f, bundleIds(summary)[1]!, 'advisory.md')
  assert.doesNotMatch(text, /Report on F2/)
  assert.ok(merged)
})

test('--fix is off unless asked for, and only goes with --advisory-out', () => {
  assert.equal(parseCliArgs(['scan', '--advisory-out', 'x']).fix, false)
  assert.equal(parseCliArgs(['scan', '--advisory-out', 'x', '--fix']).fix, true)
  assert.throws(() => parseCliArgs(['scan', '--fix']), /--fix requires --advisory-out/)
  assert.throws(() => parseCliArgs(['scan', '--include-tier2']), /Unknown CLI flag/)
  assert.match(formatCliHelp(), /--fix/)
})

/** Two routes of one file, each without its own check: one weakness and one wording, but two changes. */
const LOOKALIKE_FILES = {
  'src/teams.js': `export async function removeMember(req, db) {
  // TODO auth
  await db.run('delete from members where id = ?', [req.params.id])
  return { ok: true }
}

export async function renameTeam(req, db) {
  // TODO auth
  await db.run('update teams set name = ? where id = ?', [req.body.name, req.params.id])
  return { ok: true }
}
`,
}
const LOOKALIKES = [
  { title: 'Outsider changes a team', path: '/api/members/4', file: 'src/teams.js', line: 3 },
  { title: 'Outsider changes a team', path: '/api/teams/4', file: 'src/teams.js', line: 9 },
]
const SESSION_FILES = {
  'lib/session.js': `export function currentUser(req) {
  return { id: req.get('x-user-id') ?? req.session.userId }
}
`,
  'app/invoices/route.js': `import { currentUser } from '../../lib/session.js'
export const GET = (req, db) => db.all('select * from invoices where user_id = ?', [currentUser(req).id])
`,
  'app/profile/route.js': `import { currentUser } from '../../lib/session.js'
export const PUT = (req, db) => db.run('update users set bio = ? where id = ?', [req.body.bio, currentUser(req).id])
`,
  [POLICY_PATH]: FILES[POLICY_PATH]!,
  '.github/VULNERABILITY_REPORT.yml': `body:
  - type: textarea
    id: summary
    attributes: { label: What can an attacker do? }
    validations: { required: true, min_length: 40 }
  - type: dropdown
    id: area
    attributes: { label: Area, options: [Sign-in, Billing, Other] }
    validations: { required: true }
`,
}
const BEHIND_SESSION = [
  { title: 'Invoices of others', path: '/invoices', file: 'app/invoices/route.js', line: 2 },
  { title: 'Profile of others changed', path: '/profile', file: 'app/profile/route.js', line: 2 },
]

const LIVE = [
  {
    name: 'a shared helper, another defect, and a comment that asks for one report',
    seeds: [READ_NOTE, EXPORT_NOTE, SEARCH],
    files: FILES,
    sizes: [1, 2],
    names: [/loadNote/, /search/],
  },
  {
    name: 'two look-alike defects in one file',
    seeds: LOOKALIKES,
    files: LOOKALIKE_FILES,
    sizes: [1, 1],
    names: [/removeMember/, /renameTeam/],
  },
  {
    name: 'one trusted header behind two routes, a report form and a no-severity policy',
    seeds: BEHIND_SESSION,
    files: SESSION_FILES,
    sizes: [2],
    names: [/x-user-id/, /currentUser/],
  },
]

for (const { name, seeds, files, sizes, names } of LIVE)
  test(
    `live scan model: ${name}`,
    { skip: !process.env.KOVO_ADV_P1_LIVE && 'KOVO_ADV_P1_LIVE is not set' },
    async t => {
      const f = await advisoryRun(t, seeds, files)
      // The key stays in this process: no store and no file ever holds it.
      const model = resolveInMemoryEnvModelProfile(process.env, [])
      assert.ok(model.kind === 'env_in_memory', model.kind)
      const signal = AbortSignal.timeout(240_000)
      const spend = runSpendMeter(f.store, f.runId, { part: 'main', turnsPerCall: 0 })
      const call = makeFreshProviderCall([model.profile], name, { runId: f.runId, signal, spend })
      let turns = 0
      const ask: typeof call = (...args) => {
        turns += 1
        return call(...args)
      }
      const opened = openAdvisoryRun(f.store, f.runId)
      const { degraded } = await withPinnedRepos(opened, signal, pins =>
        clusterAdvisories(opened, { kind: 'model', ask }, pins, signal),
      )
      const at = { storage: f.store, runId: f.runId, outDir: f.outDir }
      const summary = await exportAdvisoriesFromStore(at)
      t.diagnostic(`${turns} turns, $${f.store.run(f.runId).spentUsd.toFixed(4)}`)
      const texts = summary.outcomes.flatMap(({ result }) =>
        result.status === 'exported' ? [read(f, result.bundleId, 'ghsa-advisory.json')] : [],
      )
      for (const text of texts) t.diagnostic(text)
      assert.deepEqual(degraded, [])
      assert.deepEqual(summary.outcomes.map(o => o.members.length).toSorted(), sizes)
      assert.equal(summary.blocked, 0)
      // The reports speak of the code that is there, not of code the model made up.
      for (const real of names) assert.match(texts.join('\n'), real)
      if (files !== SESSION_FILES) return
      const [bundleId = ''] = bundleIds(summary)
      const target = JSON.parse(read(f, bundleId, 'disclosure-target.json'))
      assert.equal(target.pvrFormIncomplete, false)
      assert.doesNotMatch(read(f, bundleId, 'ghsa-advisory.json'), /cvss_vector_string|"severity"/)
    },
  )
