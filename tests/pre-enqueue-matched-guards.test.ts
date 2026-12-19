/**
 * Pre-enqueue matched guards + same-head enqueue refusal:
 *   - the floor adds the guard / ratchet suites whose subject or baseline file a branch touches, or that changed on
 *     main since the branch forked (scripts/lib/pre-enqueue-matched-guards.mts, derived from the test-impact graph);
 *   - `merge-train-queue.mjs enqueue` refuses a head whose failed ticket's gate failed deterministically on a test,
 *     and never a timing failure (scripts/lib/merge-train-head-refusal.mts).
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { sameHeadRefusal, type HeadRefusalIo } from '../scripts/lib/merge-train-head-refusal.mts'
import { formatPreEnqueueLine } from '../scripts/lib/pre-enqueue-check.mts'
import { matchedGuardTests } from '../scripts/lib/pre-enqueue-matched-guards.mts'
import { preEnqueueFloorSuites } from '../scripts/lib/pre-enqueue-test-scope.mts'
import { selectPreEnqueueTests } from '../scripts/lib/preflight-test-select.ts'
import { importGraphSession, listFastTests } from '../scripts/lib/test-impact.ts'
import { seedThisHostTrainRecord } from './helpers/merge-train-host-record.ts'

const QUEUE_CLI = fileURLToPath(new URL('../scripts/lib/merge-train-queue.mjs', import.meta.url))
type Entry = Record<string, unknown>
const { enqueueBranch, withQueue } = (await import(pathToFileURL(QUEUE_CLI).href)) as {
  enqueueBranch(t: Entry, o: { file: string; env: Record<string, string | undefined> }): Entry
  withQueue(file: string, mutate: (q: { entries: Entry[] }) => void): void
}
const ROUTED_RATCHET = 'tests/coaching-prose-ratchet.test.ts'
const ROUTED_BASELINE = 'scripts/coaching-prose-baseline.json'

/** A repo guard reading `src/<name>.ts` through the repo root. */
const guardTest = (name: string) =>
  "import { readFileSync } from 'node:fs'\nimport { dirname, join, resolve } from 'node:path'\n" +
  "import test from 'node:test'\nimport { fileURLToPath } from 'node:url'\n" +
  "const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')\n" +
  `test('guard', () => { readFileSync(join(ROOT, 'src', '${name}.ts'), 'utf8') })\n`

function tempDir(t: TestContext, prefix: string): string {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), prefix)))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

function guardRepo(t: TestContext): string {
  const root = tempDir(t, 'kovo-matched-guards-')
  process.env.KOVO_CACHE_DIR = join(root, '.cache') // the repo-guard cache stays inside the fixture
  const files: Record<string, string> = {
    'src/subject.ts': 'export const s = 1\n',
    'src/other.ts': 'export const o = 1\n',
    'src/plain.ts': 'export const p = 1\n',
    'tests/subject-guard.test.ts': guardTest('subject'),
    'tests/other-guard.test.ts': guardTest('other'),
    'tests/plain.test.ts':
      "import test from 'node:test'\nimport { p } from '../src/plain.ts'\ntest('p', () => p)\n",
    [ROUTED_RATCHET]: "import test from 'node:test'\ntest('ratchet', () => {})\n",
    [ROUTED_BASELINE]: '{}\n',
  }
  for (const [rel, body] of Object.entries(files)) {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    writeFileSync(join(root, rel), body)
  }
  return root
}

describe('matched guard selection (test-impact graph)', () => {
  test('a branch touching a guard subject or a ratchet baseline selects that guard only', t => {
    const root = guardRepo(t)
    const none = new Set<string>()
    const subject = matchedGuardTests(
      root,
      { changed: ['src/subject.ts'], mainChanged: [] },
      none,
      importGraphSession(),
    )
    assert.deepEqual(subject.tests, ['tests/subject-guard.test.ts'])
    assert.match(
      subject.why,
      /^matched-guard: 1 suite\(s\) \(1 branch subject\/baseline, 0 changed on main\)$/,
    )
    const baseline = matchedGuardTests(
      root,
      { changed: [ROUTED_BASELINE], mainChanged: [] },
      none,
      importGraphSession(),
    )
    assert.deepEqual(baseline.tests, [ROUTED_RATCHET])
    const plain = matchedGuardTests(
      root,
      { changed: ['src/plain.ts'], mainChanged: [] },
      none,
      importGraphSession(),
    )
    assert.deepEqual(
      plain.tests,
      [],
      'a non-guard importer is the impacted selection, never a matched guard',
    )
    const already = new Set(['tests/subject-guard.test.ts'])
    assert.deepEqual(
      matchedGuardTests(
        root,
        { changed: ['src/subject.ts'], mainChanged: [] },
        already,
        importGraphSession(),
      ).tests,
      [],
    )
  })

  test('a guard (or its baseline) that changed on main is matched; a subject changed on main is not', t => {
    const root = guardRepo(t)
    const pick = (mainChanged: string[]) =>
      matchedGuardTests(
        root,
        { changed: ['src/plain.ts'], mainChanged },
        new Set(),
        importGraphSession(),
      ).tests
    assert.deepEqual(pick(['tests/other-guard.test.ts']), ['tests/other-guard.test.ts'])
    assert.deepEqual(pick([ROUTED_BASELINE]), [ROUTED_RATCHET])
    assert.deepEqual(pick(['src/other.ts']), [])
  })

  test("one plan computes the selection once: matched guards reuse the selection's guard scan and graph", t => {
    const root = guardRepo(t)
    const diff = { changed: ['src/subject.ts'], mainChanged: [] }
    const fresh = matchedGuardTests(root, diff, new Set(), importGraphSession())
    const graphs = importGraphSession()
    let scans = 0
    const counted = { ...graphs, guards: (r: string) => (scans++, graphs.guards(r)) }
    selectPreEnqueueTests(root, diff.changed, {}, { graphs: counted })
    assert.equal(scans, 1, 'the selection scans the repo guards once')
    // Rewrite the guard after the selection: a re-scan or graph rebuild would see it read src/other.ts and unmatch.
    // The plan's session must serve the scan and graph the selection already built (the tree is unchanged per plan).
    writeFileSync(join(root, 'tests/subject-guard.test.ts'), guardTest('other'))
    const reused = matchedGuardTests(root, diff, new Set(), counted)
    assert.deepEqual(reused, fresh, 'same matched guards as a standalone computation')
    assert.equal(scans, 2, 'matchedGuardTests reads the scan through the plan session')
    // The guard walk is served by the selection's concrete graph over every fast test: no second build.
    const edges = graphs.guards(root).edges
    const selectionGraph = graphs.graph(
      root,
      listFastTests(root, diff.changed).universe,
      true,
      new Set(),
      edges,
    )
    const guard = ['tests/subject-guard.test.ts']
    assert.equal(graphs.forwardFrom(root, guard, true, new Set(), edges), selectionGraph.forward)
    const rebuilt = matchedGuardTests(root, diff, new Set(), importGraphSession())
    assert.deepEqual(rebuilt.tests, [], 'a fresh session sees the rewritten guard (control)')
  })

  test('the floor names the matched guards and PRE_ENQUEUE_CHECK reports their count', t => {
    const root = guardRepo(t)
    const floor = preEnqueueFloorSuites(root, { changed: ['src/subject.ts'], mainChanged: [] }, {})
    assert.deepEqual(floor.tests, ['tests/subject-guard.test.ts'])
    assert.equal(floor.matchedGuards, 1)
    assert.match(floor.why, /matched-guard: 1 suite/)
    const r = {
      ok: true as const,
      tsc: 'ok',
      elapsedMs: 1,
      selected: 1,
      deferredBuild: 0,
      selection: floor.why,
    }
    assert.match(formatPreEnqueueLine('job=x', { ...r, matchedGuards: 1 }), / matched_guards=1$/)
  })
})

const SHA = 'a'.repeat(40)
const OTHER_SHA = 'b'.repeat(40)
const MAIN_SHA = 'c'.repeat(40)
const DETERMINISTIC_LOG =
  'worker-gate: FAILED_PHASES=fast behavioral suites\n' +
  '  FAIL tests/coaching-prose-ratchet.test.ts (1 unlisted / 4 cases, 812ms) — ratchet — new coaching prose\n'
const TIMEOUT_LOG =
  'worker-gate: FAILED_PHASES=fast behavioral suites\n' +
  '  FAIL tests/slow.test.ts (1 unlisted / 1 cases, 61000ms) — <timeout> — TIMEOUT (>60s)\n'

describe('same-head enqueue refusal', () => {
  const io = (log: string, touched = false): HeadRefusalIo => ({
    readLog: () => log,
    mainTouched: () => touched,
  })
  const failed = {
    branch: 'agents/x',
    sha: SHA,
    state: 'failed',
    failure: { sha: SHA, logPath: '/l', failedMainSha: MAIN_SHA },
  }

  test('a deterministic test failure refuses the same head, naming the test', () => {
    const r = sameHeadRefusal(failed, SHA, io(DETERMINISTIC_LOG))
    assert.equal(r.kind, 'refused')
    assert.deepEqual(r.kind === 'refused' && r.tests, [ROUTED_RATCHET])
    assert.match(
      r.kind === 'refused' ? r.line : '',
      /ENQUEUE_REFUSED_SAME_HEAD .*tests=tests\/coaching-prose-ratchet/,
    )
  })

  test('timing failures, a new head, a non-failed ticket and a main-side test fix are admitted', () => {
    assert.equal(sameHeadRefusal(failed, SHA, io(TIMEOUT_LOG)).kind, 'admitted')
    const flaky = `${DETERMINISTIC_LOG}FLAKY_PASS: tests/coaching-prose-ratchet.test.ts passed in isolation\n`
    assert.equal(sameHeadRefusal(failed, SHA, io(flaky)).kind, 'admitted')
    assert.equal(sameHeadRefusal(failed, OTHER_SHA, io(DETERMINISTIC_LOG)).kind, 'admitted')
    assert.equal(
      sameHeadRefusal({ ...failed, state: 'queued' }, SHA, io(DETERMINISTIC_LOG)).kind,
      'admitted',
    )
    assert.equal(sameHeadRefusal(failed, SHA, io(DETERMINISTIC_LOG, true)).kind, 'admitted')
  })

  test('the real enqueue CLI refuses a recorded deterministic failure and admits a recorded timeout', t => {
    const stateDir = tempDir(t, 'kovo-head-refusal-')
    const env = {
      ...process.env,
      KOVO_GATE_STATE_DIR: stateDir,
      KOVO_STATE_DIR: seedThisHostTrainRecord(stateDir),
    }
    const file = join(stateDir, 'merge-train-queue.json')
    const failTicket = (branch: string, sha: string, log: string) => {
      const logPath = join(stateDir, `${branch.replace('/', '_')}.log`)
      writeFileSync(logPath, log)
      enqueueBranch({ branch, sha }, { file, env })
      withQueue(file, q => {
        const e = q.entries.find(x => x.branch === branch)!
        Object.assign(e, {
          state: 'failed',
          logPath,
          failedMainSha: MAIN_SHA,
          failure: { sha, logPath, failedMainSha: MAIN_SHA },
        })
      })
    }
    const enqueue = (branch: string, sha: string) =>
      spawnSync(
        process.execPath,
        [QUEUE_CLI, 'enqueue', '--branch', branch, '--sha', sha, '--skip-check'],
        {
          cwd: stateDir,
          encoding: 'utf8',
          env,
          timeout: 10_000,
        },
      )
    failTicket('agents/ratchet', SHA, DETERMINISTIC_LOG)
    const refused = enqueue('agents/ratchet', SHA)
    assert.equal(refused.status, 1, refused.stderr)
    assert.match(
      refused.stderr,
      /ENQUEUE_REFUSED_SAME_HEAD branch=agents\/ratchet .*tests=tests\/coaching-prose-ratchet\.test\.ts/,
    )
    failTicket('agents/slow', OTHER_SHA, TIMEOUT_LOG)
    const admitted = enqueue('agents/slow', OTHER_SHA)
    assert.equal(admitted.status, 0, admitted.stderr)
    assert.doesNotMatch(admitted.stderr, /ENQUEUE_REFUSED_SAME_HEAD/)
  })
})
