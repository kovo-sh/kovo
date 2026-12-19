import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import {
  closeSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  openSync,
  readFileSync,
  readdirSync,
  rmSync,
  statSync,
  truncateSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'

const SCRIPT = fileURLToPath(new URL('../scripts/sync-priorities.mjs', import.meta.url))
const HEAD = 'ab'.repeat(20)
const STRATEGY = [
  '| Priority | Progress | How it helps North Star (Crit/High) | Status |',
  '|---|---|---|---|',
  '| **Keep me** | *Curated context* | Evidence \\| verification | In progress |',
  '| **Still relevant** | Ongoing | Review | Active |',
].join('\n')
const ORIGINAL = `## 2. Top Priorities & Councils\n\n${STRATEGY}\n\n## 3. Currently Running Waves\n\nStale text\n`
const INDEX = [
  '# Kovo-Confirmed Advisory Ledger (Local-Only Drafts)',
  '<pino-facts>stale 100H and 888 ready</pino-facts>',
  '## Summary',
  '| Repos with Medium+ Vulns | Critical | High | Medium |',
  '| ---: | ---: | ---: | ---: |',
  '| 3 | 1 | 2 | 3 |',
  '',
  '## Pipeline Funnel Scorecard (Kovo-Confirmed Only)',
  '| Stage | Count | Criteria |',
  '| --- | ---: | --- |',
  '| Ready to Report | 4 | Private triage metadata |',
  '| Kovo-Confirmed Awaiting Local Draft | 3 | Private triage metadata |',
  '| Dismissed / Patched CVEs / By-Design | 5 | Excluded |',
  '',
  '## Per-App Breakdown (Kovo-Confirmed)',
  '| App | Upstream Repo | Crit | High | Med | Low | Total |',
  '| --- | --- | ---: | ---: | ---: | ---: | ---: |',
  '| alpha | `org/alpha` | 1 | 0 | 1 | 0 | 2 |',
  '| beta | `org/beta` | 0 | 2 | 0 | 1 | 3 |',
  '| gamma | `org/gamma` | 0 | 0 | 2 | 0 | 2 |',
  '',
  '## Kovo-Confirmed Unpatched Zero-Days',
  'Bundle already indexed at `advisory-drafts/beta-KOVO-ADV-indexed/report.md`.',
].join('\n')

function put(path: string, text: string) {
  mkdirSync(dirname(path), { recursive: true })
  writeFileSync(path, text)
}

function fixture(t: TestContext) {
  const home = mkdtempSync(join(tmpdir(), 'kovo-north-star-'))
  t.after(() => rmSync(home, { recursive: true, force: true }))
  const runs = join(home, 'runs')
  const board = join(runs, 'kovo-north-star.md')
  const state = join(home, '.config', 'kovo')
  const bin = join(home, 'bin')
  const log = join(home, 'git.log')
  mkdirSync(bin)
  writeFileSync(
    join(bin, 'git'),
    `#!/bin/sh
shift 2
printf '%s\n' "$*" >> "$NORTH_STAR_TEST_GIT_LOG"
case "$*" in
  'rev-parse --verify HEAD') echo ${HEAD} ;;
  'rev-parse --short main') echo 1a2b3c4 ;;
esac
`,
    { mode: 0o700 },
  )
  function sync(args: string[] = [], stateOverride = '') {
    const result = spawnSync(process.execPath, [SCRIPT, '--quiet', '--repo', home, ...args], {
      timeout: 4_000,
      encoding: 'utf8',
      env: {
        ...process.env,
        HOME: home,
        KOVO_STATE_DIR: stateOverride,
        KOVO_GATE_STATE_DIR: '',
        KOVO_PRIORITIES_SYNC: '',
        PATH: `${bin}:${process.env.PATH}`,
        NORTH_STAR_TEST_GIT_LOG: log,
        NODE_TEST_CONTEXT: '',
      },
    })
    assert.ifError(result.error)
    assert.equal(result.status, 0, result.stderr)
    return result.stderr
  }
  return { board, runs, state, log, sync }
}

test('an advisory index starts the quiet refresh and renders live counts, DAGs and the merge train', t => {
  const { board, runs, state, log, sync } = fixture(t)
  const drafts = join(runs, 'advisory-drafts')
  put(join(drafts, 'INDEX.md'), INDEX)
  for (const name of [
    'beta-KOVO-ADV-indexed',
    'beta-KOVO-ADV-indexed-more',
    'calapp-KOVO-ADV-local',
    'calapp-KOVO-ADV-other',
  ])
    put(join(drafts, name, 'report.md'), 'private draft contents')
  put(join(drafts, 'file-KOVO-ADV-artifact'), 'not a directory')
  put(
    join(runs, 'bitter-lesson-factory.md'),
    [
      '## Heuristic debt',
      '| Metric | Baseline | Current | Δ vs baseline | Net deleted by recorded waves |',
      '| --- | ---: | ---: | ---: | ---: |',
      '| regexHits | 4,878 | 4,287 | -591 | 0 |',
      '| wordlistSets | 554 | 555 | +1 | 0 |',
    ].join('\n'),
  )
  put(
    join(state, 'coord-backlog.jsonl'),
    ['open', 'claimed', 'done', 'open']
      .map((status, i) =>
        JSON.stringify({
          id: `stream-${i}`,
          source: 'council',
          track: 'ops',
          priority: 'p1',
          urgency: 'pull',
          files: ['scripts/sync-priorities.mjs'],
          summary: 'private backlog summary',
          status,
          createdAt: '2026-12-13T00:00:00Z',
          updatedAt: '2026-12-13T00:00:00Z',
        }),
      )
      .join('\n'),
  )
  for (const [runId, closed, pid] of [
    ['live', false, process.pid],
    ['closed', true, process.pid],
    ['stale', false, 0],
  ]) {
    put(
      join(state, 'dag-runs', String(runId), 'meta.json'),
      JSON.stringify({
        version: 1,
        runId,
        closed,
        pid,
        waveTitle: `wave-${runId}`,
        nodes: [{ status: 'active' }, { status: 'active' }, { status: 'ok' }],
      }),
    )
  }
  put(
    join(state, 'merge-train-queue.json'),
    JSON.stringify({
      schema: 'kovo.merge-train-queue/v1',
      entries: [
        { branch: 'agents/queued', state: 'queued' },
        { branch: 'agents/checking', state: 'in_flight' },
        { branch: 'agents/landed', state: 'landed' },
      ],
    }),
  )

  assert.equal(sync(), '')
  const md = readFileSync(board, 'utf8')
  const firstLine = md.split('\n')[0]
  assert.match(
    firstLine,
    /^<pino-facts>7 confirmed \(1C \/ 2H \/ 3M \/ 1L\) · 4 ready \/ 3 awaiting · DAGs 1 \/ train 2 ·/,
  )
  const stamp = /Updated (\S+)<\/pino-facts>$/.exec(firstLine)?.[1]
  assert.ok(stamp && new Date(stamp).toISOString() === stamp)
  assert.ok(md.includes(`**HEAD** \`${HEAD}\` · **Updated** ${stamp}`))
  assert.ok(md.includes('| 1 | 2 | 3 | 1 | 7 | 4 | 3 |'))
  assert.ok(md.includes('| alpha | 1 | 0 |'))
  assert.ok(md.includes('| beta | 0 | 2 |'))
  assert.doesNotMatch(md, /\| gamma \|/)
  assert.match(md, /Unindexed local bundles \(3\).*`beta` ×1.*`calapp` ×2/)
  assert.match(md, /\| regexHits \| 4878 \| 4287 \| -591 \|/)
  assert.match(md, /\| wordlistSets \| 554 \| 555 \| \+1 \|/)
  assert.match(md, /coord-backlog.*4 total · 2 open · 1 claimed · 1 done/)
  assert.ok(md.includes('| wave-live | live | 2 active · 1 ok |'))
  assert.match(md, /Merge train depth\*\* · 2 \(1 queued, 1 in flight\)/)
  assert.ok(md.includes('| agents/queued | Queued |'))
  assert.ok(md.includes('| agents/checking | In flight |'))
  assert.doesNotMatch(md, /KOVO-ADV-|private|wave-closed|wave-stale|agents\/landed/i)
  assert.doesNotMatch(readFileSync(log, 'utf8'), /\bstatus\b/)
  put(
    join(drafts, 'INDEX.md'),
    INDEX.replace('Ready to Report | 4', 'Ready to Report | 5').replace(
      'Awaiting Local Draft | 3',
      'Awaiting Local Draft | 2',
    ),
  )
  assert.equal(sync(), '')
  assert.match(readFileSync(board, 'utf8').split('\n')[0], /5 ready \/ 2 awaiting/)
})

test('replaces the board atomically and never carries the old strategic table forward', t => {
  const { board, state, sync } = fixture(t)
  put(board, ORIGINAL)
  const previous = statSync(board)
  const fd = openSync(board, 'r')
  try {
    assert.equal(sync(), '')
    assert.notEqual(statSync(board).ino, previous.ino)
    assert.equal(readFileSync(fd, 'utf8'), ORIGINAL)
  } finally {
    closeSync(fd)
  }
  const first = readFileSync(board, 'utf8')
  assert.equal(sync(), '')
  const second = readFileSync(board, 'utf8')
  assert.notEqual(second.split('\n')[0], first.split('\n')[0])
  assert.doesNotMatch(second, /Keep me|Still relevant|Curated context/)
  assert.ok(
    second.includes('| Priority | Progress | How it helps North Star (Crit/High) | Status |'),
  )
  assert.match(
    second,
    /\| Canary-10 Real-OSS Recall Lift \| No `canary-auto-loop-\*\/loop-summary.json` /,
  )
  assert.match(second, /Advisory ledger unavailable/)
  assert.match(second, /Bitter-Lesson Factory debt unavailable/)
  assert.match(second, /coord-backlog.*0 total · 0 open · 0 claimed · 0 done/)
  assert.match(second, /Active DAG runs\*\* · 0/)
  assert.match(second, /Merge train depth\*\* · 0/)
  assert.deepEqual(readdirSync(dirname(board)), ['kovo-north-star.md'])
  assert.equal(statSync(board).mode & 0o777, 0o600)
  assert.ok(existsSync(join(state, 'live-status.md')))
})

test('metadata rows without live backing render as manual rows and the stale board rows are dropped', t => {
  const { board, state, sync } = fixture(t)
  put(board, ORIGINAL)
  const metadata = join(state, 'north-star-priorities.json')
  put(
    metadata,
    JSON.stringify({
      rows: [
        { priority: 'Keep me', progress: '**New progress**' },
        { priority: 'Next | council', progress: 'Queued', impact: 'Review', status: 'Ready' },
      ],
    }),
  )
  assert.equal(sync(), '')
  assert.equal(sync(), '')
  const md = readFileSync(board, 'utf8')
  assert.ok(md.includes('| Keep me | **New progress** |  | Manual |'))
  assert.equal(md.match(/\| Next \\\| council \| Queued \| Review \| Ready \|/g)?.length, 1)
  assert.doesNotMatch(md, /Curated context|Still relevant|Evidence/)
  put(metadata, '{ invalid private text')
  assert.match(
    sync(),
    /North Star refresh skipped: north-star-priorities.json contains invalid JSON/,
  )
  assert.equal(readFileSync(board, 'utf8'), md)
})

test('skips an absent implicit board and respects an explicit destination with missing inputs', t => {
  const { board, runs, log, sync } = fixture(t)
  const explicit = join(runs, 'explicit.md')
  const isolatedState = join(runs, 'isolated-state')
  assert.equal(sync(), '')
  assert.equal(existsSync(board), false)
  assert.doesNotMatch(readFileSync(log, 'utf8'), /rev-parse --verify HEAD/)
  assert.equal(sync(['--north-star', explicit], isolatedState), '')
  assert.match(
    readFileSync(explicit, 'utf8'),
    /^<pino-facts>Advisory ledger unavailable · DAGs 0 \/ train 0/,
  )
  assert.equal(existsSync(board), false)
  put(board, ORIGINAL)
  assert.equal(sync([], isolatedState), '')
  assert.equal(readFileSync(board, 'utf8'), ORIGINAL)
})

test('an oversized advisory input leaves the last board intact', t => {
  const { board, runs, sync } = fixture(t)
  const index = join(runs, 'advisory-drafts', 'INDEX.md')
  put(board, ORIGINAL)
  put(index, INDEX)
  truncateSync(index, 1024 * 1024)
  assert.match(
    sync(),
    /North Star refresh skipped: INDEX.md must be a regular file of at most \d+ bytes/,
  )
  assert.equal(readFileSync(board, 'utf8'), ORIGINAL)
})
