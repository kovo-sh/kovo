/**
 * `--append` runs the same design-jam sign-off origin check as a `--dag` launch (`validateDispatchJobs`, via
 * `admitAppendSignoffOrigin` in the shared appender / runner `planAppend`): a DESIGN-JAM brief appended to a run
 * whose jobs declare no `originRoom` + `milestoneId` pair (or several) fails closed with SIGNOFF_ORIGIN_MISSING;
 * appended to a run declaring exactly one pair it inherits that pair and the runner registers its branch as a
 * pending sign-off at pickup. One real `kovo-dispatch.mjs --append` spawn; the rest run its exported `main` in process
 * against a live-run descriptor (`$KOVO_STATE_DIR/dag-runs/<id>/meta.json`); the runner side is the real `openDagRun`.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { after, describe, it } from 'node:test'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { runKovoDispatchCli } from './helpers/dispatch-cli.ts'

const REPO = resolve(fileURLToPath(new URL('..', import.meta.url)))
const DISPATCH = join(REPO, 'scripts', 'kovo-dispatch.mjs')
type Job = { stream: string; promptFile: string; model: string; mode: string; [k: string]: unknown }
const { resolveRepoContext, normalizeJob, KovoDispatchUsageError } = (await import(
  pathToFileURL(DISPATCH).href
)) as {
  resolveRepoContext(cwd: string): { mainRepo: string }
  normalizeJob(raw: Record<string, unknown>, at: { baseDir: string; where: string }): Job
  KovoDispatchUsageError: new (message: string) => Error
}
const { openDagRun } = await import('../scripts/lib/kovo-dispatch-dag-inbox.mts')
const { createDispatchSignoffs } = await import('../scripts/lib/kovo-dispatch-signoff.mts')
const { loadPendingSignoffs } = await import('../scripts/pending-signoffs.mts')

const dir = mkdtempSync(join(tmpdir(), 'dag-append-signoff-'))
after(() => rmSync(dir, { recursive: true, force: true }))
const stateDir = join(dir, 'state')
const ledger = join(dir, 'pending-signoffs.jsonl')
const env = {
  PATH: process.env.PATH ?? '',
  HOME: dir,
  KOVO_STATE_DIR: stateDir,
  KOVO_POOL_OFF: '1',
  KOVO_PENDING_SIGNOFFS_PATH: ledger,
}
const mainRepo = resolveRepoContext(REPO).mainRepo
const BASE_SHA = '0123456789abcdef0123456789abcdef01234567'
const PAIR = { originRoom: 'jam-room', milestoneId: 'm1' }

const BODY = '\n\n## Goal\nAdd a small helper and one focused test.\n'
// A complete /design-jam packet (the separate DJ brief lint passes), so only the sign-off origin decides.
const PACKET = [
  '## Gate 0',
  'Evidence: run 7b0c3c1e-8f7a-4a51-9d3e-1f2a3b4c5d6e at e190435b65.',
  '',
  'Hub files (>700 lines): None',
  '',
  '## Interface\n\n```ts\nexport function mintWidget(): number\n```',
  '',
  '## Caller Fan-Out Table\n\n| caller | file | stream |\n| --- | --- | --- |\n| run | `src/app/run.ts` | s1 |',
  '',
  '## Deliverable Check\n\n```json',
  JSON.stringify({ must_exist: [{ kind: 'file', path: 'src/widget-new.ts' }] }),
  '```',
].join('\n')
writeFileSync(
  join(dir, 'jam.md'),
  `# Stream: feat-widget (\`DESIGN-JAM-WIDGET: a\`)${BODY}\n${PACKET}\n`,
)
writeFileSync(join(dir, 'adhoc.md'), `# Task adhoc${BODY}`)

function manifest(name: string, jobs: { stream: string; brief: string }[]): string {
  const list = jobs.map(j => ({
    id: j.stream,
    stream: j.stream,
    promptFile: j.brief,
    mode: 'implement',
  }))
  const path = join(dir, name)
  writeFileSync(path, JSON.stringify(list))
  return path
}

const liveNode = (id: string, origin: { originRoom: string; milestoneId: string } | null) => ({
  id,
  stream: `launch-${id}`,
  status: 'active',
  lease: null,
  exclusive: false,
  mode: 'implement',
  dependsOn: [],
  leaseWait: [],
  afterBranches: [],
  originRoom: origin?.originRoom ?? null,
  milestoneId: origin?.milestoneId ?? null,
})

/** A hand-written live-run descriptor owned by this (alive) test process. */
function descriptor(runId: string, nodes: ReturnType<typeof liveNode>[]): void {
  mkdirSync(join(stateDir, 'dag-runs', runId, 'inbox'), { recursive: true })
  const meta = {
    version: 1,
    runId,
    pid: process.pid,
    startTs: Date.now(),
    repo: mainRepo,
    ownerRoom: null,
    baseRef: BASE_SHA,
    waveTitle: '',
    appendDeadlineTs: Date.now() + 3_600_000,
    closed: false,
    closedTs: null,
    nodes,
  }
  writeFileSync(join(stateDir, 'dag-runs', runId, 'meta.json'), JSON.stringify(meta))
}

const append = (...args: string[]) => runKovoDispatchCli(['--append', ...args], { cwd: REPO, env })

describe('--append enforces the design-jam sign-off origin', () => {
  it('a DESIGN-JAM brief appended to a run without an origin fails closed with SIGNOFF_ORIGIN_MISSING', async () => {
    descriptor('run-no-origin', [liveNode('a', null)])
    const jam = manifest('jam-none.json', [{ stream: 'dj-append-none', brief: 'jam.md' }])
    const argv = [DISPATCH, '--append', 'run-no-origin', '--dag', jam, '--dry-run']
    const r = spawnSync(process.execPath, argv, { cwd: REPO, env, encoding: 'utf8' }) // the real process
    assert.equal(r.status, 2, r.stderr)
    assert.match(r.stderr, /SIGNOFF_ORIGIN_MISSING: .*dj-append-none \(`DESIGN-JAM-WIDGET: a`\)/)
    assert.match(r.stderr, /run declares: none/)
    const single = await append(
      'run-no-origin',
      '--stream',
      'dj-append-one',
      '--prompt-file',
      join(dir, 'jam.md'),
    )
    assert.equal(single.code, 2, single.stderr)
    assert.match(single.stderr, /SIGNOFF_ORIGIN_MISSING: .*dj-append-one/)
    const adhoc = manifest('adhoc-none.json', [{ stream: 'adhoc-append-none', brief: 'adhoc.md' }])
    const ok = await append('run-no-origin', '--dag', adhoc, '--dry-run')
    assert.equal(ok.code, 0, ok.stderr) // ad-hoc briefs never need the pair
  })

  it('a run declaring two origin pairs is ambiguous: the DESIGN-JAM append fails closed', async () => {
    const other = { originRoom: 'jam-other', milestoneId: 'm2' }
    descriptor('run-two-origins', [liveNode('a', PAIR), liveNode('b', other)])
    const jam = manifest('jam-two.json', [{ stream: 'dj-append-two', brief: 'jam.md' }])
    const r = await append('run-two-origins', '--dag', jam, '--dry-run')
    assert.equal(r.code, 2, r.stderr)
    assert.match(r.stderr, /SIGNOFF_ORIGIN_MISSING: .*dj-append-two/)
    assert.match(r.stderr, /run declares: \["jam-room","m1"\], \["jam-other","m2"\]/)
  })

  it('appended to a run with an origin, the job inherits the pair and the runner registers its pending sign-off', async () => {
    const lines: string[] = []
    const say = (line: string) => void lines.push(line)
    const launchJob = {
      ...normalizeJob(
        { stream: 'dj-launch', promptFile: 'jam.md', mode: 'implement' },
        { baseDir: dir, where: 'job' },
      ),
      ...PAIR,
    }
    const signoffs = createDispatchSignoffs([launchJob], { env, say })
    const run = openDagRun({
      env,
      repo: mainRepo,
      baseRef: BASE_SHA,
      waveTitle: '',
      appendWindowSec: 3600,
      normalizeJob,
      UsageError: KovoDispatchUsageError,
      cliKernelLane: {
        allowKernel: undefined,
        kernelReview: undefined,
        syncKernelReview: undefined,
      },
      say,
      signoffs,
      pollMs: 3_600_000,
    })
    try {
      signoffs.launch({ runId: run.runId, baseSha: BASE_SHA })
      const nodes = [{ id: 'launch', kind: 'job' as const, dependsOn: [], job: launchJob }]
      run.start({
        nodes,
        started: new Set(['launch']),
        results: new Map(),
        pump: () => {},
        isAborted: () => false,
      })
      const meta = JSON.parse(readFileSync(join(run.dir, 'meta.json'), 'utf8'))
      assert.deepEqual([meta.nodes[0].originRoom, meta.nodes[0].milestoneId], ['jam-room', 'm1'])

      const extra = manifest('jam-with.json', [
        { stream: 'dj-append-with', brief: 'jam.md' },
        { stream: 'adhoc-append-with', brief: 'adhoc.md' },
      ])
      const r = await append(run.runId, '--dag', extra)
      assert.equal(r.code, 0, r.stderr)
      assert.match(r.stdout, /APPENDED run_id=\S+ jobs=dj-append-with,adhoc-append-with/)

      assert.equal(run.settle(), true) // the final drain ingests the record (the runner-side re-check)
      const byStream = new Map(nodes.map(n => [n.job.stream, n.job]))
      assert.equal(byStream.get('dj-append-with')?.originRoom, 'jam-room')
      assert.equal(byStream.get('adhoc-append-with')?.originRoom, undefined) // ad-hoc jobs never inherit
      assert.match(
        lines.join('\n'),
        /SIGNOFF_REGISTERED room=jam-room milestone=m1 action=updated branches=agents\/dj-append-with$/m,
      )
      const [record, ...rest] = loadPendingSignoffs(ledger)
      assert.equal(rest.length, 0)
      assert.equal(record?.status, 'open')
      assert.deepEqual(record?.expectedBranches, ['agents/dj-launch', 'agents/dj-append-with'])
      assert.deepEqual(record?.dagRunIds, [run.runId])
    } finally {
      run.close()
    }
  })
})
