/**
 * Post-merge P0 brief of a cutover-shaped stream (`fix-p0-<id>` whose id holds `-delete-`): the dispatcher's brief
 * lint (`lintDispatchJobs`, stream-keyed `deliverable-check-required`, never waivable) rejected every such brief, so
 * the P0 never dispatched. `repoP0Brief` now appends the repair-deliverable-check.mts section: the blamed branch's
 * live brief section verbatim, else the branch-path manifest over the blamed landing merge.
 */
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { isCutoverStream, parseDeliverableCheck } from '../scripts/lib/cutover-manifest-check.mts'
import {
  type ResolverRequest,
  resolveTargetSyncConflict,
  resolverBrief,
  resolverStream,
} from '../scripts/lib/kovo-dispatch-target-branch.mts'
import type { ProcessRow } from '../scripts/lib/merge-train-dispatch-owners.mts'
import {
  type BriefFinding,
  buildP0Brief,
  repoP0Brief,
} from '../scripts/lib/post-merge-p0-brief.mts'
import { p0Stream } from '../scripts/lib/post-merge-p0-superseded.mts'

const { lintDispatchJobs } = (await import(
  new URL('../scripts/check-worker-brief.mjs', import.meta.url).href
)) as {
  lintDispatchJobs(jobs: Array<{ stream: string; promptFile: string }>): {
    jobs: Array<{ status: string; findings?: Array<{ id: string }> }>
  }
}

const { parseDispatchArgs } = (await import(
  new URL('../scripts/kovo-dispatch.mjs', import.meta.url).href
)) as {
  parseDispatchArgs(argv: string[]): {
    allowKernel: boolean
    kernelReview: boolean
    targetBranch: string | null
    noTargetSync?: boolean
    autoRepair?: number
  }
}

const LANDED = 'app-ob-delete-leg'
const ID = 'app-ob-delete-leg-a25b4df0f02b-p0-c5d1ed01cc'
const ORIGINAL_CHECK = [
  '## Deliverable Check',
  '',
  '```json',
  '{ "must_not_exist": [{ "kind": "file", "path": "src/old.ts" }] }',
  '```',
].join('\n')

function fixture(t: TestContext) {
  const root = mkdtempSync(join(tmpdir(), 'kovo-p0-deliverable-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const repo = join(root, 'repo')
  const env = {
    ...process.env,
    GIT_CONFIG_GLOBAL: '/dev/null',
    GIT_CONFIG_NOSYSTEM: '1',
    GIT_AUTHOR_NAME: 'P0 fixture',
    GIT_AUTHOR_EMAIL: 'p0@example.test',
    GIT_COMMITTER_NAME: 'P0 fixture',
    GIT_COMMITTER_EMAIL: 'p0@example.test',
  }
  const git = (...args: string[]) =>
    execFileSync('git', ['-C', repo, ...args], { encoding: 'utf8', env }).trim()
  mkdirSync(join(repo, 'src'), { recursive: true })
  git('init', '-q', '-b', 'main')
  writeFileSync(join(repo, 'src/old.ts'), 'export const old = 1\n')
  writeFileSync(join(repo, 'src/keep.ts'), 'export const keep = 1\n')
  git('add', '-A')
  git('commit', '-q', '-m', 'base')
  const base = git('rev-parse', 'HEAD')
  git('checkout', '-q', '-b', `agents/${LANDED}`)
  git('rm', '-q', 'src/old.ts')
  writeFileSync(join(repo, 'src/new.ts'), 'export const next = 1\n')
  git('add', '-A')
  git('commit', '-q', '-m', 'delete leg')
  git('checkout', '-q', 'main')
  git('merge', '-q', '--no-ff', '-m', `Merge agents/${LANDED} (merge batch)`, `agents/${LANDED}`)
  const head = git('rev-parse', 'HEAD')
  const finding: BriefFinding = {
    id: ID,
    ruleId: 'R1',
    file: 'src/new.ts',
    line: 1,
    edge: null,
    proof: 'hollow export',
    branch: `agents/${LANDED}`,
    blame: 'single landed branch',
    base,
    head,
  } as BriefFinding
  const opts = { kernel: false, chain: null, members: [], stall: null, rejections: [] }
  const lint = (text: string) => {
    const promptFile = join(root, `${Math.random().toString(16).slice(2)}.md`)
    writeFileSync(promptFile, text)
    return lintDispatchJobs([{ stream: p0Stream(ID), promptFile }]).jobs[0]!
  }
  return { root, repo, finding, opts, lint }
}

test('a -delete- P0 brief carries the landing branch-path Deliverable Check and passes the dispatch lint', t => {
  const f = fixture(t)
  const says: string[] = []
  const built = repoP0Brief(f.repo, f.finding, f.opts, {
    processes: () => [],
    say: l => says.push(l),
  })
  assert.equal(built.kind, 'brief', JSON.stringify(built))
  if (built.kind !== 'brief') return
  const parsed = parseDeliverableCheck(built.brief.text)
  assert.equal(parsed.kind, 'present', built.brief.text)
  if (parsed.kind !== 'present') return
  assert.deepEqual(parsed.manifest, {
    must_exist: [{ kind: 'file', path: 'src/new.ts' }],
    must_not_exist: [{ kind: 'file', path: 'src/old.ts' }],
    exit_commands: [],
  })
  assert.ok(
    built.brief.text.indexOf('## Deliverable Check') < built.brief.text.indexOf('## Quoted'),
  )
  assert.equal(f.lint(built.brief.text).status, 'pass')

  // Negative control (main before this fix): the same brief without the section is rejected.
  const landing = { kind: 'range', base: f.finding.base, head: f.finding.head } as const
  const bare = buildP0Brief(f.finding, { ...f.opts, landing, deliverable: '' })
  const rejected = f.lint(bare.text)
  assert.equal(rejected.status, 'fail')
  assert.ok(rejected.findings?.some(x => x.id === 'deliverable-check-required'))
})

test("the blamed branch's live dispatcher brief section is copied verbatim", t => {
  const f = fixture(t)
  const wave = join(f.root, 'wave')
  mkdirSync(wave)
  writeFileSync(join(wave, 'orig.md'), `# Delete leg\n\n${ORIGINAL_CHECK}\n\n## Exit\n- done\n`)
  writeFileSync(
    join(wave, 'wave.dag.json'),
    JSON.stringify({ jobs: [{ stream: LANDED, promptFile: 'orig.md' }] }),
  )
  const table: ProcessRow[] = [
    {
      pid: 4242,
      ppid: 1,
      argv: [
        process.execPath,
        '/opt/kovo/scripts/kovo-dispatch.mjs',
        '--dag',
        'wave/wave.dag.json',
      ],
      cwd: f.root,
    },
  ]
  const built = repoP0Brief(f.repo, f.finding, f.opts, { processes: () => table, say: () => {} })
  assert.equal(built.kind, 'brief')
  if (built.kind !== 'brief') return
  assert.ok(built.brief.text.includes(`${ORIGINAL_CHECK}\n`), built.brief.text)
  assert.ok(!built.brief.text.includes('## Exit'))
  assert.equal(f.lint(built.brief.text).status, 'pass')
})

test('a P0 stream that is not cutover-shaped gets no section', t => {
  const f = fixture(t)
  const finding = { ...f.finding, id: 'app-ob-leg-a25b4df0f02b-p0-c5d1ed01cc' }
  const built = repoP0Brief(f.repo, finding, f.opts, { processes: () => [], say: () => {} })
  assert.equal(built.kind, 'brief')
  if (built.kind === 'brief') assert.equal(parseDeliverableCheck(built.brief.text).kind, 'absent')
})

test('a target-sync resolver stream is never cutover-shaped, so its generated brief passes the dispatch lint', t => {
  const root = mkdtempSync(join(tmpdir(), 'kovo-tsync-resolver-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const now = new Date('2026-12-23T23:11:51.000Z')
  const upstream = { ref: 'origin/main', sha: 'a'.repeat(40) }
  for (const ref of [
    'agents/c-arm-identity-cutover',
    'agents/x-delete-y',
    'agents/retire',
    'cutover',
  ]) {
    const stream = resolverStream(ref, now)
    assert.match(stream, /^tsync-[A-Za-z0-9._]+_20261223231151$/, stream)
    assert.equal(isCutoverStream(stream), false, stream)
    assert.notEqual(resolverStream(ref, new Date('2026-12-23T23:11:52.000Z')), stream)
    const brief = resolverBrief({ ref, upstream, files: ['src/a.ts'], kernelFiles: [] })
    const promptFile = join(root, `${stream}.md`)
    writeFileSync(promptFile, brief)
    const job = lintDispatchJobs([{ stream, promptFile }]).jobs[0]!
    assert.equal(job.status, 'pass', `${stream}: ${JSON.stringify(job.findings)}`)
  }
  assert.equal(
    resolverStream('agents/c-arm-identity-cutover', now),
    'tsync-agents_c_arm_identity_cutover_20261223231151',
  )
})

test('a kernel-touching target-sync resolver always takes the kernel review lane; a non-kernel one takes neither flag', async t => {
  const root = mkdtempSync(join(tmpdir(), 'kovo-tsync-kernel-lane-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const repo = join(root, 'repo')
  const env = {
    ...process.env,
    GIT_CONFIG_GLOBAL: '/dev/null',
    GIT_CONFIG_NOSYSTEM: '1',
    GIT_AUTHOR_NAME: 'tsync fixture',
    GIT_AUTHOR_EMAIL: 'tsync@example.test',
    GIT_COMMITTER_NAME: 'tsync fixture',
    GIT_COMMITTER_EMAIL: 'tsync@example.test',
  }
  const git = (...args: string[]) =>
    execFileSync('git', ['-C', repo, ...args], { encoding: 'utf8', env }).trim()
  mkdirSync(join(repo, 'scripts'), { recursive: true })
  mkdirSync(join(repo, 'src'), { recursive: true })
  git('init', '-q', '-b', 'main')
  writeFileSync(join(repo, 'scripts/kernel-manifest.json'), JSON.stringify({ files: ['src/k.ts'] }))
  writeFileSync(join(repo, 'src/k.ts'), 'export const k = 1\n')
  writeFileSync(join(repo, 'src/a.ts'), 'export const a = 1\n')
  git('add', '-A')
  git('commit', '-q', '-m', 'base')
  const upstream = { ref: 'origin/main', sha: git('rev-parse', 'HEAD') }
  const branch = (ref: string, file: string) => {
    git('checkout', '-q', '-b', ref, upstream.sha)
    writeFileSync(join(repo, file), 'export const changed = 2\n')
    git('commit', '-q', '-am', `touch ${file}`)
  }
  branch('agents/int-kernel', 'src/k.ts')
  branch('agents/int-plain', 'src/a.ts')

  const resolve = async (ref: string) => {
    const reqs: ResolverRequest[] = []
    const lines: string[] = []
    const out = await resolveTargetSyncConflict({
      conflict: { ok: false, status: 'conflict', upstream, files: ['src/a.ts'], line: 'conflict' },
      ref,
      repoRoot: repo,
      script: 'scripts/kovo-dispatch.mjs',
      scratchRoot: root,
      pool: 'auto',
      run: async req => (reqs.push(req), { exit: 0, failedCheck: null }),
      resync: async () => ({ ok: true, status: 'merged', sha: 'b'.repeat(40), line: 'synced' }),
      say: line => lines.push(line),
      now: () => new Date('2026-12-23T23:11:51.000Z'),
    })
    assert.equal(out.ok, true, out.line)
    assert.equal(reqs.length, 1)
    return { req: reqs[0]!, lines }
  }

  const kernel = await resolve('agents/int-kernel')
  assert.deepEqual(kernel.req.kernelFiles, ['src/k.ts'])
  assert.ok(kernel.req.argv.includes('--allow-kernel'), kernel.req.argv.join(' '))
  assert.ok(kernel.req.argv.includes('--kernel-review'), kernel.req.argv.join(' '))
  assert.ok(
    kernel.lines.some(l => l.includes('kernel_lane=review')),
    kernel.lines.join('\n'),
  )
  // The dispatcher accepts --kernel-review beside --target-branch / --no-target-sync / --no-auto-escalate / --lease.
  const parsed = parseDispatchArgs(kernel.req.argv.slice(1))
  assert.equal(parsed.allowKernel, true)
  assert.equal(parsed.kernelReview, true)
  assert.equal(parsed.targetBranch, 'agents/int-kernel')
  assert.equal(parsed.noTargetSync, true)
  assert.equal(parsed.autoRepair, undefined, 'the resolver keeps the normal repair budget')

  const plain = await resolve('agents/int-plain')
  assert.deepEqual(plain.req.kernelFiles, [])
  assert.equal(plain.req.argv.includes('--allow-kernel'), false, plain.req.argv.join(' '))
  assert.equal(plain.req.argv.includes('--kernel-review'), false, plain.req.argv.join(' '))
  const plainParsed = parseDispatchArgs(plain.req.argv.slice(1))
  assert.equal(plainParsed.allowKernel, false)
  assert.equal(plainParsed.kernelReview, false)
})
