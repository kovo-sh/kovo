/**
 * A kernel job learns at launch what would fail it after its coding: the guard suites and the parity-pin rule in its
 * prompt (also when the brief is too long for the lease section), and a kernel file leased without a kernel flag is
 * refused before any session starts. The refusal runs the real CLI over a scratch repo;
 * prompts are read back from the worker command of the real plan.
 */
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, it, type TestContext } from 'node:test'
import { parseDispatchArgs } from '../scripts/lib/kovo-dispatch-args.mts'
import { buildDispatchPlan } from '../scripts/lib/kovo-dispatch-plan.mts'
import { resolveRepoContext } from '../scripts/lib/kovo-dispatch-repo-context.mts'
import { MAX_PROMPT_BYTES } from '../scripts/lib/kovo-dispatch-usage.mts'
import { KERNEL_GUARD_SUITES } from '../scripts/lib/pre-enqueue-guard-suites.mts'
import { makeFixtureRepo } from './helpers/git-fixture-template.ts'
import { hermeticHostEnv } from './helpers/hermetic-host-env.ts'

const DISPATCH = join(import.meta.dirname, '..', 'scripts', 'kovo-dispatch.mjs')
const LISTED = 'src/server/protocol/codecs/graphql.ts'
const GUARD = `node --test ${KERNEL_GUARD_SUITES.join(' ')}`
const REFUSED = /KERNEL_LEASE_NEEDS_FLAG/
type Fields = Record<string, unknown>

function rig(t: TestContext) {
  const root = realpathSync(mkdtempSync(join(tmpdir(), 'kernel-start-')))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const repo = join(root, 'repo')
  mkdirSync(repo)
  makeFixtureRepo('empty-main', { repo })
  mkdirSync(join(repo, 'scripts'))
  const kernelManifest = join(repo, 'scripts', 'kernel-manifest.json')
  writeFileSync(kernelManifest, JSON.stringify({ files: [LISTED] }))
  for (const args of [
    ['add', '-A'],
    ['commit', '-q', '-m', 'init'],
  ])
    execFileSync('git', ['-C', repo, '-c', 'user.name=t', '-c', 'user.email=t@t', ...args])
  const env = hermeticHostEnv(join(root, 'host'))
  const brief = join(root, 'brief.md')
  writeFileSync(brief, '# Task\n\nAdd a small helper.\n')
  const dag = join(root, 'jobs.json')
  /** Parse one DAG job (the launch's own validator): its options, notices and refusal. */
  const launch = (job: Fields, flags: string[] = []) => {
    writeFileSync(
      dag,
      JSON.stringify([{ stream: 'k1', promptFile: brief, mode: 'implement', ...job }]),
    )
    const notices: string[] = []
    try {
      const at = { env, cwd: repo, notice: (l: string) => void notices.push(l) }
      const opts = parseDispatchArgs(['--dag', dag, '--pool', 'local', ...flags], at)
      return { opts, notices, error: null }
    } catch (err) {
      return { opts: null, notices, error: err as Error & { code?: string } }
    }
  }
  const prompt = (job: Fields, flags: string[] = []): string => {
    const { opts, error } = launch(job, flags)
    assert.ok(opts, String(error))
    const plan = buildDispatchPlan(opts, resolveRepoContext(repo, { env }))
    // The prompt a worker gets: the base64 argument of its worker-exec command.
    const b64 = /'?--prompt-b64'? '?([A-Za-z0-9+/=]+)/.exec(plan.jobs[0].runBatchJob.cmd)?.[1]
    assert.ok(b64)
    return Buffer.from(b64, 'base64').toString('utf8')
  }
  return { root, repo, env, brief, dag, kernelManifest, launch, prompt }
}

describe('the prompt of a kernel job', () => {
  it('names the guard suites under allowKernel, kernelReview and the run-wide flags; a plain job gets none', t => {
    const { prompt } = rig(t)
    const lease = [LISTED]
    for (const [job, flags] of [
      [{ lease, allowKernel: true }, []],
      [{ lease, kernelReview: true }, []],
      [{ lease }, ['--allow-kernel']],
      [{ lease }, ['--kernel-review']],
    ] as [Fields, string[]][]) {
      const text = prompt(job, flags)
      assert.equal(text.split(GUARD).length, 2, JSON.stringify([job, flags]))
      assert.match(text, /by binding the site/)
      assert.match(text, /PARITY PINS: .*LEASE_WIDEN:/)
    }
    const plain = prompt({ lease: ['scripts/a.mts'] })
    assert.doesNotMatch(plain, /KERNEL GUARD|PARITY PINS/)
  })

  it('a parity path in the DAG lease drops the pin line; one only the brief lists does not', t => {
    const { prompt, launch, brief } = rig(t)
    const pins = 'tests/parity/pin-signatures/**'
    assert.doesNotMatch(prompt({ lease: [LISTED, pins], kernelReview: true }), /PARITY PINS/)
    const noted = /KERNEL_LEASE_NO_PARITY job=k1/
    assert.doesNotMatch(
      launch({ lease: [LISTED, pins], kernelReview: true }).notices.join('\n'),
      noted,
    )
    const { notices } = launch({ lease: [LISTED], kernelReview: true })
    assert.equal(notices.filter(l => noted.test(l)).length, 1)
    writeFileSync(brief, `# Task\n\n## Strictly Scoped File Lease\n\n- \`${pins}\`\n`)
    assert.match(prompt({ lease: [LISTED], kernelReview: true }), /PARITY PINS/)
  })

  it('a brief too long for the lease section keeps the kernel lines, never past the prompt limit', t => {
    const { prompt, brief, repo } = rig(t)
    // Rule text fills whatever room the brief leaves: it must not take the room of the kernel lines.
    mkdirSync(join(repo, '.agents', 'rules'), { recursive: true })
    writeFileSync(join(repo, '.agents', 'rules', 'kernel.md'), 'Rule text. '.repeat(700))
    // Long lease: the path list cannot fit beside the brief, the few kernel lines can.
    const paths = Array.from({ length: 200 }, (_, i) => `scripts/lib/some-long-directory/f${i}.mts`)
    const lease = [LISTED, ...paths]
    let withLines = 0
    for (let size = MAX_PROMPT_BYTES - 16_000; size <= MAX_PROMPT_BYTES - 2_000; size += 1_000) {
      writeFileSync(brief, `# Task\n\n${'word '.repeat(size / 5)}\n`)
      const text = prompt({ lease, kernelReview: true })
      assert.ok(Buffer.byteLength(text) <= MAX_PROMPT_BYTES, String(size))
      assert.ok(text.includes(GUARD), `brief of ${size} bytes lost the guard command`)
      assert.match(text, /PARITY PINS/)
      if (text.includes('## Kernel Job (Host-Injected)')) withLines += 1
    }
    assert.ok(withLines > 0, 'no size took the short form')
  })
})

describe('a kernel file leased without a kernel flag', () => {
  it('is refused by the real CLI with the file and the field to add', t => {
    const { repo, env, dag, brief } = rig(t)
    const job = { stream: 'k1', promptFile: brief, mode: 'implement', lease: [LISTED] }
    writeFileSync(dag, JSON.stringify([job]))
    const single = ['--stream', 'k1', '--prompt-file', brief, '--lease', LISTED]
    for (const argv of [['--dag', dag], single]) {
      const args = [DISPATCH, ...argv, '--pool', 'local']
      const r = spawnSync(process.execPath, args, { cwd: repo, env, encoding: 'utf8' })
      assert.equal(r.status, 2, r.stderr)
      assert.match(r.stderr, REFUSED)
      assert.ok(r.stderr.includes(LISTED), r.stderr)
      assert.match(r.stderr, /"kernelReview": true/)
    }
  })

  it('covers a new file under src/server/kernel/ and a ./ spelling; either flag admits it', t => {
    const { launch } = rig(t)
    for (const file of ['src/server/kernel/new-rule.ts', `./${LISTED}`]) {
      assert.equal(launch({ lease: [file] }).error?.code, 'KERNEL_LEASE_NEEDS_FLAG', file)
      assert.equal(launch({ lease: [file], allowKernel: true }).error, null)
      assert.equal(launch({ lease: [file], kernelReview: true }).error, null)
      assert.equal(launch({ lease: [file] }, ['--kernel-review']).error, null)
      const own = launch({ lease: [file], kernelReview: false }, ['--kernel-review'])
      assert.match(String(own.error), REFUSED, "a job's own value wins over the run's")
    }
  })

  it('a glob, a plain file and a read-only job start', t => {
    const { launch } = rig(t)
    for (const lease of [['src/server/**'], ['src/server/kernel/**'], ['scripts/a.mts']])
      assert.equal(launch({ lease }).error, null, lease[0])
    assert.equal(launch({ mode: 'research' }).error, null)
  })

  it('an unreadable manifest fails closed with a clear text', t => {
    const { launch, kernelManifest } = rig(t)
    const unreadable = /KERNEL_LEASE_NEEDS_FLAG: cannot read the kernel manifest of /
    writeFileSync(kernelManifest, '{"files":[]}')
    assert.match(String(launch({ lease: ['scripts/a.mts'] }).error), unreadable)
    rmSync(kernelManifest)
    assert.match(String(launch({ lease: ['scripts/a.mts'] }).error), unreadable)
  })
})
