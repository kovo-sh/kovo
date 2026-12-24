/**
 * makeRerunTestsOnBase's per-file base probe: a git fault (spawn error, signal, null / unexpected status, short
 * reply) is inconclusive, never "absent on base" (which would be a conclusive clean re-run that ran nothing); a real
 * absence keeps the conclusive-clean result; a present file proceeds to the re-run.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type { GitRun, GitRunResult } from '../scripts/lib/merge-batch-base-rerun-io.mts'
import { makeRerunTestsOnBase } from '../scripts/lib/merge-batch-main-red.mts'

const BASE = 'a'.repeat(40)
const FILE = 'tests/added-by-batch.test.ts'
const ok = (stdout: string): GitRunResult => ({ status: 0, signal: null, stdout, stderr: '' })

/** A fake git: the commit check passes, `cat-file --batch-check` answers `probe`, everything else is recorded. */
function fakeGit(probe: (input: string) => GitRunResult) {
  const calls: string[][] = []
  const git: GitRun = (_cwd, args, input) => {
    calls.push([...args])
    if (args[0] === 'cat-file' && args[1] === '-e') return ok('')
    if (args[0] === 'cat-file' && args[1] === '--batch-check') return probe(input)
    if (args[0] === 'worktree' && args[1] === 'add')
      return { status: 1, signal: null, stdout: '', stderr: 'worktree add refused by fake' }
    return ok('')
  }
  return { git, calls }
}

function rerun(git: GitRun) {
  const ran: string[] = []
  const run = makeRerunTestsOnBase({
    git,
    scheduler: () => Promise.reject(new Error('pool scheduler must not be reached')),
    gate: () => Promise.reject(new Error('gate placement must not be reached')),
    say: () => {},
  })
  const verdict = run({
    repo: '/nonexistent',
    baseSha: BASE,
    files: [FILE],
    scope: { kind: 'any' },
    ranOn: h => ran.push(h),
  })
  return { verdict, ran }
}

describe('makeRerunTestsOnBase base probe', () => {
  const faults: Record<string, GitRunResult> = {
    'null status (signal)': { status: null, signal: 'SIGKILL', stdout: '', stderr: '' },
    'null status, no signal': { status: null, signal: null, stdout: '', stderr: '' },
    'spawn error': {
      status: null,
      signal: null,
      stdout: '',
      stderr: '',
      error: new Error('spawn git ENOENT'),
    },
    'exit 128': { status: 128, signal: null, stdout: '', stderr: 'fatal: not a git repository' },
    'exit 0, short reply': ok(''),
    'exit 0, garbage reply': ok('warning: something odd\n'),
  }
  for (const [name, result] of Object.entries(faults)) {
    it(`a probe fault (${name}) is inconclusive, never a clean base`, async () => {
      const { git, calls } = fakeGit(() => result)
      const { verdict, ran } = rerun(git)
      const v = await verdict
      assert.equal(v.kind, 'inconclusive', JSON.stringify(v))
      assert.equal(v.kind === 'inconclusive' && v.fault, 'setup')
      assert.deepEqual(ran, [])
      assert.ok(!calls.some(c => c[0] === 'worktree'), 'nothing ran after a probe fault')
    })
  }

  it('a real absence (git `<object> missing`) keeps the conclusive clean result, nothing run', async () => {
    const { git, calls } = fakeGit(input => ok(input.replace(/\n$/, ' missing\n')))
    const { verdict, ran } = rerun(git)
    assert.deepEqual(await verdict, { kind: 'conclusive', value: {} })
    assert.deepEqual(ran, [])
    assert.ok(!calls.some(c => c[0] === 'worktree'))
  })

  it('a present file proceeds to the base re-run', async () => {
    const prev = process.env.KOVO_POOL_OFF
    process.env.KOVO_POOL_OFF = '1' // the pool registry never parks `local`: the re-run is this host's worktree
    try {
      const { git, calls } = fakeGit(() => ok(`${'b'.repeat(40)} blob 12\n`))
      const { verdict, ran } = rerun(git)
      const v = await verdict
      assert.deepEqual(ran, ['local'])
      assert.ok(calls.some(c => c[0] === 'worktree' && c[1] === 'add' && c.includes(BASE)))
      assert.equal(
        v.kind === 'inconclusive' && v.detail.startsWith('worktree add rc=1'),
        true,
        JSON.stringify(v),
      )
    } finally {
      if (prev === undefined) delete process.env.KOVO_POOL_OFF
      else process.env.KOVO_POOL_OFF = prev
    }
  })

  it('the real git probe tells present from absent at a real commit', async () => {
    const { probeFilesOnBase, spawnGit } =
      await import('../scripts/lib/merge-batch-base-rerun-io.mts')
    const head = spawnGit(process.cwd(), ['rev-parse', 'HEAD'], '').stdout.trim()
    const v = probeFilesOnBase(spawnGit, process.cwd(), head, [
      'package.json',
      'no/such/file.test.ts',
    ])
    assert.deepEqual(v, { kind: 'conclusive', value: ['package.json'] })
  })
})
