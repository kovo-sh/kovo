/**
 * makeRemoteRerunOnBase's base probe (production: merge-batch-base-rerun-io's tri-state `probeBaseFiles`): a git fault (spawn
 * error, signal, unexpected status, short reply) or a base sha that is not a commit locally is inconclusive, never
 * "absent on base" (a conclusive clean re-run that ran nothing, which blames a real main-red on the branch); a real
 * absence keeps the conclusive-clean result; a present file proceeds to the remote re-run.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import {
  type GitRun,
  type GitRunResult,
  probeBaseFiles,
} from '../scripts/lib/merge-batch-base-rerun-io.mts'
import type { BaseRerun } from '../scripts/lib/merge-batch-main-red.mts'
import { makeRemoteRerunOnBase } from '../scripts/lib/merge-batch-remote-rerun.mts'

const BASE = 'a'.repeat(40)
const FILE = 'tests/on-base.test.ts'
const ok = (stdout: string): GitRunResult => ({ status: 0, signal: null, stdout, stderr: '' })

/** A fake git: `cat-file -e <sha>^{commit}` answers `commit`, `cat-file --batch-check` answers `probe`. */
function fakeGit(probe: (input: string) => GitRunResult, commit: GitRunResult = ok('')): GitRun {
  return (_cwd, args, input) => {
    if (args[0] === 'cat-file' && args[1] === '-e') return commit
    if (args[0] === 'cat-file' && args[1] === '--batch-check') return probe(input)
    throw new Error(`unexpected git ${args.join(' ')}`)
  }
}

async function rerun(git: GitRun, hosts: readonly string[] = ['n1']) {
  const remote: string[] = []
  const local: string[] = []
  const observed: string[] = []
  const run = makeRemoteRerunOnBase({
    pickHosts: async () => hosts,
    runRemoteJob: async req => {
      remote.push(req.cmd)
      req.stdout.write(`ok ${FILE}\nKOVO_BASE_RERUN_EXIT=0\n`)
      return { ok: true, exitCode: 0 }
    },
    local: async (): Promise<BaseRerun> => {
      local.push('local')
      return { kind: 'conclusive', value: {} }
    },
    probe: (repo, sha, files) => probeBaseFiles(git, repo, sha, files),
    say: () => {},
    observe: o => observed.push(o.host),
  })
  const verdict = await run({
    repo: '/nonexistent',
    baseSha: BASE,
    files: [FILE],
    scope: { kind: 'any' },
    ranOn: () => {},
  })
  return { verdict, remote, local, observed }
}

describe('makeRemoteRerunOnBase base probe', () => {
  const faults: Record<string, GitRunResult> = {
    'null status (signal)': { status: null, signal: 'SIGKILL', stdout: '', stderr: '' },
    'spawn error (EAGAIN)': {
      status: null,
      signal: null,
      stdout: '',
      stderr: '',
      error: new Error('spawnSync git EAGAIN'),
    },
    'exit 128 (unreadable object store)': {
      status: 128,
      signal: null,
      stdout: '',
      stderr: 'fatal: bad object',
    },
    'exit 0, short reply': ok(''),
  }
  for (const [name, result] of Object.entries(faults)) {
    it(`a probe fault (${name}) is inconclusive, never a clean base`, async () => {
      const r = await rerun(fakeGit(() => result))
      assert.equal(r.verdict.kind, 'inconclusive', JSON.stringify(r.verdict))
      assert.equal(r.verdict.kind === 'inconclusive' && r.verdict.fault, 'setup')
      assert.deepEqual([r.remote, r.local], [[], []], 'nothing ran after a probe fault')
    })
  }

  it('a base sha that is not a commit locally is inconclusive', async () => {
    const missing = { status: 128, signal: null, stdout: '', stderr: 'fatal: Not a valid object' }
    const git = fakeGit(() => assert.fail('no file probe without a base commit'), missing)
    const r = await rerun(git)
    assert.equal(r.verdict.kind, 'inconclusive', JSON.stringify(r.verdict))
    assert.match(r.verdict.kind === 'inconclusive' ? r.verdict.detail : '', /is not a commit/)
    assert.deepEqual([r.remote, r.local], [[], []])
  })

  it('a fault is inconclusive with no pool host too (never handed to a local "absent" read)', async () => {
    const r = await rerun(
      fakeGit(() => faults['exit 128 (unreadable object store)'] as GitRunResult),
      [],
    )
    assert.equal(r.verdict.kind, 'inconclusive')
  })

  it('a real absence (git `<object> missing`) keeps the conclusive clean result, nothing run', async () => {
    const r = await rerun(fakeGit(input => ok(input.replace(/\n$/, ' missing\n'))))
    assert.deepEqual(r.verdict, { kind: 'conclusive', value: {} })
    assert.deepEqual([r.remote, r.local], [[], []])
  })

  it('a present file proceeds to the remote re-run', async () => {
    const r = await rerun(fakeGit(() => ok(`${'b'.repeat(40)} blob 12\n`)))
    assert.equal(r.remote.length, 1)
    assert.ok(r.remote[0]?.includes(FILE))
    assert.equal(r.verdict.kind, 'conclusive', JSON.stringify(r.verdict))
    assert.deepEqual(r.observed, ['n1'])
  })
})
