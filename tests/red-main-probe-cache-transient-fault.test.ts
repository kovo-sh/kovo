/**
 * Proof (P1 candidate, `transient-as-final`): `mainProbeBySha` caches a main-alone red verdict per main sha. A red
 * that came from a probe infra fault (scratch `git worktree add` failed, an inconclusive or throwing run) is NOT a
 * property of the tree, so a later poll at the SAME main sha must re-run the probe instead of replaying the fault as
 * `main-red` until main advances (which strands a deferred repair at the red-main wait deadline).
 * Clean twin: a genuine red (the tree itself fails the check) stays cached per sha (one probe per sha).
 * Hermetic: stubbed git (no worktree is ever created), temp KOVO_TMPDIR, zero network / LLM (<1s).
 */
import { after, describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { probeMainPreEnqueueRed } from '../scripts/lib/kovo-dispatch-main-alone-probe.mts'
import {
  type MainAloneVerdict,
  mainProbeBySha,
  recheckDeferredBranch,
} from '../scripts/lib/kovo-dispatch-red-main-recheck.mts'

const GREEN_SHA = 'a'.repeat(40)
const root = mkdtempSync(join(tmpdir(), 'kovo-probe-cache-'))
after(() => rmSync(root, { recursive: true, force: true }))

/** Git stub: main resolves to GREEN_SHA; every `worktree add` fails (a transient host fault). */
const faultyGit = (cwd: string, args: string[]) => {
  void cwd
  if (args[0] === 'rev-parse') return { code: 0, stdout: `${GREEN_SHA}\n` }
  if (args[0] === 'worktree' && args[1] === 'add')
    return { code: 128, stdout: '', stderr: 'fatal: could not lock config file (transient)' }
  return { code: 0, stdout: '' }
}

describe('main-alone probe cache vs a transient probe fault', () => {
  it('re-probes the same main sha after a worktree-add fault (main is green)', async () => {
    let probes = 0
    const probe = async (): Promise<MainAloneVerdict> => {
      probes++
      if (probes === 1) {
        // The real probe, hitting a transient scratch-worktree failure on a green main.
        const env = { ...process.env, KOVO_TMPDIR: join(root, 'tmp') }
        return probeMainPreEnqueueRed({ repoRoot: root, env, git: faultyGit })
      }
      return { kind: 'green', main: GREEN_SHA } // the fault cleared: main alone passes
    }
    const probeMain = mainProbeBySha(() => GREEN_SHA, probe)

    const first = await probeMain()
    assert.equal(
      first.kind,
      'fault',
      'precondition: the infra fault is a probe fault (unknown = red)',
    )
    assert.match(first.kind === 'fault' ? first.why : '', /no scratch worktree/)

    // Drive the DAG recheck exactly as the red-main wait polls it.
    const said: string[] = []
    const verdict = await recheckDeferredBranch(
      { stream: 's', branch: 'agents/s' },
      {
        repoRoot: root,
        env: process.env,
        say: l => said.push(l),
        job: null,
        postJobPool: null,
        noPreEnqueueCheck: true,
        probeMain,
        abort: { children: new Set() },
        start: async () => ({ pre: { ok: true } }) as never,
      },
    )
    assert.equal(
      probes,
      2,
      'a transient probe fault must not be cached as a final red for this sha',
    )
    assert.equal(
      verdict.kind,
      'pass',
      `green main must re-merge, got ${verdict.kind}: ${said.join(' | ')}`,
    )
  })

  it('clean twin: a genuine red tree stays cached per main sha', async () => {
    let probes = 0
    const probe = async (): Promise<MainAloneVerdict> => (
      probes++,
      { kind: 'red', main: GREEN_SHA, why: 'static: TS2322 in src/x.ts' }
    )
    const probeMain = mainProbeBySha(() => GREEN_SHA, probe)
    assert.equal((await probeMain()).kind, 'red')
    assert.equal((await probeMain()).kind, 'red')
    assert.equal(probes, 1)
  })
})
