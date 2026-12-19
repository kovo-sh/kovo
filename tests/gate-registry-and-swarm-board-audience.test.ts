/**
 * Gate-registry and swarm-board-audience guards (Deep Audit R2) (<5s, hermetic):
 *   1. L12 P0-1 — `scripts/worker-gate.sh` registers every static check UNCONDITIONALLY in the real repo: a deleted
 *      script/baseline must fail its check, never silently drop it. Only an explicit `KOVO_GATE_FIXTURE_REPO=1`
 *      mini-repo skips absent inputs (real process, `--print-static-checks`, temp git repo).
 *   2. L07 F1 — `SwarmBoard` notes carry an explicit `audience` discriminant: `kovo-board lead` posts reach every other
 *      running worker's scoped delta and host `[auth_degraded]` alerts reach every worker (never silently dropped);
 *      untargeted notes stay Root-only, shared facts reach every sibling, direct messages reach only their recipient.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { copyFileSync, mkdirSync, mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { describe, test } from 'node:test'
import { fileURLToPath } from 'node:url'
import { personaAuthHealthFeed } from '../src/server/boundary/transport/persona-auth-custody.ts'
import { bindPersonaAuthNotes } from '../src/server/engine/coding-swarm/coordinator-engine.ts'
import { renderSwarmBoardEvent, SwarmBoard } from '../src/server/engine/coding-swarm/swarm-board.ts'
import { runKovoBoardCommand } from '../src/server/engine/coding-swarm/worker-activity.ts'
import type { MinimalSwarmRuntime } from '../src/server/engine/coding-swarm/worker-loop.ts'
import { factBoundBoard } from './helpers/swarm-board-test-factory.ts'

const REPO_ROOT = join(dirname(fileURLToPath(import.meta.url)), '..')
const WORKER_GATE = join(REPO_ROOT, 'scripts/worker-gate.sh')

/** Labels `--print-static-checks` registers in a bare mini-repo carrying only the real worker-gate.sh. */
function staticLabels(fixtureEnv: Record<string, string>): string[] {
  const repo = mkdtempSync(join(tmpdir(), 'da2-gate-'))
  try {
    mkdirSync(join(repo, 'scripts'))
    copyFileSync(WORKER_GATE, join(repo, 'scripts/worker-gate.sh'))
    spawnSync('git', ['init', '-q', '-b', 'main'], { cwd: repo })
    const env: NodeJS.ProcessEnv = { ...process.env, ...fixtureEnv }
    if (!('KOVO_GATE_FIXTURE_REPO' in fixtureEnv)) delete env.KOVO_GATE_FIXTURE_REPO
    for (const k of ['KOVO_GATE_FULL', 'KOVO_GATE_BASE_REF', 'KOVO_CONTRACT_BASE']) delete env[k]
    const res = spawnSync('bash', ['scripts/worker-gate.sh', '--print-static-checks'], {
      cwd: repo,
      env,
      encoding: 'utf8',
      timeout: 4_000,
    })
    assert.equal(res.status, 0, res.stderr)
    return res.stdout
      .split('\n')
      .filter(Boolean)
      .map(l => l.split('\t')[0]!)
  } finally {
    rmSync(repo, { recursive: true, force: true })
  }
}

describe('worker-gate static check registry (L12 P0-1)', () => {
  const baselineGated = [
    'seam reachability + zero-new-pipeline-flags ratchet',
    'architecture anti-entropy ratchets (G2/G3/G4/G5/G7 monotone)',
    'semantic-regex & wordlist ban (monotonic ratchet, tombstones)',
    'kernel raw HTTP status-literal ratchet (TypedOutcome migration)',
    'no-arbitrary-caps AST guard (monotone per-file ratchet)',
  ]

  test('a tree missing scripts/baselines still registers every check (fails closed, never skips)', () => {
    const labels = staticLabels({})
    for (const label of baselineGated) assert.ok(labels.includes(label), `missing: ${label}`)
    // A non-'1' value is not an opt-in.
    const notOptIn = staticLabels({ KOVO_GATE_FIXTURE_REPO: 'true' })
    for (const label of baselineGated) assert.ok(notOptIn.includes(label), `missing: ${label}`)
  })

  test('only explicit KOVO_GATE_FIXTURE_REPO=1 skips checks whose inputs the mini-repo lacks', () => {
    const labels = staticLabels({ KOVO_GATE_FIXTURE_REPO: '1' })
    for (const label of baselineGated)
      assert.ok(!labels.includes(label), `fixture registered: ${label}`)
  })

  test('static guard: no file-existence conditional guards a static check registration', () => {
    const src = readFileSync(WORKER_GATE, 'utf8')
    assert.deepEqual(
      src.match(/^\s*if \[\[ -[fdx] (?:scripts\/check-|AGENTS\.md|\.oxfmtrc)/gm),
      null,
    )
  })
})

describe('SwarmBoard scoped delivery of leads and system alerts (L07 F1)', () => {
  function board(): SwarmBoard {
    const { board: b } = factBoundBoard()
    for (const [id, area] of [
      ['w1', 'src/api'],
      ['w2', 'web'],
    ] as const) {
      b.claimArea(id, area)
      b.recordWorkerLifecycle(id, { phase: 'spawned', mode: 'verify', area })
    }
    return b
  }

  test('kovo-board lead reaches overlapping workers, a fact every other worker; notes stay Root-only', () => {
    const b = board()
    assert.equal(
      runKovoBoardCommand(b, 'w1', ['lead', 'web/billing', 'check', 'refunds'], undefined).exitCode,
      0,
    )
    assert.equal(runKovoBoardCommand(b, 'w1', ['note', 'untargeted'], undefined).exitCode, 0)
    assert.equal(runKovoBoardCommand(b, 'w1', ['fact', 'shared'], undefined).exitCode, 0)
    b.postMessage('root', 'w1', 'for w1 only')
    const w2 = b.readScopedDeltaFor('w2', 0).events.map(renderSwarmBoardEvent)
    assert.deepEqual(
      w2,
      ['#3 lead (w1) -> web/billing: check refunds', '#5 fact (w1) shared'],
      'a lead inside w2s lease and a sibling fact reach it; the Root-only note does not',
    )
    const w1 = b.readScopedDeltaFor('w1', 0).events.map(renderSwarmBoardEvent)
    assert.deepEqual(
      w1,
      ['#6 note (root -> w1) for w1 only'],
      'own lead / fact and untargeted notes never echo',
    )
    assert.equal(b.readDeltaSince(0).events.length, 6, 'the Root still reads the full board')
    b.dispose()
  })

  test('[auth_degraded] host alerts from the persona health feed reach every running worker', () => {
    const b = board()
    const runId = `da2-auth-${process.pid}`
    const notes = bindPersonaAuthNotes({ runId } as MinimalSwarmRuntime, b, () => undefined)
    try {
      const degraded = { kind: 'degraded', persona: 'member', generation: 0, reason: 'r' } as const
      personaAuthHealthFeed.publish(runId, degraded)
      personaAuthHealthFeed.publish(runId, degraded)
      for (const id of ['w1', 'w2', 'w3-unleased']) {
        const lines = b.readScopedDeltaFor(id, 0).events.map(renderSwarmBoardEvent)
        const alerts = lines.filter(l => l.includes('[auth_degraded] persona=member generation=0'))
        assert.equal(alerts.length, 1, `${id}: ${lines.join('\n')}`)
        assert.match(alerts[0]!, /^#3 alert \(host\) /)
      }
      assert.equal(notes.degradedActive(), 1)
    } finally {
      notes.unbind()
      b.dispose()
    }
  })
})
