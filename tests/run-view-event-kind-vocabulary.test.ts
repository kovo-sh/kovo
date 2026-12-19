// Run-view vocabulary contract: UI event labels, the Round-0 stepper, and status labels only describe
// states the server can actually produce. Fast (<5s), browser-free.
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { resolve } from 'node:path'
import { describe, it } from 'node:test'
import { EVENT_KIND_LABELS } from '../src/components/run/event-kind-labels.ts'
import { deriveRound0PipelineState, fmtEventKind } from '../src/components/run/format.ts'
import type { Round0DerivationInput } from '../src/components/run/format.ts'
import { ST_LABEL, stepLabel, stLabel } from '../src/components/run/meta.ts'
import type { CoverageStatus, FindingDisplayStatus } from '../src/components/run/meta.ts'
import type { RunStatus, WorkerStatus } from '../src/domain/run.ts'
import type { ApprovalRequestStatus } from '../src/server/core/ports/lifecycle.ts'
import { STEP_STATUS } from '../src/step-status.ts'
import type { ChainStepStatus } from '../src/step-status.ts'

const REPO_ROOT = resolve(import.meta.dirname, '..')

/** Quoted event-kind literals present anywhere under `src/server/**` (a fixed-string grep, no parsing). */
function serverQuotedLiterals(kinds: readonly string[]): Set<string> {
  const args = kinds.flatMap(k => [`'${k}'`, `"${k}"`, `\`${k}\``].flatMap(p => ['-e', p]))
  let out = ''
  try {
    out = execFileSync('grep', ['-rhoF', '--include=*.ts', ...args, 'src/server'], {
      cwd: REPO_ROOT,
      encoding: 'utf8',
      maxBuffer: 64 << 20,
    })
  } catch (err) {
    // grep exits 1 when nothing matched; anything else is a real failure.
    if ((err as { status?: number }).status !== 1) throw err
  }
  return new Set(
    out
      .split('\n')
      .filter(Boolean)
      .map(line => line.slice(1, -1)),
  )
}

describe('run-view event-kind labels', () => {
  it('labels only event kinds that have a server emitter (broker.* kinds are composed by the broker)', () => {
    const kinds = Object.keys(EVENT_KIND_LABELS).filter(k => !k.startsWith('broker.'))
    assert.ok(kinds.length > 40, `expected the label table to be populated, got ${kinds.length}`)
    const emitted = serverQuotedLiterals(kinds)
    const dead = kinds.filter(k => !emitted.has(k))
    assert.deepEqual(
      dead,
      [],
      `EVENT_KIND_LABELS keys with no src/server/** emitter: ${dead.join(', ')}`,
    )
  })

  it('formats unlabeled kinds through the generic fallback', () => {
    assert.equal(fmtEventKind('phase0.stage'), 'Recon stage')
    assert.equal(fmtEventKind('some_future.kind'), 'Some future kind')
  })
})

function round0Input(
  events: Round0DerivationInput['events'],
  endpoints = 0,
): Round0DerivationInput {
  const origins = ['https://a.example.test', 'https://b.example.test', 'https://c.example.test']
  return {
    assignment: {
      id: 'w0',
      phase: 'threat_model',
      status: 'running',
      stepId: null,
      sourceOrigins: origins,
    },
    detail: {
      run: { phase: 'threat_model', status: 'running', phase0CompletedAt: null },
      endpoints: Array.from({ length: endpoints }, (_, i) => ({
        origin: origins[0]!,
        method: 'GET',
        pathTemplate: `/r${i}`,
      })),
      exchangesSummary: [],
      threatModel: null,
    },
    events,
  }
}

describe('Round-0 stepper tracks only the stages phase0-recon emits', () => {
  it('maps static_ast to step 1 and host_fingerprint progress to step 2', () => {
    const stage = (s: string, hostsDone: number) => ({
      kind: 'phase0.stage',
      detail: { stage: s, hostsDone, hostsTotal: 3 },
    })
    assert.equal(
      deriveRound0PipelineState(round0Input([stage('static_ast', 0)])).activeStepIndex,
      0,
    )
    assert.equal(
      deriveRound0PipelineState(round0Input([stage('host_fingerprint', 2)])).activeStepIndex,
      1,
    )
  })

  it('treats retired stage names and retired phase0.* events as unknown (never steps 3-4)', () => {
    for (const retired of [
      'crawl_state_graph',
      'api_templates',
      'auth_privileged',
      'param_discovery',
    ]) {
      const state = deriveRound0PipelineState(
        round0Input([{ kind: 'phase0.stage', detail: { stage: retired } }], 4),
      )
      assert.equal(
        state.activeStepIndex,
        1,
        `retired stage ${retired} must use the unknown-stage fallback`,
      )
    }
    const base = deriveRound0PipelineState(round0Input([], 4))
    const withRetired = deriveRound0PipelineState(
      round0Input(
        [
          {
            kind: 'phase0.read_paged',
            detail: { origin: 'https://z.example.test', phase: 'template_api_paths' },
          },
          {
            kind: 'phase0.privileged_surface',
            detail: {
              origin: 'https://a.example.test',
              routes: [{ method: 'DELETE', pathTemplate: '/x' }],
            },
          },
          { kind: 'phase0.param_discovery', detail: {} },
        ],
        4,
      ),
    )
    assert.deepEqual(withRetired, base)
  })
})

describe('status labels', () => {
  // tsc enforces this table lists every canonical status exactly once.
  type CanonicalStatus =
    | ChainStepStatus
    | WorkerStatus
    | RunStatus
    | FindingDisplayStatus
    | CoverageStatus
    | ApprovalRequestStatus
  const CANONICAL: Record<CanonicalStatus, true> = {
    pending: true,
    ready: true,
    running: true,
    complete: true,
    blocked: true,
    tainted: true,
    canceled: true,
    infra_failed: true,
    turn_capped: true,
    nudged_out: true,
    rotated_partial: true,
    model_failure: true,
    queued: true,
    paused: true,
    waiting_approval: true,
    failed: true,
    waiting: true,
    budget_paused: true,
    stopped: true,
    confirmed: true,
    static_verified: true,
    needs_review: true,
    inconclusive: true,
    dismissed: true,
    reported: true,
    needs_follow_up: true,
    no_issue_found: true,
    ruled_out: true,
    not_applicable: true,
    untested: true,
    approved: true,
    denied: true,
    expired: true,
  }

  it('ST_LABEL has an explicit label for every canonical status, including every STEP_STATUS key', () => {
    const missing = [...Object.keys(CANONICAL), ...Object.keys(STEP_STATUS)].filter(
      s => !ST_LABEL[s],
    )
    assert.deepEqual(missing, [])
  })

  it('pending steps and approvals never read as awaiting verification; findings still do', () => {
    for (const scope of ['step', 'approval'] as const) {
      assert.doesNotMatch(stepLabel('pending', scope), /verification/i)
      assert.equal(stepLabel('turn_capped', scope), ST_LABEL.turn_capped)
    }
    assert.equal(stLabel('pending'), 'Awaiting verification')
  })
})
