/**
 * TA4 M6: what ended a prove attempt and whether the run has a code graph are closed types, read from typed fields.
 *   - every `AttemptDisposition` comes from structured codes; rewriting the `hint` prose never changes one;
 *   - the run's round ledger counts each live prove once under `coding_prove.attempt_disposition.<cause>`;
 *   - `readCodeGraphIndex` and the frontier keep `pending`, `unavailable`, `unreadable` and `ready` apart.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, it, type TestContext } from 'node:test'
import {
  attemptDispositionOf,
  proveGapKindOf,
  type AttemptDisposition,
  type ProveOutcomeEvidence,
} from '../src/server/core/coverage/prove-outcome-classifier.ts'
import { RunSurfaceLedger } from '../src/server/core/coverage/run-surface-ledger.ts'
import type { ProofScriptOutcome } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { REJECT_REASON_CODES } from '../src/server/core/ports/reject-reason-codes.ts'
import {
  CodeGraphFrontier,
  type GraphAvailability,
} from '../src/server/engine/coding-swarm/code-graph-frontier.ts'
import {
  readCodeGraphIndex,
  stageCodeGraph,
} from '../src/server/engine/coding-swarm/code-graph-plane.ts'
import { RunRoundLedger } from '../src/server/engine/coding-swarm/run-round-ledger.ts'
import { RunSurfaceAdapter } from '../src/server/engine/coding-swarm/seam-surface-adapter.ts'
import {
  CODE_GRAPH_DB_FILE,
  CODE_GRAPH_SUMMARY_FILE,
} from '../src/server/engine/coding-swarm/shared-plane-readme.ts'
import { UNRECORDED_TURN0 } from '../src/server/observability/turn0-timeline.ts'
import { AMBIGUOUS_PROBE_TAG_CODE } from '../src/server/verify/coding-prove/prove-probe-tag.ts'
import { proveSandboxMisuseOf } from '../src/server/verify/leads/reject-lattice.ts'

const reject = (e: Omit<ProveOutcomeEvidence, 'confirmed'>): ProveOutcomeEvidence => ({
  confirmed: false,
  ...e,
})
const premiseGap = (failedStage: string): ProveOutcomeEvidence =>
  reject({ reasonCode: 'missing_role_restriction_premise', failedStage })

const CASES: Readonly<Record<AttemptDisposition, readonly ProveOutcomeEvidence[]>> = {
  preflight_misuse: [
    reject({ reasonCode: 'invalid_args', failedStage: 'invalid_args', preflightRefused: true }),
    reject({ reasonCode: 'oracle_not_routable', preflightRefused: true }),
    reject({ reasonCode: 'dry_run_contract_gaps', failedStage: 'dry_run' }),
  ],
  runtime_misuse: [
    reject({ reasonCode: 'script_error', errorClass: 'script_error' }),
    reject({
      reasonCode: 'invalid_base64',
      failedStage: 'sandbox_api_misuse',
      errorClass: 'script_error',
    }),
    reject({ reasonCode: 'off_scope_origin', errorClass: 'http_error' }),
    reject({ reasonCode: 'universal_no_candidate' }),
    premiseGap('self_role_grant.premise_unbound'),
  ],
  causal_ambiguity: [
    reject({ reasonCode: 'ambiguous_multi_oracle' }),
    reject({ reasonCode: AMBIGUOUS_PROBE_TAG_CODE, failedStage: AMBIGUOUS_PROBE_TAG_CODE }),
    reject({ reasonCode: 'selector_undecodable' }),
  ],
  setup_rejected: [
    reject({ reasonCode: 'setup_rejected_non2xx' }),
    reject({ reasonCode: 'setup_prg_readback_missing' }),
    premiseGap('self_role_grant.premise_writer_elevated'),
  ],
  canary_missing: [
    reject({ reasonCode: 'missing_host_victim_canary' }),
    reject({ reasonCode: 'victim_canary_handle_not_transmitted' }),
  ],
  throttled: [
    reject({ reasonCode: 'throttled_429' }),
    reject({ reasonCode: 'BROKER_THROTTLED', errorClass: 'http_error' }),
    reject({ reasonCode: 'ws_BROKER_THROTTLED', errorClass: 'http_error' }),
  ],
  env_failure: [
    reject({ reasonCode: 'ECONNRESET', errorClass: 'http_error' }),
    reject({ reasonCode: 'sandbox_timeout', errorClass: 'sandbox_timeout' }),
    reject({ reasonCode: 'fork_unavailable', errorClass: 'script_error' }),
    reject({ reasonCode: 'run_aborted', errorClass: 'script_error' }),
    reject({ reasonCode: 'infra_unavailable', failedStage: 'probe_not_ok' }),
    reject({ reasonCode: 'no_attacker_tenant' }),
    // The host refused before any realm opened, but the script broke nothing.
    reject({ reasonCode: 'x', errorClass: 'sandbox_timeout', preflightRefused: true }),
    // A confirmation the host attested no receipt for.
    { confirmed: true },
  ],
  settled: [
    { confirmed: true, receiptId: 'r1' },
    reject({ reasonCode: 'enforced_control' }),
    reject({ reasonCode: 'tenancy_canary_rejected' }),
    reject({ reasonCode: 'a_forwarded_kernel_token' }),
    premiseGap('kernel'),
    reject({ reasonCode: 'dry_run_ready', failedStage: 'dry_run' }),
  ],
}

/** Prose that names every other cause: a classifier reading it would move. */
const MISLEADING_HINTS = [
  '',
  'throttled_429: rate limited, retry later',
  'setup_rejected_non2xx: the canary is missing',
  'sandbox_api_misuse: ambiguous_probe_tag',
  'ECONNREFUSED infra_unavailable confirmed',
]

describe('AttemptDisposition', () => {
  for (const [want, evidence] of Object.entries(CASES))
    it(`${want} is read from structured fields, never from the hint`, () => {
      for (const e of evidence) {
        assert.equal(attemptDispositionOf(e), want, JSON.stringify(e))
        for (const hint of MISLEADING_HINTS) {
          const hinted = { ...e, hint }
          assert.equal(attemptDispositionOf(hinted), want, JSON.stringify(hinted))
        }
      }
    })

  it('names a cause for every host-minted code the gap kind calls host_unarmed', () => {
    let unarmed = 0
    for (const reasonCode of REJECT_REASON_CODES) {
      const e = reject({ reasonCode })
      if (proveGapKindOf(e) !== 'host_unarmed') continue
      unarmed += 1
      assert.notEqual(attemptDispositionOf(e), 'settled', reasonCode)
    }
    assert.ok(unarmed > 0)
  })

  it('splits sandbox refusals exactly as the reject lattice does', () => {
    for (const code of ['browser_unavailable', 'burst_arm_unstable', 'live_page_timeout']) {
      const { environment, reasonCode } = proveSandboxMisuseOf(code)
      const got = attemptDispositionOf(reject({ reasonCode, errorClass: 'script_error' }))
      assert.equal(got, environment ? 'env_failure' : 'runtime_misuse', code)
    }
  })
})

const TARGET = 'http://127.0.0.1:9'
const adapterOver = (counter: (name: string) => void): RunSurfaceAdapter =>
  new RunSurfaceAdapter({
    target: TARGET,
    ledger: new RunSurfaceLedger(),
    counter,
    personas: [],
    onAnomaly: () => {},
  })

describe('coding_prove.attempt_disposition', () => {
  it('counts each live prove once and leaves its verdict untouched; a dry run counts nothing', async () => {
    const counters: string[] = []
    const counter = (name: string): void => void counters.push(name)
    const outcome: ProofScriptOutcome = {
      confirmed: false,
      oracle: 'tenancy_canary',
      round: 1,
      failedStage: 'setup_rejected_non2xx',
      reasonCode: 'setup_rejected_non2xx',
      hint: 'throttled_429',
    }
    type Deps = ConstructorParameters<typeof RunRoundLedger>[0]
    const ledger = new RunRoundLedger({
      srt: { kernel: { runProofScript: async () => outcome } },
      liveness: { classifyProve: (o: ProofScriptOutcome) => o },
      routeLedger: adapterOver(() => {}),
      receiptCapsules: { recordReject: () => {} },
      refusedWrites: { settleProveHops: () => {} },
      provesRun: { authz: 0, nonAuthz: 0 },
      spillRouteCoverage: () => {},
      counter,
    } as unknown as Deps)
    const { kernel } = ledger.runtimeFor('w1')
    const input = { oracle: 'tenancy_canary', script: '' }
    await kernel.runProofScript({ ...input, dryRun: true })
    assert.deepEqual(counters, [])
    assert.deepEqual(await kernel.runProofScript(input), outcome)
    assert.deepEqual(counters, ['coding_prove.attempt_disposition.setup_rejected'])
  })
})

const RECORDED = 'coding_swarm.code_graph.availability_recorded'

function tmp(t: TestContext): string {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-m6-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

/** The plane's typed read, and the counters a run's adapter records over two coverage reads of it. */
function readTwice(plane: string): { read: GraphAvailability; recorded: string[]; files: unknown } {
  const counters: string[] = []
  const adapter = adapterOver(name => void counters.push(name))
  adapter.bindCodeGraph(() => readCodeGraphIndex(plane, () => {}))
  adapter.coverage()
  const files = adapter.coverage().unvisited_graph_files
  return { read: readCodeGraphIndex(plane, () => {}), recorded: counters, files }
}

const build = (repo: string, plane: string): Promise<void> =>
  stageCodeGraph(repo, plane, () => {}, new AbortController().signal, UNRECORDED_TURN0)

describe('GraphAvailability', () => {
  it('unavailable: a run without a repository and a failed build are told apart', async t => {
    const bare = readTwice(tmp(t))
    assert.deepEqual(bare.read, { kind: 'unavailable', reason: 'no_repository' })
    assert.deepEqual(bare.recorded, [RECORDED, `${RECORDED}.unavailable.no_repository`])
    assert.equal(bare.files, null)

    const plane = tmp(t)
    mkdirSync(join(plane, CODE_GRAPH_DB_FILE)) // the build cannot publish over a directory
    writeFileSync(join(plane, CODE_GRAPH_DB_FILE, 'x'), '')
    const repo = tmp(t)
    writeFileSync(join(repo, 'a.ts'), 'export {}\n')
    await build(repo, plane)
    const failed = readTwice(plane)
    assert.deepEqual(failed.read, { kind: 'unavailable', reason: 'build_failed' })
    assert.deepEqual(failed.recorded, [RECORDED, `${RECORDED}.unavailable.build_failed`])
    assert.equal(failed.files, null)
  })

  it('unreadable: a corrupt build mark and a corrupt graph are never taken for no graph', t => {
    const mark = tmp(t)
    writeFileSync(join(mark, 'code-graph.status.json'), '{')
    const index = tmp(t)
    writeFileSync(join(index, CODE_GRAPH_SUMMARY_FILE), '# code graph\n')
    for (const [plane, reason] of [
      [mark, 'status_unreadable'],
      [index, 'index_unreadable'],
    ] as const) {
      const got = readTwice(plane)
      assert.deepEqual(got.read, { kind: 'unreadable', reason })
      assert.deepEqual(got.recorded, [RECORDED, `${RECORDED}.unreadable.${reason}`])
      assert.equal(got.files, null)
    }
  })

  it('pending then ready: a building graph is asked for again, each state recorded once', async t => {
    const repo = tmp(t)
    writeFileSync(join(repo, 'a.ts'), 'export {}\n')
    const plane = tmp(t)
    const counters: string[] = []
    const frontier = new CodeGraphFrontier(name => void counters.push(name))
    assert.equal(frontier.unvisited(new Set()), null)
    assert.deepEqual(counters, [], 'an unbound frontier has read nothing')
    frontier.bind(() => readCodeGraphIndex(plane, () => {}))
    const building = build(repo, plane) // marks the plane `pending` before its first await
    assert.deepEqual(
      readCodeGraphIndex(plane, () => {}),
      { kind: 'pending' },
    )
    assert.equal(frontier.unvisited(new Set()), null)
    assert.equal(frontier.unvisited(new Set()), null)
    assert.deepEqual(counters, [RECORDED, `${RECORDED}.pending`])
    await building
    assert.deepEqual(
      readCodeGraphIndex(plane, () => {}),
      {
        kind: 'ready',
        index: { sources: [{ path: 'a.ts', coverage: { kind: 'indexed' } }], handlers: [] },
      },
    )
    assert.deepEqual(frontier.unvisited(new Set())?.files, ['a.ts'])
    assert.deepEqual(frontier.unvisited(new Set(['a.ts']))?.files, [])
    assert.deepEqual(counters.slice(2), [RECORDED, `${RECORDED}.ready`])
  })
})

describe('static guards', () => {
  for (const script of ['check-no-semantic-regex.ts', 'check-no-oss-vuln-leaks.mts'])
    it(`${script} passes`, () => {
      const env = { ...process.env }
      delete env['NODE_TEST_CONTEXT']
      const r = spawnSync(process.execPath, [join('scripts', script)], { encoding: 'utf8', env })
      assert.equal(r.status, 0, `${r.stdout}\n${r.stderr}`)
    })
})
