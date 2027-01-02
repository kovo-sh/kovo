/**
 * TA4 M6: what ended a prove attempt is a closed type, read from typed fields.
 *   - every `AttemptDisposition` comes from structured codes; rewriting the `hint` prose never changes one;
 *   - the run's round ledger counts each live prove once under `coding_prove.attempt_disposition.<cause>`.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { join } from 'node:path'
import { describe, it } from 'node:test'
import {
  attemptDispositionOf,
  proveGapKindOf,
  type AttemptDisposition,
  type ProveOutcomeEvidence,
} from '../src/server/core/coverage/prove-outcome-classifier.ts'
import type { ProofScriptOutcome } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { REJECT_REASON_CODES } from '../src/server/core/ports/reject-reason-codes.ts'
import { AMBIGUOUS_PROBE_TAG_CODE } from '../src/server/verify/coding-prove/prove-probe-tag.ts'
import { proveSandboxMisuseOf } from '../src/server/verify/leads/reject-lattice.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { realRoundLedger, realScanRuntime } from './helpers/real-scan-seam.ts'

const reject = (e: Omit<ProveOutcomeEvidence, 'confirmed'>): ProveOutcomeEvidence => ({
  confirmed: false,
  ...e,
})
const premiseGap = (failedStage: string): ProveOutcomeEvidence =>
  reject({ reasonCode: 'missing_role_restriction_premise', failedStage })

const circuitCut = (scope: string, sentState: string, reasonCode: string): ProveOutcomeEvidence => {
  const gap = { gap: 'broker_circuit_open', scope, sentState }
  const witness = { kind: 'typed_fact', fact: { kind: 'control_or_budget_gap', gap } }
  return reject({ reasonCode, errorClass: 'http_error', rejectionFacts: { witness } })
}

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
    reject({ reasonCode: 'premise_conflict' }),
    reject({ reasonCode: 'round2_divergence' }),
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
  origin_outage: [
    circuitCut('origin', 'unsent', 'BROKER_CIRCUIT_OPEN'),
    circuitCut('origin', 'in_flight_or_sent', 'ws_BROKER_CIRCUIT_OPEN'),
    circuitCut('origin', 'unsent', 'settlement_transport_error'),
  ],
  env_failure: [
    // One route's own circuit is no origin outage; a code without its typed fact names no scope.
    circuitCut('route', 'unsent', 'BROKER_CIRCUIT_OPEN'),
    reject({ reasonCode: 'BROKER_CIRCUIT_OPEN', errorClass: 'http_error' }),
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

describe('coding_prove.attempt_disposition', () => {
  it('counts each live prove once and leaves its verdict untouched; a dry run counts nothing', async t => {
    const counters: string[] = []
    const counter = (name: string): void => void counters.push(name)
    const { origin } = await listenDisposable(t, (_req, res) => res.writeHead(500).end('{}'))
    const { runtime } = realScanRuntime(t, {
      origins: [origin],
      personas: [
        { handle: 'alice', tenantRef: 'org-a', authKind: 'bearer', secret: 'tokenOfAlice42' },
        { handle: 'bob', tenantRef: 'org-b', authKind: 'bearer', secret: 'tokenOfBob42' },
      ],
    })
    const settled: ProofScriptOutcome[] = []
    const srt: typeof runtime = {
      ...runtime,
      kernel: {
        ...runtime.kernel,
        runProofScript: async proof => {
          const outcome = await runtime.kernel.runProofScript(proof)
          settled.push(outcome)
          return outcome
        },
      },
    }
    const { kernel } = realRoundLedger(srt, origin, counter).rounds.runtimeFor('w1')
    const input = {
      oracle: 'tenancy_canary',
      script: `await kovo.setup(async () => {
          const json = { name: kovo.mint('victimCanary') }
          await kovo.user('alice').fetch('/api/items', { method: 'POST', json })
        })
        await kovo.probe(() => kovo.user('bob').fetch('/api/items/1'))`,
    }
    await kernel.runProofScript({ ...input, dryRun: true })
    assert.deepEqual(counters, [])
    settled.length = 0
    const returned = await kernel.runProofScript(input)
    assert.equal(returned.reasonCode, 'setup_rejected_non2xx')
    assert.deepEqual([returned], settled)
    assert.deepEqual(counters, ['coding_prove.attempt_disposition.setup_rejected'])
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
