/**
 * Gate F-E2 (Council c90 M2-D), Rung 1 (< 5s, $0, no network): the real `--prove` preflight is the only static check a
 * worker needs, so no `--dry-run` ceremony turn is ever required before a proof.
 *   1. 0 false preflight refusals: a confirmable script corpus (a plain stored `compute_expr`, a helper-wrapped
 *      `dual_tenant_abac` proof, `user.loginAs`, a multi-step script under a composite-only family) reaches a
 *      round through the real `CodingProveHost`;
 *   2. real preflight errors are still refused before any request: a syntax error and an invalid `--mode` / `--args`
 *      (call-shape and V8 compile facts only; SDK misuse and composite-only families are runtime / kernel facts);
 *   3. no model-facing surface nudges a `--dry-run` turn, while zero-egress `--help` for audit workers and the
 *      historical `PROVE_DRY_RUN_STAGE` decoding stay intact.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { reachedNoProveRound } from '../src/server/core/coverage/prove-outcome-classifier.ts'
import {
  PROVE_DRY_RUN_STAGE,
  type ProofScriptInput,
} from '../src/server/core/ports/kovo-scan-runtime.ts'
import {
  isZeroEgressKovoRun,
  renderKovoRunDiscoveryLine,
  KOVO_SDK_DOCS,
  renderKovoRunHelp,
} from '../src/server/engine/coding-swarm/kovo-run-render.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/index.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'

const ORIGIN = 'http://127.0.0.1:9'
const SEED_MARKER = 'kovo_seed_marker_0123456789abcdef'

/** A zero-egress three-tenant host: every send is counted and answered 404 (the round runs, nothing confirms). */
function countingHost() {
  const sent = { count: 0 }
  const host = createCodingProveHost({
    ...proveHostTestPorts(),
    runId: 'c90-fe2-preflight',
    targetOrigin: ORIGIN,
    personas: attestedPersonas([
      {
        id: 'alice',
        tenant: 't-a',
        role: 'member',
        authenticated: true,
        seedMarkers: [SEED_MARKER],
        routingHeaders: {},
      },
      { id: 'bob', tenant: 't-b', role: 'member', authenticated: true, routingHeaders: {} },
      { id: 'carol', tenant: 't-c', role: 'member', authenticated: true, routingHeaders: {} },
    ]),
    send: async () => {
      sent.count++
      return { status: 404, headers: { 'content-type': 'application/json' }, body: '{}' }
    },
  })
  return { host, sent }
}

type Case = readonly [label: string, input: ProofScriptInput]

const STORED_COMPUTE = [
  "const m = kovo.mint('mathChallenge')",
  "const render = () => kovo.user('alice').fetch('/n/1')",
  "const store = t => kovo.user('alice').fetch('/n', { method: 'POST', json: { t } })",
  'await kovo.setup(render)',
  'await kovo.control(() => store(m.benign))',
  "await kovo.control('afterRead', render)",
  'await kovo.probe(() => store(m.expr), { after: render })',
].join('\n')
const HELPER_WRAPPED_ABAC = [
  'const as = async (persona, method, url, role, json) =>',
  '  await kovo.control(role, () => kovo.user(persona).fetch(url, { method, ...(json ? { json } : {}) }))',
  "await as('alice', 'POST', '/fixture-a/items/batch', 'singleForeignControlDenied', { ids: ['9'] })",
  "await as('alice', 'POST', '/fixture-a/items/batch', 'batchRequest', { ids: ['3', '9'] })",
].join('\n')
const AUTH_HANDSHAKE = [
  "const s = await kovo.users.anon.loginAs({ label: 'ext-1', steps: [{ request: " +
    "{ method: 'GET', url: '/auth/login' }, capture: { kind: 'set_cookie' } }] })",
  "await kovo.probe(() => kovo.user(s.id).fetch('/notes/1'))",
].join('\n')
const SINGLE_HOP = "await kovo.probe(() => kovo.user('bob').fetch('/fixture-a/x'))"
const LEAKED_TOKEN = [
  "const leak = await kovo.user('anonymous').fetch('/fixture-a/leak')",
  "await kovo.user('bob').fetch('/fixture-a/act?token=' + (await leak.text()))",
].join('\n')

const CONFIRMABLE: readonly Case[] = [
  ['stored compute_expr', { oracle: 'compute_expr', mode: 'stored', script: STORED_COMPUTE }],
  [
    'helper-wrapped dual_tenant_abac',
    { oracle: 'dual_tenant_abac', mode: 'batch_partial_authz', script: HELPER_WRAPPED_ABAC },
  ],
  ['user.loginAs', { oracle: 'tenancy_canary', mode: 'read', script: AUTH_HANDSHAKE }],
  [
    'a multi-step script under a composite-only family',
    { oracle: 'cross_surface_pivot', script: LEAKED_TOKEN },
  ],
]

const REFUSED: ReadonlyArray<readonly [label: string, input: ProofScriptInput, code: string]> = [
  [
    'a syntax error',
    { oracle: 'tenancy_canary', script: "await kovo.user('bob').fetch('/a'" },
    'script_error',
  ],
  [
    'an invalid --mode',
    { oracle: 'tenancy_canary', mode: 'nope', script: SINGLE_HOP },
    'invalid_mode',
  ],
  [
    'non-object --args',
    { oracle: 'tenancy_canary', script: SINGLE_HOP, args: [1] as never },
    'invalid_args',
  ],
]

describe('F-E2: the real --prove preflight never falsely refuses a confirmable script', () => {
  for (const [label, input] of CONFIRMABLE) {
    it(`${label}: reaches a round (no preflight refusal, >= 1 request sent)`, async () => {
      const { host, sent } = countingHost()
      const out = await host.runProofScript(input)
      assert.notEqual(out.preflightRefused, true, `${out.reasonCode}: ${out.hint ?? ''}`)
      assert.notEqual(out.reasonCode, 'sandbox_api_misuse', out.hint ?? '')
      assert.ok(sent.count > 0, `${label}: no request sent (${out.reasonCode})`)
      assert.equal(reachedNoProveRound(out), false, String(out.reasonCode))
    })
  }
})

describe('F-E2: real preflight errors are still refused with 0 requests', () => {
  for (const [label, input, code] of REFUSED) {
    it(`${label}: ${code}`, async () => {
      const { host, sent } = countingHost()
      const out = await host.runProofScript(input)
      assert.equal(out.preflightRefused, true, out.hint ?? '')
      assert.equal(out.reasonCode, code, out.hint ?? '')
      assert.equal(out.confirmed, false)
      assert.equal(sent.count, 0)
    })
  }
})

describe('F-E2: no --dry-run ceremony nudge; --help + historical PROVE_DRY_RUN_STAGE intact', () => {
  it('the discovery line, kovo-run --help and every oracle doc name no --dry-run step', () => {
    assert.doesNotMatch(renderKovoRunDiscoveryLine(), /dry-run/)
    for (const oracle of [
      'cross_tenant_read',
      'compute_expr',
      'dual_tenant_abac',
      'cross_surface_pivot',
    ]) {
      const doc = KOVO_SDK_DOCS[`oracles/${oracle}.md`]?.()
      assert.ok(doc !== undefined, oracle)
      assert.doesNotMatch(doc, /--dry-run/, oracle)
      assert.match(
        doc,
        /\n- submit: `kovo-run --oracle \w+ \[--mode <mode>\] <<'EOF' \.\.\. EOF`\n/,
        oracle,
      )
    }
    const flagLine = renderKovoRunHelp()
      .split('\n')
      .find(l => l.startsWith('  --dry-run:'))
    assert.ok(flagLine, 'the flag stays documented')
    assert.match(flagLine, /never a required step/)
  })

  it('audit workers keep zero-egress --help; a real --prove is never zero-egress', () => {
    assert.equal(isZeroEgressKovoRun(['--help']), true)
    assert.equal(isZeroEgressKovoRun(['--oracle', 'tenancy_canary', '--help']), true)
    assert.equal(isZeroEgressKovoRun(['--prove', 'tenancy_canary', '--help']), true)
    assert.equal(isZeroEgressKovoRun(['--prove', 'tenancy_canary']), false)
  })

  it('a recorded PROVE_DRY_RUN_STAGE outcome still decodes as no prove round', () => {
    const recorded = {
      confirmed: false,
      oracle: 'tenancy_canary',
      round: 1,
      failedStage: PROVE_DRY_RUN_STAGE,
      reasonCode: 'dry_run_ready',
    }
    assert.equal(reachedNoProveRound(recorded), true)
  })
})
