/**
 * Gate F-E2 (Council c90 M2-D), Rung 1 (< 5s, $0, no network): the real `--prove` preflight is the only static check a
 * worker needs, so no `--dry-run` ceremony turn is ever required before a proof.
 *   1. 0 false preflight refusals: a confirmable script corpus (`kovo.matrix` planted + `mode: 'read'`,
 *      a plain stored `compute_expr`, a helper-wrapped `dual_tenant_abac` proof, `user.loginAs`, a declared
 *      `kovo.chain()` under a composite-only family) reaches a round through the real `CodingProveHost`;
 *   2. real preflight errors are still refused before any request: a called `r.text()`, a syntax error, an undefined
 *      global, an invalid `--mode` / `--args`, and a composite-only family (`--prove` or v8 `--mode`) on a chain-less
 *      script;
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

const PLANTED_MATRIX =
  "await kovo.matrix({ template: { url: '/items/{{id}}' }, owner: 'alice', rows: [{ id: 1 }] })"
const READ_MATRIX =
  "await kovo.matrix({ mode: 'read', owner: 'alice', create: { request: { method: 'POST', url: '/items', " +
  "json: { title: '{{victimCanary}}' } }, bind: { id: '/id' }, beforeRead: { url: '/items/{{id}}' } }, " +
  "template: { url: '/items/{{id}}' } })"
const STORED_COMPUTE = [
  "const [a, b] = [kovo.mint('mathChallenge'), kovo.mint('mathChallenge')]",
  "await kovo.http('alice', '/n/1', { role: 'afterRead' })",
  'for (const v of [a.benign, a.expr, b.expr]) {',
  "  await kovo.http('alice', '/n', { method: 'POST', json: { t: v } })",
  "  await kovo.http('alice', '/n/1', { role: 'afterRead' })",
  '}',
].join('\n')
const HELPER_WRAPPED_ABAC = [
  'const as = (persona, method, url, role, json) => kovo.http(persona, { method, url, role, ...(json ? { json } : {}) })',
  "await as('alice', 'GET', '/fixture-a/items/9', 'singleForeignControlDenied')",
  "await as('alice', 'POST', '/fixture-a/items/batch', 'batchRequest', { ids: ['3', '9'] })",
].join('\n')
const AUTH_HANDSHAKE = [
  "const s = await kovo.users.anon.loginAs({ label: 'ext-1', steps: [{ request: " +
    "{ method: 'GET', url: '/auth/login' }, capture: { kind: 'set_cookie' } }] })",
  "await kovo.http(s.id, '/notes/1', { role: 'probe' })",
].join('\n')
const SINGLE_HOP = "await kovo.http('bob', '/fixture-a/x', { role: 'probe' })"
const DECLARED_CHAIN = [
  'kovo.chain()',
  "const leak = await kovo.http('anonymous', '/fixture-a/leak')",
  'kovo.hop(leak)',
].join('\n')

const CONFIRMABLE: readonly Case[] = [
  ['kovo.matrix planted', { oracle: 'tenancy_canary', mode: 'read', script: PLANTED_MATRIX }],
  ["kovo.matrix mode: 'read'", { oracle: 'tenancy_canary', mode: 'read', script: READ_MATRIX }],
  ['stored compute_expr', { oracle: 'compute_expr', mode: 'stored', script: STORED_COMPUTE }],
  [
    'helper-wrapped dual_tenant_abac',
    { oracle: 'dual_tenant_abac', mode: 'batch_partial_authz', script: HELPER_WRAPPED_ABAC },
  ],
  ['user.loginAs', { oracle: 'tenancy_canary', mode: 'read', script: AUTH_HANDSHAKE }],
  [
    'declared kovo.chain() under a composite-only family',
    { oracle: 'cross_surface_pivot', script: DECLARED_CHAIN },
  ],
]

const REFUSED: ReadonlyArray<readonly [label: string, input: ProofScriptInput, code: string]> = [
  [
    'a called r.text()',
    { oracle: 'tenancy_canary', script: "const r = await kovo.http('bob', '/a')\nr.text()" },
    'sandbox_api_misuse',
  ],
  [
    'a syntax error',
    { oracle: 'tenancy_canary', script: "await kovo.http('bob', '/a'" },
    'script_error',
  ],
  [
    'an undefined global',
    { oracle: 'tenancy_canary', script: "await kovo.http('bob', '/a')\nawait fetchIt('/b')" },
    'preflight_undefined_global',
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
  [
    'a composite-only --prove on a chain-less script',
    { oracle: 'cross_surface_pivot', script: SINGLE_HOP },
    'oracle_requires_composite_dag',
  ],
  [
    'a composite-only v8 --mode on a chain-less script',
    { oracle: 'dual_tenant_abac', mode: 'cross_surface_pivot', script: SINGLE_HOP },
    'oracle_requires_composite_dag',
  ],
]

describe('F-E2: the real --prove preflight never falsely refuses a confirmable script', () => {
  for (const [label, input] of CONFIRMABLE) {
    it(`${label}: reaches a round (no preflight refusal, >= 1 request sent)`, async () => {
      const { host, sent } = countingHost()
      const out = await host.runProofScript(input)
      assert.notEqual(out.preflightRefused, true, `${out.reasonCode}: ${out.hint ?? ''}`)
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
        /\n- submit: `kovo-run --prove \w+ \[--mode <mode>\] <<'EOF' \.\.\. EOF`\n/,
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
