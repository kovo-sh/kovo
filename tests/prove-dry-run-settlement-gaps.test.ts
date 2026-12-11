/**
 * Rung-1 (<5s, $0, no network): `kovo-run --prove <v8 family> --dry-run` refuses calls the kernel provably rejects,
 * through the real `CodingProveHost` dry run and the `kovo-run` renderer (exit 2, `dry_run_contract_gaps`, 0 sends):
 *   - single-hop `cross_surface_pivot` (as the oracle or as `--mode`): composite-DAG-only in the kernel;
 *   - a v8 family call with no literal denied-control role (static or dynamic role tags): fail-closed
 *     `missing_negative_control` in the kernel's control-legitimacy stage;
 *   - a `file_boundary` call whose literally tagged arms carry statically known, different HTTP methods: fail-closed
 *     `arm_method_mismatch` in the kernel's arm-shape check;
 *   - a v8 family with zero registry mode rows, or an explicit `--mode` naming none of its rows (never forwarded);
 * while a complete, controlled `dual_tenant_abac` call and a same-method `file_boundary` call stay `dry_run_ready`
 * (exit 0) and other oracles never gain a settlement gap (0 false gaps).
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import {
  KovoRunRecipeCards,
  renderProveRun,
} from '../src/server/engine/coding-swarm/kovo-run-render.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/index.ts'
import { v8DryRunSettlementGaps } from '../src/server/verify/coding-prove/prove-dry-run-settlement-gaps.ts'
import { proveHostTestPorts } from './helpers/prove-host-test-ports.ts'

function countingHost() {
  const sent: string[] = []
  const host = createCodingProveHost({
    ...proveHostTestPorts(),
    runId: 'dry-run-settlement-gaps',
    targetOrigin: 'http://127.0.0.1:9',
    personas: [
      { id: 'alice', tenant: 't-a', role: 'member', authenticated: true },
      { id: 'bob', tenant: 't-b', role: 'member', authenticated: true },
    ],
    send: async (_p, req) => {
      sent.push(req.url)
      return { status: 200, headers: {}, body: '{}' }
    },
  })
  return { host, sent }
}

const get = (role: string): string => `await kovo.get('alice', '/fixture-a/x', { role: '${role}' })`

async function dryRun(oracle: string, script: string, mode?: string) {
  const { host, sent } = countingHost()
  const input = { oracle, script, ...(mode === undefined ? {} : { mode }) }
  const out = await host.runProofScript(input, { dryRun: true })
  const req = { oracle, dryRun: true, ...(mode === undefined ? {} : { mode }) }
  const rendered = renderProveRun(req, out, new KovoRunRecipeCards())
  return { out, rendered, view: JSON.parse(rendered.text) as Record<string, unknown>, sent }
}

describe('--dry-run settlement gaps of kernel v8 families', () => {
  it('refuses single-hop cross_surface_pivot with exit 2 and the composite-DAG hint', async () => {
    const { out, rendered, view, sent } = await dryRun('cross_surface_pivot', get('probe'))
    assert.equal(out.reasonCode, 'dry_run_contract_gaps')
    assert.equal(rendered.exitCode, 2)
    assert.equal(view.ready, false)
    const checklist = (view.checklist as string[]).join('\n')
    assert.match(checklist, /--prove cross_surface_pivot is composite-only/)
    assert.match(checklist, /cross_surface_pivot_requires_composite_dag/)
    assert.match(checklist, /Fix: prove the terminal hop's own impact/)
    assert.equal(sent.length, 0, 'a dry run never sends')
  })

  it('refuses --mode cross_surface_pivot on a v8 family', async () => {
    const script = [get('baselineDeniedControl'), get('primeAction'), get('bledAccess')].join('\n')
    const { rendered, view } = await dryRun('dual_tenant_abac', script, 'cross_surface_pivot')
    assert.equal(rendered.exitCode, 2)
    assert.match((view.checklist as string[])[1]!, /--mode cross_surface_pivot is composite-only/)
  })

  it('refuses a control-less dual_tenant_abac call, even with dynamic role tags', async () => {
    const dynamic = `const r = ['primeAction', 'bledAccess']\nfor (const role of r) await kovo.get('alice', '/x', { role })`
    for (const script of [[get('primeAction'), get('bledAccess')].join('\n'), dynamic]) {
      const { out, rendered, view } = await dryRun('dual_tenant_abac', script)
      assert.equal(out.reasonCode, 'dry_run_contract_gaps', script)
      assert.equal(rendered.exitCode, 2)
      const head = (view.checklist as string[])[1]!
      assert.match(head, /control-less dual_tenant_abac/)
      assert.match(head, /missing_negative_control/)
      assert.match(head, /role:'baselineDeniedControl' \(mode cross_tenant_cache_bleed\)/)
    }
    // A named mode narrows the hint to its own control role.
    const { view } = await dryRun('dual_tenant_abac', get('batchRequest'), 'batch_partial_authz')
    const head = (view.checklist as string[])[1]!
    assert.match(head, /role:'singleForeignControlDenied' \(mode batch_partial_authz\)/)
    assert.doesNotMatch(head, /sourceControlDenied/)
  })

  it('keeps a controlled dual_tenant_abac call ready (exit 0), a registry synonym counting as the control', async () => {
    for (const control of ['baselineDeniedControl', 'baselineControlExchangeId']) {
      const script = [get(control), get('primeAction'), get('bledAccess')].join('\n')
      const { out, rendered } = await dryRun('dual_tenant_abac', script)
      assert.equal(out.reasonCode, 'dry_run_ready', control)
      assert.equal(rendered.exitCode, 0)
    }
  })

  it('never adds a settlement gap to non-v8 oracles', () => {
    const tags = new Set(['probe'])
    assert.deepEqual(v8DryRunSettlementGaps({ oracle: 'bola', script: '' }, tags), [])
    assert.deepEqual(
      v8DryRunSettlementGaps({ oracle: 'unknown_oracle', mode: 'x', script: '' }, tags),
      [],
    )
  })

  it('refuses a v8 family with zero mode rows or an unregistered --mode (fail closed)', async () => {
    const tags = new Set(['cleanControl', 'differentialProbe'])
    const [zero] = v8DryRunSettlementGaps({ oracle: 'economic_conservation', script: '' }, tags)
    assert.match(zero ?? '', /economic_conservation registers no mode row/)
    const unknown = { oracle: 'parser_cache_differential', mode: 'cache_poisoning', script: '' }
    assert.match(
      v8DryRunSettlementGaps(unknown, tags)[0] ?? '',
      /parser_differential \| cache_primed/,
    )
    const script = [get('cleanControl'), get('differentialProbe')].join('\n')
    const bad = await dryRun('parser_cache_differential', script, 'cache_poisoning')
    assert.equal(bad.out.reasonCode, 'dry_run_contract_gaps')
    assert.equal(bad.rendered.exitCode, 2)
    const good = await dryRun('parser_cache_differential', script, 'parser_differential')
    assert.equal(good.out.reasonCode, 'dry_run_ready', good.out.hint ?? '')
  })
})

describe('--dry-run arm_method_mismatch preflight (file_boundary)', () => {
  const sentinel = "const s = kovo.mint('fsSentinel', { webRoot: '/srv/fixture-c' })"
  const arm = (verb: string, name: string, role: string): string =>
    `await kovo.${verb}('alice', '/fixture-c/files', { query: { name: ${name} }, role: '${role}' })`
  const script = (variantArm: string): string =>
    [
      sentinel,
      arm('get', "'readme.txt'", 'baseline'),
      arm('get', "'notes.txt'", 'benignControl'),
      variantArm,
    ].join('\n')

  it('flags mismatched arm methods before any send (exit 2) and names each arm method', async () => {
    const variants = [
      arm('post', "'../../..' + s.path", 'variant'),
      `await kovo.http('alice', 'POST /fixture-c/files', { query: { name: s.path }, role: 'variant' })`,
      `await kovo.http('alice', { method: 'post', url: '/fixture-c/files', role: 'variant' })`,
    ]
    for (const v of variants) {
      const { out, rendered, view, sent } = await dryRun('file_boundary', script(v))
      assert.equal(out.reasonCode, 'dry_run_contract_gaps', v)
      assert.equal(rendered.exitCode, 2)
      const checklist = (view.checklist as string[]).join('\n')
      assert.match(checklist, /settlement gap: arm_method_mismatch/)
      assert.match(checklist, /role:'baseline' GET, role:'benignControl' GET, role:'variant' POST/)
      assert.equal(sent.length, 0, 'a dry run never sends')
    }
  })

  it('passes when every arm shares the method (exit 0), and never guesses from dynamic tags', async () => {
    const same = await dryRun('file_boundary', script(arm('get', "'../../..' + s.path", 'variant')))
    assert.equal(same.out.reasonCode, 'dry_run_ready')
    assert.equal(same.rendered.exitCode, 0)
    const dynamic = [
      sentinel,
      "for (const [m, role] of [['get', 'baseline'], ['get', 'benignControl'], ['post', 'variant']])",
      "  await kovo[m]('alice', '/fixture-c/files', { role })",
    ].join('\n')
    const tags = new Set(['baseline', 'benignControl', 'variant'])
    assert.deepEqual(v8DryRunSettlementGaps({ oracle: 'file_boundary', script: dynamic }, tags), [])
    // Write mode compares only benignControl vs variant: a lone mismatching baseline tag is not an arm there.
    const write = [
      arm('get', "'a'", 'baseline'),
      arm('post', "'b'", 'benignControl'),
      arm('post', "'c'", 'variant'),
    ]
    const gaps = v8DryRunSettlementGaps(
      { oracle: 'file_boundary', mode: 'out_of_root_write', script: write.join('\n') },
      tags,
    )
    assert.deepEqual(gaps, [])
  })
})
