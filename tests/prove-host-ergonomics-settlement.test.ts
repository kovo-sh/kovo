/**
 * Rung-1 (<5s, `$0`, no network) pins for the prove-host ergonomics + single-settlement contract:
 *   - canary-ranked `beforeRead`: an untagged write / delete readback prefers the earlier owner 2xx read echoing the
 *     bound victim canary (`coding_prove.before_read.canary_matched`), and anchor / target-mismatch facts name the
 *     anchor step, bound id, anchor id keys, probe-targeted ids and owner canary echoes;
 *   - frozen `kovo.state` in proving rounds (snapshot readable, writes round-local, explore file untouched);
 *   - `kovo.matrix(personas, values, fn)` sweeps every combination in one explore round (a failing cell never rejects);
 *   - `kovo.bind({ control, guardAnchor, guardScope })` aliases reach settlement, and a mounted repo auto-resolves the
 *     probe operation's verified route guard ONLY when its body has a live deny exit (clean twin: 0 FP);
 *   - single settlement: a host-confirmed receipt persists via `persistHostConfirmedReceipt` (sub-class verbatim) and
 *     never reaches a `verifyFinding` re-replay.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, it, type TestContext } from 'node:test'
import type {
  ProofScriptOutcome,
  RuntimeHttpRequest,
} from '../src/server/core/ports/kovo-scan-runtime.ts'
import type { HostConfirmedProofReceipt } from '../src/server/engine/coding-swarm/seam-host-receipt.ts'
import { createSeamKernelPort } from '../src/server/engine/coding-swarm/seam-kernel-port.ts'
import { camGuardAnchorPortOf } from '../src/server/discovery/audit/cam-guard-anchor-verifier.ts'
import type { BoundKernel, IntraTenantRbacInput } from '../src/server/kernel/index.ts'
import { CodingProveHost, createCodingProveHost } from '../src/server/verify/coding-prove/index.ts'
import {
  adoptRecordedValue,
  applyProveBindCall,
  newProveRoundBindings,
} from '../src/server/verify/coding-prove/prove-explicit-bindings.ts'
import type { ProveGuardAnchorPort } from '../src/server/verify/coding-prove/prove-host-core.ts'
import {
  settleProveIntraTenantRbac,
  type ProveRbacSettlementDeps,
} from '../src/server/verify/coding-prove/prove-rbac-settlement.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import {
  selectOwnerReadbacks,
  TENANCY_ANCHOR_DIAG_COUNTERS,
  tenancyAnchorFactsNote,
} from '../src/server/verify/coding-prove/prove-tenant-choreography.ts'
import { createHostFactLog } from '../src/server/verify/coding-prove/support/host-tenancy-helpers.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'

const ORIGIN = 'http://127.0.0.1:9'
const CANARY = 'kovo_tc_c46canaryAAAAAAAAAAAAAAAAAAAAA'

const ex = (
  over: Partial<RecordedProveExchange> &
    Pick<RecordedProveExchange, 'exchangeId' | 'seq' | 'actorPersona'>,
): RecordedProveExchange => {
  const method = over.method ?? 'GET'
  const path = over.path ?? '/api/notes/n1'
  const responseJson = over.responseJson ?? {}
  return {
    origin: ORIGIN,
    method,
    path,
    pathAndQuery: path,
    query: {},
    rawRequestUrl: path,
    rawRequestHeaders: {},
    rawRequestBody: undefined,
    requestHeaders: {},
    requestBody: undefined,
    requestJson: undefined,
    status: 200,
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: JSON.stringify(responseJson),
    responseJson,
    actorTenant: 'tenant-a',
    actorRole: null,
    credentialFingerprint: `fp-${over.actorPersona}`,
    usedHandles: [],
    ...over,
  } as RecordedProveExchange
}

describe('tenancy: canary-ranked beforeRead and anchor facts', () => {
  const echo = ex({
    exchangeId: 'echo',
    seq: 1,
    actorPersona: 'org_a',
    responseJson: { id: 'n1', ownerId: 'u-7', body: CANARY },
  })
  const unrelated = ex({
    exchangeId: 'other',
    seq: 2,
    actorPersona: 'org_a',
    path: '/api/profile',
    responseJson: { id: 'u-7' },
  })
  const probe = ex({
    exchangeId: 'probe',
    seq: 3,
    actorPersona: 'org_b',
    actorTenant: 'tenant-b',
    method: 'PUT',
    path: '/api/notes/n1/content',
    roleTag: 'probe',
  })
  const all = [echo, unrelated, probe]

  it('write mode prefers the earlier owner 2xx read echoing the canary over the latest read', () => {
    const write = selectOwnerReadbacks(all, probe, 'tenant-a', { mode: 'write', canary: CANARY })
    assert.equal(write.beforeRead, echo)
    assert.equal(write.beforeReadBasis, 'canary')
    // Read mode (and a write with no seed canary) keeps the chronological fallback.
    const read = selectOwnerReadbacks(all, probe, 'tenant-a', { mode: 'read', canary: CANARY })
    assert.equal(read.beforeRead, unrelated)
    assert.equal(read.beforeReadBasis, 'latest')
    // An explicit beforeRead tag still wins.
    const tagged = { ...unrelated, roleTag: 'beforeRead' }
    const t = selectOwnerReadbacks([echo, tagged, probe], probe, 'tenant-a', {
      mode: 'delete',
      canary: CANARY,
    })
    assert.equal(t.beforeReadBasis, 'tagged')
  })

  it('target-mismatch / anchor-unverified facts name anchor, ids, probe targets and canary echoes', () => {
    assert.equal(
      TENANCY_ANCHOR_DIAG_COUNTERS.get('probe_target_object_mismatch'),
      'coding_prove.diag.target_mismatch',
    )
    assert.equal(
      TENANCY_ANCHOR_DIAG_COUNTERS.get('victim_anchor_unverified'),
      'coding_prove.diag.anchor_unverified',
    )
    const note = tenancyAnchorFactsNote(
      all,
      echo,
      probe,
      CANARY,
      null,
      'probe_target_object_mismatch',
    )
    assert.match(
      note,
      /^\nprobe_target_object_mismatch_facts: anchor=#1 \[-\] HTTP 200 org_a \(tenant tenant-a\)/,
    )
    assert.match(note, /boundObjectId=seed canary/)
    assert.match(note, /anchorIdKeys=\[id="n1", ownerId="u-7"\]/)
    assert.match(note, /probe #3 \[probe\] HTTP 200 targetedIds=\["n1"\]/)
    assert.match(note, /ownerCanaryEchoes=\[#1 \[-\] HTTP 200\]/)
    const bound = tenancyAnchorFactsNote(all, echo, probe, 'n1', 'n1', 'victim_anchor_unverified')
    assert.match(bound, /victim_anchor_unverified_facts: .* boundObjectId="n1"/)
  })
})

/** A proving host over a stub broker: every request answers 200 JSON echoing persona + query. */
function stubHost(counters: Map<string, number>, guardAnchors?: ProveGuardAnchorPort) {
  return createCodingProveHost({
    ...proveHostTestPorts(),
    ...(guardAnchors ? { guardAnchors } : {}),
    runId: 'c46-ergonomics',
    targetOrigin: ORIGIN,
    personas: attestedPersonas([
      { id: 'owner', tenant: 't-a', role: 'owner', authenticated: true },
      { id: 'member', tenant: 't-a', role: 'member', authenticated: true },
    ]),
    onCounter: (n, d = 1) => void counters.set(n, (counters.get(n) ?? 0) + d),
    send: async (persona: string, req: RuntimeHttpRequest) => ({
      status: 200,
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ persona, url: req.url }),
    }),
  })
}

describe('sandbox: frozen kovo.state and kovo.matrix', () => {
  it('a proving round reads the frozen snapshot; its writes stay round-local', async () => {
    const counters = new Map<string, number>()
    const out = await stubHost(counters).runProofScript({
      oracle: 'tenancy_canary',
      script:
        "console.log(JSON.stringify(kovo.state.get('cursor')), JSON.stringify(kovo.state.keys()))\n" +
        "kovo.state.set('seen', kovo.round); console.log(JSON.stringify(kovo.state.all()))",
      stateSnapshot: Object.freeze({ cursor: { page: 3 } }),
    })
    assert.equal(out.confirmed, false)
    assert.notEqual(out.errorClass, 'script_error', JSON.stringify(out))
    assert.deepEqual(out.console?.round1, [
      '{"page":3} ["cursor"]',
      '{"cursor":{"page":3},"seen":1}',
    ])
    assert.equal(counters.get('coding_prove.state.round_local_writes'), 1)
  })

  it('kovo.matrix sweeps persona x value concurrently in one explore round; a failing cell never rejects', async () => {
    const counters = new Map<string, number>()
    const host = stubHost(counters)
    const out = await host.runExploreScript({
      script: `return await kovo.matrix(['owner', 'member'], ['1', '2'], async (p, v) => {
        if (p === 'member' && v === '2') throw new Error('boom')
        return (await kovo.get(p, '/api/x?v=' + v)).json().persona
      })`,
    })
    assert.equal(out.ok, true, JSON.stringify(out.error))
    assert.deepEqual(out.returnValue, [
      { persona: 'owner', value: '1', ok: true, result: 'owner' },
      { persona: 'owner', value: '2', ok: true, result: 'owner' },
      { persona: 'member', value: '1', ok: true, result: 'member' },
      { persona: 'member', value: '2', ok: false, error: { name: 'Error', message: 'boom' } },
    ])
    assert.equal(out.exchanges.length, 3)
    assert.equal(counters.get('coding_prove.matrix.cells'), 4)
    const misuse = await host.runExploreScript({
      script: "await kovo.matrix('owner', [1], () => 1)",
    })
    assert.equal(misuse.ok, false)
    assert.equal(misuse.error?.reasonCode, 'sandbox_api_misuse')
  })
})

/** White-box repo: an exported handler whose own role check has (or, for the clean twin, lacks) a live deny exit. */
function guardRepo(t: TestContext, denyExit: boolean): string {
  const root = mkdtempSync(join(tmpdir(), 'c46-guard-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  mkdirSync(join(root, 'src/routes'), { recursive: true })
  const check = denyExit
    ? `  if (req.user.role !== 'owner') return res.status(403).json({ error: 'forbidden' })`
    : `  if (req.user.role !== 'owner') console.log('not owner')`
  writeFileSync(
    join(root, 'src/routes/teams.ts'),
    [
      `import { Router } from 'express'`,
      `export const router = Router()`,
      `export async function updateTeam(req, res) {`,
      check,
      `  res.json({ ok: true })`,
      `}`,
      `router.patch('/api/teams/:id', updateTeam)`,
    ].join('\n'),
  )
  return root
}

describe('RBAC: kovo.bind guard anchors and auto-resolved route guards', () => {
  const personas = [
    { id: 'owner', tenant: 'tenant-a', role: 'owner' },
    { id: 'member', tenant: 'tenant-a', role: 'member' },
  ]
  const team = (id: string, persona: string, seq: number, roleTag?: string) =>
    ex({
      exchangeId: id,
      seq,
      actorPersona: persona,
      method: 'PATCH',
      path: '/api/teams/42',
      responseJson: { id: '42' },
      ...(roleTag ? { roleTag } : {}),
    })
  const exchanges = () => [
    team('c', 'owner', 1, 'privilegedControl'),
    team('p', 'member', 2, 'probe'),
  ]

  async function settle(
    guardAnchors: ProveGuardAnchorPort,
    over: Partial<Pick<ProveRbacSettlementDeps, 'scriptGuardAnchor'>> = {},
    cliAnchor?: { anchor: string; scope: 'target' | 'sibling' },
  ) {
    const counters = new Map<string, number>()
    let seen: IntraTenantRbacInput | undefined
    const kernel = {
      evaluateIntraTenantRbac: (i: IntraTenantRbacInput) => {
        seen = i
        return {
          confirmed: false,
          rejectedBy: 'stub',
          reason: 'stub',
          oracleId: 'intra_tenant_rbac',
        }
      },
    } as unknown as BoundKernel
    const out = await settleProveIntraTenantRbac(
      {
        kernel,
        personas,
        personaInfoOf: p => personas.find(x => x.id === p) ?? { id: p, tenant: null, role: null },
        credentialFingerprintOf: p => `fp-${p}`,
        roleWitnesses: { kind: 'unavailable', reason: 'test_no_ledger' },
        ensureAnonControl: async () => undefined,
        guardAnchors,
        scriptGuardAnchor: over.scriptGuardAnchor ?? null,
        kernelSnapshots: { kind: 'unavailable', reason: 'test_no_kis_store' },
        onCounter: n => void counters.set(n, (counters.get(n) ?? 0) + 1),
        hostOrder: () => ({ sentOrder: null, doneOrder: null }),
        originQuiesce: () => ({ kind: 'single_worker_transcript', reason: 'test_no_fact_log' }),
      },
      exchanges(),
      { oracle: 'intra_tenant_rbac', script: '', ...(cliAnchor ? { guardAnchor: cliAnchor } : {}) },
      undefined,
      undefined,
    )
    return { out, premise: seen?.premise ?? null, counters }
  }

  it('auto-resolves a verified route guard with a live deny exit; the no-deny-exit twin binds nothing (0 FP)', async t => {
    const vuln = await settle(camGuardAnchorPortOf(guardRepo(t, true), () => undefined))
    const p = vuln.premise
    assert.ok(p?.kind === 'whitebox_guard', JSON.stringify(p))
    assert.deepEqual(
      [p.scope, p.requiredRole, p.file, p.line],
      ['target', 'owner', 'src/routes/teams.ts', 4],
    )
    assert.equal(vuln.counters.get('coding_prove.guard_anchor.auto_resolved'), 1)
    assert.match(vuln.out.hint ?? '', /auto_guard_anchor=src\/routes\/teams\.ts:4/)

    const twin = await settle(camGuardAnchorPortOf(guardRepo(t, false), () => undefined))
    assert.equal(twin.premise, null)
    assert.equal(
      twin.counters.get('coding_prove.guard_anchor.auto_unresolved.no_role_guard_ast'),
      1,
    )

    const blackBox = await settle({ kind: 'unavailable', reason: 'no_source_repo' })
    assert.equal(blackBox.premise, null)
  })

  it('kovo.bind({ guardAnchor }) binds through the AST verifier; a differing --guard-anchor conflicts', async t => {
    const port = camGuardAnchorPortOf(guardRepo(t, true), () => undefined)
    assert.equal(port.kind, 'mounted')
    let resolves = 0
    const counted: ProveGuardAnchorPort = {
      ...port,
      resolve: input => (resolves++, port.resolve(input)),
    }
    const scriptGuardAnchor = { anchor: 'src/routes/teams.ts:4', scope: 'target' } as const
    const bound = await settle(counted, { scriptGuardAnchor })
    assert.ok(bound.premise?.kind === 'whitebox_guard' && bound.premise.line === 4)
    assert.equal(resolves, 0, 'a named anchor never auto-resolves')
    const conflict = await settle(
      counted,
      { scriptGuardAnchor },
      { anchor: 'src/routes/teams.ts:5', scope: 'target' },
    )
    assert.equal(conflict.out.reasonCode, 'invalid_whitebox_guard_premise')
    assert.equal(conflict.out.failedStage, 'guard_anchor_conflict')
    assert.equal(conflict.premise, null)
  })

  it('kovo.bind control / guardAnchor / guardScope aliases and dotted kovo.adopt pointers', () => {
    const rows = [
      ex({
        exchangeId: 'a',
        seq: 1,
        actorPersona: 'owner',
        responseJson: { data: [{ id: 'obj-9' }] },
      }),
      ex({ exchangeId: 'b', seq: 2, actorPersona: 'member' }),
    ]
    const bindings = newProveRoundBindings()
    applyProveBindCall(bindings, rows, {
      control: { exchangeId: 'b' },
      guardAnchor: 'src/routes/teams.ts:4',
      guardScope: 'sibling',
    })
    assert.equal(rows[1]!.roleTag, 'control')
    assert.deepEqual(bindings.guardAnchor, { anchor: 'src/routes/teams.ts:4', scope: 'sibling' })
    assert.throws(
      () => applyProveBindCall(bindings, rows, { guardScope: 'target' }),
      /guardScope needs a guardAnchor/,
    )
    assert.throws(
      () => applyProveBindCall(bindings, rows, { guardAnchor: 'x.ts:1', guardScope: 'both' }),
      /expected 'target' or 'sibling'/,
    )
    const adopt = (pointer: string) =>
      adoptRecordedValue(bindings, rows, 'a', pointer, undefined, {
        carriesMintedSecret: () => false,
        onCounter: () => {},
      })
    assert.equal(adopt('data.0.id'), 'obj-9')
    assert.equal(adopt('/data/0/id'), 'obj-9')
  })

  it('a script kovo.bind({ guardAnchor }) reaches the real host settlement (no repo => advisory, falls through)', async () => {
    const out = await stubHost(new Map()).runProofScript({
      oracle: 'intra_tenant_rbac',
      script: `
        const c = await kovo.http('owner', { method: 'PATCH', url: '/api/teams/42', json: { name: 'a' } })
        await kovo.http('member', { method: 'PATCH', url: '/api/teams/42', json: { name: 'b' }, role: 'probe' })
        kovo.bind({ control: c, guardAnchor: 'src/routes/teams.ts:4' })`,
    })
    assert.equal(out.confirmed, false)
    assert.equal(out.reasonCode, 'missing_role_restriction_premise', JSON.stringify(out))
    assert.equal(out.failedStage, 'guard_anchor_unavailable', JSON.stringify(out))
  })
})

describe('single settlement', () => {
  it('a host-confirmed receipt persists its sub-class via persistHostConfirmedReceipt, never verifyFinding', async t => {
    const outcome: ProofScriptOutcome = {
      confirmed: true,
      oracle: 'compute_expr',
      round: 2,
      reasonCode: 'kernel_confirmed',
      receipt: {
        round1: { vulnClass: 'cmdi', exchangeIds: ['r1-a', 'r1-p'] },
        round2: { vulnClass: 'cmdi', exchangeIds: ['r2-a', 'r2-p'] },
      },
    }
    t.mock.method(
      CodingProveHost.prototype,
      'runProofScriptDecisive',
      async (): ReturnType<CodingProveHost['runProofScriptDecisive']> => ({
        outcome,
        probeExchangeId: 'r2-p',
      }),
    )
    const receipts: HostConfirmedProofReceipt[] = []
    const kernel = createSeamKernelPort(
      {
        runId: 'run-c46',
        seam: {
          browser: null,
          storage: {
            event() {},
            run: id => ({ id, approvedPersonaIds: [] }),
          },
          swarmRuntime: {
            persistSwarmLead: () => {}, // no durable run board in this harness
            factLog: createHostFactLog(),
            persistHostConfirmedReceipt: r => (
              receipts.push(r),
              { findingId: 'f-1', created: true }
            ),
          },
        },
        bump: () => undefined,
      },
      async () => {
        throw new Error('Unexpected network request')
      },
      [ORIGIN],
      [],
    )
    const out = await kernel.runProofScript({
      oracle: 'compute_expr',
      mode: 'cmdi',
      script: 'await 0',
    })
    assert.equal(out.confirmed, true)
    assert.equal(out.receiptId, 'f-1')
    assert.deepEqual(
      receipts.map(r => [r.oracle, r.vulnClass, r.exchangeIds, r.target]),
      [
        [
          'compute_expr',
          'cmdi',
          ['r1-a', 'r1-p', 'r2-a', 'r2-p'],
          { kind: 'probe_exchange', exchangeId: 'r2-p' },
        ],
      ],
    )
  })
})
