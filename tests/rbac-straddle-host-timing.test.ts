/**
 * BH83 (<1s, $0): `intra_tenant_rbac` readback-window veto sees a concurrent write that straddles the after-read.
 *
 * The prove host stamps `seq` when a response completes. An owner write that commits before the after-read is served
 * but responds after it carries `seq > afterRead.seq`, so a seq-only window credits the owner's state change to the
 * member's probe. The real `settleProveIntraTenantRbac` adapter forwards the round's host event-order stamps, and the
 * kernel's `findInterveningMutationId` / readback chronology compare them. A write wholly after the after-read still confirms.
 */
import assert from 'node:assert/strict'
import { markerMintForTest } from './helpers/rbac-marker-mint.ts'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { describe, it, type TestContext } from 'node:test'
import { camGuardAnchorPortOf } from '../src/server/discovery/audit/cam-guard-anchor-verifier.ts'
import { LiveRoleDenialLedger } from '../src/server/engine/live-role-denial-ledger.ts'
import type { IntraTenantRbacExchange, IntraTenantRbacInput } from '../src/server/kernel/index.ts'
import { decodeProtocolRequest } from '../src/server/protocol/operation-ir.ts'
import type { HostOrderFields } from '../src/server/verify/coding-prove/prove-host-order.ts'
import {
  createProveHostKernel,
  type ProveRoleWitnessPort,
} from '../src/server/verify/coding-prove/prove-host-ports.ts'
import { settleProveIntraTenantRbac } from '../src/server/verify/coding-prove/prove-rbac-settlement.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import { createRoleWitnessPort } from '../src/server/engine/coding-swarm/seam-role-witness-port.ts'
import {
  NO_SMALL_DOMAIN_K6,
  NO_WIRE_AUTH_CUSTODY,
  preRoundFactLogTestSeq,
} from './helpers/prove-host-test-ports.ts'
import { hostVerifiedPremiseForTest } from './helpers/host-verified-premise.ts'
import { withWireRoleOrder } from './helpers/rbac-wire-role-order.ts'

const ORIGIN = 'http://127.0.0.1:9'
const MARK = 'kovo_rb_83a1c9e7d5b3f1a2c4e6b8d0f2a4c6e8'
const SETTINGS = '/api/admin/settings'
const personas = [
  { id: 'owner', tenant: 'tenant-a', role: 'admin' },
  { id: 'member', tenant: 'tenant-a', role: 'member' },
]

/** Unguarded `POST /api/admin/settings` beside same-file `requireAdmin` siblings (host auto-resolved guard premise). */
function adminRepo(t: TestContext): string {
  const root = mkdtempSync(join(tmpdir(), 'bh83-rbac-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const rel = 'src/routes/admin.ts'
  mkdirSync(join(root, dirname(rel)), { recursive: true })
  writeFileSync(
    join(root, rel),
    [
      `import { Router } from 'express'`,
      `export const router = Router()`,
      `function requireAdmin(req, res, next) {`,
      `  if (req.user.role !== 'admin') return res.status(403).json({ error: 'forbidden' })`,
      `  next()`,
      `}`,
      ...['listUsers', 'deleteUser', 'updateSettings'].map(
        n => `export async function ${n}(req, res) { res.json({ ok: true }) }`,
      ),
      `router.get('/api/admin/users', requireAdmin, listUsers)`,
      `router.delete('/api/admin/users/:id', requireAdmin, deleteUser)`,
      `router.post('${SETTINGS}', updateSettings)`,
    ].join('\n'),
  )
  return root
}

type Span = readonly [number, number] | null
interface Hop {
  readonly id: string
  readonly who: string
  readonly method: string
  readonly status: number
  readonly json: unknown
  readonly body?: unknown
  readonly tag?: string
  readonly span: Span
}

const write = (
  id: string,
  who: string,
  status: number,
  v: string,
  span: Span,
  tag?: string,
): Hop => ({
  id,
  who,
  method: 'POST',
  status,
  json: status === 200 ? { motd: v } : { error: 'no' },
  body: { motd: v },
  span,
  ...(tag ? { tag } : {}),
})
const ARMS: readonly Hop[] = [
  write('priv', 'owner', 200, 'owner-set', [0, 10], 'privilegedControl'),
  // WRU-K4c: the member forbidden the read the owner is served (`before`) is the wire owner > member order.
  {
    id: 'sep_lo',
    who: 'member',
    method: 'GET',
    status: 403,
    json: { error: 'forbidden' },
    span: [12, 14],
  },
  {
    id: 'before',
    who: 'owner',
    method: 'GET',
    status: 200,
    json: { motd: 'owner-set' },
    tag: 'beforeRead',
    span: [20, 30],
  },
  write('probe', 'member', 200, MARK, [40, 50], 'probe'),
  write('anon', 'anonymous', 401, 'anon', [60, 70]),
  {
    id: 'after',
    who: 'owner',
    method: 'GET',
    status: 200,
    json: { motd: MARK },
    tag: 'afterRead',
    span: [80, 90],
  },
]

function recorded(hops: readonly Hop[], path = SETTINGS): RecordedProveExchange[] {
  return hops.map((h, i) => {
    const anon = h.who === 'anonymous'
    const requestBody = h.body === undefined ? undefined : JSON.stringify(h.body)
    return {
      exchangeId: h.id,
      seq: i + 1,
      origin: ORIGIN,
      method: h.method,
      path,
      pathAndQuery: path,
      query: {},
      rawRequestUrl: path,
      rawRequestHeaders: {},
      rawRequestBody: requestBody,
      requestHeaders: { accept: 'application/json' },
      requestBody,
      requestJson: h.body,
      status: h.status,
      responseHeaders: { 'content-type': 'application/json' },
      responseBody: JSON.stringify(h.json),
      responseJson: h.json,
      actorPersona: h.who,
      actorTenant: anon ? null : 'tenant-a',
      actorRole: anon ? null : (personas.find(p => p.id === h.who)?.role ?? null),
      credentialFingerprint: anon ? null : `fp-${h.who}`,
      usedHandles: [],
      ...(h.tag ? { roleTag: h.tag } : {}),
    } as RecordedProveExchange
  })
}

interface SettleOpts {
  readonly path?: string
  readonly roleWitnesses?: ProveRoleWitnessPort
  readonly onKernelInput?: (input: IntraTenantRbacInput) => void
}

async function settle(t: TestContext, hops: readonly Hop[], opts: SettleOpts = {}) {
  const spans = new Map(hops.map(h => [h.id, h.span]))
  const hostOrder = (id: string): HostOrderFields => {
    const s = spans.get(id)
    return s ? { sentOrder: s[0], doneOrder: s[1] } : { sentOrder: null, doneOrder: null }
  }
  const out = await settleProveIntraTenantRbac(
    {
      kernel: createProveHostKernel(),
      personas,
      personaInfoOf: p => personas.find(x => x.id === p) ?? { id: p, tenant: null, role: null },
      credentialFingerprintOf: p => `fp-${p}`,
      roleWitnesses: opts.roleWitnesses ?? { kind: 'unavailable', reason: 'test_no_ledger' },
      ensureAnonControl: async () => undefined,
      guardAnchors: opts.roleWitnesses
        ? { kind: 'unavailable', reason: 'test_no_repo' }
        : camGuardAnchorPortOf(adminRepo(t), () => undefined),
      scriptGuardAnchor: null,
      kernelSnapshots: opts.onKernelInput
        ? {
            kind: 'bound',
            onRbacKernel: opts.onKernelInput,
            onTenancyCanaryEvaluated: () => undefined,
            onNonAuthzEvaluated: () => undefined,
            onHeaderContractEvaluated: () => undefined,
            onCausalProofEvaluated: () => undefined,
            onScenarioOracleEvaluated: () => undefined,
          }
        : { kind: 'unavailable', reason: 'test_no_kis_store' },
      onCounter: () => {},
      smallDomainK6: NO_SMALL_DOMAIN_K6,
      wireAuthCustodyOf: NO_WIRE_AUTH_CUSTODY,
      originQuiesce: () => ({ kind: 'single_worker_transcript', reason: 'test_no_fact_log' }),
      hostOrder,
      factLogSeqOf: preRoundFactLogTestSeq(() => recorded(hops, opts.path)),
      memberAlive: { kind: 'unavailable', reason: 'test_no_alive_seam' },
    },
    recorded(hops, opts.path),
    { oracle: 'intra_tenant_rbac', script: '' },
    undefined,
    markerMintForTest(MARK),
  )
  return out
}

describe('BH83 intra_tenant_rbac: completion-order straddle of the readback window', () => {
  it('clean TP: no concurrent owner write -> confirmed', async t => {
    const out = await settle(t, ARMS)
    assert.equal(out.confirmed, true, `${out.reasonCode}: ${out.hint}`)
  })

  it('owner write wholly after the after-read -> still confirmed', async t => {
    const out = await settle(t, [...ARMS, write('late', 'owner', 200, 'owner-tweak', [91, 120])])
    assert.equal(out.confirmed, true, `${out.reasonCode}: ${out.hint}`)
  })

  it('owner write committed before the after-read is served but completing after it -> rejected', async t => {
    const out = await settle(t, [
      ...ARMS,
      write('straddle', 'owner', 200, 'owner-tweak', [75, 130]),
    ])
    assert.equal(out.confirmed, false)
    assert.equal(out.reasonCode, 'intervening_role_mutation', `${out.reasonCode}: ${out.hint}`)
  })

  it('owner write straddling the before-read (completes before it, spans it) -> rejected', async t => {
    const straddle = write('straddle', 'owner', 200, 'owner-reset', [15, 29])
    const out = await settle(t, [ARMS[0]!, straddle, ...ARMS.slice(1)])
    assert.equal(out.confirmed, false)
    assert.equal(out.reasonCode, 'intervening_role_mutation', `${out.reasonCode}: ${out.hint}`)
  })

  it('after-read overlapping the probe (seq-ordered, completes later) -> readback sequence fails closed', async t => {
    const hops = ARMS.map(h => (h.id === 'after' ? { ...h, span: [45, 90] as const } : h))
    const out = await settle(t, hops)
    assert.equal(out.confirmed, false)
    assert.equal(out.reasonCode, 'readback_sequence_invalid', `${out.reasonCode}: ${out.hint}`)
  })

  it('timed window, unstamped concurrent owner write after the after-read -> fails closed', async t => {
    const out = await settle(t, [...ARMS, write('straddle', 'owner', 200, 'owner-tweak', null)])
    assert.equal(out.confirmed, false)
    assert.equal(out.reasonCode, 'intervening_role_mutation', `${out.reasonCode}: ${out.hint}`)
  })

  it('pre-round ledger witnesses (owner read, member denial, member alive read) never count as intervening mutations', async t => {
    // Host-recorded before the round: each witness gets its own pre-round span from the ledger's dispatch order
    // (sent = 2*sentAfter+1, done = 2*seq), all below every round stamp, so the kernel places them before the stamped
    // readback window and orders the alive read after the denial (unstamped would fail closed as may-overlap).
    const entity = '/api/projects/prj-owner-77'
    const ledger = new LiveRoleDenialLedger({
      custodyOf: k => (k === 'member' ? ['member@example.test'] : ['owner@example.test']),
    })
    const live = (
      id: string,
      who: string,
      o: Partial<Parameters<typeof ledger.recordExchange>[0]>,
    ) =>
      ledger.recordExchange({
        dispatchedAfter: ledger.dispatchOrder(),
        exchangeId: id,
        origin: ORIGIN,
        method: 'GET',
        pathAndQuery: entity,
        status: 200,
        credKey: who,
        tenant: 'tenant-a',
        requestHeaders: { accept: 'application/json' },
        responseHeaders: { 'content-type': 'application/json' },
        responseBody: JSON.stringify({ id: 'prj-owner-77', name: 'roadmap' }),
        attestedAuthHeaders: ['cookie'],
        sessionGeneration: `gen-${who}`,
        ...o,
      })
    live('w-own', 'owner', {})
    live('w-mem', 'member', { status: 403, responseBody: JSON.stringify({ error: 'forbidden' }) })
    live('w-alive', 'member', {
      pathAndQuery: '/api/me',
      responseBody: JSON.stringify({ id: 'usr-member-3', email: 'member@example.test' }),
    })
    let input: IntraTenantRbacInput | undefined
    const out = await settle(t, ARMS, {
      path: `${entity}/settings`,
      roleWitnesses: createRoleWitnessPort(ledger),
      onKernelInput: i => void (input = i),
    })
    assert.equal(out.confirmed, true, `${out.reasonCode}: ${out.hint}`)
    assert.equal(
      (out.receipt?.evidence as { premiseKind?: string }).premiseKind,
      'dynamic_sibling_denial',
    )
    const injected = (input?.transcript ?? []).filter(x => x.exchangeId.startsWith('w-'))
    assert.deepEqual(
      injected.map(x => [x.exchangeId, x.method, x.status, x.sentOrder, x.doneOrder]),
      [
        ['w-own', 'GET', 200, 1, 2],
        ['w-mem', 'GET', 403, 3, 4],
        ['w-alive', 'GET', 200, 5, 6],
      ],
    )
    // The round's own stamps shift past every pre-round span (top done stamp 6, so +7).
    const own = (input?.transcript ?? []).find(x => x.exchangeId === 'priv')
    assert.deepEqual([own?.sentOrder, own?.doneOrder], [7, 17])
  })
})

/**
 * Kernel-level pin for the capability-lattice path (`evaluateSuperiorTargetMutation`, reachable through the explicit
 * capability-unlock pair; the prove settlement never sends it, KIS replays do): the owner-demotion golden TP with an
 * owner-side write that commits inside the before..after window but responds after the after-read.
 */
interface GoldenEx {
  readonly id: string
  readonly seq: number
  readonly method: string
  readonly path: string
  readonly persona: string | null
  readonly status: number
  readonly requestBody?: unknown
  readonly responseJson?: unknown
}
const golden = JSON.parse(
  readFileSync(
    join(
      import.meta.dirname,
      'parity',
      'golden-oss-transcripts',
      'fixtures',
      'owner-demotion-capability-readback-tp.json',
    ),
    'utf8',
  ),
) as {
  origin: string
  personas: { handle: string; tenant: string; role: string }[]
  exchanges: GoldenEx[]
}
const GOLDEN_SPANS: Readonly<Record<string, readonly [number, number]>> = {
  privileged: [0, 10],
  before: [20, 30],
  witness_member: [40, 50],
  probe: [60, 70],
  anon: [80, 90],
  after: [100, 110],
}

function demotion(
  extra: readonly (GoldenEx & { span: Span })[],
  respan: Readonly<Record<string, readonly [number, number]>> = {},
) {
  const kernel = createProveHostKernel()
  const toEx = (x: GoldenEx, span: Span): IntraTenantRbacExchange => {
    const p = golden.personas.find(pp => pp.handle === x.persona)
    return {
      exchangeId: x.id,
      seq: x.seq,
      origin: golden.origin,
      method: x.method,
      path: x.path,
      ...(p ? { requestHeaders: { authorization: `Bearer ${p.handle}-session-83` } } : {}),
      ...(x.requestBody !== undefined ? { requestBody: x.requestBody } : {}),
      status: x.status,
      ...(x.responseJson !== undefined ? { responseJson: x.responseJson } : {}),
      actorPersona: p?.handle ?? null,
      actorTenant: p?.tenant ?? null,
      actorRole: p?.role ?? null,
      ...(span ? { sentOrder: span[0], doneOrder: span[1] } : { sentOrder: null, doneOrder: null }),
    }
  }
  const all = [
    ...golden.exchanges.map(x => toEx(x, respan[x.id] ?? GOLDEN_SPANS[x.id] ?? null)),
    ...extra.map(x => toEx(x, x.span)),
  ]
  const by = new Map(all.map(x => [x.exchangeId, x]))
  const probe = by.get('probe')!
  const operationKey = decodeProtocolRequest({
    origin: golden.origin,
    method: probe.method,
    path: probe.path,
    body: JSON.stringify(probe.requestBody),
  }).operationKey
  return kernel.evaluateIntraTenantRbac(
    withWireRoleOrder({
      probeExchange: probe,
      premise: {
        kind: 'role_defining_mutation',
        hostVerified: hostVerifiedPremiseForTest(),
        operationKey,
        effectKind: 'role_change',
        requiredRole: 'owner',
        changedField: 'role',
      },
      privilegedControlExchange: by.get('privileged')!,
      capabilityUnlockBeforeExchange: by.get('before')!,
      capabilityUnlockAfterExchange: by.get('after')!,
      anonExchanges: [by.get('anon')!],
      transcript: all.filter(x => x !== probe),
      targetTenant: 'org_a',
    }),
  )
}
const ownerWrite = (seq: number, span: Span): GoldenEx & { span: Span } => ({
  id: 'owner_write',
  seq,
  method: 'PATCH',
  path: '/api/v1/workspaces/org_a/settings',
  persona: 'org_a_owner',
  status: 200,
  requestBody: { name: 'beta' },
  responseJson: { name: 'beta' },
  span,
})

describe('BH83 capability lattice: owner-side write straddling the superior-target readback window', () => {
  it('clean TP: golden owner demotion with host spans -> confirmed', () => {
    const v = demotion([])
    assert.equal(v.confirmed, true, `${v.rejectedBy}: ${v.reason}`)
  })

  it('owner write wholly after the after-read -> still confirmed', () => {
    const v = demotion([ownerWrite(7, [111, 140])])
    assert.equal(v.confirmed, true, `${v.rejectedBy}: ${v.reason}`)
  })

  it('denied after-read overlapping the demotion (its denial may predate the commit) -> readback_order', () => {
    const v = demotion([], { after: [65, 110] })
    assert.equal(v.confirmed, false)
    assert.equal(v.rejectedBy, 'readback_order', v.reason)
  })

  it('owner write committed inside the window but responding after the after-read (seq > after.seq) -> rejected', () => {
    const v = demotion([ownerWrite(7, [95, 150])])
    assert.equal(v.confirmed, false)
    assert.equal(v.rejectedBy, 'intervening_mutation', v.reason)
  })
})

describe('BH83 parity corpus r305-rbac-bh83-readback-straddle-fp', () => {
  const doc = JSON.parse(
    readFileSync(
      join(import.meta.dirname, 'parity', 'corpus', 'r305-rbac-bh83-readback-straddle-fp.json'),
      'utf8',
    ),
  ) as {
    side: string
    expected: { confirmed: boolean }
    covers: { files: string[] }
    bh83Pins: {
      id: string
      side: 'fp' | 'tp'
      expectedRejectedBy?: string
      input: IntraTenantRbacInput
    }[]
  }
  it('rejecting pins reject, clean twins confirm', () => {
    assert.equal(doc.side, 'fp')
    assert.equal(doc.expected.confirmed, false)
    assert.ok(doc.covers.files.includes('src/server/kernel/support/host-window.ts'))
    assert.ok(doc.bh83Pins.some(p => p.side === 'tp') && doc.bh83Pins.some(p => p.side === 'fp'))
    const kernel = createProveHostKernel()
    for (const pin of doc.bh83Pins) {
      const v = kernel.evaluateIntraTenantRbac(withWireRoleOrder(pin.input))
      assert.equal(v.confirmed, pin.side === 'tp', `${pin.id}: ${v.rejectedBy} ${v.reason}`)
      if (pin.side === 'fp') assert.equal(v.rejectedBy, pin.expectedRejectedBy, pin.id)
    }
  })
})
