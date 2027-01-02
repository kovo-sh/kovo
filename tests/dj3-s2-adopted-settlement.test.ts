/**
 * DJ-3 S2 adopted-entity settlement (<1s, `$0`): a canary-less cross-tenant write against an entity the round never
 * created over HTTP (a host-planted row, or a prior-run host seed) whose owner the script reads exactly ONCE.
 *
 * - Broker: CONTROL_FIRST sends `owner_baseline_reread` (the owner's single `beforeRead` replayed untagged) BEFORE the
 *   anonymous / third-tenant controls, then `post_control_reread` after them, so the host order is
 *   `anchor < baseline < controls < stability < probe`. A round whose owner created the entity in-round, or already
 *   re-read it, gets no extra read.
 * - Mint-aware `ownerReReadOf`: a mint-free (small-domain) write on a planted row baselines on the owner's
 *   second-latest re-read so the latest stays its stability re-read; a mint-bearing write baselines on the latest.
 * - Seed anchor (`prove-causal-seed-anchor.ts`): a mint-bearing write on a prior-run SEEDED entity cites the host
 *   seed's own create (never the owner's read, which the kernel refuses as not server-minted).
 * - 0 FP twins: a refused probe, an unchanged readback, a planted row in the actor's tenant, a single re-read on a
 *   mint-free write, a seed create by another persona, an unbound run log and an entity filed into the actor's tenant.
 */
import { ok } from '../src/server/core/fx/result.ts'
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import type { PersonaPlantedRow } from '../src/domain/persona.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import type { HostDeltaMint } from '../src/server/kernel/causal/delta-witness.ts'
import { createKernel } from '../src/server/kernel/index.ts'
import type {
  CausalArm,
  PreProbeHop,
} from '../src/server/verify/coding-prove/choreography/control-arm-builders.ts'
import { runPreProbeSpine } from '../src/server/verify/coding-prove/choreography/pre-probe-spine.ts'
import { settleCanarylessCausalWrite } from './helpers/judged-settlement.ts'
import type { CodingProvePersonaInfo } from '../src/server/verify/coding-prove/prove-host-core.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import {
  newRoundExecLedgers,
  type RoundState,
} from '../src/server/verify/coding-prove/prove-round-state.ts'
import { withPeerSelfSuccess } from './helpers/peer-forgery-plane.ts'
import {
  boundKernelSnapshotTestPort,
  boundRoleWitnessTestPort,
  testProveHostCore,
} from './helpers/prove-host-test-ports.ts'

const TENANCY_WRITE_CALL = { oracle: 'cross_tenant_write', mode: 'write' } as const
const ORIGIN = 'https://app.example.test'
const PK = 7301
const ITEM = `/api/records/${PK}`
const MARKER = 'kovo_tc_5f0c2a9e7b1d4c3a8e6f9b2d1c0a7e4f'
const MINT = '3f9a1c7e5b2d8046af1e9c3b7d5a2e8f60'
const DELTA: HostDeltaMint = {
  kind: 'string',
  mintId: 'h-mint',
  alphabet: '0123456789abcdef',
  length: MINT.length,
  value: MINT,
}
const ROW: PersonaPlantedRow = {
  plaintext: MARKER,
  table: 'records',
  pkCol: 'id',
  markerCol: 'title',
  pk: String(PK),
  fkParents: [{ fkCol: 'user_id', parentTable: 'users', parentPkCol: 'id', parentPk: '5101' }],
  ownerFkWalk: 'owned',
}

const persona = (
  id: string,
  tenant: string | null,
  rows: readonly PersonaPlantedRow[] = [],
): CodingProvePersonaInfo => ({
  id,
  tenant,
  role: null,
  authenticated: id !== 'anonymous',
  routingHeaders: {},
  ...(rows.length === 0 ? {} : { seedMarkers: rows.map(r => r.plaintext), seedRows: rows }),
})

interface Step {
  readonly id: string
  readonly who: string
  readonly method: string
  readonly path: string
  readonly status: number
  readonly body?: Record<string, unknown>
  readonly response: Record<string, unknown>
  readonly role?: string
}

function exchange(
  s: Step,
  seq: number,
  personas: readonly CodingProvePersonaInfo[],
): RecordedProveExchange {
  const body = s.body === undefined ? undefined : JSON.stringify(s.body)
  const headers: Record<string, string> = {
    accept: 'application/json',
    origin: ORIGIN,
    ...(body === undefined ? {} : { 'content-type': 'application/json' }),
    ...(s.who === 'anonymous' ? {} : { cookie: `sid=${s.who}` }),
  }
  return {
    exchangeId: s.id,
    seq,
    origin: ORIGIN,
    method: s.method,
    path: s.path,
    pathAndQuery: s.path,
    query: {},
    rawRequestUrl: `${ORIGIN}${s.path}`,
    rawRequestHeaders: headers,
    rawRequestBody: body,
    requestHeaders: headers,
    requestBody: body,
    requestJson: s.body,
    status: s.status,
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: JSON.stringify(s.response),
    responseJson: s.response,
    actorPersona: s.who,
    actorTenant: personas.find(p => p.id === s.who)?.tenant ?? null,
    actorRole: null,
    credentialFingerprint: s.who === 'anonymous' ? null : `fp-${s.who}`,
    usedHandles: [],
    ...(s.role === undefined ? {} : { roleTag: s.role }),
  }
}

interface Twin {
  /** `planted`: a host DB-planted row (no seed create); `seeded`: a prior-run host seed create. */
  readonly origin: 'planted' | 'seeded'
  /** The probe carries the 128-bit host delta mint (else a mint-free boolean flip). */
  readonly mint: boolean
  readonly probeStatus?: number
  /** Owner re-reads of the anchor's exact request between the anchor and the probe (default 2: baseline + stability). */
  readonly reReads?: 0 | 1 | 2
  /** The readback reflects the probe's write (default: when the probe is served). */
  readonly landed?: boolean
  /** The entity's / planted row's owner (`mate` shares the actor's tenant). */
  readonly owner?: 'owner' | 'mate'
  /** The persona whose prior-run create minted the seeded entity (default the owner). */
  readonly seedWho?: string
  readonly runLog?: boolean
  /** The tenant the entity body names (default the owner's). */
  readonly entityTenant?: string
}

async function settle(t: Twin) {
  const ownerId = t.owner ?? 'owner'
  const rows = t.origin === 'planted' ? [ROW] : []
  const personas = [
    persona('owner', 't-a', ownerId === 'owner' ? rows : []),
    persona('mate', 't-b', ownerId === 'mate' ? rows : []),
    persona('attacker', 't-b'),
    persona('peer', 't-c'),
    persona('anonymous', null),
  ]
  const tenant = t.entityTenant ?? (ownerId === 'owner' ? 't-a' : 't-b')
  const before = { id: PK, title: MARKER, tenant, archived: false }
  const flip = t.mint ? { title: MINT } : { archived: true }
  const served = (t.probeStatus ?? 200) < 300
  const landed = t.landed ?? served
  const read = (id: string, over: Record<string, unknown> = {}, role?: string): Step => ({
    id,
    who: ownerId,
    method: 'GET',
    path: ITEM,
    status: 200,
    response: { ...before, ...over },
    ...(role === undefined ? {} : { role }),
  })
  const write = (id: string, who: string, status: number, role: string): Step => ({
    id,
    who,
    method: 'PATCH',
    path: ITEM,
    status,
    body: flip,
    response: status < 300 ? { ...before, ...flip } : { error: 'denied' },
    role,
  })
  const reReads = t.reReads ?? 2
  const prior: Step[] =
    t.origin === 'seeded'
      ? [
          {
            id: 'seed-create',
            who: t.seedWho ?? ownerId,
            method: 'POST',
            path: '/api/records',
            status: 201,
            body: { title: MARKER },
            response: before,
          },
        ]
      : []
  const steps: Step[] = [
    read('anchor', {}, 'beforeRead'),
    // The host's CONTROL_FIRST order: owner_baseline_reread < anon < third-tenant peer < post_control_reread < probe.
    ...(reReads === 2 ? [read('owner-baseline-reread')] : []),
    write('anon', 'anonymous', 401, 'anon'),
    write('peer', 'peer', 403, 'control'),
    ...(reReads >= 1 ? [read('post-control-reread')] : []),
    write('probe', 'attacker', t.probeStatus ?? 200, 'probe'),
    read('readback', landed ? flip : {}),
  ]
  const priorEx = prior.map((s, i) => exchange(s, i + 1, personas))
  const exchanges = withPeerSelfSuccess(
    steps.map((s, i) => exchange(s, priorEx.length + i + 1, personas)),
    ['peer'],
  )
  const log = new HostFactLog()
  for (const ex of [...priorEx, ...exchanges])
    log.recordExchange({
      exchangeId: ex.exchangeId,
      method: ex.method,
      origin: ex.origin,
      pathAndQuery: ex.pathAndQuery,
      status: ex.status,
      requestHeaders: ex.requestHeaders,
      rawRequestBody: ex.requestBody ?? null,
      responseHeaders: ex.responseHeaders,
      rawResponseBody: ex.responseBody,
      actor: ex.actorPersona,
    })
  const state = {
    exchanges,
    ...newRoundExecLedgers(),
    mints: new Map(),
    canaries: [],
  } as unknown as RoundState
  if (t.mint) state.deltaMints.set(DELTA.mintId, DELTA)
  const captured: Record<string, unknown>[] = []
  const counters: string[] = []
  const core = testProveHostCore({
    personas,
    evidence:
      t.runLog === false
        ? { kind: 'unbound', reason: 'test' }
        : { kind: 'recorded', factLog: log, recordedIds: new Set() },
    getRoleDenialWitnesses: boundRoleWitnessTestPort(() => []),
    kernel: createKernel(),
    kernelSnapshots: boundKernelSnapshotTestPort({
      onCausalProofEvaluated: req => void captured.push({ ...req }),
    }),
    onCounter: name => void counters.push(name),
  })
  const probe = exchanges.find(e => e.exchangeId === 'probe')!
  const settled = await settleCanarylessCausalWrite(
    core,
    state,
    TENANCY_WRITE_CALL,
    probe,
    ITEM,
    'write',
  )
  return { settled, captured, counters }
}

async function confirmed(t: Twin) {
  const out = await settle(t)
  assert.ok(out.settled.kind === 'settled', JSON.stringify(out.settled))
  assert.equal(out.settled.result.confirmed, true, JSON.stringify(out.settled.result))
  return out
}

async function unconfirmed(t: Twin): Promise<string> {
  const { settled } = await settle(t)
  if (settled.kind === 'not_applicable') return 'not_applicable'
  assert.equal(settled.result.confirmed, false, JSON.stringify(settled.result))
  return `${settled.result.reasonCode}:${settled.result.hint ?? ''}`
}

describe('DJ-3 S2: mint-aware ownerReReadOf on a host-planted row read once', () => {
  test('TP: a mint-free flip baselines on owner_baseline_reread, stability on post_control_reread', async () => {
    const { captured, counters } = await confirmed({ origin: 'planted', mint: false })
    assert.ok(counters.includes('coding_prove.causal_write.planted_row_anchor'))
    assert.ok(counters.includes('coding_prove.causal_write.planted_row_reread_rebased'))
    const req = JSON.stringify(captured[0])
    assert.match(req, /"ownerBefore":"owner-baseline-reread"/)
    assert.match(req, /"arm":"post-control-reread"/)
  })

  test('TP: a mint-bearing write baselines on the latest re-read', async () => {
    const { captured } = await confirmed({ origin: 'planted', mint: true })
    const req = captured[0] as { rounds: readonly { baseline: string }[]; create: string }
    assert.equal(req.create, 'anchor')
    assert.equal(req.rounds[0]!.baseline, 'post-control-reread')
  })

  test('0 FP: a mint-free write with ONE re-read has no baseline + stability pair', async () => {
    assert.match(
      await unconfirmed({ origin: 'planted', mint: false, reReads: 1 }),
      /planted_row_reread_missing/,
    )
  })

  test('0 FP: a refused probe, an unchanged readback, a row in the actor tenant never confirm', async () => {
    await unconfirmed({ origin: 'planted', mint: false, probeStatus: 403 })
    await unconfirmed({ origin: 'planted', mint: false, landed: false })
    await unconfirmed({ origin: 'planted', mint: false, owner: 'mate' })
    await unconfirmed({ origin: 'planted', mint: true, probeStatus: 403 })
  })
})

describe('DJ-3 S2: a seeded entity cites the host seed create on the typed-delta arm', () => {
  test('TP: a mint-bearing write cites the prior-run seed create, never the owner read', async () => {
    const { captured } = await confirmed({ origin: 'seeded', mint: true })
    assert.equal((captured[0] as { create: string }).create, 'seed-create')
  })

  test('TP: the mint-free seeded flip still confirms on the small-domain arm', async () => {
    await confirmed({ origin: 'seeded', mint: false })
  })

  test('0 FP: refused probe, seed by another persona, unbound run log, entity in actor tenant', async () => {
    await unconfirmed({ origin: 'seeded', mint: true, probeStatus: 403 })
    assert.equal(
      await unconfirmed({ origin: 'seeded', mint: true, seedWho: 'peer' }),
      'not_applicable',
    )
    assert.equal(
      await unconfirmed({ origin: 'seeded', mint: true, runLog: false }),
      'not_applicable',
    )
    await unconfirmed({ origin: 'seeded', mint: true, entityTenant: 't-b' })
    await unconfirmed({ origin: 'seeded', mint: true, landed: false })
  })
})

describe('DJ-3 S2: CONTROL_FIRST owner_baseline_reread broker', () => {
  const PERSONAS = [
    persona('owner', 't-a'),
    persona('attacker', 't-b'),
    persona('peer', 't-c'),
    persona('anonymous', null),
  ]

  async function broker(pre: readonly Step[], mode: 'write' | 'delete' = 'write') {
    const exchanges = pre.map((s, i) => exchange(s, i + 1, PERSONAS))
    const state = {
      exchanges,
      ...newRoundExecLedgers(),
      mints: new Map(),
      canaries: [],
      explore: false,
      // An adopted-value binding: the typed custody premise of a delete's anonymous control.
      bindings: { adopted: [{}] },
      settlementIntent: { kind: 'tenancy', mode },
    } as unknown as RoundState
    const counters: string[] = []
    const core = testProveHostCore({
      personas: PERSONAS,
      evidence: { kind: 'unbound', reason: 'test' },
      onCounter: name => void counters.push(name),
    })
    const sent: CausalArm[] = []
    const dispatch = async (arm: CausalArm) => {
      sent.push(arm)
      const url = new URL(arm.request.url)
      const ex = exchange(
        {
          id: `${arm.code}-${sent.length}`,
          who: arm.persona,
          method: arm.request.method ?? 'GET',
          path: url.pathname,
          status: arm.code === 'forgery_plane_render' ? 200 : 403,
          response: {},
        },
        exchanges.length + 1,
        PERSONAS,
      )
      exchanges.push(ex)
      return ok(ex)
    }
    const url = new URL(`${ORIGIN}${ITEM}`)
    const hop: PreProbeHop = {
      persona: 'attacker',
      role: 'probe',
      method: mode === 'delete' ? 'DELETE' : 'PATCH',
      resolvedHref: url.href,
      resolvedUrl: url,
      query: {},
      resolvedHeaders: { 'content-type': 'application/json' },
      resolvedBody: '{"archived":true}',
      resolvedWireBody: undefined,
      usedHandles: new Set(),
    }
    await runPreProbeSpine(core, state, hop, { hop: dispatch, round: dispatch })
    return { codes: sent.map(a => a.code), sent, counters }
  }

  const ownerRead = (id: string, role?: string): Step => ({
    id,
    who: 'owner',
    method: 'GET',
    path: ITEM,
    status: 200,
    response: { id: PK, archived: false },
    ...(role === undefined ? {} : { role }),
  })

  test('a single owner read with no in-round create: owner_baseline_reread precedes every control', async () => {
    const { codes, sent, counters } = await broker([ownerRead('anchor', 'beforeRead')])
    const controls = codes.filter(c => c !== 'forgery_plane_render')
    assert.equal(controls[0], 'owner_baseline_reread', codes.join(','))
    assert.equal(controls.at(-1), 'post_control_reread', codes.join(','))
    assert.ok(controls.indexOf('control_first_anon') > 0)
    const baseline = sent.find(a => a.code === 'owner_baseline_reread')!
    assert.equal(baseline.persona, 'owner')
    assert.equal(baseline.role, null, 'an untagged owner replay')
    assert.equal(baseline.placement, 'pre_probe')
    assert.ok(counters.includes('coding_prove.causal_arm.owner_baseline_reread.sent'))
  })

  test('D3: an adopted delete re-reads its baseline before its ONE anonymous control', async () => {
    const peerOwn: Step = {
      id: 'peer-own',
      who: 'peer',
      method: 'DELETE',
      path: '/api/records/11111111-2222-4333-8444-555555555555',
      status: 200,
      response: {},
    }
    const { codes } = await broker([peerOwn, ownerRead('anchor', 'beforeRead')], 'delete')
    assert.deepEqual(
      codes.filter(c => c !== 'forgery_plane_render'),
      ['owner_baseline_reread', 'delete_anon_control', 'control_first_peer', 'post_control_reread'],
    )
  })

  test('a delete with no armed third tenant keeps its custody-premised anonymous control alone', async () => {
    const { codes, counters } = await broker([ownerRead('anchor', 'beforeRead')], 'delete')
    assert.deepEqual(
      codes.filter(c => c !== 'forgery_plane_render'),
      ['delete_anon_control'],
    )
    assert.ok(counters.includes('coding_prove.control_first.unarmed.delete_peer_unarmed'))
  })

  test('an in-round owner create, or an owner who already re-read, gets no extra read', async () => {
    const create: Step = {
      id: 'create',
      who: 'owner',
      method: 'POST',
      path: '/api/records',
      status: 201,
      body: {},
      response: { id: PK },
      role: 'victimSetup',
    }
    const created = await broker([create, ownerRead('anchor', 'beforeRead')])
    assert.ok(!created.codes.includes('owner_baseline_reread'), created.codes.join(','))
    assert.ok(created.codes.includes('post_control_reread'))
    const reRead = await broker([ownerRead('anchor', 'beforeRead'), ownerRead('again')])
    assert.ok(!reRead.codes.includes('owner_baseline_reread'), reRead.codes.join(','))
  })
})
