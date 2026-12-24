/**
 * DJBLH W0-D full-corpus Kernel-Input Snapshot parity gate (before the Wave 1 prove-host cutover).
 *
 * For every tenancy-canary and intra-tenant RBAC case of `tests/parity/corpus/*.json` (confirmed TPs, rejected FPs,
 * clean twins, FP pins and retests alike), two paths build the kernel input and capture its KIS:
 *   - REFERENCE: the incumbent pin-driven slot choreography `tests/kernel-parity-pin.test.ts` replays (anchor, before /
 *     after, anon, controls, transcript and prior-run grants picked per pin), whose verdict is pinned to the case's
 *     `expected.confirmed` here too, so the reference cannot drift from the incumbent gate silently;
 *   - PROJECTOR: the same recorded exchanges in host order, each tagged only with the `kovo.prove` arm that sent it,
 *     settled end to end through `sdk-minimal-surface.ts` (`MINIMAL_KOVO_SDK.prove`) -> `projector/universal-fact-projector.ts` ->
 *     `oracles/<family>.projector.ts` (the transcript, the synthesized anon controls and every custody claim the pure
 *     fact sealer attributes -- owner / mutation canary, premise, target tenant -- are derived, never pinned).
 * The two snapshots must be byte-identical in the persisted tagged-JSON codec.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { cpSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { describe, test } from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  createKernel,
  type HostCanaryMintRecord,
  type IntraTenantRbacExchange,
  type IntraTenantRbacInput,
  type IntraTenantRolePremise,
  type TenancyCanaryExchange,
  type TenancyCanaryInput,
} from '../src/server/kernel/index.ts'
import { main as generatorMain } from '../scripts/gen-oracle-module-index.mts'
import type { WithRunGrantCustody } from '../src/server/kernel/causal/run-grant-custody-input.ts'
import { decodeProtocolRequest } from '../src/server/protocol/operation-ir.ts'
import {
  captureIntraTenantRbacSnapshot,
  captureTenancyCanarySnapshot,
  inlineKernelInputSnapshot,
  type KernelInputSnapshotV1,
  type KisPersona,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { sealHostBindingLedger } from '../src/server/verify/coding-prove/prove-binding-ledger.ts'
import {
  MINIMAL_KOVO_SDK,
  type MinimalProveRequest,
} from '../src/server/verify/coding-prove/sdk-minimal-surface.ts'
import { GENERATED_ORACLE_PROJECTORS } from '../src/server/verify/coding-prove/oracles/generated-oracle-projectors.ts'
import {
  HOST_CUSTODY_ARM,
  type ProjectionOutcome,
  type ProveArm,
  type ProveFact,
} from '../src/server/verify/coding-prove/projector/universal-fact-projector.ts'
import {
  proveArmSchedule,
  proveArmScheduleLabel,
} from '../src/server/verify/coding-prove/projector/universal-control-synthesizer.ts'
import { hostVerifiedPremiseForTest } from './helpers/host-verified-premise.ts'
import { resolveIntraRbacPin } from './helpers/parity-intra-rbac-pin.ts'
import {
  hasTenancyPin,
  ownFkWitnessOf,
  pinRunGrantCustody,
  resolveTenancyPin,
} from './helpers/parity-tenancy-pin.ts'

const REPO = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const CORPUS_DIR = join(REPO, 'tests', 'parity', 'corpus')
const ORIGIN = 'http://127.0.0.1:4410'
const kernel = createKernel()

interface Persona {
  handle: string
  role: string
  tenant: string
  headerName: string
  headerValue: string
}
interface Exchange {
  id: string
  arm: string
  method: string
  pathAndQuery: string
  persona: string | null
  status: number
  responseHeaders: Record<string, string>
  body: string
  requestJson?: unknown
  requestHeaders?: Record<string, string>
  originOverride?: string
  wireAuthCustody?: TenancyCanaryExchange['wireAuthCustody']
}
interface Case {
  id: string
  side: 'tp' | 'fp' | 'retest'
  expected: { confirmed: boolean }
  personas: Persona[]
  exchanges: Exchange[]
  tenancyPin?: unknown
  intraRbacPin?: unknown
}

const TENANCY_CASE_RE = /^v10-tenancy-canary-/
const INTRA_RBAC_CASE_RE = /^v10-intra-tenant-rbac-/
const TENANCY_CANARY_RE = /kovo_tc_[0-9a-fA-F]{32}/i

const corpus: readonly Case[] = readdirSync(CORPUS_DIR)
  .filter(f => f.endsWith('.json'))
  .sort()
  .map(f => JSON.parse(readFileSync(join(CORPUS_DIR, f), 'utf8')) as Case)
// The incumbent dispatch order (`kernel-parity-pin.test.ts` `caseVerdict`): tenancy first, then RBAC.
const isTenancy = (c: Case): boolean => TENANCY_CASE_RE.test(c.id) || hasTenancyPin(c)
const tenancyCases = corpus.filter(isTenancy)
const rbacCases = corpus.filter(
  c => !isTenancy(c) && (INTRA_RBAC_CASE_RE.test(c.id) || c.intraRbacPin !== undefined),
)

const parseJson = (b: string): unknown => {
  try {
    return JSON.parse(b)
  } catch {
    return undefined
  }
}
const parseQuery = (pathAndQuery: string): Record<string, string> => {
  const raw = pathAndQuery.split('#')[0] ?? ''
  const i = raw.indexOf('?')
  const out: Record<string, string> = {}
  if (i >= 0) for (const [k, v] of new URLSearchParams(raw.slice(i + 1))) out[k] = v
  return out
}
const personaOf = (c: Case, ex: Exchange): Persona | undefined =>
  ex.persona ? c.personas.find(x => x.handle === ex.persona) : undefined
const kisPersonas = (c: Case): KisPersona[] =>
  c.personas.map(p => ({ handle: p.handle, tenantRef: p.tenant, role: p.role }))
const META = (c: Case) => ({ opId: null, failedStage: null, personas: kisPersonas(c) })
const bytes = (s: KernelInputSnapshotV1): string => JSON.stringify(inlineKernelInputSnapshot(s))

/** One exchange as both oracles' recorded view (the persona credential scrubbed under broker custody for RBAC). */
function baseExchange(c: Case, ex: Exchange, seq: number, scrubCustody: boolean) {
  const p = personaOf(c, ex)
  const body = parseJson(ex.body)
  const credential =
    p && !(scrubCustody && ex.wireAuthCustody) ? { [p.headerName]: p.headerValue } : {}
  return {
    exchangeId: ex.id,
    seq,
    origin: scrubCustody ? (ex.originOverride ?? ORIGIN) : ORIGIN,
    method: ex.method,
    path: ex.pathAndQuery,
    query: parseQuery(ex.pathAndQuery),
    requestHeaders: { ...credential, ...(ex.requestHeaders ?? {}) },
    ...(ex.requestJson !== undefined ? { requestBody: ex.requestJson } : {}),
    status: ex.status,
    responseHeaders: ex.responseHeaders,
    ...(typeof ex.body === 'string' ? { responseBody: ex.body } : {}),
    ...(body !== undefined ? { responseJson: body } : {}),
    actorPersona: p?.handle ?? null,
    actorTenant: p?.tenant ?? null,
    actorRole: p?.role ?? null,
    ...(ex.wireAuthCustody ? { wireAuthCustody: ex.wireAuthCustody } : {}),
  }
}

interface ParityPair {
  readonly reference: KernelInputSnapshotV1
  readonly request: MinimalProveRequest
}

type TenancyIn = WithRunGrantCustody<TenancyCanaryInput>

/** REFERENCE + PROJECTOR for one tenancy case (reference = `kernel-parity-pin.test.ts` `tenancyVerdict`). */
function tenancyPair(c: Case): ParityPair {
  const cfg = resolveTenancyPin(c)
  const exchanges = c.exchanges.map((ex, idx): TenancyCanaryExchange => {
    const t0: TenancyCanaryExchange = baseExchange(c, ex, cfg.seq?.[ex.id] ?? idx + 1, false)
    const rb = cfg.rawRequestBodies?.[ex.id]
    const hd = cfg.hostDecodedJson?.[ex.id]
    const fp = cfg.fingerprints?.[ex.id]
    const ho = cfg.hostOrder?.[ex.id]
    const at = cfg.attestedAuthHeaders?.[ex.id]
    const bin = cfg.responseBinary?.[ex.id]
    const fl = cfg.factLogSeq?.[ex.id]
    let t: TenancyCanaryExchange = rb === undefined ? t0 : { ...t0, requestBody: rb }
    if (hd !== undefined) t = { ...t, responseJson: hd }
    if (fp !== undefined) t = { ...t, credentialFingerprint: fp }
    if (ho !== undefined) t = { ...t, sentOrder: ho[0], doneOrder: ho[1] }
    if (at !== undefined) t = { ...t, attestedAuthHeaders: at }
    const credName = personaOf(c, ex)?.headerName
    if (cfg.credentialFree?.includes(ex.id) && credName)
      t = {
        ...t,
        requestHeaders: Object.fromEntries(
          Object.entries(t.requestHeaders ?? {}).filter(([k]) => k !== credName),
        ),
      }
    if (bin !== undefined) t = { ...t, responseBinary: bin }
    return fl === undefined ? t : { ...t, factLogSeq: fl }
  })
  const byId = new Map(exchanges.map(ex => [ex.exchangeId, ex]))
  const probe = exchanges[c.exchanges.findIndex(ex => ex.arm === 'probe')]!
  const hasCanary = (ex: TenancyCanaryExchange): boolean =>
    TENANCY_CANARY_RE.test(ex.responseBody ?? '') ||
    TENANCY_CANARY_RE.test(JSON.stringify(ex.requestBody ?? ''))
  const fallbackAnchor = (): TenancyCanaryExchange => {
    if (cfg.mode === 'read') {
      const setup = exchanges.find(
        ex =>
          (c.exchanges.find(x => x.id === ex.exchangeId)?.arm === 'setup' ||
            ex.exchangeId === 'setup') &&
          hasCanary(ex),
      )
      const control = exchanges.find(
        ex => ex.exchangeId !== probe.exchangeId && ex.actorTenant !== null && hasCanary(ex),
      )
      return (setup ?? control ?? exchanges[0])!
    }
    return (
      exchanges.find(ex => ex.exchangeId === 'before') ??
      exchanges.find(ex => ex.exchangeId !== probe.exchangeId && ex.actorTenant !== null)!
    )
  }
  const reid = (ex: TenancyCanaryExchange): TenancyCanaryExchange =>
    cfg.exchangeIdOverrides?.[ex.exchangeId] !== undefined
      ? { ...ex, exchangeId: cfg.exchangeIdOverrides[ex.exchangeId]! }
      : ex
  const anchor = cfg.anchor ? byId.get(cfg.anchor)! : fallbackAnchor()
  const beforeRaw = cfg.before ? byId.get(cfg.before) : undefined
  const afterRaw = cfg.after ? byId.get(cfg.after) : undefined
  const anonRaw = cfg.anon
    ? cfg.anon.map(id => byId.get(id)!).filter(Boolean)
    : exchanges.filter(ex => ex.actorPersona === null && ex.exchangeId !== probe.exchangeId)
  const controlsRaw = (cfg.controls ?? []).map(id => byId.get(id)!).filter(Boolean)
  const priorIds = cfg.priorRunGrants ?? []
  const priorOf = (id: string): TenancyCanaryExchange => ({
    ...byId.get(id)!,
    exchangeId: cfg.priorRunGrantIds?.[id] ?? id,
  })
  const own = cfg.ownFkWitness ? ownFkWitnessOf(c.id, cfg.ownFkWitness, byId) : undefined
  const ownIds = cfg.ownFkWitness
    ? [...cfg.ownFkWitness.ownWrites.map(w => w.exchange), cfg.ownFkWitness.controlAfterRead]
    : []
  // The transcript is the whole recorded round, as `prove-tenancy-kernel-input.ts` hands it to the kernel live.
  const excluded = new Set([...priorIds, ...ownIds])
  const victimCanary =
    cfg.victimCanary ??
    TENANCY_CANARY_RE.exec(anchor.responseBody ?? '')?.[0] ??
    TENANCY_CANARY_RE.exec(JSON.stringify(anchor.requestBody ?? ''))?.[0]
  const probeText = JSON.stringify(probe.requestBody ?? '')
  const mutationCanary =
    cfg.mutationCanary ??
    [...probeText.matchAll(new RegExp(TENANCY_CANARY_RE.source, 'gi'))]
      .map(m => m[0])
      .find(token => token !== victimCanary)
  const isWriteLike = cfg.mode === 'write' || cfg.mode === 'secondary_fk_write'
  const draw = (format: NonNullable<typeof cfg.victimDraw>) => ({
    draw: { kind: 'formatted_mint' as const, format },
  })
  const ledger: HostCanaryMintRecord[] = [
    {
      canary: victimCanary ?? '',
      ownerPersona: anchor.actorPersona ?? '',
      ownerTenant: anchor.actorTenant ?? '',
      purpose: cfg.purpose ?? 'victim_seed',
      mintedInExchangeId: cfg.mintedIn ?? anchor.exchangeId,
      ...(cfg.strayMintFormat ? { format: cfg.strayMintFormat } : {}),
      ...(cfg.plantedRow ? { plantedRow: cfg.plantedRow } : {}),
      ...(cfg.victimDraw ? draw(cfg.victimDraw) : {}),
    } as HostCanaryMintRecord,
    ...(isWriteLike && mutationCanary
      ? [
          {
            canary: mutationCanary,
            ownerPersona: probe.actorPersona ?? '',
            ownerTenant: probe.actorTenant ?? '',
            purpose: 'attacker_mutation' as const,
            ...(cfg.mutationDraw ? draw(cfg.mutationDraw) : {}),
          },
        ]
      : []),
    ...(cfg.requesterOwnedMint
      ? [
          {
            canary: victimCanary ?? '',
            ownerPersona: probe.actorPersona ?? '',
            ownerTenant:
              (cfg.requesterMintInVictimTenant ? anchor.actorTenant : probe.actorTenant) ?? '',
            purpose: cfg.requesterOwnedMint,
          },
        ]
      : []),
  ]
  const attackerBaseline = cfg.attackerBaseline ? byId.get(cfg.attackerBaseline) : undefined
  const seedAnchored =
    cfg.mode === 'read' || cfg.mode === 'secondary_fk_write' || cfg.mode === 'derived_copy'
  // Host custody both paths share; the canary claims below reach the projector only as the mint ledger.
  const custody = {
    runGrantCustody: pinRunGrantCustody(cfg, probe.actorPersona),
    mode: cfg.mode,
    hostMintLedger: [...ledger, ...(own?.mints ?? [])],
    ...(own ? { secondaryFkAttachWitness: own.witness } : {}),
    ...(cfg.peerIsolation ? { peerIsolation: true } : {}),
    ...(cfg.secondaryFkField ? { secondaryFkField: cfg.secondaryFkField } : {}),
    ...(cfg.bindingLedger
      ? { bindingLedger: sealHostBindingLedger({ kind: 'replay', recorded: cfg.bindingLedger }) }
      : {}),
    ...(cfg.smuggledFreshTenantAttestation
      ? ({
          freshTenantAttestation: cfg.smuggledFreshTenantAttestation,
        } as unknown as Partial<TenancyCanaryInput>)
      : {}),
  }
  const before = beforeRaw ? reid(beforeRaw) : undefined
  const after = afterRaw ? reid(afterRaw) : undefined
  const reference: TenancyIn = {
    ...custody,
    victimCanary: victimCanary ?? '',
    ...(isWriteLike && mutationCanary ? { mutationCanary } : {}),
    ...(seedAnchored ? { victimSetupExchange: anchor } : { beforeReadExchange: anchor }),
    ...(before ? { beforeReadExchange: before } : {}),
    ...(attackerBaseline ? { attackerBaselineExchange: attackerBaseline } : {}),
    probeExchange: probe,
    ...(after ? { afterReadExchange: after } : {}),
    anonExchanges: anonRaw.map(reid),
    controlExchanges: controlsRaw.map(reid),
    transcript: exchanges.filter(ex => !excluded.has(ex.exchangeId)).map(reid),
    priorRunGrants: priorIds.map(priorOf),
  }
  // PROJECTOR: one fact per recorded exchange, in host order, tagged with the arm(s) that sent it.
  const facts = exchanges.map((ex): ProveFact<TenancyCanaryExchange> => {
    const id = ex.exchangeId
    const arms: ProveArm[] = []
    const tag = (key: string, ordinal = 0): void => void arms.push({ key, ordinal })
    if (ex === probe) tag('probe')
    if (ex === anchor && !(beforeRaw && !seedAnchored)) tag(seedAnchored ? 'setup' : 'before')
    if (ex === beforeRaw) tag('before')
    if (ex === afterRaw) tag('after')
    if (ex === attackerBaseline) tag('attackerBaselineExchange')
    if (cfg.anon && anonRaw.includes(ex)) tag('anonExchanges', anonRaw.indexOf(ex))
    if (controlsRaw.includes(ex)) tag('control', controlsRaw.indexOf(ex))
    if (priorIds.includes(id)) tag('priorRunGrants', priorIds.indexOf(id))
    if (ownIds.includes(id)) tag(HOST_CUSTODY_ARM)
    const pinned = ex === probe || ex === anchor || ex === attackerBaseline
    const exchange = priorIds.includes(id) ? priorOf(id) : pinned ? ex : reid(ex)
    return { exchange, arms }
  })
  return {
    reference: captureTenancyCanarySnapshot(reference, kernel.evaluateTenancyCanary(reference), {
      ...META(c),
      ...(reference.bindingLedger ? { bindingLedger: reference.bindingLedger } : {}),
      runGrantCustody: reference.runGrantCustody,
    }),
    request: {
      oracle: 'tenancy_canary',
      facts,
      custody: { ...custody, canaryClaims: { kind: 'attribute' } },
      anonControls: { kind: cfg.anon ? 'explicit' : 'unauthenticated_facts' },
      meta: META(c),
      kernel,
    },
  }
}

const RBAC_PREMISE_KEY_ROTATION = (operationKey: string): IntraTenantRolePremise => ({
  kind: 'role_defining_mutation',
  hostVerified: hostVerifiedPremiseForTest(),
  operationKey,
  effectKind: 'api_key_rotation',
  requiredRole: 'owner',
  changedField: 'keys',
})

/** REFERENCE + PROJECTOR for one RBAC case (reference = `kernel-parity-pin.test.ts` `intraRbacVerdict`). */
function rbacPair(c: Case): ParityPair {
  const cfg = resolveIntraRbacPin(c)
  const exchanges = c.exchanges.map((ex, idx): IntraTenantRbacExchange => {
    const fp = ex.persona ? cfg.fingerprints?.[ex.persona] : undefined
    const hd = cfg.hostDecodedJson?.[ex.id]
    return {
      ...baseExchange(c, ex, cfg.seq?.[ex.id] ?? idx + 1, true),
      ...(fp ? { credentialFingerprint: fp } : {}),
      ...(hd !== undefined ? { responseJson: hd } : {}),
    }
  })
  const byId = new Map(exchanges.map(ex => [ex.exchangeId, ex]))
  const probe = cfg.probe
    ? byId.get(cfg.probe)!
    : exchanges[c.exchanges.findIndex(ex => ex.arm === 'probe')]!
  const before = cfg.before ? byId.get(cfg.before) : undefined
  const after = cfg.after ? byId.get(cfg.after) : undefined
  const privileged = cfg.privilegedControl ? byId.get(cfg.privilegedControl) : undefined
  const anon = cfg.anon
    ? cfg.anon.map(id => byId.get(id)!).filter(Boolean)
    : exchanges.filter(ex => ex.actorPersona === null && ex.exchangeId !== probe.exchangeId)
  const controls = cfg.controls ? cfg.controls.map(id => byId.get(id)!) : undefined
  const priorIds = new Set(cfg.priorRunGrants ?? [])
  const operationKey = decodeProtocolRequest({
    origin: ORIGIN,
    method: probe.method,
    path: probe.path,
  }).operationKey
  const premise =
    cfg.premise ?? (cfg.targetTenant ? RBAC_PREMISE_KEY_ROTATION(operationKey) : undefined)
  const custody = {
    ...(cfg.readbackMarker ? { readbackMarker: cfg.readbackMarker } : {}),
    ...(cfg.readbackField ? { readbackField: cfg.readbackField } : {}),
  }
  const reference: IntraTenantRbacInput = {
    priorRunGrants: exchanges.filter(ex => priorIds.has(ex.exchangeId)),
    probeExchange: probe,
    ...custody,
    ...(premise ? { premise } : {}),
    ...(cfg.targetTenant ? { targetTenant: cfg.targetTenant } : {}),
    ...(privileged ? { privilegedControlExchange: privileged } : {}),
    ...(before ? { beforeReadExchange: before } : {}),
    ...(after ? { afterReadExchange: after } : {}),
    ...(controls ? { controlExchanges: controls } : {}),
    anonExchanges: anon,
    transcript: exchanges.filter(ex => !priorIds.has(ex.exchangeId)),
  }
  const facts = exchanges.map((ex): ProveFact<IntraTenantRbacExchange> => {
    const arms: ProveArm[] = []
    const tag = (key: string, ordinal = 0): void => void arms.push({ key, ordinal })
    if (ex === probe) tag('probe')
    if (ex === before) tag('before')
    if (ex === after) tag('after')
    if (ex === privileged) tag('privilegedControlExchange')
    if (cfg.anon && anon.includes(ex)) tag('anonExchanges', anon.indexOf(ex))
    if (controls?.includes(ex)) tag('control', controls.indexOf(ex))
    if (priorIds.has(ex.exchangeId)) tag('priorRunGrants')
    return { exchange: ex, arms }
  })
  return {
    reference: captureIntraTenantRbacSnapshot(
      reference,
      kernel.evaluateIntraTenantRbac(reference),
      META(c),
    ),
    request: {
      oracle: 'intra_tenant_rbac',
      facts,
      custody: { ...custody, premiseLedger: premise ? [premise] : [] },
      anonControls: { kind: cfg.anon ? 'explicit' : 'unauthenticated_facts' },
      meta: META(c),
      kernel,
    },
  }
}

/** Freeze a round in place (byte arrays cannot be frozen and are skipped). */
function deepFreeze(value: unknown): void {
  if (value === null || typeof value !== 'object') return
  if (ArrayBuffer.isView(value) || Object.isFrozen(value)) return
  Object.freeze(value)
  for (const child of Object.values(value)) deepFreeze(child)
}

function assertFamilyParity(cases: readonly Case[], pair: (c: Case) => ParityPair): void {
  const drift: string[] = []
  for (const c of cases) {
    const { reference, request } = pair(c)
    // The reference path is the incumbent gate's: its verdict must match the case's pinned expectation.
    if (c.side !== 'retest')
      assert.equal(
        reference.verdict.confirmed,
        c.expected.confirmed,
        `${c.id}: reference verdict drifted from the incumbent pin (${reference.verdict.reason})`,
      )
    // Deep-frozen facts and custody: a projection that wrote to the round would throw here.
    deepFreeze([request.facts, request.custody])
    const out = MINIMAL_KOVO_SDK.prove(request)
    if (out.kind !== 'projected') {
      drift.push(`${c.id}: refused ${JSON.stringify(out.refusal)}`)
      continue
    }
    if (out.result.kind !== 'kis') {
      drift.push(`${c.id}: settled a direct verdict, not a KIS`)
      continue
    }
    const { snapshot, verdict } = out.result
    if (verdict.confirmed !== reference.verdict.confirmed)
      drift.push(`${c.id}: relayed verdict differs from the reference`)
    if (bytes(snapshot) !== bytes(reference))
      drift.push(`${c.id}: KIS bytes differ (${reference.outcome} -> ${snapshot.outcome})`)
  }
  assert.deepEqual(drift, [], `projector KIS parity drift:\n${drift.join('\n')}`)
}

describe('DJBLH W0-D full-corpus KIS parity', () => {
  test('the corpus holds both projected families, confirmed and rejected', () => {
    for (const cases of [tenancyCases, rbacCases]) {
      assert.ok(cases.some(c => c.expected.confirmed))
      assert.ok(cases.some(c => !c.expected.confirmed))
    }
  })

  test('tenancy_canary: every tenancy corpus case projects to a byte-identical KIS', () => {
    assertFamilyParity(tenancyCases, tenancyPair)
  })

  test('intra_tenant_rbac: every RBAC corpus case projects to a byte-identical KIS', () => {
    assertFamilyParity(rbacCases, rbacPair)
  })
})

describe('universal projector fails closed', () => {
  const sample = (): ParityPair => tenancyPair(tenancyCases.find(c => c.expected.confirmed)!)
  const refusal = (out: ProjectionOutcome) => (out.kind === 'refused' ? out.refusal.code : out.kind)

  test('an arm the oracle has no intent key for is refused before any kernel call', () => {
    const { request } = sample()
    const observe = { key: 'observe', ordinal: 0 }
    const facts = request.facts.map((f, i) => (i === 0 ? { ...f, arms: [...f.arms, observe] } : f))
    assert.equal(
      refusal(MINIMAL_KOVO_SDK.prove({ ...request, facts } as MinimalProveRequest)),
      'unknown_intent_key',
    )
    const transcript = [{ key: 'transcript', ordinal: 0 }]
    const transcriptArm = request.facts.map((f, i) => (i === 0 ? { ...f, arms: transcript } : f))
    assert.equal(
      refusal(MINIMAL_KOVO_SDK.prove({ ...request, facts: transcriptArm } as MinimalProveRequest)),
      'unknown_intent_key',
    )
  })

  test('two facts on one single slot and a missing probe are refused', () => {
    const { request } = sample()
    const twoProbes = request.facts.map(f => ({
      ...f,
      arms: [...f.arms, { key: 'probe', ordinal: 0 }],
    }))
    assert.equal(
      refusal(MINIMAL_KOVO_SDK.prove({ ...request, facts: twoProbes } as MinimalProveRequest)),
      'ambiguous_slot',
    )
    const noProbe = request.facts.map(f => ({ ...f, arms: f.arms.filter(a => a.key !== 'probe') }))
    assert.equal(
      refusal(MINIMAL_KOVO_SDK.prove({ ...request, facts: noProbe } as MinimalProveRequest)),
      'missing_slot',
    )
  })

  test('an unknown oracle is refused', () => {
    const { request } = sample()
    const bogus = { ...request, oracle: 'no_such_oracle' } as unknown as MinimalProveRequest
    assert.equal(refusal(MINIMAL_KOVO_SDK.prove(bogus)), 'unknown_family')
  })
})

describe('control synthesizer and minimal SDK surface', () => {
  test('peer arms join the strict host order only on a lab with 3+ tenants', () => {
    assert.equal(
      proveArmScheduleLabel(proveArmSchedule(2)),
      's0 -> anon_control -> s1 -> probe -> s2 -> s3',
    )
    assert.equal(
      proveArmScheduleLabel(proveArmSchedule(3)),
      's0 -> anon_control -> peer_control -> s1 -> probe -> s2 -> s3 -> peer_own_readback',
    )
  })

  test('the 7-member kovo.d.ts is thunk-only: no oracle, no anonymous control, no unbacked chain', () => {
    const dts = MINIMAL_KOVO_SDK.renderDts()
    for (const member of ['origin', 'users', 'user', 'mint', 'prove', 'sync', 'settle'])
      assert.ok(dts.includes(`  readonly ${member}:`) || dts.includes(`  ${member}(`), member)
    for (const gone of ['oracle:', 'anonControl', 'chain('])
      assert.ok(!dts.includes(gone), `${gone} is not part of the worker surface`)
    assert.ok(dts.includes('  probe: KovoArm'), 'the probe is the one required arm')
    for (const [family, module] of Object.entries(GENERATED_ORACLE_PROJECTORS))
      assert.equal(module.family, family)
  })

  const gen = (args: readonly string[]) => {
    const env = { ...process.env }
    delete env.NODE_TEST_CONTEXT
    delete env.KOVO_GATE_BASE_REF
    return spawnSync(
      process.execPath,
      [join(REPO, 'scripts/gen-oracle-module-index.mts'), ...args],
      {
        encoding: 'utf8',
        env,
        timeout: 30_000,
      },
    )
  }

  test('the generator keeps the projector index and the minimal kovo.d.ts fresh (real process)', () => {
    const r = gen(['--check'])
    assert.equal(r.status, 0, r.stderr)
    const families = Object.keys(GENERATED_ORACLE_PROJECTORS).sort().join(', ')
    assert.ok(r.stdout.includes(`projectors: ${families})`), r.stdout)
  })

  // In-process `main()` for the temp-copy runs: a `--root` outside this checkout never loads the SDK surface, so each
  // run skips a fresh Node + TypeScript boot; the real-process entry point stays covered by the `--check` run above.
  const genInProcess = async (args: readonly string[]) => {
    let stdout = ''
    let stderr = ''
    const status = await generatorMain(args, {
      stdout: text => void (stdout += text),
      stderr: text => void (stderr += text),
    })
    return { status, stdout, stderr }
  }

  test('a new .projector.ts is indexed with zero hand edits; a mismatched family fails closed', async t => {
    const oracles = 'src/server/verify/coding-prove/oracles'
    const root = mkdtempSync(join(tmpdir(), 'w0d-projectors-'))
    t.after(() => rmSync(root, { recursive: true, force: true }))
    // The custody builders name their arms' companion helper directories under `oracles/`.
    for (const dir of [oracles, 'src/server/verify/coding-prove/projector/builders'])
      cpSync(join(REPO, dir), join(root, dir), { recursive: true })
    const file = (family: string) =>
      `export const projector = defineSlotProjector({ family: '${family}', slots: {} })\n`
    writeFileSync(join(root, oracles, 'fixture_family.projector.ts'), file('fixture_family'))
    assert.equal((await genInProcess(['--root', root, '--check'])).status, 1)
    assert.equal((await genInProcess(['--root', root, '--write'])).status, 0)
    assert.equal((await genInProcess(['--root', root, '--check'])).status, 0)
    const index = readFileSync(join(root, oracles, 'generated-oracle-projectors.ts'), 'utf8')
    assert.ok(
      index.includes(
        "import { projector as fixture_family_projector } from './fixture_family.projector.ts'",
      ),
    )
    assert.ok(index.includes('  fixture_family: fixture_family_projector,'))
    writeFileSync(join(root, oracles, 'twin_family.projector.ts'), file('other_family'))
    const bad = await genInProcess(['--root', root, '--check'])
    assert.equal(bad.status, 1)
    assert.ok(
      bad.stderr.includes("must be `define*Projector({ family: 'twin_family', ... })`"),
      bad.stderr,
    )
  })
})
