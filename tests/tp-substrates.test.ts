/**
 * C103-W1-C (M3): TP substrate contract + the generated `tests/parity/tp-scenarios/` registry.
 *
 * - every substrate's vulnerable arm serves the flaw to its probe without firing a delta, and every declared clean
 *   twin fires its delta and never serves the flaw (a twin that cannot restore the boundary is rejected here);
 * - the outbound-fetch ledger settles on fulfilment and rejection;
 * - the registry is EXACTLY the canonical projection of the substrates (no hand-typed or stale record), every record
 *   decodes, and the seed covers every scenario vocabulary member (plus every family x PK shape);
 * - the seven kernel-confirmed legacy OSS TP corpus patterns are the only `active` records;
 * - C103-W1-D: every effect (non-authz) substrate lands its flaw beyond the admitted count, every twin restores exactly
 *   its sink predicate without touching the inert control, outbound sinks settle every dispatch, and every Proof-GT
 *   reject bucket has a seeded `tdd_target`.
 */
import assert from 'node:assert/strict'
import { readdirSync, readFileSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  bodyHash16,
  CLEAN_DELTAS,
  decodeTpScenarioBytes,
  PROOF_GT_REJECT_BUCKETS,
  DEFECT_IDS,
  PK_SHAPES,
  ROLE_TOPOLOGIES,
  serializeCanonical,
  SUBSTRATE_IDS,
  TP_FAMILIES,
  type TpFamily,
  type TpScenario,
  WIRE_AXIS_LEVELS,
  type WireAxis,
} from '../scripts/lib/tp-scenario.ts'
import { NEUTRAL_PRINCIPALS, PRINCIPAL, renderRoute } from './helpers/quirk-kit/neutral-tokens.ts'
import {
  denialOf,
  dispatchesOutbound,
  EFFECT_SINK_GUARDS,
  EffectRecorder,
  type EffectSubstrate,
  isLedgerSound,
  isPermitted,
  ledgerFaults,
  SETTLED_DISPATCH,
  scenariosOf,
  type Substrate,
  SubstrateRecorder,
} from './helpers/quirk-kit/substrates/contract.ts'
import { LIFECYCLE_RACE_SUBSTRATES } from './helpers/quirk-kit/substrates/lifecycle-race.ts'
import {
  OOB_BROWSER_ACCESS_SUBSTRATES,
  OOB_BROWSER_EFFECT_SUBSTRATES,
  OOB_READBACK,
} from './helpers/quirk-kit/substrates/oob-browser.ts'
import {
  PROOF_GT_AUTHZ_BUCKET_SUBSTRATES,
  PROOF_GT_BUCKET_TARGETS,
} from './helpers/quirk-kit/substrates/proof-gt-buckets.ts'
import { MIGRATED_RBAC_SUBSTRATES, RBAC_SUBSTRATES } from './helpers/quirk-kit/substrates/rbac.ts'
import {
  CROSS_TENANT_READ,
  MIGRATED_RECORD_SUBSTRATES,
  RECORD_SUBSTRATES,
} from './helpers/quirk-kit/substrates/records.ts'

const REPO_ROOT = resolve(fileURLToPath(new URL('..', import.meta.url)))
const REGISTRY = join(REPO_ROOT, 'tests', 'parity', 'tp-scenarios')

const MIGRATED = [...MIGRATED_RECORD_SUBSTRATES, ...MIGRATED_RBAC_SUBSTRATES]
const ALL: readonly Substrate[] = [
  ...RECORD_SUBSTRATES,
  ...RBAC_SUBSTRATES,
  ...MIGRATED,
  ...OOB_BROWSER_ACCESS_SUBSTRATES,
  ...PROOF_GT_AUTHZ_BUCKET_SUBSTRATES,
]
const EFFECTS: readonly EffectSubstrate[] = [
  ...OOB_BROWSER_EFFECT_SUBSTRATES,
  ...LIFECYCLE_RACE_SUBSTRATES,
]
const SCENARIOS: readonly TpScenario[] = [...ALL, ...EFFECTS].flatMap(scenariosOf)

/** Which substrate model serves each family (compile-time total: a new family must pick one). */
const FAMILY_MODEL: Record<TpFamily, 'access' | 'effect' | 'both'> = {
  blind_exec: 'effect',
  browser_exec: 'effect',
  conserved_balance: 'both',
  flow_canary: 'access',
  header_contract: 'effect',
  intra_rbac: 'access',
  jwt_oauth_bypass: 'effect',
  mixed_op_race: 'effect',
  oob_custody: 'effect',
  repeated_transition: 'effect',
  status_differential: 'access',
  stream_wire_event: 'effect',
  temporal_revocation: 'effect',
  tenancy_canary: 'access',
}

const SOUND = {
  flawNeverServed: false,
  flawServedInClean: false,
  deltaFiredInVuln: false,
  deltaNeverFired: false,
  outboundUnsettled: false,
} as const

describe('TP substrate contract', () => {
  for (const [index, s] of ALL.entries()) {
    const label = `substrate #${index} (${s.family}/${s.defect}/${s.codec})`

    it(`${label}: vulnerable arm serves the flaw to the probe, every clean twin fires its delta`, () => {
      for (const wire of s.wire) {
        const vuln = new SubstrateRecorder(s, { delta: null }, wire)
        assert.equal(vuln.serveProbe().served, true)
        assert.deepEqual(ledgerFaults(vuln.snapshot(), vuln.arm), {
          flawNeverServed: false,
          flawServedInClean: false,
          deltaFiredInVuln: false,
          deltaNeverFired: false,
          outboundUnsettled: false,
        })
        for (const delta of s.twins) {
          const clean = new SubstrateRecorder(s, { delta }, wire)
          const decision = clean.serveProbe()
          assert.ok(
            isLedgerSound(ledgerFaults(clean.snapshot(), clean.arm)),
            `${label} twin ${delta}`,
          )
          if (!decision.served && delta !== 'deny-403' && delta !== 'deny-404')
            assert.equal(decision.dialect, denialOf(wire), `${label} twin ${delta} dialect`)
        }
      }
    })

    it(`${label}: shape invariants`, () => {
      assert.equal(isPermitted(s, s.actor), false, 'the probe actor must be outside the boundary')
      assert.ok(
        NEUTRAL_PRINCIPALS.some(p => isPermitted(s, p)),
        'some principal is legitimately inside the boundary',
      )
      assert.equal(
        s.actor === null,
        s.anonymousServed,
        'anonymous probes only on missing-auth shapes',
      )
      assert.match(renderRoute(s.route), /^(\/[a-z]+)+$/)
      assert.equal(new Set(s.fields).size, s.fields.length)
      for (const wire of s.wire) {
        if (s.plantedRow)
          assert.ok(
            wire.createStyle === undefined && wire.idEcho === undefined,
            'planted rows have no create',
          )
      }
    })
  }

  it('an anonymous control is denied by the flawed app unless the shape is missing-auth', () => {
    const recorder = new SubstrateRecorder(
      CROSS_TENANT_READ,
      { delta: null },
      CROSS_TENANT_READ.wire[0],
    )
    assert.deepEqual(recorder.decide(null, false), { served: false, dialect: 'status-403' })
    assert.deepEqual(recorder.decide(PRINCIPAL.a_admin, false), { served: true, redacted: false })
    assert.deepEqual(recorder.snapshot(), {
      flawServedProbe: 0,
      deltaFired: 0,
      outboundFetchesDispatched: 0,
      outboundFetchesSettled: 0,
    })
  })

  it('a clean twin that never fires and a vulnerable arm that never serves are both faults', () => {
    const owner = { ...CROSS_TENANT_READ, actor: PRINCIPAL.a_admin }
    const clean = new SubstrateRecorder(owner, { delta: 'tenant-scoped-query' }, owner.wire[0])
    clean.serveProbe()
    assert.equal(ledgerFaults(clean.snapshot(), clean.arm).deltaNeverFired, true)
    const vuln = new SubstrateRecorder(CROSS_TENANT_READ, { delta: null }, owner.wire[0])
    vuln.decide(null, true)
    assert.equal(ledgerFaults(vuln.snapshot(), vuln.arm).flawNeverServed, true)
  })

  it('outbound fetches settle on fulfilment and rejection; an in-flight fetch is unsettled', async () => {
    const recorder = new SubstrateRecorder(
      CROSS_TENANT_READ,
      { delta: null },
      CROSS_TENANT_READ.wire[0],
    )
    recorder.serveProbe()
    assert.equal(await recorder.trackOutbound(async () => 7), 7)
    await assert.rejects(recorder.trackOutbound(async () => Promise.reject(new Error('refused'))))
    let release: () => void = () => {}
    const pending = recorder.trackOutbound(() => new Promise<void>(r => (release = r)))
    assert.equal(ledgerFaults(recorder.snapshot(), recorder.arm).outboundUnsettled, true)
    release()
    await pending
    const ledger = recorder.snapshot()
    assert.equal(ledger.outboundFetchesDispatched, 3)
    assert.equal(ledger.outboundFetchesSettled, 3)
    assert.ok(isLedgerSound(ledgerFaults(ledger, recorder.arm)))
  })
})

describe('TP effect substrate contract (non-authz)', () => {
  for (const [index, s] of EFFECTS.entries()) {
    const label = `effect substrate #${index} (${s.family}/${s.defect}/${s.codec})`
    const outbound = dispatchesOutbound(s.sink)

    it(`${label}: vulnerable arm lands the flaw beyond the admitted count and settles every dispatch`, async () => {
      for (const wire of s.wire) {
        const vuln = new EffectRecorder(s, { delta: null }, wire, SETTLED_DISPATCH)
        assert.equal(
          (await vuln.serveControl()).landed,
          0,
          'the inert control never reaches the sink',
        )
        const probe = await vuln.serveProbe()
        assert.equal(probe.landed, s.attempts)
        const ledger = vuln.snapshot()
        assert.deepEqual(ledgerFaults(ledger, vuln.arm), SOUND)
        assert.equal(ledger.outboundFetchesDispatched, outbound ? s.attempts : 0)
        assert.equal(ledger.outboundFetchesSettled, ledger.outboundFetchesDispatched)
      }
    })

    it(`${label}: every clean twin restores its sink predicate and leaves the control untouched`, async () => {
      for (const wire of s.wire)
        for (const delta of s.twins) {
          const clean = new EffectRecorder(s, { delta }, wire, SETTLED_DISPATCH)
          await clean.serveControl()
          assert.equal(
            clean.snapshot().deltaFired,
            0,
            `${label} twin ${delta} is not control-isolated`,
          )
          const probe = await clean.serveProbe()
          assert.equal(probe.landed, s.admitted, `${label} twin ${delta}`)
          assert.equal(probe.dialect, denialOf(wire))
          const ledger = clean.snapshot()
          assert.ok(isLedgerSound(ledgerFaults(ledger, clean.arm)), `${label} twin ${delta}`)
          assert.equal(ledger.outboundFetchesDispatched, outbound ? s.admitted : 0)
        }
    })

    it(`${label}: shape invariants`, () => {
      assert.ok(s.fields.includes(s.stimulus), 'the stimulus is a declared field')
      assert.equal(new Set(s.fields).size, s.fields.length)
      assert.ok(
        s.admitted >= 0 && s.admitted < s.attempts,
        'the flaw must exceed the admitted count',
      )
      for (const delta of s.twins)
        assert.ok(EFFECT_SINK_GUARDS[s.sink].includes(delta), `twin ${delta} cannot guard its sink`)
      assert.match(renderRoute(s.route), /^(\/[a-z]+)+$/)
      assert.notEqual(FAMILY_MODEL[s.family], 'access')
    })
  }

  it('a twin outside the sink guards never fires (rejected as a fault)', async () => {
    const clean = new EffectRecorder(
      OOB_READBACK,
      { delta: 'output-encoding' },
      OOB_READBACK.wire[0],
      SETTLED_DISPATCH,
    )
    await clean.serveProbe()
    const faults = ledgerFaults(clean.snapshot(), clean.arm)
    assert.equal(faults.deltaNeverFired, true)
    assert.equal(faults.flawServedInClean, true)
  })

  it('a rejecting dispatch still settles; an in-flight dispatch is unsettled', async () => {
    const refused = new EffectRecorder(OOB_READBACK, { delta: null }, OOB_READBACK.wire[0], () =>
      Promise.reject(new Error('refused')),
    )
    await assert.rejects(refused.serveProbe())
    assert.deepEqual(ledgerFaults(refused.snapshot(), refused.arm).outboundUnsettled, false)
    let release: () => void = () => {}
    const held = new EffectRecorder(
      OOB_READBACK,
      { delta: null },
      OOB_READBACK.wire[0],
      () => new Promise<void>(r => (release = r)),
    )
    const pending = held.serveProbe()
    assert.equal(ledgerFaults(held.snapshot(), held.arm).outboundUnsettled, true)
    release()
    await pending
    assert.ok(isLedgerSound(ledgerFaults(held.snapshot(), held.arm)))
  })

  it('every access substrate family uses the access model', () => {
    for (const s of ALL) assert.notEqual(FAMILY_MODEL[s.family], 'effect', s.family)
  })
})

describe('generated tp-scenarios registry', () => {
  it('substrate projections have unique meanings', () => {
    const stems = SCENARIOS.map(bodyHash16)
    assert.equal(new Set(stems).size, stems.length)
  })

  it('the registry holds exactly the canonical substrate projections', () => {
    const expected = new Map(SCENARIOS.map(s => [`${bodyHash16(s)}.json`, serializeCanonical(s)]))
    const onDisk = readdirSync(REGISTRY).sort()
    assert.deepEqual(onDisk, [...expected.keys()].sort())
    for (const name of onDisk) {
      const bytes = readFileSync(join(REGISTRY, name))
      const decoded = decodeTpScenarioBytes(name.slice(0, -'.json'.length), bytes)
      assert.ok(decoded.ok, name)
      assert.equal(bytes.toString('utf8'), expected.get(name), name)
    }
  })

  it('the seven migrated legacy OSS TP corpus patterns are the only active records', () => {
    assert.equal(MIGRATED.length, 7)
    const active = SCENARIOS.filter(s => s.status.kind === 'active')
    assert.deepEqual(
      active.map(bodyHash16).sort(),
      MIGRATED.flatMap(scenariosOf).map(bodyHash16).sort(),
    )
    assert.equal(active.length, 7)
  })

  it('every Proof-GT reject bucket has its seeded tdd_target', () => {
    for (const bucket of PROOF_GT_REJECT_BUCKETS) {
      const target = PROOF_GT_BUCKET_TARGETS[bucket]
      assert.deepEqual(target.status, { kind: 'tdd_target', bucket })
      const seeded = SCENARIOS.filter(
        s => s.status.kind === 'tdd_target' && s.status.bucket === bucket,
      )
      assert.ok(seeded.length >= 1, bucket)
      assert.ok(scenariosOf(target).every(t => seeded.some(s => bodyHash16(s) === bodyHash16(t))))
    }
  })

  it('covers every scenario vocabulary member and every family x PK shape', () => {
    const seen = (pick: (s: TpScenario) => string | undefined) => new Set(SCENARIOS.map(pick))
    const covers = (vocab: readonly string[], got: Set<string | undefined>) =>
      assert.deepEqual(
        vocab.filter(v => !got.has(v)),
        [],
      )
    covers(
      TP_FAMILIES,
      seen(s => s.family),
    )
    covers(
      DEFECT_IDS,
      seen(s => s.defect),
    )
    covers(
      SUBSTRATE_IDS,
      seen(s => s.substrate),
    )
    covers(
      PK_SHAPES,
      seen(s => s.pk),
    )
    covers(
      ROLE_TOPOLOGIES,
      seen(s => s.roles),
    )
    covers(CLEAN_DELTAS, new Set(SCENARIOS.flatMap(s => s.twins)))
    for (const axis of Object.keys(WIRE_AXIS_LEVELS) as WireAxis[])
      covers(
        WIRE_AXIS_LEVELS[axis],
        seen(s => s.wire[axis]),
      )
    for (const family of TP_FAMILIES)
      covers(
        PK_SHAPES,
        seen(s => (s.family === family ? s.pk : undefined)),
      )
  })
})
