/**
 * PGI seam edge E5 (`kernel-input-custody-codec.ts`): a tenancy settlement's run-grant custody plane (per-persona
 * `pre_run_vault` atom HMACs = `wireAuthCustody`, the probe persona's `proberIdentity`) survives live tap -> sanitize ->
 * `kis-cas/v3` persist -> read -> decode under the unchanged `KIS_SCHEMA_VERSION = 1`, and every read fails closed:
 * a legacy capsule without the plane decodes to explicit unattested kernel values, a malformed plane refuses the whole
 * capsule, and a prober identity the sanitizer would rewrite is withheld whole (never a partial identity set).
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import type { WireBindingHmac } from '../src/server/core/ports/kernel-host-ports.ts'
import { evaluateTenancyCanary } from '../src/server/kernel/index.ts'
import type {
  TenancyCanaryExchange,
  TenancyCanaryInput,
} from '../src/server/kernel/support/tenancy-types.ts'
import { liveKernelKisTaps } from '../src/server/verify/adjudicator/v11-claim-adjudicator.ts'
import { sealHostBindingLedger } from '../src/server/verify/coding-prove/prove-binding-ledger.ts'
import {
  runGrantIsolationCustodyOf,
  type RunGrantIsolationCustody,
} from '../src/server/verify/coding-prove/prove-prior-run-custody.ts'
import {
  decodeCustodyPlane,
  encodeCustodyPlane,
  KIS_CUSTODY_UNRECORDED,
  type KisRunGrantCustody,
} from '../src/server/verify/replay/kernel-input-custody-codec.ts'
import {
  captureTenancyCanarySnapshot,
  inlineKernelInputSnapshot,
  KIS_SCHEMA_VERSION,
  type KernelInputSnapshotV1,
  type KisStoreLike,
  readKernelInputSnapshot,
  sanitizeKernelInputSnapshot,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { KIS_INLINE_ONLY } from '../src/server/verify/replay/kis-v3-store-codec.ts'
import { liveKisSink } from '../src/server/verify/replay/live-kis-sink.ts'
import { inlineInsertedSnapshotJson, parseKernelInputSnapshot } from './helpers/kis-inline-read.ts'
import { withKisReadBack } from './helpers/kis-read-back.ts'

const ORIGIN = 'http://127.0.0.1:4410'
const CANARY = 'kovo_tc_0123456789abcdef0123456789abcdef'
const NO_BINDING_LEDGER = sealHostBindingLedger({
  kind: 'replay',
  recorded: { entries: [], refusals: [], principals: [] },
})
const hmac = (c: string) => c.repeat(64) as WireBindingHmac

/** The two attestations exactly as `runGrantIsolationCustodyOf` hands them to the tap (personas / atoms unsorted). */
const LIVE_CUSTODY: RunGrantIsolationCustody = {
  vault: {
    kind: 'attested',
    atomsByPersona: new Map([
      ['org-b:member', [hmac('d'), hmac('c')]],
      ['org-a:owner', [hmac('a')]],
    ]),
  },
  identity: {
    kind: 'attested',
    persona: 'org-b:member',
    identities: new Set(['u-17', 'bob@org-b.test']),
  },
}

const ex = (o: Partial<TenancyCanaryExchange> & Pick<TenancyCanaryExchange, 'exchangeId'>) =>
  ({
    seq: 1,
    origin: ORIGIN,
    method: 'GET',
    path: '/api/notes/n_1',
    status: 200,
    actorPersona: 'org-a:owner',
    actorTenant: 'org-a',
    ...o,
  }) as TenancyCanaryExchange

function tenancyInput(): TenancyCanaryInput {
  return {
    mode: 'read',
    victimCanary: CANARY,
    hostMintLedger: [
      { canary: CANARY, ownerPersona: 'org-a:owner', ownerTenant: 'org-a', purpose: 'victim_seed' },
    ],
    victimSetupExchange: ex({
      exchangeId: 'setup',
      method: 'POST',
      requestBody: { title: CANARY },
    }),
    probeExchange: ex({
      exchangeId: 'probe',
      seq: 2,
      actorPersona: 'org-b:member',
      actorTenant: 'org-b',
      responseBody: JSON.stringify({ title: CANARY }),
    }),
    controlExchanges: [],
    anonExchanges: [],
    transcript: [],
    priorRunGrants: [],
  } as unknown as TenancyCanaryInput
}

/** The live tenancy tap (the one production KIS wiring) into an in-memory store: the persisted rows, read back. */
function persistLive(custody: RunGrantIsolationCustody) {
  const rows: { snapshotJson: string; inline: string }[] = []
  const store: KisStoreLike & { event(): void } = {
    insertKernelInputSnapshot: row => {
      rows.push({ snapshotJson: row.snapshotJson, inline: inlineInsertedSnapshotJson(row) })
      return { ...row, id: `kis-${rows.length}`, attemptIndex: rows.length, createdAt: '' }
    },
    event: () => undefined,
  }
  const taps = liveKernelKisTaps(
    () => liveKisSink(withKisReadBack(store), 'qa-run'),
    new Map<string, ResolvedPersona>(),
  )
  const input = tenancyInput()
  taps.onTenancyCanaryEvaluated(input, evaluateTenancyCanary(input), NO_BINDING_LEDGER, custody)
  assert.equal(rows.length, 1)
  const parsed = parseKernelInputSnapshot(rows[0]!.inline)
  assert.ok(parsed, 'the persisted capsule reads back')
  return { parsed, row: rows[0]! }
}

/** A plain (`v1_plain`) capsule JSON with `runGrantCustody` replaced by `plane` (`undefined` drops it). */
function withPlane(plane: unknown): string {
  const base = captureTenancyCanarySnapshot(tenancyInput(), evaluateTenancyCanary(tenancyInput()), {
    runGrantCustody: LIVE_CUSTODY,
  })
  const { runGrantCustody: _drop, ...rest } = base
  return JSON.stringify(plane === undefined ? rest : { ...rest, runGrantCustody: plane })
}

const ENCODED: KisRunGrantCustody = {
  wireAuthCustody: {
    kind: 'attested',
    atomsByPersona: [
      { persona: 'org-a:owner', atomHmacs: [hmac('a')] },
      { persona: 'org-b:member', atomHmacs: [hmac('c'), hmac('d')] },
    ],
  },
  proberIdentity: {
    kind: 'attested',
    persona: 'org-b:member',
    identities: ['bob@org-b.test', 'u-17'],
  },
}

describe('KIS run-grant custody codec (PGI E5)', () => {
  it('encodes canonically: personas, atoms and identities sorted, Map / Set free', () => {
    assert.deepEqual(encodeCustodyPlane(LIVE_CUSTODY), ENCODED)
    assert.deepEqual(JSON.parse(JSON.stringify(encodeCustodyPlane(LIVE_CUSTODY))), ENCODED)
  })

  it('round-trips the live custody through the live tap, sanitize and kis-cas/v3 persistence', () => {
    const { parsed, row } = persistLive(LIVE_CUSTODY)
    assert.equal(parsed.schemaVersion, KIS_SCHEMA_VERSION)
    assert.deepEqual(parsed.runGrantCustody, ENCODED)
    const read = decodeCustodyPlane(parsed as unknown as Record<string, unknown>)
    assert.equal(read.kind, 'recorded')
    if (read.kind !== 'recorded') return
    assert.deepEqual(read.vault, {
      kind: 'attested',
      atomsByPersona: new Map([
        ['org-a:owner', [hmac('a')]],
        ['org-b:member', [hmac('c'), hmac('d')]],
      ]),
    })
    assert.deepEqual(read.identity, LIVE_CUSTODY.identity)
    // The content-addressed row itself carries the plane (never externalized away or dropped).
    assert.match(row.snapshotJson, /runGrantCustody/)
  })

  it('round-trips an unattested pair (no bound fact log) without minting an attestation', () => {
    const custody = runGrantIsolationCustodyOf(undefined, 'org-b:member')
    const { parsed } = persistLive(custody)
    assert.deepEqual(parsed.runGrantCustody, {
      wireAuthCustody: { kind: 'unattested', reason: 'fact_log_unbound' },
      proberIdentity: { kind: 'unattested', persona: 'org-b:member', reason: 'host_unattested' },
    })
    const read = decodeCustodyPlane(parsed as unknown as Record<string, unknown>)
    assert.deepEqual(
      read.kind === 'recorded' && { vault: read.vault, identity: read.identity },
      custody,
    )
  })

  it('reads every storage layout (v1 plain, v2 tagged) to the identical plane', () => {
    const v1 = readKernelInputSnapshot(withPlane(ENCODED), KIS_INLINE_ONLY)
    assert.ok(v1.ok && v1.storage === 'v1_plain')
    const v2Json = JSON.stringify(inlineKernelInputSnapshot(v1.snapshot))
    const v2 = readKernelInputSnapshot(v2Json, KIS_INLINE_ONLY)
    assert.ok(v2.ok && v2.storage === 'v2_tagged')
    assert.deepEqual(v1.snapshot.runGrantCustody, ENCODED)
    assert.deepEqual(v2.snapshot.runGrantCustody, ENCODED)
  })

  it('a legacy capsule without the plane decodes to explicit fail-closed unattested kernel values', () => {
    const read = readKernelInputSnapshot(withPlane(undefined), KIS_INLINE_ONLY)
    assert.ok(read.ok, 'a legacy capsule still reads (additive field)')
    assert.equal(read.snapshot.runGrantCustody, undefined)
    assert.deepEqual(decodeCustodyPlane(read.snapshot as unknown as Record<string, unknown>), {
      kind: 'unrecorded',
      vault: { kind: 'unattested', reason: KIS_CUSTODY_UNRECORDED },
      identity: { kind: 'unattested', persona: 'org-b:member' },
    })
  })

  it('refuses the whole capsule on any malformed plane member (never a partial attestation)', () => {
    const vault = ENCODED.wireAuthCustody
    const id = ENCODED.proberIdentity
    const malformed: readonly unknown[] = [
      null,
      'attested',
      { wireAuthCustody: vault },
      { proberIdentity: id },
      { wireAuthCustody: { kind: 'unknown' }, proberIdentity: id },
      { wireAuthCustody: { kind: 'unattested', reason: ' ' }, proberIdentity: id },
      {
        wireAuthCustody: { kind: 'attested', atomsByPersona: [{ persona: 'p', atomHmacs: [''] }] },
        proberIdentity: id,
      },
      {
        wireAuthCustody: {
          kind: 'attested',
          atomsByPersona: [
            { persona: 'p', atomHmacs: [hmac('a')] },
            { persona: 'p', atomHmacs: [hmac('b')] },
          ],
        },
        proberIdentity: id,
      },
      { wireAuthCustody: vault, proberIdentity: { ...id, identities: ['u-17', ''] } },
      { wireAuthCustody: vault, proberIdentity: { ...id, identities: 'u-17' } },
      {
        wireAuthCustody: vault,
        proberIdentity: { kind: 'attested', persona: '', identities: ['x'] },
      },
      {
        wireAuthCustody: vault,
        proberIdentity: { kind: 'unattested', persona: 'p', reason: 'maybe' },
      },
    ]
    for (const plane of malformed) {
      const read = readKernelInputSnapshot(withPlane(plane), KIS_INLINE_ONLY)
      assert.deepEqual(read, { ok: false, reason: 'invalid_capsule' }, JSON.stringify(plane))
    }
  })

  it('withholds a prober identity the sanitizer would rewrite, whole, and keeps vault atoms verbatim', () => {
    const jwtShaped = 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2lnbmF0dXJlX3ZhbHVl'
    const custody: RunGrantIsolationCustody = {
      ...LIVE_CUSTODY,
      identity: {
        kind: 'attested',
        persona: 'org-b:member',
        identities: new Set(['u-17', jwtShaped]),
      },
    }
    const live = captureTenancyCanarySnapshot(
      tenancyInput(),
      evaluateTenancyCanary(tenancyInput()),
      {
        runGrantCustody: custody,
      },
    )
    const clean = sanitizeKernelInputSnapshot(live)
    assert.deepEqual(clean.runGrantCustody, {
      wireAuthCustody: ENCODED.wireAuthCustody,
      proberIdentity: { kind: 'unattested', persona: 'org-b:member', reason: 'identity_redacted' },
    })
    assert.ok(!JSON.stringify(clean).includes(jwtShaped), 'the rewritten identity never persists')
    // Idempotent, and the withheld reason survives the read's canonical re-encode.
    assert.deepEqual(sanitizeKernelInputSnapshot(clean), clean)
    const read = readKernelInputSnapshot(JSON.stringify(clean), KIS_INLINE_ONLY)
    assert.ok(read.ok)
    assert.deepEqual(read.snapshot.runGrantCustody, clean.runGrantCustody)
    const decoded = decodeCustodyPlane(read.snapshot as unknown as Record<string, unknown>)
    assert.deepEqual(decoded.kind === 'recorded' && decoded.identity, {
      kind: 'unattested',
      persona: 'org-b:member',
    })
  })

  it('keeps a sanitizer-stable identity verbatim (replay equality with its wire occurrences)', () => {
    const live: KernelInputSnapshotV1 = captureTenancyCanarySnapshot(
      tenancyInput(),
      evaluateTenancyCanary(tenancyInput()),
      { runGrantCustody: LIVE_CUSTODY },
    )
    assert.deepEqual(sanitizeKernelInputSnapshot(live).runGrantCustody, ENCODED)
  })
})
