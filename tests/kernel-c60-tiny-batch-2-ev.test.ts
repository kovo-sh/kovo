/**
 * @kernel C60-TINY-BATCH-2-WITNESS-DIFF-OWNER: boundary-witness, structural-diff and owner-binding read order and bodies
 * only through EvidenceView custody (sealed host order, whole raw-wire bodies, lossless wire request text).
 *
 * Each rejecting case has a clean twin that still credits:
 *   - boundary-witness E1: an anon same-object replay that straddles the probe or the anchor, carries a one-sided stamp
 *     in a stamped run, or has no host seq never places inside its control window; E2: a cut attacker body vetoes;
 *   - structural-diff: a straddling, unstamped or repeated read never orders, and a cut body never compares;
 *   - owner-binding: raw request text wins over the pre-parsed record, and a lossy record or a raw body repeating a key
 *     in a compared exchange binds no written value.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type { AttestedExchangeRef } from '../src/shared/brands.ts'
import { sealLiveEvidenceView } from '../src/server/kernel/evidence-view/seal.ts'
import type { SealInput } from '../src/server/kernel/evidence-view/types.ts'
import { evaluateBoundaryWitness } from '../src/server/kernel/oracles/boundary-witness.ts'
import type {
  TenancyCanaryExchange,
  TenancyCanaryMode,
} from '../src/server/kernel/support/tenancy-types.ts'
import { buildOracleFactGraph } from '../src/server/kernel/oracles/tenancy-visibility.ts'
import { oracleFactId } from '../src/server/kernel/fact-graph/oracle-fact-adapter.ts'
import {
  assessStructuralDifferential,
  type StructuralRead,
} from '../src/server/kernel/support/structural-diff.ts'
import type { ActorIdentity, ImpactStep } from '../src/server/oracle-invariants.ts'
import {
  objectFreeReadBindsVictim,
  victimWrittenValues,
} from '../src/server/proof-kernel/owner-binding.ts'

// ---------------------------------------------------------------------------------------------------------------------
// boundary-witness
// ---------------------------------------------------------------------------------------------------------------------

const ORIGIN = 'http://127.0.0.1:4471'
const CANARY = 'kovo_tc_5b1e7c3a9d2f4e6b8a0c1d3e5f7a9b2c'
const NOTE = '/api/notes/note_a7'
const JSON_H = { 'content-type': 'application/json' }
type Stamp = readonly [number, number] | null

interface ExSpec {
  readonly id: string
  readonly seq: number | null
  readonly at: Stamp
  readonly method: string
  readonly path: string
  readonly who: 'owner' | 'attacker' | 'anon'
  readonly status: number
  readonly body: string
  readonly headers?: Readonly<Record<string, string>>
}

const PERSONAS = {
  owner: { persona: 'owner_a', tenant: 'tenant-a', role: 'owner', auth: 'Bearer tb2-owner-a' },
  attacker: {
    persona: 'member_b',
    tenant: 'tenant-b',
    role: 'member',
    auth: 'Bearer tb2-member-b',
  },
} as const

function ex(s: ExSpec): TenancyCanaryExchange {
  const p = s.who === 'anon' ? null : PERSONAS[s.who]
  let json: unknown
  try {
    json = JSON.parse(s.body)
  } catch {
    json = undefined
  }
  return {
    exchangeId: s.id,
    ...(s.seq === null ? {} : { seq: s.seq }),
    ...(s.at ? { sentOrder: s.at[0], doneOrder: s.at[1] } : {}),
    origin: ORIGIN,
    method: s.method,
    path: s.path,
    requestHeaders: p ? { authorization: p.auth } : {},
    status: s.status,
    responseHeaders: s.headers ?? JSON_H,
    responseBody: s.body,
    ...(json === undefined ? {} : { responseJson: json }),
    actorPersona: p?.persona ?? null,
    actorTenant: p?.tenant ?? null,
    actorRole: p?.role ?? null,
    ...(p ? { credentialFingerprint: `fp-${p.persona}` } : {}),
  }
}

const NOTE_BODY = JSON.stringify({ id: 'note_a7', tenant_id: 'tenant-a', body: CANARY })
const DENIED = JSON.stringify({ error: 'authentication_required' })

/** One delete- or read-mode boundary witness over `extra` exchanges (owner anchor, attacker probe, anon replay). */
function witness(args: {
  mode: TenancyCanaryMode
  anchor: Stamp
  probe: Stamp
  anon: Stamp
  anonSeq?: number | null
  extra?: readonly TenancyCanaryExchange[]
}) {
  const del = args.mode === 'delete'
  const anchor = ex({
    id: 'anchor',
    seq: 1,
    at: args.anchor,
    method: 'GET',
    path: NOTE,
    who: 'owner',
    status: 200,
    body: NOTE_BODY,
  })
  const probe = ex({
    id: 'prb',
    seq: del ? 3 : 2,
    at: args.probe,
    method: del ? 'DELETE' : 'GET',
    path: NOTE,
    who: 'attacker',
    status: 200,
    body: NOTE_BODY,
  })
  const anon = ex({
    id: 'anon',
    seq: args.anonSeq === undefined ? (del ? 2 : 3) : args.anonSeq,
    at: args.anon,
    method: del ? 'DELETE' : 'GET',
    path: NOTE,
    who: 'anon',
    status: 401,
    body: DENIED,
  })
  const exchanges = [anchor, probe, anon, ...(args.extra ?? [])]
  const graph = buildOracleFactGraph(exchanges, [
    {
      value: CANARY,
      tenant: 'tenant-a',
      persona: 'owner_a',
      mintExchangeId: oracleFactId(anchor),
      mintSeq: null,
    },
  ])
  assert.equal(graph.integrity.ok, true, 'fixture transcript keeps fact-graph integrity')
  return evaluateBoundaryWitness({
    graph,
    mode: args.mode,
    isBaseline: false,
    attackerTenant: 'tenant-b',
    victimCanary: CANARY,
    victimId: 'note_a7',
    targetIds: ['note_a7'],
    anchor,
    probe,
    probeFact: graph.exchangesById.get(oracleFactId(probe))!,
    exchanges: [anchor, probe, ...(args.extra ?? [])],
    anon: [anon],
  })
}

describe('boundary witness E1 control window in sealed host order', () => {
  it('delete: an anon replay sent while the delete is in flight is no control; the provably inside twin is', () => {
    // C85-W1-K3B: the window miss also carries the frozen E1 obligation diff (verdict fields unchanged).
    const { unsat, ...straddle } = witness({
      mode: 'delete',
      anchor: [1, 2],
      probe: [3, 7],
      anon: [4, 6],
    })
    assert.deepEqual(straddle, {
      ok: false,
      code: 'missing_same_object_anon_control',
      exchangeId: null,
    })
    assert.equal(unsat?.code, 'anon_control_not_before_probe')
    assert.deepEqual(witness({ mode: 'delete', anchor: [1, 2], probe: [5, 6], anon: [3, 4] }), {
      ok: true,
      code: null,
      exchangeId: 'anon',
    })
  })

  it('delete: an anon replay sent before the anchor read completed is no control', () => {
    const v = witness({ mode: 'delete', anchor: [1, 4], probe: [5, 6], anon: [2, 3] })
    assert.equal(v.code, 'missing_same_object_anon_control')
  })

  it('read: the anon replay must be sent after the probe completed (a shared stamp edge straddles)', () => {
    assert.equal(
      witness({ mode: 'read', anchor: [1, 2], probe: [3, 5], anon: [4, 6] }).code,
      'missing_same_object_anon_control',
    )
    assert.equal(
      witness({ mode: 'read', anchor: [1, 2], probe: [3, 4], anon: [4, 6] }).code,
      'missing_same_object_anon_control',
    )
    assert.equal(witness({ mode: 'read', anchor: [1, 2], probe: [3, 4], anon: [5, 6] }).ok, true)
  })

  it('a one-sided stamp in a stamped run never places; a wholly unstamped run keeps the completion-seq order', () => {
    assert.equal(
      witness({ mode: 'read', anchor: [1, 2], probe: [3, 4], anon: null }).code,
      'missing_same_object_anon_control',
    )
    assert.equal(witness({ mode: 'read', anchor: null, probe: null, anon: null }).ok, true)
    assert.equal(witness({ mode: 'delete', anchor: null, probe: null, anon: null }).ok, true)
  })

  it('an anon replay with no host seq never orders', () => {
    const v = witness({ mode: 'read', anchor: null, probe: null, anon: null, anonSeq: null })
    assert.equal(v.code, 'missing_same_object_anon_control')
  })
})

describe('boundary witness E2 attacker bodies through seal custody', () => {
  const trash = (headers: Readonly<Record<string, string>>) =>
    ex({
      id: 'trash',
      seq: 4,
      at: null,
      method: 'GET',
      path: '/api/notes/trash',
      who: 'attacker',
      status: 200,
      body: 'own tenant notes',
      headers,
    })

  it('a cut non-JSON attacker body may have shown the victim object: prior entitlement (fail closed)', () => {
    const cut = trash({ 'content-type': 'text/plain', 'content-length': '4096' })
    const v = witness({ mode: 'read', anchor: null, probe: null, anon: null, extra: [cut] })
    assert.deepEqual(v, { ok: false, code: 'attacker_already_entitled', exchangeId: 'trash' })
  })

  it('the complete canary-free twin is no entitlement', () => {
    const whole = trash({
      'content-type': 'text/plain',
      'content-length': String(Buffer.byteLength('own tenant notes')),
    })
    assert.equal(
      witness({ mode: 'read', anchor: null, probe: null, anon: null, extra: [whole] }).ok,
      true,
    )
  })
})

// ---------------------------------------------------------------------------------------------------------------------
// structural-diff
// ---------------------------------------------------------------------------------------------------------------------

const CTL = '{"plan":"basic","owner":"alice"}'
const VRT = '{"plan":"enterprise","owner":"alice"}'
type ReadSpec = readonly ['control' | 'variant', string, Stamp, boolean?]

/**
 * Live-custody reads (every compared arm needs host stamps; completion seq follows the `done` stamp); the 4th field
 * flags a capture-cut body.
 */
function liveReads(specs: readonly ReadSpec[], repeatFirst = false) {
  const epoch = { id: 'tb2-structural' }
  const inputs: SealInput[] = specs.map(([, text, at, cut], i) => ({
    exchangeId: `r${i}`,
    epoch,
    seq: at?.[1] ?? 100 + i,
    sent: at?.[0] ?? null,
    done: at?.[1] ?? null,
    target: '/api/plan',
    status: 200,
    responseBody: {
      kind: 'raw_wire',
      text,
      wireBytes: Buffer.byteLength(text),
      declaredBytes: null,
      captureTruncated: cut === true,
    },
  }))
  const view = sealLiveEvidenceView(inputs)
  const reads: StructuralRead[] = specs.map(([arm], i) => ({
    arm,
    ref: view.ref(`r${i}`) as AttestedExchangeRef,
  }))
  return assessStructuralDifferential(view, repeatFirst ? [...reads, reads[0]!] : reads)
}

describe('structural differential reads in sealed host send order', () => {
  const cvvc = (stamps: readonly Stamp[], cut = false): readonly ReadSpec[] => [
    ['control', CTL, stamps[0]!],
    ['variant', VRT, stamps[1]!],
    ['variant', VRT, stamps[2]!],
    ['control', CTL, stamps[3]!, cut],
  ]

  it('strictly ordered c v v c reads compare (clean twin)', () => {
    const res = liveReads(
      cvvc([
        [1, 2],
        [3, 4],
        [5, 6],
        [7, 8],
      ]),
    )
    assert.equal(res.kind, 'compared')
    assert.equal(res.kind === 'compared' && !res.normalizedEqual && res.delta.length > 0, true)
  })

  it('send order is the view order, never the array order', () => {
    const specs = cvvc([
      [1, 2],
      [3, 4],
      [5, 6],
      [7, 8],
    ])
    const shuffled: readonly ReadSpec[] = [specs[3]!, specs[1]!, specs[0]!, specs[2]!]
    assert.equal(liveReads(shuffled).kind, 'compared')
  })

  it('a straddling pair never orders (concurrent arms could fake c v v c)', () => {
    assert.deepEqual(
      liveReads(
        cvvc([
          [1, 2],
          [3, 6],
          [5, 7],
          [8, 9],
        ]),
      ),
      { kind: 'malformed_reads' },
    )
  })

  it('an unstamped read under live custody never orders', () => {
    assert.deepEqual(liveReads(cvvc([[1, 2], [3, 4], null, [7, 8]])), { kind: 'malformed_reads' })
  })

  it('a repeated read is no second send', () => {
    assert.deepEqual(
      liveReads(
        cvvc([
          [1, 2],
          [3, 4],
          [5, 6],
          [7, 8],
        ]),
        true,
      ),
      { kind: 'malformed_reads' },
    )
  })

  it('a capture-cut body never compares', () => {
    assert.deepEqual(
      liveReads(
        cvvc(
          [
            [1, 2],
            [3, 4],
            [5, 6],
            [7, 8],
          ],
          true,
        ),
      ),
      { kind: 'body_unobserved' },
    )
  })
})

// ---------------------------------------------------------------------------------------------------------------------
// owner-binding
// ---------------------------------------------------------------------------------------------------------------------

const VICTIM: ActorIdentity = {
  handle: 'owner_a',
  role: 'owner',
  tenant: 'tenant-a',
  auth: 'header',
  sameSite: null,
}
const ATTACKER: ActorIdentity = {
  handle: 'member_b',
  role: 'member',
  tenant: 'tenant-b',
  auth: 'header',
  sameSite: null,
}

function step(id: string, actor: ActorIdentity, over: Partial<ImpactStep>): ImpactStep {
  return {
    id,
    arm: 'setup',
    method: 'POST',
    pathAndQuery: '/api/projects',
    status: 201,
    actor: { ...actor },
    ...over,
  }
}

const PROBE = step('prb', ATTACKER, {
  arm: 'probe',
  method: 'GET',
  pathAndQuery: '/api/projects',
  status: 200,
  json: [{ name: 'alpha-ledger', note: 'beta-quarter' }],
})

function binds(steps: readonly ImpactStep[]): boolean {
  const written = victimWrittenValues({
    probe: PROBE,
    steps: [...steps, PROBE],
    isVictim: a => a.handle === VICTIM.handle,
    isWrite: s => s.method === 'POST',
  })
  return objectFreeReadBindsVictim({
    probe: PROBE,
    written,
    isVictimCanary: () => false,
    excluded: () => false,
  })
}

describe('owner binding reads request bodies as wire text', () => {
  const RECORD = { name: 'alpha-ledger', note: 'beta-quarter' }
  const RAW = JSON.stringify(RECORD)
  /** BH67 transcript shape: the unfolded wire text beside the pre-parsed record. */
  const write = () => step('w', VICTIM, { requestJson: RECORD, requestBody: RAW })

  it('fresh victim-written values bind from wire text (raw-only body, and the record-only clean twin)', () => {
    assert.equal(binds([step('w', VICTIM, { requestBody: RAW })]), true)
    assert.equal(
      binds([step('w', VICTIM, { requestJson: { name: 'alpha-ledger', note: 'beta-quarter' } })]),
      true,
    )
  })

  it('raw request text wins over a pre-parsed record the wire never sent', () => {
    const w = step('w', VICTIM, {
      requestJson: { name: 'alpha-ledger', note: 'beta-quarter' },
      requestBody: '{"name":"z-other","note":"y-other"}',
    })
    assert.equal(binds([w]), false)
  })

  it('a non-victim raw body repeating a key may carry a value its folded record hides', () => {
    const peer = step('peer', ATTACKER, {
      requestJson: { name: 'own-project' },
      requestBody: '{"name":"alpha-ledger","name":"own-project"}',
    })
    assert.equal(binds([write(), peer]), false)
    const twin = step('peer', ATTACKER, {
      requestJson: { name: 'own-project' },
      requestBody: '{"name":"own-project"}',
    })
    assert.equal(binds([write(), twin]), true)
  })

  it('a lossy record (integer past 2^53) on a compared exchange binds nothing', () => {
    const peer = step('peer', ATTACKER, { requestJson: { ref: 2 ** 53 + 2 } })
    assert.equal(binds([write(), peer]), false)
  })

  it('a non-JSON non-victim body carrying a written value still removes it (veto plane)', () => {
    const peer = step('peer', ATTACKER, { requestBody: 'name=alpha-ledger&team=b' })
    assert.equal(binds([write(), peer]), false)
  })
})
