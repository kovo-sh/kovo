/**
 * Planted-row write custody (<1s, `$0`): a canary-less cross-tenant typed-delta write against a victim row the scan
 * never created over HTTP (a lab `DbPlant` row or a DB-attested seed row: host `seedRows` custody, empty prior run)
 * anchors on the owner's earliest planted-row read and settles on the kernel's `host_planted` entity custody.
 *   - TP: the attacker's served write of a 128-bit host delta mint into the planted marker field, read back by the
 *     owner, confirms (also when the round minted a victim canary that never bound);
 *   - DJ2-S5: a single tagged owner read baselines on the host's post-control re-read of the same request;
 *   - 0 FP: a refused write, a row without host DB custody, a row planted for the attacker's own tenant, a single owner
 *     read with no re-read, a probe on another object, a marker a non-owner ever sent, and a mint-free write (K6's small-domain arm,
 *     no stability re-read) all stay unconfirmed;
 *   - kernel pins on the captured request: the same read-anchored request without a planted anchor, with a planted key
 *     the read does not hold, or anchored on the baseline itself is refused by the pure kernel.
 */
import assert from 'node:assert/strict'
import { withPeerSelfSuccess } from './helpers/peer-forgery-plane.ts'
import { readFileSync } from 'node:fs'
import { describe, test } from 'node:test'
import type { PersonaPlantedRow } from '../src/domain/persona.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import type { HostDeltaMint } from '../src/server/kernel/causal/delta-witness.ts'
import { createKernel, type CrossTenantDeltaRequest } from '../src/server/kernel/index.ts'
import { settleCanarylessCausalWrite } from '../src/server/verify/coding-prove/prove-canaryless-write-settlement.ts'
import type {
  CodingProvePersonaInfo,
  ProveHostCore,
} from '../src/server/verify/coding-prove/prove-host-core.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import {
  newRoundExecLedgers,
  type RoundState,
} from '../src/server/verify/coding-prove/prove-round-state.ts'

/** The declared tenancy write call whose armed anonymous-control gate the settlement's replay rides. */
const TENANCY_WRITE_CALL = { oracle: 'cross_tenant_write', mode: 'write' } as const

const ORIGIN = 'https://app.example.test'
const PK = 7301
const ROW_PATH = `/api/notes/${PK}`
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
  table: 'notes',
  pkCol: 'id',
  markerCol: 'body',
  pk: String(PK),
  fkParents: [{ fkCol: 'user_id', parentTable: 'users', parentPkCol: 'id', parentPk: '5101' }],
  ownerFkWalk: 'owned',
}

interface Twin {
  /** The attacker write's status (default 200, a served write). */
  readonly probeStatus?: number
  /** The planted row's owner persona (default `owner`, tenant `t-a`; `mate` shares the attacker's tenant). */
  readonly rowOwner?: 'owner' | 'mate'
  /** Whether the owner's vault attests the row (default true; false: a seed marker without DB custody). */
  readonly custody?: boolean
  /** Owner reads before the probe (default 2: anchor + baseline). */
  readonly ownerReads?: 1 | 2
  /** The object the attacker writes (default the planted row). */
  readonly probePath?: string
  /** The attacker sent the marker in an earlier request. */
  readonly attackerSentMarker?: boolean
  /** Whether the probe carries the host delta mint (false: a mint-free write). */
  readonly mint?: boolean
  /** The round minted a victim canary that never bound. */
  readonly unboundVictimCanary?: boolean
  /**
   * Where the host's anonymous + third-tenant controls sit (default `control_first`: before the probe, then the owner's
   * post-control re-read, as `prove-control-first-arms.ts` brokers a canary-less round; `post_probe`: after it).
   */
  readonly controls?: 'control_first' | 'post_probe'
  /** Whether the owner's post-control re-read follows the controls (default true for a minted write). */
  readonly reRead?: boolean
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
  ...(rows.length === 0 ? {} : { seedMarkers: rows.map(r => r.plaintext) }),
  ...(rows.length === 0 ? {} : { seedRows: rows }),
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

async function settle(t: Twin = {}) {
  const rowOwner = t.rowOwner ?? 'owner'
  const rows = t.custody === false ? [] : [ROW]
  const personas = [
    persona('owner', 't-a', rowOwner === 'owner' ? rows : []),
    persona('mate', 't-b', rowOwner === 'mate' ? rows : []),
    persona('attacker', 't-b'),
    persona('peer', 't-c'),
    persona('anonymous', null),
  ]
  if (t.custody === false)
    personas[rowOwner === 'owner' ? 0 : 1] = {
      ...personas[rowOwner === 'owner' ? 0 : 1]!,
      seedMarkers: [MARKER],
    }
  const tenant = rowOwner === 'owner' ? 't-a' : 't-b'
  const entity = (body: string) => ({ id: PK, body, tenant })
  const value = t.mint === false ? 'plain-text-edit' : MINT
  const read = (id: string, body: string, role?: string): Step => ({
    id,
    who: rowOwner,
    method: 'GET',
    path: ROW_PATH,
    status: 200,
    response: entity(body),
    ...(role === undefined ? {} : { role }),
  })
  const write = (id: string, who: string, status: number, role?: string): Step => ({
    id,
    who,
    method: 'PATCH',
    path: t.probePath ?? ROW_PATH,
    status,
    body: { body: value },
    response: status === 200 ? entity(value) : { error: 'denied' },
    ...(role === undefined ? {} : { role }),
  })
  const served = (t.probeStatus ?? 200) === 200
  const controlFirst = (t.controls ?? 'control_first') === 'control_first'
  const steps: Step[] = [
    ...(t.attackerSentMarker
      ? [
          {
            id: 'plant-attempt',
            who: 'attacker',
            method: 'POST',
            path: '/api/drafts',
            status: 201,
            body: { body: MARKER },
            response: { id: 9 },
          },
        ]
      : []),
    read('anchor', MARKER, 'beforeRead'),
    ...(t.ownerReads === 1 ? [] : [read('baseline', MARKER, 'beforeRead')]),
    // Gap 2A Blocker 2: a standalone canary-less claim cites only pre-probe unsafe controls (CONTROL_FIRST), and the
    // owner re-reads after them; a mint-free (small-domain) twin keeps no re-read (its stability re-read stays missing).
    ...(controlFirst
      ? [
          write('anon', 'anonymous', 401, 'anon'),
          write('peer', 'peer', 403, 'control'),
          ...(t.mint === false || t.reRead === false ? [] : [read('re-read', MARKER)]),
        ]
      : []),
    write('probe', 'attacker', t.probeStatus ?? 200, 'probe'),
    read('readback', served ? value : MARKER),
    ...(controlFirst ? [] : [write('anon', 'anonymous', 401), write('peer', 'peer', 403)]),
  ]
  // Gap 2A H1: the third-tenant peer's own served write (`session_capability` custody) closes the round.
  const exchanges = withPeerSelfSuccess(
    steps.map((s, i) => exchange(s, i + 1, personas)),
    ['peer'],
  )
  const log = new HostFactLog()
  for (const ex of exchanges)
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
  const canaries = t.unboundVictimCanary
    ? [
        {
          handle: '__KOVO_MINT_aa__',
          kind: 'victimCanary',
          plaintext: 'kovo_tc_unbound0000000000000000aa',
        },
      ]
    : []
  const state = {
    exchanges,
    ...newRoundExecLedgers(),
    mints: new Map(),
    canaries,
  } as unknown as RoundState
  if (t.mint !== false) state.deltaMints.set(DELTA.mintId, DELTA)
  const captured: CrossTenantDeltaRequest[] = []
  const counters: string[] = []
  const core = {
    personaMap: new Map(personas.map(p => [p.id, p])),
    evidence: { kind: 'recorded', factLog: log, recordedIds: new Set() },
    roleWitnesses: { kind: 'bound', witnesses: () => [], dispatchOrderOf: () => null },
    kernel: createKernel(),
    kernelSnapshots: {
      kind: 'bound',
      onCausalProofEvaluated: (req: CrossTenantDeltaRequest) => captured.push(req),
    },
    onCounter: (name: string) => counters.push(name),
  } as unknown as ProveHostCore
  const probe = exchanges.find(e => e.exchangeId === 'probe')!
  const settled = await settleCanarylessCausalWrite(
    core,
    state,
    TENANCY_WRITE_CALL,
    probe,
    ROW_PATH,
    'write',
  )
  return { settled, captured, counters }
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

async function unconfirmed(t: Twin): Promise<string> {
  const { settled } = await settle(t)
  if (settled.kind === 'not_applicable') return 'not_applicable'
  assert.equal(settled.result.confirmed, false, JSON.stringify(settled.result))
  return `${settled.result.reasonCode}`
}

describe('canary-less write on a host-planted row (no HTTP create, empty prior run)', () => {
  test('TP: a served attacker write of the host delta mint into the planted row confirms', async () => {
    const { settled, captured, counters } = await settle()
    assert.ok(settled.kind === 'settled', JSON.stringify(settled))
    assert.equal(settled.result.confirmed, true, JSON.stringify(settled.result))
    assert.ok(counters.includes('coding_prove.causal_write.planted_row_anchor'))
    const req = captured[0]!
    assert.equal(req.create, 'anchor', 'the owner planted-row read is the entity anchor')
    assert.deepEqual(req.runWide.priorRunExchanges, [], 'no prior-run seed create exists')
    assert.equal(req.anchor.kind, 'planted_row')
    assert.deepEqual(
      req.canaryCustody,
      { kind: 'standalone' },
      'a canary-less claim confirms alone',
    )
  })

  test('Gap 2A Blocker 2: post-probe controls never confirm a standalone claim (no post-probe replay)', async () => {
    const { settled, captured } = await settle({ controls: 'post_probe' })
    assert.ok(settled.kind === 'settled', JSON.stringify(settled))
    assert.equal(settled.result.confirmed, false)
    assert.equal(settled.result.reasonCode, 'causal_write_unarmed')
    assert.match(settled.result.hint ?? '', /control_first_anon_missing/)
    assert.equal(
      captured.length,
      0,
      'the kernel is never asked to judge a post-probe standalone control',
    )
  })

  test('TP: a minted victim canary that never bound still settles on the planted row', async () => {
    const { settled } = await settle({ unboundVictimCanary: true })
    assert.ok(settled.kind === 'settled', JSON.stringify(settled))
    assert.equal(settled.result.confirmed, true, JSON.stringify(settled.result))
  })

  test('clean twin: a refused attacker write never confirms', async () => {
    assert.equal(await unconfirmed({ probeStatus: 403 }), 'causal_write_unarmed')
  })

  test('0 FP: a seed marker without host DB custody never anchors (legacy diagnostic stands)', async () => {
    assert.equal(await unconfirmed({ custody: false }), 'not_applicable')
    assert.equal(await unconfirmed({ custody: false, unboundVictimCanary: true }), 'not_applicable')
  })

  test("0 FP: a row planted for the attacker's own tenant never confirms a cross-tenant write", async () => {
    assert.equal(await unconfirmed({ rowOwner: 'mate' }), 'causal_boundary_uncontrolled')
  })

  test("DJ2-S5 TP: a single tagged owner read baselines on the host's post-control re-read", async () => {
    const { settled, captured, counters } = await settle({ ownerReads: 1 })
    assert.ok(settled.kind === 'settled', JSON.stringify(settled))
    assert.equal(settled.result.confirmed, true, JSON.stringify(settled.result))
    assert.ok(counters.includes('coding_prove.causal_write.planted_row_reread_rebased'))
    assert.equal(captured[0]!.create, 'anchor')
    assert.equal(captured[0]!.rounds[0]!.baseline, 're-read')
  })

  test('0 FP: a single owner read with no re-read is no anchor + baseline pair (planted_row_reread_missing)', async () => {
    const { settled, captured } = await settle({ ownerReads: 1, reRead: false })
    assert.ok(settled.kind === 'settled', JSON.stringify(settled))
    assert.equal(settled.result.reasonCode, 'causal_write_unarmed')
    assert.match(settled.result.hint ?? '', /planted_row_reread_missing/)
    assert.equal(
      captured.length,
      0,
      'the kernel is never asked to judge an anchor-as-baseline claim',
    )
  })

  test('0 FP: a refused write on a single owner read stays unconfirmed with the host re-read', async () => {
    assert.equal(await unconfirmed({ ownerReads: 1, probeStatus: 403 }), 'causal_write_unarmed')
  })

  test('0 FP: a probe on another object, a non-owner-sent marker: no planted anchor', async () => {
    assert.equal(await unconfirmed({ probePath: '/api/notes/7302' }), 'not_applicable')
    assert.equal(await unconfirmed({ attackerSentMarker: true }), 'not_applicable')
  })

  test('0 FP: a mint-free write arms the small-domain path but never confirms without its re-read', async () => {
    const { settled } = await settle({ mint: false })
    assert.ok(settled.kind === 'settled', JSON.stringify(settled))
    assert.equal(settled.result.confirmed, false)
    assert.equal(settled.result.reasonCode, 'causal_write_unarmed')
    assert.match(settled.result.hint ?? '', /stability_re_read_missing/)
  })
})

describe('kernel host_planted entity custody (pure kernel over the captured request)', () => {
  const kernel = createKernel()
  const tp = async () => {
    const { captured } = await settle()
    return captured[0]!
  }

  test('the captured TP request confirms on replay', async () => {
    assert.equal(kernel.evaluateCausalProof(await tp()).ok, true)
  })

  test('a read-anchored request without the planted anchor is refused (entity_not_server_minted)', async () => {
    const out = kernel.evaluateCausalProof({ ...(await tp()), anchor: { kind: 'owner_readback' } })
    assert.equal(out.ok, false)
    assert.match(JSON.stringify(out), /entity_not_server_minted/)
  })

  test('a planted key the anchor read does not hold is refused', async () => {
    const req = await tp()
    assert.equal(req.anchor.kind, 'planted_row')
    if (req.anchor.kind !== 'planted_row') return
    const row = { ...req.anchor.row, pk: { kind: 'number' as const, value: PK + 1 } }
    const out = kernel.evaluateCausalProof({ ...req, anchor: { kind: 'planted_row', row } })
    assert.equal(out.ok, false)
  })

  test('anchoring on the baseline read itself is refused (no strict anchor < baseline order)', async () => {
    const req = await tp()
    const out = kernel.evaluateCausalProof({ ...req, create: req.rounds[0]!.baseline })
    assert.equal(out.ok, false)
  })

  test("a non-owner's read as the anchor is refused (the entity anchor is the victim's own read)", async () => {
    const req = await tp()
    const out = kernel.evaluateCausalProof({ ...req, create: 'peer' })
    assert.equal(out.ok, false)
  })
})

describe('parity corpus causalSealerPins (r305-a3v2-planted-row-write-custody-fp)', () => {
  const corpus = JSON.parse(
    readFileSync('tests/parity/corpus/r305-a3v2-planted-row-write-custody-fp.json', 'utf8'),
  ) as {
    readonly causalSealerPins: readonly {
      readonly id: string
      readonly side: 'tp' | 'fp'
      readonly request: CrossTenantDeltaRequest
      readonly expected: { readonly confirmed: boolean; readonly reason?: string }
    }[]
  }
  test('carries a TP twin and rejecting FP variants', () => {
    assert.ok(corpus.causalSealerPins.some(p => p.side === 'tp'))
    assert.ok(corpus.causalSealerPins.filter(p => p.side === 'fp').length >= 4)
  })
  for (const pin of corpus.causalSealerPins)
    test(`${pin.side} ${pin.id} replays to confirmed=${pin.expected.confirmed}`, () => {
      const out = createKernel().evaluateCausalProof(pin.request)
      assert.equal(out.ok, pin.expected.confirmed, JSON.stringify(out))
      if (pin.expected.reason !== undefined)
        assert.ok(JSON.stringify(out).includes(pin.expected.reason), JSON.stringify(out))
    })
})
