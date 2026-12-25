/**
 * OB-W0-C host object-binding ledger (<1s, $0): every observation is re-checked against host custody (persona +
 * tenant + recorded credential, never a role tag), host order stamps (`a.doneOrder < b.sentOrder`), raw wire bytes and
 * sealed `DbPlant` custody before it is recorded; anything unstamped, ambiguous, stale-generation (broker
 * `evidenceInvalid`) or unproven is a typed refusal, and the sealed stream is a deep-frozen host-ordered sequence
 * independent of record order.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type { PersonaPlantedRow } from '../src/domain.ts'
import {
  type BindingLedger,
  type BindingLedgerRefusalCode,
  type BindingObservationClaim,
  openBindingLedger,
  recordBindingObservation,
  sealBindingLedger,
  sealHostBindingLedger,
} from '../src/server/verify/coding-prove/prove-binding-ledger.ts'
import type { CodingProvePersonaInfo } from '../src/server/verify/coding-prove/prove-host-core.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import { credentialStamp } from '../src/server/verify/coding-prove/prove-round-credential-custody.ts'
import { evaluateTenancyCanary, type TenancyCanaryInput } from '../src/server/kernel/index.ts'
import {
  captureTenancyCanarySnapshot,
  hydrateTenancyCanaryInput,
  inlineKernelInputSnapshot,
  sanitizeKernelInputSnapshot,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { responseEvidenceInvalidOf } from '../src/server/boundary/transport/broker-response-custody.ts'
import { parseKernelInputSnapshot } from './helpers/kis-inline-read.ts'

interface Hop {
  readonly id: string
  readonly sent: number | null
  readonly done: number | null
  readonly method?: string
  readonly status?: number
  readonly persona?: string
  readonly tenant?: string | null
  readonly fp?: string | null
  readonly target?: string
  readonly body?: string
  readonly response?: string
  readonly responseHeaders?: Readonly<Record<string, string>>
  readonly wireHeaders?: Readonly<Record<string, string>>
  /** Header names the broker attested it added to the wire (`wireRequest.hostAddedHeaders`); absent = unattested. */
  readonly brokerAdded?: readonly string[]
  readonly role?: string | null
  /** The structured byte body the hop sent (its recorded text shows a binary leaf as a digest only). */
  readonly wireBody?: RecordedProveExchange['wireRequestBody']
  /** The broker's superseded-credential-generation tag rode the exchange (`evidenceInvalid`). */
  readonly stale?: boolean
}

const PERSONA_TENANT: Readonly<Record<string, string>> = {
  alice: 'tenant-a',
  bob: 'tenant-b',
  carol: 'tenant-a',
}

function exchangeOf(h: Hop): RecordedProveExchange {
  const persona = h.persona ?? 'alice'
  const target = h.target ?? `/${h.id}`
  return {
    exchangeId: h.id,
    seq: h.done ?? 0,
    origin: 'http://127.0.0.1:4310',
    method: h.method ?? 'GET',
    path: target.split('?')[0] ?? target,
    pathAndQuery: target,
    query: {},
    rawRequestUrl: target,
    rawRequestHeaders: h.wireHeaders ?? {},
    rawRequestBody: h.body,
    requestHeaders: {},
    requestBody: h.body,
    requestJson: undefined,
    status: h.status ?? 200,
    responseHeaders: h.responseHeaders ?? {},
    responseBody: h.response ?? '{}',
    responseJson: undefined,
    actorPersona: persona,
    actorTenant: h.tenant === undefined ? (PERSONA_TENANT[persona] ?? null) : h.tenant,
    actorRole: h.role === undefined ? 'member' : h.role,
    credentialFingerprint: h.fp === undefined ? `fp-${persona}` : h.fp,
    usedHandles: [],
    ...(h.brokerAdded
      ? { wireRequest: { hostAddedHeaders: h.brokerAdded, csrf: 'not_bound' } }
      : {}),
    ...(h.wireBody ? { wireRequestBody: h.wireBody } : {}),
    ...(h.stale ? { evidenceInvalid: 'stale_generation' as const } : {}),
  }
}

const SEALED_ROW = {
  plaintext: 'kovo-plant-7f3a9c',
  table: 'notes',
  pkCol: 'id',
  markerCol: 'body',
  pk: 'n-48213',
  fkParents: [{ fkCol: 'folder_id', parentTable: 'folders', parentPkCol: 'id', parentPk: 'f-9' }],
  ownerFkWalk: 'owned',
} satisfies PersonaPlantedRow

function personaOf(
  id: string,
  seedRows: readonly PersonaPlantedRow[] = [],
): CodingProvePersonaInfo {
  return {
    id,
    tenant: PERSONA_TENANT[id] ?? null,
    role: 'member',
    authenticated: true,
    routingHeaders: {},
    seedRows,
  }
}

/** The hops as a sealed round hands them to the ledger: the exchanges and each one's host order. */
const roundOf = (hops: readonly Hop[]) => ({
  exchanges: hops.map(exchangeOf),
  factExchanges: hops.map(h => ({ exchangeId: h.id, sentOrder: h.sent, doneOrder: h.done })),
})

function ledgerOf(
  hops: readonly Hop[],
  personas?: readonly CodingProvePersonaInfo[],
): BindingLedger {
  return openBindingLedger({
    round: roundOf(hops),
    personas: personas ?? [personaOf('alice'), personaOf('bob'), personaOf('carol')],
  })
}

/** Record every claim in turn; each must be recorded. */
function recordAll(l: BindingLedger, claims: readonly BindingObservationClaim[]): BindingLedger {
  let cur = l
  for (const c of claims) {
    const step = recordBindingObservation(cur, c)
    assert.equal(
      step.kind,
      'recorded',
      `${c.kind}: ${step.kind === 'refused' ? step.refusal.detail : ''}`,
    )
    cur = step.ledger
  }
  return cur
}

function refusalOf(l: BindingLedger, c: BindingObservationClaim): BindingLedgerRefusalCode {
  const step = recordBindingObservation(l, c)
  assert.equal(step.kind, 'refused', `${c.kind} unexpectedly recorded`)
  assert.equal(step.ledger.entries.length, l.entries.length)
  assert.equal(step.ledger.refusals.length, l.refusals.length + 1)
  return step.kind === 'refused' ? step.refusal.code : 'duplicate_observation'
}

const CREATE: Hop = {
  id: 'create',
  sent: 3,
  done: 4,
  method: 'POST',
  status: 201,
  response: '{"id":"obj-5521"}',
}
const READ: Hop = {
  id: 'read',
  sent: 5,
  done: 6,
  target: '/items/obj-5521',
  response: '{"id":"obj-5521"}',
}

describe('owner_create / owner_readback', () => {
  it('records the owner create and a strictly later readback under the host persona + tenant principal', () => {
    const l = recordAll(ledgerOf([CREATE, READ]), [
      { kind: 'owner_create', create: 'create' },
      { kind: 'owner_readback', create: 'create', readback: 'read' },
    ])
    const sealed = sealBindingLedger(l)
    assert.deepEqual(
      sealed.entries.map(e => [e.observation.kind, e.anchor.exchangeId]),
      [
        ['owner_create', 'create'],
        ['owner_readback', 'read'],
      ],
    )
    assert.deepEqual(sealed.entries[0]?.observation, {
      kind: 'owner_create',
      owner: 'alice\u0000tenant-a',
      create: 'create',
    })
  })

  it('refuses a create that is a replay-safe read, failed, credential-free, unknown, mis-tenanted or unstamped', () => {
    const cases: ReadonlyArray<readonly [Hop, BindingLedgerRefusalCode]> = [
      [{ ...CREATE, method: 'GET' }, 'method_mismatch'],
      [{ ...CREATE, status: 403 }, 'status_mismatch'],
      [{ ...CREATE, status: 302, responseHeaders: { location: '/login' } }, 'status_mismatch'],
      [{ ...CREATE, fp: null }, 'principal_not_host_attested'],
      [{ ...CREATE, persona: 'mallory' }, 'principal_not_host_attested'],
      [{ ...CREATE, tenant: 'tenant-b' }, 'principal_not_host_attested'],
      [{ ...CREATE, sent: null, done: null }, 'unstamped_host_order'],
      [{ ...CREATE, sent: 4, done: 4 }, 'unstamped_host_order'],
    ]
    for (const [hop, code] of cases)
      assert.equal(
        refusalOf(ledgerOf([hop]), { kind: 'owner_create', create: 'create' }),
        code,
        JSON.stringify(hop),
      )
    assert.equal(
      refusalOf(ledgerOf([]), { kind: 'owner_create', create: 'create' }),
      'exchange_unknown',
    )
  })

  it('keeps a queued, cross-origin or PRG create: its readback, not its status, proves the write', () => {
    const answers: readonly Partial<Hop>[] = [
      { status: 202 },
      { status: 302, responseHeaders: { location: 'https://app.example.test/items/9' } },
      { status: 303, responseHeaders: { location: '/items/9' } },
    ]
    for (const over of answers) {
      const l = recordAll(ledgerOf([{ ...CREATE, ...over }]), [
        { kind: 'owner_create', create: 'create' },
      ])
      assert.equal(l.entries.length, 1, JSON.stringify(over))
    }
  })

  it('refuses an unauthenticated persona even with a recorded credential', () => {
    const l = ledgerOf([CREATE], [{ ...personaOf('alice'), authenticated: false }])
    assert.equal(
      refusalOf(l, { kind: 'owner_create', create: 'create' }),
      'principal_not_host_attested',
    )
  })

  it('refuses an exchange id the host recorded twice (ambiguous custody)', () => {
    assert.equal(
      refusalOf(ledgerOf([CREATE, CREATE]), { kind: 'owner_create', create: 'create' }),
      'exchange_id_ambiguous',
    )
  })

  it('refuses a straddling readback, another principal, an unrecorded create, and a duplicate', () => {
    const claim = { kind: 'owner_readback', create: 'create', readback: 'read' } as const
    const created = (hops: readonly Hop[]) =>
      recordAll(ledgerOf(hops), [{ kind: 'owner_create', create: 'create' }])
    assert.equal(refusalOf(created([CREATE, { ...READ, sent: 4 }]), claim), 'not_host_ordered')
    assert.equal(
      refusalOf(created([CREATE, { ...READ, sent: 2, done: 7 }]), claim),
      'not_host_ordered',
    )
    assert.equal(
      refusalOf(created([CREATE, { ...READ, persona: 'carol' }]), claim),
      'principal_mismatch',
    )
    assert.equal(refusalOf(created([CREATE, { ...READ, status: 404 }]), claim), 'status_mismatch')
    assert.equal(refusalOf(ledgerOf([CREATE, READ]), claim), 'create_unrecorded')
    const once = recordAll(created([CREATE, READ]), [claim])
    assert.equal(refusalOf(once, claim), 'duplicate_observation')
    assert.equal(
      refusalOf(once, { kind: 'owner_create', create: 'create' }),
      'duplicate_observation',
    )
  })
})

describe('bracket_span', () => {
  const L0: Hop = { id: 'l0', sent: 1, done: 2, target: '/items' }
  const L1: Hop = { id: 'l1', sent: 5, done: 6, target: '/items' }
  const claim = {
    kind: 'bracket_span',
    listBefore: 'l0',
    create: 'create',
    listAfter: 'l1',
  } as const
  const created = (hops: readonly Hop[]) =>
    recordAll(ledgerOf(hops), [{ kind: 'owner_create', create: 'create' }])

  it('records L0 < create < L1 on one origin, raw target and credential', () => {
    const step = recordBindingObservation(created([L0, CREATE, L1]), claim)
    assert.equal(step.kind, 'recorded')
    assert.equal(step.kind === 'recorded' ? step.entry.anchor.exchangeId : '', 'l1')
  })

  it('refuses a bracket out of host order, on another target or credential, or by another principal', () => {
    assert.equal(
      refusalOf(created([{ ...L0, sent: 2, done: 3.5 }, CREATE, L1]), claim),
      'not_host_ordered',
    )
    assert.equal(refusalOf(created([L0, CREATE, { ...L1, sent: 4 }]), claim), 'not_host_ordered')
    assert.equal(
      refusalOf(created([L0, CREATE, { ...L1, target: '/items?page=2' }]), claim),
      'bracket_plane_mismatch',
    )
    assert.equal(
      refusalOf(created([L0, CREATE, { ...L1, fp: 'fp-alice-rotated' }]), claim),
      'bracket_plane_mismatch',
    )
    assert.equal(
      refusalOf(created([{ ...L0, persona: 'bob' }, CREATE, L1]), claim),
      'principal_mismatch',
    )
    assert.equal(refusalOf(ledgerOf([L0, CREATE, L1]), claim), 'create_unrecorded')
  })
})

describe('id_lineage / containment_edge', () => {
  const FOLDER: Hop = {
    id: 'folder',
    sent: 1,
    done: 2,
    method: 'POST',
    status: 201,
    response: '{"id":"fld-77310"}',
  }
  const DOC: Hop = {
    id: 'doc',
    sent: 3,
    done: 4,
    method: 'POST',
    status: 201,
    target: '/folders/fld-77310/docs',
  }
  const lineage = {
    kind: 'id_lineage',
    value: 'fld-77310',
    mintedIn: 'folder',
    carriedBy: 'doc',
  } as const
  const containment = {
    kind: 'containment_edge',
    container: 'folder',
    containerId: 'fld-77310',
    child: 'doc',
  } as const
  const creates: readonly BindingObservationClaim[] = [
    { kind: 'owner_create', create: 'folder' },
    { kind: 'owner_create', create: 'doc' },
  ]

  it('records a fresh minted id carried by a later request target, then the containment edge it proves', () => {
    const l = recordAll(ledgerOf([FOLDER, DOC]), [...creates, lineage, containment])
    const sealed = sealBindingLedger(l)
    assert.deepEqual(
      sealed.entries.map(e => e.observation.kind),
      ['owner_create', 'owner_create', 'id_lineage', 'containment_edge'],
    )
    const recorded = sealed.entries.find(e => e.observation.kind === 'id_lineage')?.observation
    assert.deepEqual(recorded?.kind === 'id_lineage' ? recorded.planes : [], ['target'])
  })

  it('refuses a containment edge with no recorded target-plane lineage of the container id', () => {
    assert.equal(
      refusalOf(recordAll(ledgerOf([FOLDER, DOC]), creates), containment),
      'lineage_unrecorded',
    )
    const bodyOnly: Hop = { ...DOC, target: '/docs', body: '{"folder":"fld-77310"}' }
    const l = recordAll(ledgerOf([FOLDER, bodyOnly]), [...creates, lineage])
    assert.equal(refusalOf(l, containment), 'lineage_unrecorded')
  })

  it('refuses a value the create sent itself, never minted, or that is not carried onward', () => {
    const sentIn = recordAll(ledgerOf([{ ...FOLDER, body: '{"id":"fld-77310"}' }, DOC]), creates)
    assert.equal(refusalOf(sentIn, lineage), 'lineage_value_unseen')
    const unminted = recordAll(ledgerOf([{ ...FOLDER, response: '{}' }, DOC]), creates)
    assert.equal(refusalOf(unminted, lineage), 'lineage_value_unseen')
    const uncarried = recordAll(ledgerOf([FOLDER, { ...DOC, target: '/docs' }]), creates)
    assert.equal(refusalOf(uncarried, lineage), 'lineage_value_unseen')
    assert.equal(
      refusalOf(recordAll(ledgerOf([FOLDER, DOC]), creates), { ...lineage, value: '  ' }),
      'lineage_value_unseen',
    )
  })

  it('refuses a value any other exchange carried outside the create’s strict future (veto polarity)', () => {
    const early: Hop = {
      id: 'probe',
      sent: 0,
      done: 0.5,
      persona: 'bob',
      target: '/folders/fld-77310',
    }
    const concurrent: Hop = {
      id: 'probe',
      sent: 1.5,
      done: 2.5,
      persona: 'bob',
      response: 'fld-77310',
    }
    const unstamped: Hop = {
      id: 'probe',
      sent: null,
      done: null,
      persona: 'bob',
      target: '/folders/fld-77310',
    }
    for (const other of [early, concurrent, unstamped]) {
      const l = recordAll(ledgerOf([FOLDER, DOC, other]), creates)
      assert.equal(refusalOf(l, lineage), 'lineage_value_not_fresh', other.id)
    }
    const encoded: Hop = {
      ...early,
      target: `/folders/${Buffer.from('fld-77310').toString('hex')}`,
    }
    assert.equal(
      refusalOf(recordAll(ledgerOf([FOLDER, DOC, encoded]), creates), lineage),
      'lineage_value_not_fresh',
    )
  })

  it('refuses a carrier sent before the create completed and a lineage from an unrecorded create', () => {
    const l = recordAll(ledgerOf([FOLDER, { ...DOC, sent: 2 }]), creates)
    assert.equal(refusalOf(l, lineage), 'not_host_ordered')
    assert.equal(refusalOf(ledgerOf([FOLDER, DOC]), lineage), 'create_unrecorded')
  })
})

describe('stale_generation (broker credential-generation custody, OB Phase B0)', () => {
  const MINT: Hop = { ...CREATE, response: '{"id":"obj-5521"}' }
  const CARRY: Hop = {
    id: 'carry',
    sent: 7,
    done: 8,
    method: 'POST',
    status: 201,
    target: '/items/obj-5521/notes',
  }
  const L0: Hop = { id: 'l0', sent: 1, done: 2, target: '/items' }
  const L1: Hop = { id: 'l1', sent: 5, done: 6, target: '/items' }
  const lineage = {
    kind: 'id_lineage',
    value: 'obj-5521',
    mintedIn: 'create',
    carriedBy: 'carry',
  } as const
  const bracket = {
    kind: 'bracket_span',
    listBefore: 'l0',
    create: 'create',
    listAfter: 'l1',
  } as const
  const readback = { kind: 'owner_readback', create: 'create', readback: 'read' } as const
  const created = (hops: readonly Hop[]) =>
    recordAll(ledgerOf(hops), [{ kind: 'owner_create', create: 'create' }])

  it('refuses a stale owner create, readback, bracket read and lineage carrier in stampedOf', () => {
    const create = { kind: 'owner_create', create: 'create' } as const
    assert.equal(refusalOf(ledgerOf([{ ...MINT, stale: true }]), create), 'stale_generation')
    assert.equal(refusalOf(created([MINT, { ...READ, stale: true }]), readback), 'stale_generation')
    assert.equal(
      refusalOf(created([L0, MINT, { ...L1, stale: true }]), bracket),
      'stale_generation',
    )
    assert.equal(
      refusalOf(created([{ ...L0, stale: true }, MINT, L1]), bracket),
      'stale_generation',
    )
    assert.equal(refusalOf(created([MINT, { ...CARRY, stale: true }]), lineage), 'stale_generation')
    // The current-generation twin of every claim records (the refusal is the tag alone).
    recordAll(created([L0, MINT, L1, READ, CARRY]), [readback, bracket, lineage])
  })

  it('the broker tag rides the one engine / prove response projection; an untagged hop spreads nothing', () => {
    assert.deepEqual(responseEvidenceInvalidOf({ evidenceInvalid: 'stale_generation' }), {
      evidenceInvalid: 'stale_generation',
    })
    assert.deepEqual(responseEvidenceInvalidOf({}), {})
  })

  it('refuses any generation tag, an unknown untyped value included (fail closed)', () => {
    const untyped = {
      ...exchangeOf(MINT),
      evidenceInvalid: 'unknown_tag',
    } as unknown as RecordedProveExchange
    const l = openBindingLedger({
      round: {
        exchanges: [untyped],
        factExchanges: [{ exchangeId: untyped.exchangeId, sentOrder: 3, doneOrder: 4 }],
      },
      personas: [personaOf('alice')],
    })
    assert.equal(refusalOf(l, { kind: 'owner_create', create: 'create' }), 'stale_generation')
  })

  it('a stale exchange keeps its veto weight: it never mints, and still voids a lineage it carried early', () => {
    const early: Hop = { id: 'early', sent: 1, done: 2, target: '/items/obj-5521', stale: true }
    assert.equal(refusalOf(created([early, MINT, CARRY]), lineage), 'lineage_value_not_fresh')
  })

  it('a file part or binary body that carried the value early voids its lineage; other bytes do not', () => {
    const upload = (bytes: string): Hop['wireBody'][] => {
      const contentBase64 = Buffer.from(bytes, 'utf8').toString('base64')
      return [
        { multipartParts: [{ name: 'file', filename: 'a.bin', contentBase64 }] },
        { bodyBase64: contentBase64 },
      ]
    }
    const early = (wireBody: Hop['wireBody']): Hop => ({
      ...{ id: 'early', sent: 1, done: 2, method: 'POST', body: '[sha256 of 12 bytes]' },
      ...(wireBody ? { wireBody } : {}),
    })
    for (const wireBody of upload('ref=obj-5521'))
      assert.equal(
        refusalOf(created([early(wireBody), MINT, CARRY]), lineage),
        'lineage_value_not_fresh',
      )
    for (const wireBody of upload('ref=obj-0000'))
      assert.equal(
        recordBindingObservation(created([early(wireBody), MINT, CARRY]), lineage).kind,
        'recorded',
      )
  })

  it('the live seal keeps a stale create as a typed refusal and seals no principal for it', () => {
    const sealed = sealHostBindingLedger({
      kind: 'live',
      source: {
        round: roundOf([{ ...MINT, stale: true }, READ]),
        personas: [personaOf('alice')],
      },
      claims: [{ kind: 'owner_create', create: 'create' }, readback],
    })
    assert.deepEqual(sealed.entries, [])
    assert.deepEqual(
      sealed.refusals.map(r => r.code),
      ['stale_generation', 'stale_generation'],
    )
    assert.deepEqual(sealed.principals, [])
  })
})

describe('planted_row_custody', () => {
  const READBACK: Hop = {
    id: 'rb',
    sent: 1,
    done: 2,
    target: '/notes/n-48213',
    response: '{"id":"n-48213","body":"kovo-plant-7f3a9c"}',
  }
  const claim = {
    kind: 'planted_row_custody',
    plaintext: SEALED_ROW.plaintext,
    readback: 'rb',
  } as const
  const custody = [
    personaOf('alice', [SEALED_ROW]),
    personaOf('carol', [SEALED_ROW]),
    personaOf('bob'),
  ]

  it('records a sealed row every holder vaults identically, read back by a holder', () => {
    const step = recordBindingObservation(ledgerOf([READBACK], custody), claim)
    assert.equal(step.kind, 'recorded')
    const o = step.kind === 'recorded' ? step.entry.observation : null
    assert.deepEqual(o?.kind === 'planted_row_custody' ? o.holders : [], [
      'alice\u0000tenant-a',
      'carol\u0000tenant-a',
    ])
  })

  it('refuses an unknown marker, a legacy handle, disagreeing custody, and a non-holder readback', () => {
    assert.equal(
      refusalOf(ledgerOf([READBACK], [personaOf('alice')]), claim),
      'planted_row_unknown',
    )
    const legacy = { plaintext: SEALED_ROW.plaintext, table: 'notes', pk: 'n-48213' }
    assert.equal(
      refusalOf(ledgerOf([READBACK], [personaOf('alice', [legacy])]), claim),
      'planted_row_unsealed',
    )
    const mixed = [personaOf('alice', [SEALED_ROW]), personaOf('carol', [legacy])]
    assert.equal(refusalOf(ledgerOf([READBACK], mixed), claim), 'planted_row_unsealed')
    const other = [
      personaOf('alice', [SEALED_ROW]),
      personaOf('carol', [{ ...SEALED_ROW, pk: 'n-1' }]),
    ]
    assert.equal(refusalOf(ledgerOf([READBACK], other), claim), 'planted_custody_disagreement')
    assert.equal(
      refusalOf(ledgerOf([{ ...READBACK, persona: 'bob' }], custody), claim),
      'principal_mismatch',
    )
  })

  it('refuses a readback that sends the marker or omits the pk, and any non-holder send of the marker', () => {
    const sends = { ...READBACK, target: '/notes?q=kovo-plant-7f3a9c' }
    assert.equal(refusalOf(ledgerOf([sends], custody), claim), 'lineage_value_unseen')
    assert.equal(
      refusalOf(ledgerOf([{ ...READBACK, response: 'kovo-plant-7f3a9c' }], custody), claim),
      'lineage_value_unseen',
    )
    const write: Hop = {
      id: 'w',
      sent: 3,
      done: 4,
      method: 'PUT',
      persona: 'bob',
      body: 'kovo-plant-7f3a9c',
    }
    assert.equal(
      refusalOf(ledgerOf([READBACK, write], custody), claim),
      'planted_marker_sent_by_non_holder',
    )
    const anon: Hop = { ...write, fp: null, persona: 'alice' }
    assert.equal(
      refusalOf(ledgerOf([READBACK, anon], custody), claim),
      'planted_marker_sent_by_non_holder',
    )
  })
})

describe('sealBindingLedger', () => {
  const L0: Hop = { id: 'l0', sent: 1, done: 2, target: '/items' }
  const L1: Hop = { id: 'l1', sent: 7, done: 8, target: '/items' }
  const hops = [L0, CREATE, READ, L1]
  const claims: readonly BindingObservationClaim[] = [
    { kind: 'owner_create', create: 'create' },
    { kind: 'bracket_span', listBefore: 'l0', create: 'create', listAfter: 'l1' },
    { kind: 'owner_readback', create: 'create', readback: 'read' },
    { kind: 'owner_readback', create: 'create', readback: 'l1' },
  ]

  it('orders entries by host anchor independent of record order', () => {
    const a = sealBindingLedger(recordAll(ledgerOf(hops), claims))
    const reordered = [claims[0]!, claims[3]!, claims[2]!, claims[1]!]
    const b = sealBindingLedger(recordAll(ledgerOf(hops), reordered))
    assert.deepEqual(a.entries, b.entries)
    assert.deepEqual(
      a.entries.map(e => [e.observation.kind, e.anchor.exchangeId]),
      [
        ['owner_create', 'create'],
        ['owner_readback', 'read'],
        ['owner_readback', 'l1'],
        ['bracket_span', 'l1'],
      ],
    )
  })

  it('is deep-frozen, detached from the live ledger, and keeps every refusal in record order', () => {
    let l = recordAll(ledgerOf(hops), [claims[0]!])
    for (const c of [
      { kind: 'owner_create', create: 'read' },
      { kind: 'owner_create', create: 'gone' },
    ] as const) {
      const step = recordBindingObservation(l, c)
      assert.equal(step.kind, 'refused')
      l = step.ledger
    }
    const sealed = sealBindingLedger(l)
    assert.ok(
      Object.isFrozen(sealed) &&
        Object.isFrozen(sealed.entries) &&
        Object.isFrozen(sealed.entries[0]?.anchor),
    )
    assert.deepEqual(
      sealed.refusals.map(r => r.code),
      ['method_mismatch', 'exchange_unknown'],
    )
    assert.notEqual(sealed.entries[0], l.entries[0])
    assert.throws(() => {
      ;(sealed.entries as unknown[]).push(null)
    })
  })
})

describe('sealHostBindingLedger (OB-W1C live capture + KIS replay round trip)', () => {
  const COOKIE = 'sid=7c1e0d4a9b2f4e18a6d3c5b7e9f1a2c4'
  const create: Hop = {
    ...CREATE,
    wireHeaders: { cookie: COOKIE, 'x-trace': 't-1' },
    brokerAdded: ['cookie', 'user-agent'],
    role: 'owner',
  }
  const read: Hop = {
    ...READ,
    wireHeaders: { cookie: COOKIE },
    brokerAdded: ['cookie'],
    role: 'owner',
  }
  const STAMP_ALICE = credentialStamp('wire', 'fp-alice')
  const carrier: Hop = {
    id: 'carrier',
    sent: 7,
    done: 8,
    persona: 'bob',
    target: '/x/obj-5521',
    role: null,
  }
  const claims: readonly BindingObservationClaim[] = [
    { kind: 'owner_readback', create: 'create', readback: 'read' },
    { kind: 'owner_create', create: 'create' },
    { kind: 'owner_readback', create: 'create', readback: 'read' },
    { kind: 'owner_create', create: 'read' },
    { kind: 'owner_readback', create: 'create', readback: 'read' },
    { kind: 'id_lineage', value: 'obj-5521', mintedIn: 'create', carriedBy: 'carrier' },
  ]
  const live = () =>
    sealHostBindingLedger({
      kind: 'live',
      source: {
        round: roundOf([create, read, carrier]),
        personas: [personaOf('alice'), personaOf('bob')],
      },
      claims,
    })
  const input: TenancyCanaryInput = {
    mode: 'read',
    victimCanary: 'kovo-canary-unbound',
    hostMintLedger: [],
    probeExchange: {
      exchangeId: 'carrier',
      origin: 'http://127.0.0.1:4310',
      method: 'GET',
      path: '/x/obj-5521',
      status: 200,
      actorPersona: 'bob',
      actorTenant: 'tenant-b',
    },
    priorRunGrants: [],
  }

  it('seals each cited exchange role tier, broker-attested credential carriers and fingerprint in host order', () => {
    const sealed = live()
    assert.deepEqual(
      sealed.entries.map(e => [e.observation.kind, e.anchor.exchangeId]),
      [
        ['owner_create', 'create'],
        ['owner_readback', 'read'],
        ['id_lineage', 'carrier'],
      ],
    )
    assert.deepEqual(
      sealed.refusals.map(r => r.code),
      ['create_unrecorded', 'method_mismatch', 'duplicate_observation'],
    )
    assert.deepEqual(
      sealed.principals.map(p => [
        p.span.exchangeId,
        p.principal,
        p.roleTier,
        p.wireHeaders,
        p.credentialFingerprint,
      ]),
      [
        // OB R6: the broker's host-added credential carriers valued with the host credential stamp; never the
        // script-authored raw header values, never a volatile transport header, nothing for an unattested hop.
        [
          'create',
          'alice\u0000tenant-a',
          'owner',
          [{ name: 'cookie', value: STAMP_ALICE }],
          'fp-alice',
        ],
        [
          'read',
          'alice\u0000tenant-a',
          'owner',
          [{ name: 'cookie', value: STAMP_ALICE }],
          'fp-alice',
        ],
        ['carrier', 'bob\u0000tenant-b', null, [], 'fp-bob'],
      ],
    )
    assert.ok(
      !JSON.stringify(sealed.principals).includes(COOKIE),
      'no script-authored credential value',
    )
    assert.ok(Object.isFrozen(sealed.principals[0]?.wireHeaders))
  })

  it('the KIS capsule round trip carries the identical sealed ledger (live == replay)', () => {
    const sealed = live()
    const snapshot = captureTenancyCanarySnapshot(input, evaluateTenancyCanary(input), {
      bindingLedger: sealed,
    })
    const replayed = parseKernelInputSnapshot(JSON.stringify(inlineKernelInputSnapshot(snapshot)))
    assert.deepEqual(replayed?.bindingLedger, sealed)
    // Re-sealing a scrambled recorded ledger restores the live seal's canonical host order.
    const scrambled = {
      entries: [...sealed.entries].reverse(),
      refusals: sealed.refusals,
      principals: [...sealed.principals].reverse(),
    }
    const resealed = sealHostBindingLedger({ kind: 'replay', recorded: scrambled })
    assert.deepEqual(resealed, sealed)
    assert.ok(Object.isFrozen(resealed.entries))
  })

  it('OB-W1D: replay hydration puts the re-sealed ledger on TenancyCanaryInput (verdict unchanged)', () => {
    const sealed = live()
    const verdict = evaluateTenancyCanary({ ...input, bindingLedger: sealed })
    assert.deepEqual(
      verdict,
      evaluateTenancyCanary(input),
      'no kernel verdict reads the ledger yet',
    )
    const snapshot = captureTenancyCanarySnapshot(input, verdict, { bindingLedger: sealed })
    const replayed = parseKernelInputSnapshot(JSON.stringify(inlineKernelInputSnapshot(snapshot)))
    assert.ok(replayed)
    const hydrated = hydrateTenancyCanaryInput(replayed)
    assert.deepEqual(hydrated.bindingLedger, sealed)
    assert.deepEqual(evaluateTenancyCanary(hydrated), verdict)
    // A legacy capsule recorded without a ledger hydrates without one (absent, never an empty stand-in).
    const legacy = captureTenancyCanarySnapshot(input, verdict)
    assert.equal('bindingLedger' in hydrateTenancyCanaryInput(legacy), false)
  })

  it('persisted capsules scrub the raw wire credential, and a malformed ledger refuses the capsule', () => {
    const sealed = live()
    const snapshot = captureTenancyCanarySnapshot(input, evaluateTenancyCanary(input), {
      bindingLedger: sealed,
    })
    const clean = sanitizeKernelInputSnapshot(snapshot)
    const json = JSON.stringify(inlineKernelInputSnapshot(clean))
    assert.ok(!json.includes(COOKIE.slice(4)), 'raw session credential persisted')
    const replayed = parseKernelInputSnapshot(json)
    const [p0, p1] = replayed?.bindingLedger?.principals ?? []
    assert.equal(p0?.roleTier, 'owner')
    assert.equal(
      p0?.wireHeaders[0]?.value,
      p1?.wireHeaders[0]?.value,
      'one credential stays one principal',
    )
    assert.notEqual(p0?.credentialFingerprint, 'fp-alice')
    assert.equal(p0?.credentialFingerprint, p1?.credentialFingerprint)
    const broken = { ...snapshot, bindingLedger: { ...sealed, principals: [{ span: null }] } }
    assert.equal(
      parseKernelInputSnapshot(JSON.stringify(inlineKernelInputSnapshot(broken as never))),
      null,
    )
  })
})
