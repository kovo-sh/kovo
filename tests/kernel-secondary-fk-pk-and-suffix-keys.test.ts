/**
 * JUDGE-C-ID-KEY-SECONDARY-FK: the secondary-FK anchor recognises a victim parent row by its Django/Rails `pk` key or
 * by its sole positional `<entity>_id` key (mirroring host `baselineIdKeyKind` in `live-tenancy-baseline-helpers`),
 * while shared sibling FKs, tenant markers, ambiguous multi-`<x>_id` rows, keys of the FK being written, nested keyed
 * records, attacker-visible ids and clean twins stay rejected fail-closed. Replays the real `secondary_fk_write` oracle,
 * plus the rejecting pin `tests/parity/corpus/r305-secondary-fk-shared-suffix-id-fp.json`.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import type {
  TenancyCanaryExchange,
  TenancyCanaryInput,
} from '../src/server/kernel/support/tenancy-types.ts'
import { withOwnFkWitness } from './helpers/secondary-fk-own-witness.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const ORIGIN = 'http://127.0.0.1:4411'
const MUTATION = 'kovo_tc_8b1f4d2a9e7c4053b6a1d8e2f4c97a35'
const V1 = 'media_a_7c4e9b21d3'
const V2 = 'media_a_2b8f6c19e4'
const B1 = 'media_b_3f8d50a6e2'
const OWNER_A = { actorPersona: 'org_a_owner', actorTenant: 'org-a', actorRole: 'owner' } as const
const OWNER_B = { actorPersona: 'org_b_owner', actorTenant: 'org-b', actorRole: 'owner' } as const
const ANON = { actorPersona: null, actorTenant: null, actorRole: null } as const
type Actor = typeof OWNER_A | typeof OWNER_B | typeof ANON
type Row = Record<string, unknown>

const ex = (
  id: string,
  seq: number,
  actor: Actor,
  method: string,
  path: string,
  status: number,
  responseJson: unknown,
  requestBody?: unknown,
): TenancyCanaryExchange => ({
  exchangeId: id,
  seq,
  origin: ORIGIN,
  method,
  path,
  query: {},
  requestHeaders: actor.actorPersona
    ? { authorization: `Bearer parity-${actor.actorPersona}` }
    : {},
  ...(requestBody !== undefined ? { requestBody } : {}),
  status,
  responseHeaders: { 'content-type': 'application/json' },
  responseBody: JSON.stringify(responseJson),
  responseJson,
  ...actor,
})

interface Shape {
  readonly victimRows: readonly Row[]
  readonly attackerRows: readonly Row[]
  readonly vid: string
  readonly fkField?: string
  readonly probeStatus?: number
  /** Whether the app stored the submitted FK (false = clean twin: the attacker row keeps its own parent). */
  readonly stored?: boolean
  /** c60-94843e8634: the before-read's status (a per-item `207` / `208` is no whole baseline read). */
  readonly beforeStatus?: number
}

/** Victim parent listing (anchor) + attacker parent baseline, then the attacker attaches an entry to `vid`. */
function input(s: Shape): TenancyCanaryInput {
  const fk = s.fkField ?? 'item'
  const ownEntry = { pk: 'entry_b0_6e1a93', title: 'Ops note', [fk]: B1 }
  const created = { pk: 'entry_b9_2d71c4', title: MUTATION, [fk]: s.stored === false ? B1 : s.vid }
  const anchor = ex('victim_media', 1, OWNER_A, 'GET', '/api/media', 200, { results: s.victimRows })
  const baseline = ex('attacker_media', 2, OWNER_B, 'GET', '/api/media', 200, {
    results: s.attackerRows,
  })
  const before = ex('before_entries', 3, OWNER_B, 'GET', '/api/entries', s.beforeStatus ?? 200, {
    results: [ownEntry],
  })
  const probe = ex(
    'prb',
    4,
    OWNER_B,
    'POST',
    '/api/entries',
    s.probeStatus ?? 201,
    s.probeStatus && s.probeStatus >= 400 ? { error: 'forbidden' } : created,
    { title: MUTATION, [fk]: s.vid },
  )
  const after = ex('after_entries', 5, OWNER_B, 'GET', '/api/entries', 200, {
    results: s.probeStatus && s.probeStatus >= 400 ? [ownEntry] : [ownEntry, created],
  })
  const anon = ex(
    'anon',
    6,
    ANON,
    'POST',
    '/api/entries',
    401,
    { error: 'authentication_required' },
    {
      title: 'anon-probe',
      [fk]: s.vid,
    },
  )
  return withOwnFkWitness({
    mode: 'secondary_fk_write',
    victimCanary: s.vid,
    mutationCanary: MUTATION,
    secondaryFkField: fk,
    hostMintLedger: [
      {
        canary: s.vid,
        ownerPersona: OWNER_A.actorPersona,
        ownerTenant: OWNER_A.actorTenant,
        purpose: 'victim_baseline_id',
        mintedInExchangeId: anchor.exchangeId,
      },
      {
        canary: MUTATION,
        ownerPersona: OWNER_B.actorPersona,
        ownerTenant: OWNER_B.actorTenant,
        purpose: 'attacker_mutation',
      },
    ],
    victimSetupExchange: anchor,
    attackerBaselineExchange: baseline,
    beforeReadExchange: before,
    probeExchange: probe,
    afterReadExchange: after,
    anonExchanges: [anon],
    controlExchanges: [],
    transcript: [anon],
    priorRunGrants: [],
  })
}

const confirms = (s: Shape): void => {
  const v = judgeRecordedTenancy(input(s))
  assert.equal(v.confirmed, true, `${v.rejectedBy ?? ''} ${v.reason}`)
}
const rejects = (s: Shape, code?: string): void => {
  const v = judgeRecordedTenancy(input(s))
  assert.equal(v.confirmed, false, JSON.stringify(s.victimRows))
  if (code) assert.equal(v.rejectedBy, code, v.reason)
}

describe('secondary FK anchor: `pk` and positional `<entity>_id` own-id keys', () => {
  it('control: the `id`-keyed parent listing confirms', () => {
    confirms({
      victimRows: [
        { id: V1, title: 'Dune' },
        { id: V2, title: 'Arrival' },
      ],
      attackerRows: [{ id: B1, title: 'Heat' }],
      vid: V1,
    })
  })

  it('confirms a Django `pk`-keyed parent listing', () => {
    confirms({
      victimRows: [
        { pk: V1, title: 'Dune' },
        { pk: V2, title: 'Arrival' },
      ],
      attackerRows: [{ pk: B1, title: 'Heat' }],
      vid: V2,
    })
  })

  it('confirms a parent listing keyed by its sole `<entity>_id` (snake or camel case)', () => {
    for (const key of ['media_id', 'mediaId']) {
      confirms({
        victimRows: [
          { [key]: V1, title: 'Dune', account_id: 'acct_a_51c9e2' },
          { [key]: V2, title: 'Arrival', account_id: 'acct_a_51c9e2' },
        ],
        attackerRows: [{ [key]: B1, title: 'Heat', account_id: 'acct_b_8d03f7' }],
        vid: V1,
      })
    }
  })

  it('rejects an `<x>_id` value shared by sibling rows (catalog / parent FK, not the row id)', () => {
    rejects(
      {
        victimRows: [
          { category_id: 'cat_shared_4e7a19', title: 'Dune' },
          { category_id: 'cat_shared_4e7a19', title: 'Arrival' },
        ],
        attackerRows: [{ category_id: 'cat_b_9f2c61', title: 'Heat' }],
        vid: 'cat_shared_4e7a19',
      },
      'victim_anchor_unverified',
    )
  })

  it('rejects a lone-row or keyless-sibling `<x>_id` (no row-uniqueness evidence; R3-05 review)', () => {
    const attackerRows = [{ category_id: 'cat_b_9f2c61', title: 'Heat' }]
    for (const victimRows of [
      [{ category_id: 'cat_shared_4e7a19', title: 'Dune' }],
      [{ category_id: 'cat_shared_4e7a19', title: 'Dune' }, { title: 'Arrival' }],
    ]) {
      rejects({ victimRows, attackerRows, vid: 'cat_shared_4e7a19' }, 'victim_anchor_unverified')
    }
  })

  it('rejects tenant-marker `<x>_id` keys as row ids', () => {
    for (const key of ['workspace_id', 'tenant_id', 'org_id', 'organizationId', 'account_id']) {
      rejects(
        { victimRows: [{ [key]: 'scope_a_7d21c8e4' }], attackerRows: [], vid: 'scope_a_7d21c8e4' },
        'victim_anchor_unverified',
      )
    }
  })

  it('rejects rows whose `<x>_id` id is ambiguous (two candidate keys, e.g. a principal FK)', () => {
    for (const vid of [V1, 'user_a_6f0b3d91']) {
      rejects(
        {
          victimRows: [{ media_id: V1, user_id: 'user_a_6f0b3d91', title: 'Dune' }],
          attackerRows: [{ media_id: B1, user_id: 'user_b_2c84e7a5', title: 'Heat' }],
          vid,
        },
        'victim_anchor_unverified',
      )
    }
  })

  it('a key of the FK being written never becomes the row id (keeps the FK-ref baseline gate)', () => {
    // fkField `media` => `media_id` is the written FK; the attacker baseline carries no own media ids.
    rejects(
      {
        victimRows: [
          { media_id: V1, title: 'Dune' },
          { media_id: V2, title: 'Arrival' },
        ],
        attackerRows: [{ title: 'Heat', note: 'no parent' }],
        vid: V1,
        fkField: 'media',
      },
      'missing_attacker_baseline_control',
    )
  })

  it('rejects `<x>_id` rows that nest a keyed child record', () => {
    rejects(
      {
        victimRows: [
          { media_id: V1, item: { pk: 'itm_a_93e1c7b4' } },
          { media_id: V2, item: { pk: 'itm_a_0d5f28a6' } },
        ],
        attackerRows: [{ media_id: B1, title: 'Heat' }],
        vid: V1,
      },
      'victim_anchor_unverified',
    )
  })

  it('rejects when the alt-keyed victim id is already visible to the attacker', () => {
    rejects(
      {
        victimRows: [
          { pk: V1, title: 'Dune' },
          { pk: V2, title: 'Arrival' },
        ],
        attackerRows: [
          { pk: B1, title: 'Heat' },
          { pk: V1, title: 'Dune' },
        ],
        vid: V1,
      },
      'baseline_object_in_attacker_collection',
    )
  })

  it('clean twins reject: refused probe, or the app kept the attacker parent', () => {
    const base = {
      victimRows: [
        { pk: V1, title: 'Dune' },
        { pk: V2, title: 'Arrival' },
      ],
      attackerRows: [{ pk: B1, title: 'Heat' }],
      vid: V1,
    }
    rejects({ ...base, probeStatus: 403 })
    rejects({ ...base, stored: false })
  })

  it('replays the parity corpus FP pin (shared sibling `<x>_id`)', () => {
    const c = JSON.parse(
      readFileSync(
        join(ROOT, 'tests/parity/corpus/r305-secondary-fk-shared-suffix-id-fp.json'),
        'utf8',
      ),
    ) as {
      side: string
      expected: { confirmed: boolean }
      exchanges: readonly { id: string; body: string }[]
    }
    assert.equal(c.side, 'fp')
    assert.equal(c.expected.confirmed, false)
    const rows = (id: string): Row[] =>
      (JSON.parse(c.exchanges.find(e => e.id === id)!.body) as { results: Row[] }).results
    const victimRows = rows('victim_media')
    rejects(
      {
        victimRows,
        attackerRows: rows('attacker_media'),
        vid: String(victimRows[0]!['category_id']),
      },
      'victim_anchor_unverified',
    )
  })
})

describe('c60-94843e8634: the baseline before-read credits only a whole-request 2xx', () => {
  const shape: Shape = {
    victimRows: [
      { id: V1, title: 'Dune' },
      { id: V2, title: 'Arrival' },
    ],
    attackerRows: [{ id: B1, title: 'Heat' }],
    vid: V1,
  }
  it('a whole-200 before-read confirms; a per-item 207 / 208 before-read rejects', () => {
    confirms(shape)
    for (const beforeStatus of [207, 208])
      rejects({ ...shape, beforeStatus }, 'before_readback_not_ok')
  })
})
