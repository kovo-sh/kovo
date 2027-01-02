/**
 * @kernel
 * KERNEL-AUDIT-WIDE W1-E: clean twins the DB-row stages once confirmed, each beside the vulnerable twin that still does.
 *  - FP-08a: an insert bracket whose signed reads omitted a table proves no absence (`indexSnapshot`);
 *  - FP-08b: a public page read with an ambient guest / CSRF cookie is no signed-in read (`sentByPrincipal`);
 *  - FP-08c: a login wall in front of the signed-in outsider shows a dead session, never a denied principal;
 *  - FP-21: a parent folder read in the bracket carries the shares the frontier holds for it, and a JSON list names
 *    every group it spells.
 * Every corpus pin equals the request built here (`PINS`), so the two never drift.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, test } from 'node:test'
import { fileURLToPath } from 'node:url'
import type {
  HostWireAuthCustody,
  WireAuthCustodyPlane,
  WireBindingHmac,
} from '../src/server/core/ports/kernel-host-ports.ts'
import {
  computeDbSnapshotDigest,
  signHostDbRowSnapshotFact,
  type DbLinkCatalogFact,
  type DbLinkCatalogTable,
  type DbOmittedTable,
  type DbRowObservation,
  type HostDbRowSnapshotFact,
} from '../src/server/host-db-snapshot-log.ts'
import type { CausalProofRequest } from '../src/server/kernel/causal/adapters/causal-request-sealer.ts'
import type { DbRowInsertBracket } from '../src/server/kernel/causal/db-row-diff-types.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import { createKernel } from '../src/server/kernel/index.ts'
import {
  ACTOR,
  assertConfirmed,
  bracketScenario,
  CANARY,
  KEY,
  owned,
  OWNER,
  PEER,
  reasonOf,
  row,
  settle,
  wire,
  type BracketScenario,
  type Cells,
} from './helpers/dj-dbop-bracket.ts'
import { spawnAsync } from './helpers/spawn-async.ts'

// ---- the row-insert round: every signed-in arm's credential is sealed in the broker's custody only ----

type Row = Partial<RawFactExchangeInput> & { readonly exchangeId: string; readonly at: number }
const JSON_CT = { 'content-type': 'application/json' }
const LIBRARY = '/api/v1/media/library'
const UPLOADS = '/api/v1/media/uploads'
const [SEED_NAME, AUTH_NAME, ANON_NAME] = [
  'c41d8e02f7a95b3e6d10',
  'f3a9c27e5b1d4e08a6c2',
  'b7e4d19c2a6f3058e1d9',
]
const library = (...names: string[]) => JSON.stringify({ items: names.map(stored => ({ stored })) })
const ALL_NAMES = library(SEED_NAME, AUTH_NAME, ANON_NAME)

const hmac = (s: string) => `hmac-${s}` as WireBindingHmac
const plane = (over: Partial<HostWireAuthCustody>): WireAuthCustodyPlane => ({
  kind: 'projected',
  custody: {
    wireCredentialAtoms: [],
    setCookieTransitions: [],
    livenessAblatedAtomHmac: null,
    hostPersonaBinding: { kind: 'unbound' },
    ...over,
  },
})
const vault = (persona: string): WireAuthCustodyPlane =>
  plane({
    wireCredentialAtoms: [{ carrier: 'header', name: 'authorization', valueHmac: hmac(persona) }],
    hostPersonaBinding: { kind: 'persona', personaHandle: persona, atomHmacs: [hmac(persona)] },
  })
const as =
  (persona: string, tenant: string) =>
  (r: Row): Row => ({ actorPersona: persona, tenant, wireAuthCustody: vault(persona), ...r })
const [owner, member, outsider] = [
  as('owner', 'tenant-a'),
  as('member', 'tenant-a'),
  as('outsider', 'tenant-b'),
]
const anon = (r: Row): Row => ({ actorPersona: null, wireAuthCustody: plane({}), ...r })
const WALL = { status: 401, responseBody: '{"error":"unauthenticated"}' }
const upload = {
  method: 'POST',
  pathAndQuery: UPLOADS,
  requestHeaders: { 'content-type': 'application/octet-stream' },
  requestBody: 'PK\u0003\u0004',
}
const folder = {
  method: 'POST',
  pathAndQuery: '/api/v1/media/folders',
  requestHeaders: JSON_CT,
  requestBody: '{"name":"inbox"}',
}

const SLOT_AT = {
  sWarm0: 100,
  sWarm1: 130,
  s0PreControl: 140,
  s1PostControl: 170,
  s2PostNeg: 200,
  s3PostProbe: 230,
  s4Persist: 240,
} as const
const media = (pk: string, stored: string): DbRowObservation =>
  row('media', pk, { kind: 'no_owner_fk' }, { stored_name: ['text', stored] })

interface InsertRound {
  /** Tables every signed read says it could not cover. */
  readonly omitted?: readonly DbOmittedTable[]
  /** Overrides of the outsider's readback (default: a `403`). */
  readonly outsiderRead?: Partial<Row>
  readonly more?: readonly Row[]
}
function insertRequest(o: InsertRound = {}): CausalProofRequest {
  const after = { pathAndQuery: LIBRARY, responseBody: ALL_NAMES }
  const rows: Row[] = [
    owner({
      exchangeId: 'ownerBefore',
      at: 50,
      pathAndQuery: LIBRARY,
      responseBody: library(SEED_NAME),
    }),
    anon({ exchangeId: 'guard', at: 60, ...folder, ...WALL }),
    owner({ exchangeId: 'guardServed', at: 70, ...folder, status: 201 }),
    anon({ exchangeId: 'anonSafeGet', at: 110, pathAndQuery: '/api/v1/status' }),
    member({ exchangeId: 'authControl', at: 150, status: 201, ...upload }),
    anon({ exchangeId: 'negControl', at: 180, method: 'POST', pathAndQuery: UPLOADS, ...WALL }),
    anon({ exchangeId: 'probe', at: 210, status: 201, ...upload }),
    owner({ exchangeId: 'ownerAfter', at: 300, ...after }),
    anon({ exchangeId: 'anonReadback', at: 320, pathAndQuery: LIBRARY, ...WALL }),
    outsider({
      exchangeId: 'outsiderReadback',
      at: 330,
      pathAndQuery: LIBRARY,
      status: 403,
      responseBody: '{"error":"forbidden"}',
      ...o.outsiderRead,
    }),
    ...(o.more ?? []),
  ]
  const ledger = rows.map(({ at, ...rest }, seq) => ({
    seq,
    sentOrder: at,
    doneOrder: at + 5,
    startedAtMs: at,
    endedAtMs: at + 5,
    origin: 'http://app-a.unit.test',
    method: 'GET',
    pathAndQuery: '/',
    status: 200,
    requestHeaders: {},
    responseHeaders: JSON_CT,
    responseBody: '{"ok":true}',
    ...rest,
  })) as RawFactExchangeInput[]
  const read = (slot: keyof typeof SLOT_AT): HostDbRowSnapshotFact => {
    const held = [
      media('1', SEED_NAME),
      ...(SLOT_AT[slot] > 150 ? [media('2', AUTH_NAME)] : []),
      ...(SLOT_AT[slot] > 210 ? [media('3', ANON_NAME)] : []),
    ]
    return signHostDbRowSnapshotFact(
      {
        snapshotId: `epoch-1:${slot}`,
        epochId: 'epoch-1',
        span: { startOrder: SLOT_AT[slot], endOrder: SLOT_AT[slot] + 3 },
        catalogDigest: 'c'.repeat(64),
        tables: ['media'],
        capture: {
          kind: 'complete',
          rows: held,
          rowCount: held.length,
          digest: computeDbSnapshotDigest(held),
          ...(o.omitted === undefined ? {} : { omittedTables: o.omitted }),
        },
      },
      KEY,
    )
  }
  const bracket: DbRowInsertBracket = {
    kind: 'db_row_insert',
    sWarm0: read('sWarm0'),
    sWarm1: read('sWarm1'),
    s0PreControl: read('s0PreControl'),
    s1PostControl: read('s1PostControl'),
    s2PostNeg: read('s2PostNeg'),
    s3PostProbe: read('s3PostProbe'),
    s4Persist: read('s4Persist'),
    anonSafeGetExchangeId: 'anonSafeGet',
    negControlExchangeId: 'negControl',
    originQuiesce: {
      kind: 'broker_origin_quiesced',
      uncertainEpoch: false,
      foreignMutationsInWindow: 0,
      ownMutatingExchanges: 2,
      epochDelta: 2,
      windowStartOrder: 90,
      windowEndOrder: 260,
    },
  }
  return {
    family: 'missing_authentication',
    ledger,
    premises: [],
    probe: 'probe',
    control: {
      kind: 'anon_read_denied',
      anonRead: 'anonReadback',
      outsiderRead: 'outsiderReadback',
    },
    mutation: {
      kind: 'create',
      create: 'authControl',
      bracket,
      ownerBefore: 'ownerBefore',
      ownerAfter: 'ownerAfter',
      ownerAuthAfter: 'ownerAfter',
      siblingGuard: 'guard',
      siblingGuardServed: 'guardServed',
    },
  }
}

/** `confirmed`, or the stage's own closed reject code. */
function outcomeOf(req: CausalProofRequest): string {
  const r = createKernel().evaluateCausalProof(req)
  if (r.ok) return 'confirmed'
  return 'reason' in r.unsat ? String(r.unsat.reason) : r.rejectCode
}
const settleInsert = (o?: InsertRound): string => outcomeOf(insertRequest(o))

const keyless = (table: string): InsertRound => ({
  omitted: [{ table, reason: 'no_primary_key' }],
})
const LOGIN_BOUNCE = { status: 302, responseHeaders: { location: '/login' }, responseBody: '' }
const GUEST = plane({
  wireCredentialAtoms: [{ carrier: 'cookie', name: '_csrf', valueHmac: hmac('tok') }],
})
/** The library read after the round, with the persona-less `_csrf` cookie any visitor is handed. */
const csrfRead = (over: Partial<Row>): InsertRound => ({
  more: [
    anon({
      exchangeId: 'guestRead',
      at: 340,
      pathAndQuery: LIBRARY,
      requestHeaders: { cookie: '_csrf=tok' },
      wireAuthCustody: GUEST,
      ...over,
    }),
  ],
})
const SNAPSHOT = 'db_row_insert_snapshot_unsound'
const PUBLIC = 'db_row_insert_readback_public'

describe('db_row_insert: snapshot, custody and denial clean twins', () => {
  test('TP: the same round with whole reads, a 403 outsider and no public page confirms', () => {
    assert.equal(settleInsert(), 'confirmed')
  })

  test('FP-08a: every read omitted a keyless table, the inserted one or one beside it', () => {
    for (const table of ['media', 'media_public_links'])
      assert.equal(settleInsert(keyless(table)), SNAPSHOT, table)
  })

  test('FP-08b: a guest holding only an unbound _csrf cookie is served the library', () => {
    assert.equal(settleInsert(csrfRead({ responseBody: ALL_NAMES })), PUBLIC)
    // Paired TPs: the same guest is walled, and the owner's own later read carries the cookie beside its credential.
    assert.equal(settleInsert(csrfRead(WALL)), 'confirmed')
    const signedIn = { actorPersona: 'owner', tenant: 'tenant-a', wireAuthCustody: vault('owner') }
    assert.equal(settleInsert(csrfRead({ ...signedIn, responseBody: ALL_NAMES })), 'confirmed')
  })

  test('FP-08c: a login wall answers the signed-in outsider', () => {
    assert.equal(settleInsert({ outsiderRead: WALL }), PUBLIC)
    assert.equal(settleInsert({ outsiderRead: LOGIN_BOUNCE }), PUBLIC)
  })
})

// ---- the actor link: containers and JSON lists read in the bracket itself ----

const int = (v: string) => ['signed_int', v] as const
const linkTable = (
  table: string,
  ...fks: readonly (readonly [column: string, refTable: string])[]
): DbLinkCatalogTable => ({
  table,
  primaryKey: ['id'],
  pkEngineFilled: true,
  foreignKeys: fks.map(([column, refTable]) => ({
    columns: [column],
    refTable,
    refColumns: ['id'],
  })),
  fractionalOrFloatColumns: [],
})
const CATALOG: DbLinkCatalogFact = {
  tables: [
    linkTable('records', ['parent_id', 'records'], ['owner_id', 'users']),
    linkTable('shares', ['record_id', 'records'], ['user_id', 'users']),
    linkTable('users'),
    linkTable('groups'),
  ],
}
const near = (table: string, pk: string, cells: Cells) =>
  row(table, pk, { kind: 'owner_fk_unproven', reason: 'U6' }, { id: int(pk), ...cells })
const user = (who: typeof OWNER, id: string) => row('users', id, owned(who), { id: int(id) })
/** A folder is a record other records name as their parent. */
const folderRow = (pk: string, parent: string | null) =>
  row('records', pk, owned(OWNER), {
    id: int(pk),
    parent_id: ['signed_int', parent],
    owner_id: int('3'),
  })
const share = (record: string, grantee: string) =>
  near('shares', '61', { record_id: int(record), user_id: int(grantee) })

/** The random draw a write stores: a small integer key credits no other change. */
const DRAW = 'b7e2906c4f1d8a35e09b6c7d2f4a8135'
/** The owner's (user 3) record 4, read or written by the actor (user 77), with `beside` read in the same bracket. */
function linkScenario(
  mode: 'read' | 'write',
  record: Cells,
  beside: readonly DbRowObservation[],
  frontier: readonly DbRowObservation[] = [],
): BracketScenario {
  const cells = (note: string): Cells => ({
    id: int('4'),
    owner_id: int('3'),
    secret: ['text', CANARY],
    note: ['text', note],
    ...record,
  })
  const [open, done] = [cells('draft'), cells(DRAW)]
  const every = { sPre: beside, sPost: beside, s0: beside, s1: beside, s2: beside, s3: beside }
  return {
    mode,
    ...(mode === 'write'
      ? { probe: wire(ACTOR, 'PATCH', '/api/records/4', 200, undefined, { note: DRAW }) }
      : {}),
    pk: '4',
    peerPk: '5',
    target: { sPre: open, sPost: open, s0: open, s1: open, s2: done, s3: done },
    peerCells: { id: int('5'), note: ['text', 'peer'] },
    linkCatalog: CATALOG,
    extraTables: ['groups'],
    extra: every,
    frontier: [user(OWNER, '3'), user(ACTOR, '77'), ...frontier],
  }
}
const inFolder: Cells = { parent_id: int('12') }
const shared = (mode: 'read' | 'write', record: string, grantee: string) =>
  linkScenario(mode, inFolder, [folderRow('12', null)], [share(record, grantee)])
const nested = (mode: 'read' | 'write', grantee: string) =>
  // The outer folder names the inner one back: a cycle ends the walk, never hangs it.
  linkScenario(
    mode,
    inFolder,
    [folderRow('12', '20'), folderRow('20', '12')],
    [share('20', grantee)],
  )
const listed = (mode: 'read' | 'write', groups: string) =>
  linkScenario(mode, { group_ids: ['json', groups] }, [
    row('groups', '42', owned(ACTOR), { id: int('42') }),
  ])
const LINKED = 'db_row_diff_actor_linked'
/** The record holds `cells`; the actor holds record 9, and record 12 (the peer's tenant) is shared with the actor. */
const mentions = (mode: 'read' | 'write', cells: Cells) =>
  linkScenario(
    mode,
    cells,
    [
      row('records', '9', owned(ACTOR), { id: int('9'), owner_id: int('77') }),
      row('records', '12', owned(PEER), { id: int('12') }),
    ],
    [share('12', '77')],
  )
const arrayLiteral = (mode: 'read' | 'write') =>
  linkScenario(mode, { group_ids: ['other', '{42,99}'] }, [
    row('groups', '42', owned(ACTOR), { id: int('42') }),
  ])
/** Ordinary record text that holds a short bracket key only as a number of its own. */
const COINCIDENCES: readonly Cells[] = [
  { title: ['text', 'Call the vendor at 9 tomorrow'] },
  { title: ['text', 'Order 12 chairs'] },
  { title: ['text', 'Order 5 chairs'] },
  { title: ['text', '2026-10-12'] },
  { meta: ['json', '{"rooms":9,"floor":12}'] },
  { sizes: ['json', '[91, 1.2, "9 m"]'] },
]

describe('evaluateActorLink: a container read in the bracket carries its shares (FP-21)', () => {
  for (const mode of ['read', 'write'] as const) {
    test(`${mode}: the parent folder is shared with the actor through the frontier`, () => {
      assert.equal(reasonOf(settle(shared(mode, '12', '77'))), LINKED)
      assert.equal(reasonOf(settle(nested(mode, '77'))), LINKED)
    })

    test(`${mode}: TP: the folder is shared with someone else, or the actor's share opens another folder`, () => {
      assertConfirmed(shared(mode, '12', '78'))
      assertConfirmed(shared(mode, '13', '77'))
      assertConfirmed(nested(mode, '78'))
    })

    test(`${mode}: a JSON list of groups names the actor's own group`, () => {
      assert.equal(reasonOf(settle(listed(mode, '[42, 99]'))), LINKED)
      // Paired TP: no whole entry of the list is the actor's group.
      assertConfirmed(listed(mode, '[142, 99]'))
      assert.equal(reasonOf(settle(arrayLiteral(mode))), LINKED)
    })

    test(`${mode}: TP: a number inside the record's own text is no bracket row's key`, () => {
      for (const cells of COINCIDENCES) assertConfirmed(mentions(mode, cells))
      // Paired FPs: the whole cell is the key of the actor's row, or of the one shared with it.
      assert.equal(reasonOf(settle(mentions(mode, { linked_id: int('9') }))), LINKED)
      assert.equal(reasonOf(settle(mentions(mode, { linked_id: int('12') }))), LINKED)
    })
  }

  test('the reject names the folder between the record and the share', () => {
    const r = settle(shared('read', '12', '77'))
    assert.ok(!r.ok && 'actorLink' in r.unsat)
    assert.deepEqual(r.unsat.actorLink, {
      kind: 'declared_fk',
      target: { table: 'records', column: 'parent_id', value: '12' },
      actor: { table: 'users', column: 'id', value: '77' },
      path: [
        { table: 'records', column: 'id', value: '12' },
        { table: 'records', column: 'id', value: '12' },
        { table: 'shares', column: 'record_id', value: '12' },
        { table: 'shares', column: 'user_id', value: '77' },
      ],
    })
  })
})

test('the DB link census restates the same walk: it agrees with the kernel without a link catalog', async t => {
  // The census refuses to run when its own walk and the kernel's disagree on a bracket no catalog types.
  const untyped = ({ linkCatalog: _, ...o }: BracketScenario): BracketScenario => o
  const cases = {
    folder: untyped(shared('read', '12', '77')),
    nested: untyped(nested('read', '77')),
    list: untyped(listed('read', '[42, 99]')),
    array: untyped(arrayLiteral('read')),
    prose: untyped(mentions('read', COINCIDENCES[0]!)),
    setting: untyped(mentions('read', COINCIDENCES[4]!)),
    other: untyped(shared('read', '12', '78')),
  }
  const root = mkdtempSync(join(tmpdir(), 'w1e-link-census-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const causalSealerPins = Object.entries(cases).map(([id, o]) => ({
    id,
    request: bracketScenario(o).req,
  }))
  writeFileSync(join(root, 'cases.json'), JSON.stringify({ causalSealerPins }))
  const cli = fileURLToPath(new URL('../scripts/check-kis-flips.mts', import.meta.url))
  const args = [cli, '--db-link-census', '--capsules', root, '--json']
  const r = await spawnAsync(t, process.execPath, args, {
    cwd: fileURLToPath(new URL('..', import.meta.url)),
    signal: t.signal,
  })
  assert.equal(r.status, 0, r.stderr)
  const { brackets } = JSON.parse(r.stdout) as {
    readonly brackets: readonly { readonly source: string; readonly state: string }[]
  }
  const stateOf = (id: string) => brackets.find(b => b.source.endsWith(`cases.json#${id}`))?.state
  for (const id of ['folder', 'nested', 'list', 'array']) assert.equal(stateOf(id), 'linked', id)
  for (const id of ['other', 'prose', 'setting']) assert.equal(stateOf(id), 'not_linked', id)
})

// ---- the parity corpus holds these exact requests ----

interface Pin {
  readonly id: string
  readonly side: 'fp' | 'tp'
  readonly request: CausalProofRequest
  readonly expected: { readonly confirmed: boolean; readonly reason?: string }
}
const fp = (id: string, request: CausalProofRequest, reason: string): Pin => ({
  id,
  side: 'fp',
  request,
  expected: { confirmed: false, reason },
})
const tp = (id: string, request: CausalProofRequest): Pin => ({
  id,
  side: 'tp',
  request,
  expected: { confirmed: true },
})
/**
 * Each case's pins by key. A confirming actor-link pin needs the host's live planted-row seal, which no JSON carries: its
 * key is one no raw replay reads. An insert bracket carries no such seal, so its confirming pins replay from the JSON.
 */
const PINS: Readonly<Record<string, Readonly<Record<string, readonly Pin[]>>>> = {
  'insert-snapshot-omitted-fp': {
    causalSealerPins: [fp('fp-omitted-keyless-table', insertRequest(keyless('media')), SNAPSHOT)],
  },
  'insert-unbound-cookie-fp': {
    causalSealerPins: [
      fp('fp-guest-csrf-cookie', insertRequest(csrfRead({ responseBody: ALL_NAMES })), PUBLIC),
    ],
  },
  'insert-login-wall-outsider-fp': {
    causalSealerPins: [fp('fp-outsider-401', insertRequest({ outsiderRead: WALL }), PUBLIC)],
  },
  'actor-link-parent-folder-share-fp': {
    causalSealerPins: [
      fp('fp-parent-folder-share', bracketScenario(shared('read', '12', '77')).req, LINKED),
      fp('fp-json-group-list', bracketScenario(listed('read', '[42, 99]')).req, LINKED),
    ],
  },
  'actor-link-group-array-literal-fp': {
    causalSealerPins: [
      fp('fp-group-array-literal', bracketScenario(arrayLiteral('read')).req, LINKED),
      fp(
        'fp-undeclared-reference-to-shared-row',
        bracketScenario(mentions('read', { linked_id: int('12') })).req,
        LINKED,
      ),
    ],
  },
  'actor-link-short-key-in-text-tp': {
    dbRowActorLinkPins: COINCIDENCES.slice(0, 2).map((cells, i) =>
      tp(`tp-short-key-in-text-${i}`, bracketScenario(mentions('read', cells)).req),
    ),
  },
  'actor-link-unshared-folder-tp': {
    dbRowActorLinkPins: [
      tp('tp-folder-shared-with-another', bracketScenario(shared('read', '12', '78')).req),
      tp('tp-json-other-groups', bracketScenario(listed('read', '[142, 99]')).req),
    ],
    dbRowInsertPins: [
      tp('tp-whole-reads-and-403-outsider', insertRequest()),
      tp('tp-guest-csrf-cookie-walled', insertRequest(csrfRead(WALL))),
    ],
  },
}

test('every corpus case holds the requests built above, and its JSON replays to the same verdict', () => {
  for (const [name, byKey] of Object.entries(PINS)) {
    const file = new URL(`./parity/corpus/r305-ka-w1e-${name}.json`, import.meta.url)
    const doc = JSON.parse(readFileSync(file, 'utf8')) as Readonly<Record<string, readonly Pin[]>>
    for (const [key, pins] of Object.entries(byKey)) {
      assert.deepEqual(doc[key], JSON.parse(JSON.stringify(pins)), name)
      const live = key === 'dbRowActorLinkPins' ? pins : doc[key]!
      for (const { id, request, expected } of live)
        assert.equal(outcomeOf(request), expected.reason ?? 'confirmed', id)
    }
  }
})
