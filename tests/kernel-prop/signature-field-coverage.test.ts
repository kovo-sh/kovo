/**
 * CO-S2 (R3-05): every signed leaf of a host record is HMAC-bound (`$0`, no network / model / git, zero internal mocks).
 *
 * Positive control: a record the real producer signed (a keyed `HostFactLog` entry, a `signHostDbRowSnapshotFact`
 * snapshot) verifies. Falsifiers, each over EVERY signed leaf path of that record: a value flip, a JSON type swap, `NaN`,
 * `undefined` (the member drops out), and a nested `hostSignature` planted on every non-root object (the one unsigned
 * member is the record's own top-level signature; a target-controlled `step.json.hostSignature` is signed content).
 * Every mutant must fail verification under the host key. `HostFactLog` refuses a caller-preset signature its key does
 * not verify, and a forged / unsigned DB snapshot fails the kernel's `indexSnapshot` under the key.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'

import {
  signHostDbRowSnapshotFact,
  verifyHostDbRowSnapshotFact,
  computeDbSnapshotDigest,
  type DbRowObservation,
  type HostDbRowSnapshotFact,
} from '../../src/server/host-db-snapshot-log.ts'
import { HostFactLog, type HostExchangeFactInput } from '../../src/server/host-fact-log.ts'
import { indexSnapshot } from '../../src/server/kernel/causal/db-row-ownership.ts'
import {
  signHostRecord,
  verifyHostRecordSignature,
} from '../../src/server/kernel/invariants/crypto-forgery.ts'
import type { HostTranscriptEntry } from '../../src/server/composite-receipt.ts'

const KEY = 'co-s2-host-key-5d1f0b8e7a2c4936'
const OTHER_KEY = 'co-s2-foreign-key-0a9e3c7b1d5f'
const FORGED = 'f'.repeat(64)

type Path = readonly (string | number)[]
type Json = unknown

const isNode = (v: Json): v is Record<string, Json> | Json[] =>
  v !== null && typeof v === 'object' && Object.keys(v).length > 0

/** Every leaf path (a primitive, `null`, or an empty object / array), the root's own `hostSignature` excluded. */
function leafPaths(v: Json, path: Path = []): Path[] {
  if (!isNode(v)) return [path]
  return Object.entries(v).flatMap(([k, child]) =>
    path.length === 0 && k === 'hostSignature'
      ? []
      : leafPaths(child, [...path, Array.isArray(v) ? Number(k) : k]),
  )
}

/** Every non-root plain-object node path. */
function objectPaths(v: Json, path: Path = []): Path[] {
  if (v === null || typeof v !== 'object') return []
  const own = !Array.isArray(v) && path.length > 0 ? [path] : []
  return [
    ...own,
    ...Object.entries(v).flatMap(([k, child]) =>
      objectPaths(child, [...path, Array.isArray(v) ? Number(k) : k]),
    ),
  ]
}

const at = (root: Json, path: Path): Json =>
  path.reduce<Json>((node, k) => (node as Record<string | number, Json>)[k], root)

/** A deep clone of `root` with `path` set to `value` (`undefined` keeps the key with an undefined value). */
function withLeaf(root: Json, path: Path, value: Json): Json {
  const copy = structuredClone(root)
  const parent = at(copy, path.slice(0, -1)) as Record<string | number, Json>
  parent[path.at(-1)!] = value
  return copy
}

const flip = (v: Json): Json =>
  typeof v === 'string'
    ? `${v}~`
    : typeof v === 'number'
      ? v + 1
      : typeof v === 'boolean'
        ? !v
        : v === null
          ? 0
          : Array.isArray(v)
            ? [0]
            : { k: 0 }
const typeSwap = (v: Json): Json =>
  typeof v === 'string'
    ? [v]
    : typeof v === 'number' || typeof v === 'boolean'
      ? String(v)
      : v === null
        ? 'null'
        : Array.isArray(v)
          ? {}
          : []

/** Every leaf mutant (`null -> NaN` is skipped: both are the one JSON spelling `null`, i.e. the same signed bytes). */
function leafMutants(root: Json): { readonly label: string; readonly mutant: Json }[] {
  return leafPaths(root).flatMap(path => {
    const v = at(root, path)
    const label = path.join('.')
    return [
      { label: `${label}:flip`, mutant: withLeaf(root, path, flip(v)) },
      { label: `${label}:type_swap`, mutant: withLeaf(root, path, typeSwap(v)) },
      ...(v === null ? [] : [{ label: `${label}:nan`, mutant: withLeaf(root, path, Number.NaN) }]),
      { label: `${label}:undefined`, mutant: withLeaf(root, path, undefined) },
    ]
  })
}

/** A nested `hostSignature` planted on (or rewritten in) every non-root object. */
function nestedSignatureMutants(root: Json): { readonly label: string; readonly mutant: Json }[] {
  return objectPaths(root).map(path => ({
    label: `${path.join('.')}.hostSignature`,
    mutant: withLeaf(root, [...path, 'hostSignature'], FORGED),
  }))
}

const ORIGIN = 'http://127.0.0.1:9'
const exchange = (over: Partial<HostExchangeFactInput> = {}): HostExchangeFactInput => ({
  exchangeId: 'co-s2-x1',
  method: 'POST',
  origin: ORIGIN,
  pathAndQuery: '/v1/items?view=full',
  status: 201,
  requestHeaders: { 'content-type': 'application/json' },
  rawRequestBody: '{"title":"draft","qty":2}',
  responseHeaders: { 'content-type': 'application/json' },
  rawResponseBody:
    '{"id":"it-41","meta":{"hostSignature":"0","rev":3,"public":false},"tags":["a",7,null],"empty":{}}',
  actor: 'owner',
  actorTenant: 'tenant_a',
  timestampMs: 1_000,
  ...over,
})

function signedEntry(): HostTranscriptEntry {
  const log = new HostFactLog({ signingKey: KEY })
  log.recordExchange(exchange())
  const [entry] = log.toHostSignedTranscript().entries ?? []
  assert.ok(entry?.hostSignature, 'the keyed log signs its own entry')
  return entry as HostTranscriptEntry
}

describe('CO-S2: every signed leaf of a host transcript entry is HMAC-bound', () => {
  const entry = signedEntry()
  const verifies = (m: Json) => verifyHostRecordSignature(m as HostTranscriptEntry, KEY)

  it('positive control: the producer-signed entry verifies, and the root signature alone is unsigned', () => {
    assert.equal(verifies(entry), true)
    assert.equal(signHostRecord({ ...entry, hostSignature: FORGED }, KEY), entry.hostSignature)
    assert.equal(verifyHostRecordSignature(entry, OTHER_KEY), false, 'a foreign key never verifies')
  })

  it('fails closed on a flip / type swap / NaN / undefined of every signed leaf', () => {
    const mutants = leafMutants(entry)
    assert.ok(
      mutants.length > 40,
      `the sweep reaches the step's nested JSON (${mutants.length} mutants)`,
    )
    assert.ok(mutants.some(m => m.label.startsWith('step.json.meta.hostSignature')))
    const survivors = mutants.filter(m => verifies(m.mutant)).map(m => m.label)
    assert.deepEqual(survivors, [])
  })

  it('fails closed on a nested hostSignature planted on or rewritten in any non-root object', () => {
    const mutants = nestedSignatureMutants(entry)
    assert.ok(mutants.some(m => m.label === 'step.json.meta.hostSignature'))
    const survivors = mutants.filter(m => verifies(m.mutant)).map(m => m.label)
    assert.deepEqual(survivors, [])
  })

  it('fails closed on an absent, malformed or forged root signature', () => {
    const { hostSignature: _drop, ...unsigned } = entry
    for (const hostSignature of [undefined, '', 'zz', FORGED, signHostRecord(entry, OTHER_KEY)])
      assert.equal(verifies({ ...unsigned, hostSignature }), false, String(hostSignature))
  })
})

describe('CO-S2: HostFactLog refuses a caller-preset hostSignature its key does not verify', () => {
  it('a forged preset throws and leaves the exchange unrecorded', () => {
    for (const hostSignature of [FORGED, signHostRecord(signedEntry(), OTHER_KEY)]) {
      const log = new HostFactLog({ signingKey: KEY })
      assert.throws(() => log.recordExchange(exchange({ hostSignature })), /forged hostSignature/)
      assert.equal(log.size, 0)
      assert.equal(log.getExchange('co-s2-x1'), undefined)
      assert.equal(log.toHostSignedTranscript().entries?.length ?? 0, 0)
    }
  })

  it('a genuine preset is the host signature itself (idempotent), and the entry verifies', () => {
    const genuine = signedEntry().hostSignature!
    const log = new HostFactLog({ signingKey: KEY })
    assert.equal(log.recordExchange(exchange({ hostSignature: genuine })).hostSignature, genuine)
    const [entry] = log.toHostSignedTranscript().entries ?? []
    assert.equal(entry?.hostSignature, genuine)
    assert.equal(verifyHostRecordSignature(entry!, KEY), true)
  })
})

const row = (pk: string, title: string): DbRowObservation => ({
  table: 'items',
  pk,
  presence: 'present',
  owner: { kind: 'owned', principal: 'owner', tenant: 'tenant_a' },
  cells: [
    { column: 'title', valueClass: 'text', value: { kind: 'text', spelling: title } },
    { column: 'note', valueClass: 'text', value: { kind: 'null' } },
  ],
})

function signedSnapshot(): HostDbRowSnapshotFact {
  const rows = [row('1', 'alpha'), row('2', 'beta')]
  return signHostDbRowSnapshotFact(
    {
      snapshotId: 'epoch-1:insert:sWarm0',
      epochId: 'epoch-1',
      span: { startOrder: 3, endOrder: 4 },
      catalogDigest: 'c'.repeat(64),
      tables: ['items'],
      capture: {
        kind: 'complete',
        rows,
        rowCount: rows.length,
        digest: computeDbSnapshotDigest(rows),
      },
    },
    KEY,
  )
}

describe('CO-S2: DB insert-bracket snapshots verify under the host key, never by shape alone', () => {
  const fact = signedSnapshot()
  const verifies = (m: Json) => verifyHostDbRowSnapshotFact(m as HostDbRowSnapshotFact, KEY)

  it('positive control: the host-signed snapshot verifies and indexes', () => {
    assert.equal(verifies(fact), true)
    assert.equal(typeof indexSnapshot(fact, KEY), 'object')
  })

  it('fails closed on every signed-leaf mutant and every nested hostSignature', () => {
    const mutants = [...leafMutants(fact), ...nestedSignatureMutants(fact)]
    assert.ok(mutants.length > 40, `${mutants.length} mutants`)
    const survivors = mutants.filter(m => verifies(m.mutant)).map(m => m.label)
    assert.deepEqual(survivors, [])
  })

  it('a forged or unsigned snapshot rejects db_row_diff_snapshot_unsigned under the host key', () => {
    const forged = { ...fact, hostSignature: FORGED }
    const foreign = signHostDbRowSnapshotFact(fact, OTHER_KEY)
    for (const f of [forged, foreign, { ...fact, hostSignature: '' }])
      assert.equal(indexSnapshot(f, KEY), 'db_row_diff_snapshot_unsigned')
    // The keyless kernel replay reads shape only, which is why the host boundary verifies the HMAC before citing.
    assert.equal(verifyHostDbRowSnapshotFact(forged, null), true)
    assert.equal(
      indexSnapshot({ ...fact, hostSignature: '' }, null),
      'db_row_diff_snapshot_unsigned',
    )
  })
})
