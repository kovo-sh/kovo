// @kernel @fixes recall-04d9dc7abb
/**
 * An owner readback with no single reading (past the walk budget, cut, or a repeated key) recorded AFTER the owner's write
 * cannot make the written values stale: every exchange before the write was already read in full. The same body before the
 * write, on a non-owner control, or as the write request itself still binds nothing.
 */
import assert from 'node:assert/strict'
import { dirname, resolve } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'

import { loadCorpus, replayCase, type CorpusCase } from '../scripts/lib/tp-invariance-replay.mts'
import { KERNEL_JSON_WALK_MAX_NODES } from '../src/server/kernel/support/bounded-json-walk.ts'
import type { ActorIdentity, ImpactStep } from '../src/server/oracle-invariants.ts'
import { victimWrittenValues } from '../src/server/proof-kernel/owner-binding.ts'

type Exchange = CorpusCase['exchanges'][number]

const PIN = 'r305-peer-control-unread-body-shared-value-43911dc22f-fp'
const pin = loadCorpus(resolve(dirname(fileURLToPath(import.meta.url)), '..')).find(
  c => c.id === PIN,
)!
const at = (id: string): Exchange => pin.exchanges.find(e => e.id === id)!

const JSON_TYPE = { 'content-type': 'application/json' }
const PATH = '/api/dashboard'
const RECORD = { title: 'Zephyr rollout 7731', note: 'Kestrel budget 5512' }
const WHOLE = JSON.stringify(RECORD)
const FILLER = Array.from({ length: KERNEL_JSON_WALK_MAX_NODES + 1 }, (_, i) => i + 1)

/** The three ways a body has no single reading; each one really carries the owner's record. */
const UNREADABLE: Record<string, Partial<Exchange>> = {
  over_budget: { body: JSON.stringify({ filler: FILLER, ...RECORD }) },
  cut: {
    body: WHOLE.slice(0, -1) + ',"x":',
    responseHeaders: { ...JSON_TYPE, 'content-length': '900' },
  },
  duplicate_key: { body: WHOLE.slice(0, -1) + ',"title":"x","note":"y"}' },
}

const write: Exchange = {
  ...at('entitled'),
  id: 'write',
  method: 'POST',
  pathAndQuery: '/api/notes',
  status: 201,
  requestJson: RECORD,
  requestHeaders: JSON_TYPE,
  body: '{"ok":true}',
}
const ownerRead = (over: Partial<Exchange>): Exchange => ({
  ...at('entitled'),
  id: 'owner_read',
  pathAndQuery: '/api/notes',
  ...over,
})
const peerRead = (over: Partial<Exchange>): Exchange => ({
  ...at('peer'),
  pathAndQuery: '/api/templates',
  ...over,
})
const entitled: Exchange = {
  ...at('entitled'),
  pathAndQuery: PATH,
  body: JSON.stringify({ ...RECORD, tenant_id: 'tenant-a' }),
}
const denied: Exchange = { ...at('denied'), pathAndQuery: PATH }
const probe = (body: string): Exchange => ({ ...at('prb'), pathAndQuery: PATH, body })

const confirmed = (setup: readonly Exchange[], probeBody = WHOLE): boolean =>
  replayCase({
    ...pin,
    proofReceipt: { ...pin.proofReceipt, targetPathAndQuery: PATH },
    exchanges: [...setup, entitled, denied, probe(probeBody)],
  }).confirmed

test('baseline: readable owner and peer reads around the write confirm', () => {
  const empty = { body: '{"title":"q"}' }
  assert.equal(confirmed([ownerRead(empty), write, peerRead(empty)]), true)
  assert.equal(confirmed([write, ownerRead({ body: WHOLE })]), true)
})

for (const [shape, over] of Object.entries(UNREADABLE)) {
  test(`TP: ${shape} owner readback after the write keeps the written values`, () => {
    assert.equal(confirmed([write, ownerRead(over)]), true)
  })

  test(`CT-1: ${shape} owner read before the write rejects`, () => {
    assert.equal(confirmed([ownerRead(over), write]), false)
  })

  test(`CT-1: a write after a ${shape} owner readback collects nothing`, () => {
    const other: Exchange = { ...write, id: 'write_other', requestJson: { title: 'Unrelated' } }
    assert.equal(confirmed([other, ownerRead(over), write]), false)
  })

  test(`CT-2: ${shape} non-owner control after the write rejects`, () => {
    assert.equal(confirmed([write, peerRead(over)]), false)
    assert.equal(confirmed([write, ownerRead(over), peerRead(over)]), false)
  })

  test(`CT-4: a tenant-filtered probe after a ${shape} owner readback rejects`, () => {
    const own = JSON.stringify({ title: 'Own tenant plan', note: 'Own tenant note' })
    assert.equal(confirmed([write, ownerRead(over)], own), false)
  })
}

test('CT-3: an over-budget owner write request rejects', () => {
  // The record comes first, so a partial walk of the request does see it.
  assert.equal(confirmed([{ ...write, requestJson: { ...RECORD, filler: FILLER } }]), false)
})

test('CT-3: a raw owner write request with no single reading collects nothing', () => {
  const actor = (handle: string): ActorIdentity => ({
    handle,
    role: 'member',
    tenant: null,
    auth: 'header',
    sameSite: null,
  })
  const step = (id: string, handle: string, over: Partial<ImpactStep>): ImpactStep => ({
    id,
    arm: 'setup',
    method: 'POST',
    pathAndQuery: '/api/notes',
    status: 201,
    actor: actor(handle),
    ...over,
  })
  const prb = step('prb', 'member_b', { arm: 'probe', method: 'GET', status: 200, json: RECORD })
  const collected = (requestBody: string): string[] => [
    ...victimWrittenValues({
      probe: prb,
      steps: [step('write', 'owner_a', { requestBody }), prb],
      isVictim: a => a.handle === 'owner_a',
      isWrite: s => s.method === 'POST',
      isUnread: () => false,
    }),
  ]
  assert.deepEqual(
    collected(WHOLE),
    Object.values(RECORD).map(v => v.toLowerCase()),
  )
  assert.deepEqual(collected(JSON.stringify({ ...RECORD, filler: FILLER })), [])
  assert.deepEqual(collected(UNREADABLE.duplicate_key!.body!), [])
  assert.deepEqual(collected(UNREADABLE.cut!.body!), [])
})

/** The encodings a peer's own write or page may carry the record in: `[shared record, other values]`. */
const FORM_TYPE = { 'content-type': 'application/x-www-form-urlencoded' }
const HTML_TYPE = { 'content-type': 'text/html' }
const PART_TYPE = { 'content-type': 'multipart/form-data; boundary=b1' }
type Values = typeof RECORD
const field = (name: string, value: string): string =>
  `--b1\r\nContent-Disposition: form-data; name="${name}"\r\n\r\n${value}\r\n`
const sent = (requestHeaders: Record<string, string>, requestJson: string): Partial<Exchange> => ({
  method: 'POST',
  status: 201,
  body: '{"ok":true}',
  requestHeaders,
  requestJson,
})
const ENCODED: Record<string, (v: Values) => Partial<Exchange>> = {
  form: v => sent(FORM_TYPE, new URLSearchParams(v).toString()),
  query: v => ({
    pathAndQuery: `/api/templates?${new URLSearchParams(v)}`,
    body: '{"ok":true}',
  }),
  multipart: v => sent(PART_TYPE, `${field('title', v.title)}${field('note', v.note)}--b1--\r\n`),
  xml: v =>
    sent(
      { 'content-type': 'application/xml' },
      `<n><t>${v.title.replaceAll(' ', '&#32;')}</t><t>${v.note}</t></n>`,
    ),
  html_page: v => ({
    body: `<p>${v.title.replaceAll(' ', '&#32;')}</p><input value="${v.note}">`,
    responseHeaders: HTML_TYPE,
  }),
}
const OTHER_VALUES: Values = { title: 'Other plan', note: 'Heron budget 1200' }
const encodedOwnerRead = (over: Partial<Exchange>): Exchange =>
  ownerRead({ pathAndQuery: '/api/templates', ...over })

for (const [shape, encode] of Object.entries(ENCODED)) {
  test(`CT-5: a peer that carried the record as ${shape} rejects, other values confirm`, () => {
    assert.equal(confirmed([write, peerRead(encode(RECORD))]), false)
    assert.equal(confirmed([write, peerRead(encode(OTHER_VALUES))]), true)
  })

  test(`CT-5: a record already on the wire as ${shape} before the write is not fresh`, () => {
    assert.equal(confirmed([encodedOwnerRead(encode(RECORD)), write]), false)
    assert.equal(confirmed([encodedOwnerRead(encode(OTHER_VALUES)), write]), true)
  })
}

test('CT-3: an owner write whose request was cut binds nothing', () => {
  const cut = { ...JSON_TYPE, 'x-kovo-truncated': '1' }
  assert.equal(confirmed([{ ...write, requestHeaders: cut }]), false)
})
