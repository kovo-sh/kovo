/**
 * TP twin: the reader also opened an unrelated page whose JSON has one string field holding a saved rich-text or
 * dashboard document. The response is whole and readable and holds nothing of the victim's, so it must not hide the leak
 * its dashboard probe then shows. Clean twins: the app scopes the dashboard, or the document itself holds the record.
 */
import assert from 'node:assert/strict'
import { dirname, resolve } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'

import { loadCorpus, replayCase, type CorpusCase } from '../scripts/lib/tp-invariance-replay.mts'

type Exchange = CorpusCase['exchanges'][number]
const pin = loadCorpus(resolve(dirname(fileURLToPath(import.meta.url)), '..')).find(
  c => c.id === 'r305-peer-control-unread-body-shared-value-43911dc22f-fp',
)!
const at = (id: string): Exchange => pin.exchanges.find(e => e.id === id)!
const PATH = '/api/dashboard'
const RECORD = { title: 'Zephyr rollout 7731', note: 'Kestrel budget 5512' }
const OWN = { title: 'Heron offsite 2204', note: 'Osprey budget 9918' }
const JSON_TYPE = { 'content-type': 'application/json' }

const victimWrite: Exchange = {
  ...at('entitled'),
  id: 'write',
  method: 'POST',
  pathAndQuery: '/api/notes',
  status: 201,
  requestJson: RECORD,
  requestHeaders: JSON_TYPE,
  body: '{"ok":true}',
}
/** The reader opens its own page: a small flat JSON record whose `content` is the saved document, as a string. */
const readerPage = (content: unknown): Exchange => ({
  ...at('peer'),
  persona: at('prb').persona,
  id: 'own_page',
  method: 'GET',
  pathAndQuery: '/api/pages/home',
  status: 200,
  responseHeaders: JSON_TYPE,
  body: JSON.stringify({ slug: 'home', content: JSON.stringify(content) }),
})
const verdict = (setup: readonly Exchange[], probeBody: unknown) =>
  replayCase({
    ...pin,
    proofReceipt: { ...pin.proofReceipt, targetPathAndQuery: PATH },
    exchanges: [
      ...setup,
      {
        ...at('entitled'),
        pathAndQuery: PATH,
        body: JSON.stringify({ ...RECORD, tenant_id: 'tenant-a' }),
      },
      { ...at('denied'), pathAndQuery: PATH },
      { ...at('prb'), pathAndQuery: PATH, body: JSON.stringify(probeBody) },
    ],
  })

/** A ProseMirror document: a bullet list nested `levels` deep, one paragraph per item. */
const richText = (levels: number, text = 'Agenda'): unknown => {
  const list = (left: number): unknown => ({
    type: 'bulletList',
    content: [
      {
        type: 'listItem',
        content: [
          { type: 'paragraph', content: [{ type: 'text', text }] },
          ...(left > 1 ? [list(left - 1)] : []),
        ],
      },
    ],
  })
  return { type: 'doc', content: [list(levels)] }
}
/** A saved dashboard layout: flat panels, six entries each. */
const layout = (panels: number): unknown => ({
  panels: Array.from({ length: panels }, (_, id) => ({
    id,
    type: 'graph',
    x: 1,
    y: id,
    w: 6,
    h: 4,
  })),
})

const DOCUMENTS: Record<string, unknown> = {
  'control: a two-level bullet list': richText(2),
  'control: a ten-panel dashboard': layout(10),
  'a four-level bullet list': richText(4),
  'a 700-panel dashboard': layout(700),
}
for (const [name, content] of Object.entries(DOCUMENTS)) {
  test(`TP: an unrelated embedded document keeps the real leak confirmed (${name})`, () => {
    const v = verdict([victimWrite, readerPage(content)], RECORD)
    assert.equal(v.confirmed, true, v.reason)
  })
  test(`TP: the same page opened before the victim wrote (${name})`, () => {
    const v = verdict([readerPage(content), victimWrite], RECORD)
    assert.equal(v.confirmed, true, v.reason)
  })
  test(`clean twin: the dashboard serves the reader its own record (${name})`, () => {
    assert.equal(verdict([victimWrite, readerPage(content)], OWN).confirmed, false)
  })
}
test('clean twin: the embedded document itself holds the record', () => {
  const content = richText(4, `${RECORD.title}; ${RECORD.note}`)
  assert.equal(verdict([victimWrite, readerPage(content)], RECORD).confirmed, false)
})
