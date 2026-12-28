// @kernel @fixes kernel-r305-qa-write-held-cl-352bb2456edd-p0-c84c0a61d2
/**
 * R3-05 closed loop: a link in the canary's row names that row only when nothing shows it is a reference to another record.
 * Family `r305_dn_prg_related_link` builds, from every confirming PRG round on a server-rendered list, the app that drops
 * a held row by itself while the owner deletes the record it links. The TP twin deletes the canary's own row.
 */
import assert from 'node:assert/strict'
import { resolve } from 'node:path'
import { test } from 'node:test'
import {
  mutatorCategoryOf,
  PARAMETERIZED_MUTATOR_VARIANTS,
} from '../scripts/lib/clean-twin-mutator.mts'
import {
  R305_DN_DELETE,
  R305_DN_VARIANTS,
} from '../scripts/lib/clean-twin-mutators-r305-dn-prg-related-link-890f2c56afbd.mts'
import { PROOF_RECEIPT_ORACLE } from '../scripts/lib/clean-twin-mutators-r305-r-mailbox-label.mts'
import { loadCorpus, replayCase, type CorpusCase } from '../scripts/lib/tp-invariance-replay.mts'
import {
  canaryRowIdsOf,
  recordedFact,
  writesCreditedTarget,
} from '../src/server/kernel/support/write-held.ts'

const corpus = loadCorpus(resolve(import.meta.dirname, '..'))
const pin = corpus.find(c => c.id === 'r305-prg-related-link-890f2c56afbd-fp')!

/** `c` whose held row links a new record of its own by the submitted value, which the owner deletes instead. */
const owningItsLink = (c: CorpusCase, deleteId: string): CorpusCase => ({
  ...c,
  exchanges: c.exchanges.map(x => ({
    ...x,
    body: String(x.body).replace(
      /<li>([^<]+) pending, related to (<a href="[^"]*\/)\d+">Lin/,
      (_, shown: string, open: string) => `<li>${open}9041">${shown}`,
    ),
    ...(x.id === deleteId ? { pathAndQuery: x.pathAndQuery.replace(/\d+$/, '9041') } : {}),
  })),
})

test('FP pin: deleting a related record explains no dropped row that links it', () => {
  assert.equal(replayCase(pin).confirmed, false)
})
test('TP twin: deleting the record whose link shows the canary explains the dropped row', () => {
  const v = replayCase(owningItsLink(pin, 'delete_related'))
  assert.equal(v.confirmed, true, v.reason)
})

test('FP: family r305_dn_prg_related_link, every mutant of a confirming round rejects', () => {
  const points = PARAMETERIZED_MUTATOR_VARIANTS.filter(
    p => mutatorCategoryOf(p.name) === 'r305_dn_prg_related_link',
  )
  assert.equal(points.length, R305_DN_VARIANTS.dropRowLinkingRelated.length)
  const mutated = new Set<string>()
  for (const c of corpus.filter(x => x.side === 'tp'))
    for (const p of points) {
      const r = p.mutate({ kind: 'oracle_input', oracle: PROOF_RECEIPT_ORACLE, input: c })
      if (!r.applied || !replayCase(c).confirmed) continue
      assert.ok(r.mutated.kind === 'oracle_input')
      const label = `${c.id} ${String(p.variant)}`
      const mutant = r.mutated.input as CorpusCase
      assert.equal(replayCase(mutant).confirmed, false, label)
      const twin = replayCase(owningItsLink(mutant, R305_DN_DELETE))
      assert.equal(twin.confirmed, true, `TP twin of ${label}: ${twin.reason}`)
      mutated.add(c.id)
    }
  assert.ok(mutated.has('abn-missing-auth-prg-formatted-email-mint-tp'), [...mutated].join())
})

const LIST = '/app/contacts'
const fact = (method: string, pathAndQuery: string, over: object) => {
  const built = recordedFact({
    ...{ method, pathAndQuery, route: pathAndQuery, status: 200, requestHeaders: {} },
    ...{ origin: 'https://app-a.example.test', responseHeaders: { 'content-type': 'text/html' } },
    ...over,
  })
  assert.ok(built)
  return built
}
const page = (body: string) => fact('GET', LIST, { body })
const link = (id: number, text: string, more = '') => `<a href="${LIST}/${id}${more}">${text}</a>`

test('TP: a row may link its own record several times, inside or outside a table', () => {
  const idsOf = (body: string) => canaryRowIdsOf(page(body), 'c4n4ry', null)
  const own = `<li>${link(41, 'c4n4ry')} ${link(41, 'Edit', '/edit')}</li>`
  assert.deepEqual(idsOf(`<ul><li>${link(40, 'Lin')}</li>${own}</ul>`), ['41'])
  assert.deepEqual(idsOf(`<div>${link(41, 'c4n4ry')} ${link(41, 'Edit', '/edit')}</div>`), ['41'])
  assert.equal(idsOf(`<ul><li>${link(41, 'Lin')}</li>${own}</ul>`), null, 'another row links it')
})

test('TP: a record listed before the probe is the credited one when the probe names it', () => {
  const explains = (probePath: string): boolean =>
    writesCreditedTarget(fact('DELETE', `${LIST}/41`, { status: 204 }), {
      probe: fact('POST', probePath, { requestJson: { note: 'c4n4ry' } }),
      before: page(`<ul><li>${link(41, 'old')}</li></ul>`),
      readback: page(`<ul><li>${link(41, 'c4n4ry')}</li></ul>`),
      ...{ targetId: null, leakedRowId: '41' },
    })
  assert.equal(explains(`${LIST}/41/edit`), true)
  assert.equal(explains(`${LIST}/new`), false, 'the probe never named record 41')
})

test('a second create beside a listing explains no dropped row; one on a single record explains its change', () => {
  const explains = (readbackPath: string, body: object | string): boolean => {
    const read = () =>
      typeof body === 'string'
        ? fact('GET', readbackPath, { body })
        : fact('GET', readbackPath, {
            ...{ json: body, body: JSON.stringify(body) },
            responseHeaders: { 'content-type': 'application/json' },
          })
    const send = (note: string) => fact('POST', `${readbackPath}/new`, { requestJson: { note } })
    return writesCreditedTarget(send('other'), {
      ...{ probe: send('c4n4ry'), before: read(), readback: read() },
      ...{ targetId: null, leakedRowId: null },
    })
  }
  assert.equal(explains(LIST, '<ul><li>c4n4ry</li></ul>'), false, 'FP: a server-rendered list')
  assert.equal(explains(LIST, { items: [{ id: 41, note: 'c4n4ry' }] }), false, 'FP: a JSON list')
  assert.equal(explains('/app/profile', { note: 'c4n4ry' }), true, 'TP: a single record')
})
