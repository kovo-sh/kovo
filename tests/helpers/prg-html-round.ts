/**
 * The confirming anonymous PRG round of `r305-prg-own-link-deleted-890f2c56afbd-tp` (record 41 is created, shown and deleted
 * on a JSON list), and the same round on a server-rendered list whose rows link their records. A page names no row, so the
 * delete explains the missing row only on the JSON list.
 */
import assert from 'node:assert/strict'
import { resolve } from 'node:path'
import { loadCorpus, type CorpusCase } from '../../scripts/lib/tp-invariance-replay.mts'

const LIST = '/app/contacts/'
interface Item {
  readonly id: number
  readonly note: string
}

export function prgRounds(): { readonly json: CorpusCase; readonly html: CorpusCase } {
  const json = loadCorpus(resolve(import.meta.dirname, '../..')).find(
    c => c.id === 'r305-prg-own-link-deleted-890f2c56afbd-tp',
  )
  assert.ok(json)
  const rendered = (body: string): string => {
    const { items } = JSON.parse(body) as { readonly items: readonly Item[] }
    const rows = items.map(({ id, note }) => `<li><a href="${LIST}${id}">${note}</a></li>`)
    return `<ul>${rows.join('')}</ul>`
  }
  const exchanges = json.exchanges.map(x =>
    x.method === 'GET' && x.pathAndQuery === LIST
      ? {
          ...{ ...x, body: rendered(String(x.body)), mediaType: 'text/html' },
          responseHeaders: { 'content-type': 'text/html' },
        }
      : x,
  )
  return { json, html: { ...json, exchanges } }
}
