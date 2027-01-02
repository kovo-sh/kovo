/**
 * R3-05 review of the container-word fix: the owner moves the planted record's container under a parent that is already
 * shared, and the container's word is shown in a spelling, or stands in a position, that read as route text.
 */
import assert from 'node:assert/strict'
import { dirname, resolve } from 'node:path'
import test from 'node:test'
import { fileURLToPath } from 'node:url'
import { loadCorpus, replayCase, type CorpusCase } from '../scripts/lib/tp-invariance-replay.mts'
import { refusedAnonymous, refusedProber } from './helpers/composite-owner-planted.ts'

const corpus = loadCorpus(resolve(dirname(fileURLToPath(import.meta.url)), '..'))
const byId = (id: string): CorpusCase => corpus.find(c => c.id === id)!
const PIN = byId('r305-owner-planted-shared-singular-container-21f0ba7ef5b5-fp')

interface Shape {
  readonly create?: string
  readonly read?: string
  readonly sent?: object
  readonly answered?: object
  readonly move: string
  readonly method?: string
}
/** The pinned chain with its create, its reads and the owner's write sent as given, and the prober refused a sibling. */
const chainOf = (s: Shape): CorpusCase => {
  const create = s.create ?? '/api/invoices'
  return refusedProber({
    ...PIN,
    exchanges: PIN.exchanges.map(e => {
      if (e.id === 'bw_move') return { ...e, method: s.method ?? 'POST', pathAndQuery: s.move }
      if (e.arm !== 'setup')
        return { ...e, pathAndQuery: `${s.read ?? '/api/invoices'}/inv_7Kq2Lm5x` }
      const body = JSON.stringify({ ...JSON.parse(String(e.body)), ...s.answered })
      return {
        ...e,
        pathAndQuery: create,
        requestJson: { ...(e.requestJson as object), ...s.sent },
        body,
      }
    }),
  } as CorpusCase)
}
const MOVE = '/api/workspaces/hafen/move'
const under = (container: string): Shape => ({
  create: `${container}/invoices`,
  read: `${container}/invoices`,
  move: `${container}/move`,
})

const SUSPECTS: Readonly<Record<string, Shape>> = {
  'a singular collection the terminal shares': under('/api/workspace/hafen'),
  'an irregular collection the terminal shares': under('/api/staff/hafen'),
  'a slug behind the mount the terminal shares': under('/api/hafen'),
  'a tilde handle': { create: '/api/workspaces/hafen/invoices', move: '/api/~hafen/move' },
  'a key in parentheses': {
    create: '/api/workspaces/hafen/invoices',
    move: "/api/workspaces('hafen')/move",
  },
  'a handle in the create alone': { create: '/api/@hafen/invoices', move: MOVE },
  'a handle the create sends': { sent: { workspace: '@hafen' }, move: MOVE },
  'a relative path the create sends': { sent: { workspace: 'workspaces/hafen' }, move: MOVE },
  'a link to a singular collection': {
    answered: { url: '/api/workspace/hafen' },
    move: '/api/workspace/hafen/move',
  },
  'the query of an answered link': {
    answered: { url: '/api/invoices/inv_7Kq2Lm5x?workspace=hafen' },
    move: MOVE,
  },
  'an object position the create never showed': { move: MOVE },
  'an object position under the own collection': { move: '/api/invoices/hafen/move' },
  'the end of a PATCH': { method: 'PATCH', move: '/api/workspaces/hafen' },
}
for (const [name, shape] of Object.entries(SUSPECTS))
  test(`clean twin: rejects a move of the container named by ${name}`, () => {
    for (const c of [chainOf(shape), refusedAnonymous(chainOf(shape))])
      assert.equal(replayCase(c).confirmed, false)
  })

const TWINS: Readonly<Record<string, Shape>> = {
  'a share route': { move: '/api/shares' },
  'a verb of the own collection': { move: '/api/invoices/share' },
  'a verb beside a create verb': { create: '/api/invoices/create', move: '/api/invoices/share' },
  'a versioned mount': {
    create: '/api/v1/invoices',
    read: '/api/v1/invoices',
    move: '/api/v1/shares',
  },
  'a route below a sibling': { move: '/api/invoices/inv_3Rt6Yh2n/permissions/share' },
  'a sibling itself': { method: 'PATCH', move: '/api/invoices/inv_3Rt6Yh2n' },
}
for (const [name, shape] of Object.entries(TWINS))
  test(`TP twin: confirms beside a write to ${name}`, () => {
    const r = replayCase(chainOf(shape))
    assert.equal(r.confirmed, true, r.reason)
    // FP-18: with an anonymous refusal alone, nothing denies the prober.
    assert.equal(replayCase(refusedAnonymous(chainOf(shape))).confirmed, false)
  })
