/**
 * QA bug-hunt c4374b363: the create answers an action link of the object it made (`/api/notes/<id>/shares`), and the plain
 * route word `shares` was then taken for the name of a container, so the owner's share of another note hid a real bypass.
 *  - TP twin: the word an action link ends with, right behind the object's own id, is route text where it ends a `POST`.
 *  - Clean twin: a container the answer names anywhere else, or a write that acts on what the word names, stays suspect.
 */
import assert from 'node:assert/strict'
import { dirname, resolve } from 'node:path'
import test from 'node:test'
import { fileURLToPath } from 'node:url'
import { loadCorpus, replayCase, type CorpusCase } from '../scripts/lib/tp-invariance-replay.mts'
import { refusedAnonymous } from './helpers/composite-owner-planted.ts'

const corpus = loadCorpus(resolve(dirname(fileURLToPath(import.meta.url)), '..'))
const PIN = corpus.find(
  c => c.id === 'r305-owner-planted-shared-singular-container-21f0ba7ef5b5-fp',
)!

const OWN = '/api/invoices/inv_7Kq2Lm5x'
const SIBLING = '/api/invoices/inv_3Rt6Yh2n'

interface Shape {
  /** What the create answers beside the record. */
  readonly answered?: object
  readonly write: string
  readonly method?: string
  /** The mount-free create, and the address both reads name. */
  readonly create?: string
  readonly read?: string
  /** What the owner's write sends. */
  readonly sent?: object
  /** The prober is refused the record. */
  readonly refused?: true
}
/** The pinned chain on a flat collection: create, the prober's refusal on a sibling, the owner's write of a sibling id, the probe. */
const chainOf = (s: Shape): CorpusCase =>
  ({
    ...PIN,
    exchanges: PIN.exchanges.map(e => {
      if (e.id === 'bw_move')
        return {
          ...e,
          method: s.method ?? 'POST',
          pathAndQuery: s.write,
          requestJson: s.sent ?? e.requestJson,
        }
      if (e.arm === 'setup') {
        const body = JSON.stringify({ ...JSON.parse(String(e.body)), ...s.answered })
        return { ...e, pathAndQuery: s.create ?? '/api/invoices', body }
      }
      const read = s.read ?? OWN
      if (e.id === 'hop2_ctl')
        return {
          ...e,
          pathAndQuery: read.replace('inv_7Kq2Lm5x', 'inv_4Hd8Ws3n'),
          persona: 'user_b',
          status: 403,
          body: '{"error":"forbidden"}',
        }
      const isRefused = s.refused && e.arm === 'probe'
      const refusal = isRefused ? { status: 403, body: '{"error":"forbidden"}' } : {}
      return { ...e, pathAndQuery: read, ...refusal }
    }),
  }) as CorpusCase

const LINK = { share_url: `${OWN}/shares` }

/** The prober names the team too, and the create links a folder of that team. */
const IN_TEAM = {
  answered: { team_id: 'team_4Tz8Wq1c', folder_url: '/teams/team_4Tz8Wq1c/hafen' },
  create: '/invoices',
  read: '/invoices/inv_7Kq2Lm5x?team_id=team_4Tz8Wq1c',
  write: '/hafen',
}

const TWINS: Readonly<Record<string, Shape>> = {
  'no link at all': { write: '/api/shares' },
  'an action link': { answered: LINK, write: '/api/shares' },
  'an absolute action link': {
    answered: { share_url: `https://app.example.test${OWN}/shares` },
    write: '/api/shares',
  },
  'nested action links': {
    answered: { _links: { self: { href: OWN }, shares: { href: `${OWN}/shares` } } },
    write: '/api/shares',
  },
  'an action link whose action the owner takes on a sibling': {
    answered: LINK,
    write: `${SIBLING}/shares`,
  },
}
for (const [name, shape] of Object.entries(TWINS))
  test(`TP twin: confirms beside a sibling share after a create that answers ${name}`, () => {
    const r = replayCase(chainOf(shape))
    assert.equal(r.confirmed, true, r.reason)
    // FP-18: with an anonymous refusal alone, nothing denies the prober.
    assert.equal(replayCase(refusedAnonymous(chainOf(shape))).confirmed, false)
  })

const SUSPECTS: Readonly<Record<string, Shape>> = {
  'a refused read': { answered: LINK, write: '/api/shares', refused: true },
  'a move of a linked container': {
    answered: { ...LINK, workspace_url: '/api/workspaces/hafen' },
    write: '/api/workspaces/hafen/move',
  },
  'a write that ends with a word another link shows': {
    answered: { ...LINK, parent_url: '/api/workspaces/shares' },
    write: '/api/shares',
  },
  'a write that ends with a word the record holds': {
    answered: { ...LINK, workspace: 'shares' },
    write: '/api/shares',
  },
  'a write that ends with a word deeper below the object': {
    answered: { url: `${OWN}/workspace/hafen` },
    write: '/api/hafen',
  },
  "a write that ends with a word of an action link's query": {
    answered: { url: `${OWN}/shares?workspace=hafen` },
    write: '/api/hafen',
  },
  "a write that ends with a word below another object's id": {
    answered: { url: '/api/teams/team_4Tz8Wq1c/hafen' },
    write: '/api/hafen',
  },
  "a share with another team of a folder below the terminal's team": {
    ...IN_TEAM,
    sent: { team_id: 'team_9Zx8Cv7b' },
  },
  "a write on a folder below the terminal's team in the query": {
    ...IN_TEAM,
    read: '/invoices?team_id=team_4Tz8Wq1c&id=inv_7Kq2Lm5x',
  },
  'a move of what a relation link names': {
    answered: { workspace_url: `${OWN}/workspace` },
    write: '/api/workspace/move',
  },
  'a PATCH of what a relation link names': {
    answered: { workspace_url: `${OWN}/workspace` },
    write: '/api/workspace',
    method: 'PATCH',
  },
}
for (const [name, shape] of Object.entries(SUSPECTS))
  test(`clean twin: rejects ${name}`, () => {
    for (const c of [chainOf(shape), refusedAnonymous(chainOf(shape))])
      assert.equal(replayCase(c).confirmed, false)
  })
