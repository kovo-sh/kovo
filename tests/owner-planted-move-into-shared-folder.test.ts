/**
 * P0 c60-749ba236cd: `namesOnlySiblings` read only a write's body, so an owner who moved the planted folder itself under
 * an already shared one (`POST /api/folders/<planted>/move`, body `{ parent_id: <shared> }`) was taken to have touched
 * only the other folder. The prober then reads the planted folder by inheritance, which is no bypass.
 *  - Its address counts too: a write on the planted object, or on any object that is no sibling, may be the grant.
 *  - TP twin: a write that names only sibling objects, in its path and its body, still explains nothing.
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { dirname, resolve } from 'node:path'
import { describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'

import { compositeEntries } from '../scripts/lib/corpus-entry-builder.mts'
import { loadCorpus, replayCase, type CorpusCase } from '../scripts/lib/tp-invariance-replay.mts'
import { isDynamicResourceIdSegment } from '../src/server/composite-terminal.ts'
import { namesOnlySiblings } from '../src/server/kernel/authz/owner-planted-control.ts'

const corpus = loadCorpus(resolve(dirname(fileURLToPath(import.meta.url)), '..'))
const READ = corpus.find(c => c.id === 'aks-w1d-composite-authz-terminal-tp')!

const PLANTED = 'fld_7Kq2Lm5x'
const SHARED = 'fld_9Zx8Cv7b'
const OTHER = 'fld_3Rt6Yh2n'
const SENT = {
  title: 'Retainer March',
  content: 'Settlement terms agreed with the northern office',
  workspace: 'northern',
}
const RECORD = JSON.stringify({ id: PLANTED, owner_id: 'user_a', ...SENT })
const OWN = `/api/folders/${PLANTED}`

/** The owner plants a folder, writes `body` to `path`, and the prober then reads the folder. */
function chainWith(path: string, body: unknown): CorpusCase {
  const setup = READ.exchanges.find(e => e.id === 'hop1_ex')!
  const write = {
    ...setup,
    ...{ id: 'hop2_write', arm: 'control' as const, role: 'control', pathAndQuery: path },
    ...{ requestJson: body, status: 200, body: JSON.stringify({ ok: true }) },
  }
  const valueDigest = createHash('sha256').update(PLANTED).digest('hex')
  return {
    ...READ,
    exchanges: READ.exchanges.flatMap(e => {
      if (e.id === 'hop1_ex')
        return [{ ...e, pathAndQuery: '/api/folders', requestJson: SENT, body: RECORD }]
      if (e.id === 'hop2_prb') return [write, { ...e, pathAndQuery: OWN, body: RECORD }]
      // The prober is refused a sibling folder, so a write that names only siblings explains nothing.
      return [{ ...e, pathAndQuery: '/api/folders/fld_4Hd8Ws3n' }]
    }),
    composite: {
      ...READ.composite!,
      causalEdges: READ.composite!.causalEdges!.map(e => ({ ...e, valueDigest })),
    },
  }
}

/** The evaluator's own reading of the write in `c`. */
function clears(c: CorpusCase): boolean {
  const entries = compositeEntries(c, false, null, 'owner-planted-move-test-key')
  const at = (id: string) => entries.find(e => e.exchangeId === id)!
  return namesOnlySiblings(
    at('hop2_write'),
    at('hop1_ex'),
    at('hop2_prb'),
    isDynamicResourceIdSegment,
  )
}

const moved = { parent_id: SHARED }

describe('a write between the create and the read whose body names only a sibling folder', () => {
  const suspects: Readonly<Record<string, string>> = {
    'moves the planted folder': `${OWN}/move`,
    'moves the planted folder with a custom verb': `${OWN}:move`,
    'names the planted folder percent-encoded': `/api/folders/${PLANTED.replace('_', '%5F')}/move`,
    'names the planted folder in its query': `/api/folders/move?folder=${PLANTED}`,
    'names an object of another type': '/api/teams/team_4Tz8Wq1c/folders',
    'names an untyped object id': '/api/teams/4711/folders',
    'names a container the create shows by its word': '/api/workspaces/northern/move',
  }
  for (const [name, path] of Object.entries(suspects))
    it(`rejects one that ${name}`, () => {
      const c = chainWith(path, moved)
      assert.equal(clears(c), false)
      assert.equal(replayCase(c).confirmed, false)
    })

  const siblings: Readonly<Record<string, string>> = {
    'in its body alone': '/api/shares',
    'in its path and its body': `/api/folders/${OTHER}/move`,
    'in its path, behind a custom verb': `/api/v2/folders/${OTHER}:move`,
  }
  for (const [name, path] of Object.entries(siblings))
    it(`TP twin: confirms beside one that names siblings ${name}`, () => {
      const c = chainWith(path, moved)
      assert.equal(clears(c), true)
      assert.equal(replayCase(c).confirmed, true)
    })

  it('rejects a sibling path whose body names the planted folder or a member', () => {
    for (const body of [{ child: PLANTED }, { ...moved, member: 'usr_4Tz8Wq1c' }]) {
      const c = chainWith(`/api/folders/${OTHER}/move`, body)
      assert.equal(clears(c), false)
      assert.equal(replayCase(c).confirmed, false)
    }
  })
})
