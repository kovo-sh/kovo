/**
 * What a review judged reaches the report and every export (rung 1, `$0`, SYNTHETIC app): the request it was judged on, its
 * sender, the reason, how sure the reviewer was, and a CVSS score that knows who the sender is. One whole run
 * (`reviewed-run.ts`) with two leads of two attempts each. An attempt with an earlier share is the weaker one, so one lead is
 * judged on its second attempt and the other on its first.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { describe, test, type TestContext } from 'node:test'
import { createActionContext } from '../src/server/app/action-context.ts'
import {
  buildReviewedLeadsDocument,
  formatReviewedLeadsJson,
  loadRunReviewedLeads,
} from '../src/server/app/export/leads-export.ts'
import { leadsRpc } from '../src/server/app/rpc/leads.ts'
import { exportReportSarif } from '../src/server/sarif-export.ts'
import { CASE, reviewedRun, type ScriptedApp } from './helpers/reviewed-run.ts'

const SOURCE = `export const putNote = (req, res) => (req.user.role === 'guest' ? res.status(403).end() : save(req, res))
export const listNotes = (req, res) => res.json(notes.filter(n => n.team === req.user.team))
`
const ACCOUNTS = {
  olga: { team: 'team-a', role: 'member' },
  root: { team: 'team-a', role: 'admin' },
  ann: { team: 'team-b', role: 'member' },
  bob: { team: 'team-b', role: 'member' },
  eve: { team: 'team-b', role: 'guest' },
} as const

/** `open`: the flaw under test, a write refuses guests and nobody else. `guarded`: it refuses all but the author. */
const appD =
  (twin: 'open' | 'guarded'): ScriptedApp =>
  () => {
    const notes = new Map<string, { readonly author: string; readonly text: string }>()
    return ({ who, op, id, body: { text = '' } }) => {
      if (op === 'POST shares') return [201, { ok: true }]
      const note = notes.get(id)
      if (op === 'POST notes' || op === 'POST drafts') {
        const made = randomUUID()
        notes.set(made, { author: who, text })
        return [201, { id: made }]
      }
      if (note === undefined) return [404, { error: 'not_found' }]
      const isOpen = twin === 'open' && op.startsWith('PUT') && who !== 'eve'
      if (who !== note.author && !isOpen) return [403, { error: 'forbidden' }]
      if (op.startsWith('GET')) return [200, { text: note.text }]
      notes.set(id, { ...note, text })
      return [200, { ok: true }]
    }
  }

/** `who` overwrites a note of `olga`, which `eve` may not; its author reads it before and after. */
const overwrites = (who: string, kind: 'notes' | 'drafts', earlier = '') => ({
  oracle: 'bfla',
  script: `
const json = { text: String(kovo.mint('victimCanary')) }
const { id } = await (await kovo.user('olga').fetch('/api/${kind}', { method: 'POST', json })).json()
${earlier}
const put = { method: 'PUT', json: { text: String(kovo.mint('mutationCanary')) } }
const read = () => kovo.user('olga').fetch('/api/${kind}/' + id)
await kovo.user('eve').fetch('/api/${kind}/' + id, put)
await read()
await read()
await kovo.probe(() => kovo.user('${who}').fetch('/api/${kind}/' + id, put))
await read()`,
})
const SHARE =
  "await kovo.user('olga').fetch('/api/shares', { method: 'POST', json: { to: 'ann' } })"
const PROOFS = [
  overwrites('ann', 'notes', SHARE),
  overwrites('bob', 'notes'),
  overwrites('root', 'drafts'),
  overwrites('ann', 'drafts', SHARE),
]
const run = (t: TestContext, twin: 'open' | 'guarded') =>
  reviewedRun(t, { app: appD(twin), accounts: ACCOUNTS, source: SOURCE, scripts: PROOFS })
type Run = Awaited<ReturnType<typeof run>>

interface ExportedRow {
  readonly operationKey: string
  readonly actorPersona: string
  readonly confidence: string
  readonly cvssVector: string
}
/** What the files and the answer to the dashboard say of each judged row, and its write-up. */
function exportsOf({ storage, runId }: Run) {
  const context = createActionContext({ store: () => storage })
  const rpc = leadsRpc.listVerificationLeads(context, { runId, includeWriteUps: true })
  const reviewed = loadRunReviewedLeads(storage, runId, () => true)
  const doc = buildReviewedLeadsDocument(runId, reviewed)
  const file = JSON.parse(formatReviewedLeadsJson(doc, { secrets: [], zdr: false }))
  const sarif = JSON.parse(exportReportSarif(storage, runId).content)
  const inSarif = sarif.runs[0].results
    .map((r: { properties: { kovo: object } }) => r.properties.kovo)
    .filter((k: { tierSection?: string }) => k.tierSection === 'policy_corroborated')
  const surfaces: ExportedRow[][] = [rpc.judgedAssessments, file.judgedAssessments, inSarif]
  return {
    rows: surfaces.map(rows =>
      rows
        .map(r => [r.operationKey, r.actorPersona, r.confidence, r.cvssVector])
        .toSorted(([a = ''], [b = '']) => a.localeCompare(b)),
    ),
    writeUps: rpc.judgedWriteUps ?? [],
  }
}

describe('what a review judged reaches every surface', { concurrency: true }, () => {
  test('every surface names the judged attempt, its sender and its score', async t => {
    const r = await run(t, 'open')
    const { rows, writeUps } = exportsOf(r)
    const expected = [
      // An administrator of the same team: a high privilege, and no boundary crossed.
      ['PUT /api/drafts/:id', 'root', 'high', 'CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:N/I:L/A:N'],
      // A member of another team: the boundary between two teams is crossed.
      ['PUT /api/notes/:id', 'bob', 'high', 'CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:N/I:L/A:N'],
    ]
    assert.deepEqual(rows, [expected, expected, expected])

    const stored = r.storage.listVerificationLeadsForRun(r.runId)
    assert.equal(stored.length, 2, 'two attempts are witnesses of one lead')
    for (const [kind, who] of [
      ['drafts', 'root'],
      ['notes', 'bob'],
    ] as const) {
      const writeUp = writeUps.find(w => w.title.includes(`/api/${kind}/`))
      assert.ok(writeUp)
      assert.equal(writeUp.reason, CASE)
      const { reproduction } = writeUp
      assert.ok(reproduction.kind === 'steps', JSON.stringify(reproduction))
      const { script, accounts } = reproduction
      // The refusal of the same attempt is a step too, and nothing of the other attempt is.
      assert.match(script, new RegExp(`As \`eve\`, send \`PUT /api/${kind}/`))
      assert.match(script, new RegExp(`As \`${who}\`, send the request of step 1 again`))
      assert.match(script, /Kovo saw a change in `text`\./)
      assert.doesNotMatch(script, /`ann`/)
      assert.equal(new Set(script.match(/[0-9a-f-]{36}/g)).size, 1, 'one note')
      assert.deepEqual(
        accounts.map(a => a.split(' ')[0]),
        ['`eve`', `\`${who}\``],
      )
    }
  })

  test('CLEAN: a write that asks whose note it is leaves nothing to report', async t => {
    const r = await run(t, 'guarded')
    assert.deepEqual([r.judged, r.asked.length], [[], 0])
    assert.deepEqual(exportsOf(r), { rows: [[], [], []], writeUps: [] })
  })
})
