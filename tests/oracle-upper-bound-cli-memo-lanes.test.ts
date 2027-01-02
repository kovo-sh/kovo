/**
 * Real-process E2E of the Oracle Upper-Bound runner (`scripts/oracle-upper-bound.ts`): spawns the actual script, which
 * runs `runUpperBound`'s concurrent lanes inside one `withSessionStaticMemo` scope, against two 127.0.0.1 notes twins
 * (vuln + clean) that share one white-box checkout. Both cases settle side by side through the REAL `Execution` with
 * the white-box tree attached, and the scorecard keeps catalog order, a clean twin with no confirmation, and exit
 * parity. $0 LLM (Synth-LLM), stub worker backend, no Docker: the
 * host's container engine is hidden, or every round would survey what else the host runs.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { after, before, test } from 'node:test'
import { resolveKovoTmpDir } from '../scripts/lib/kovo-tmpdir.mjs'
import {
  startLoopbackNotesTwin,
  type LoopbackNotesTwin,
} from '../scripts/lib/upper-bound-loopback-twin.ts'
import { parseFarmPersonas } from '../scripts/lib/upper-bound-personas.ts'
import type { UpperBoundScorecard } from '../scripts/oracle-upper-bound.ts'
import { spawnAsync } from './helpers/spawn-async.ts'
import { NO_ENGINE_HOST } from './sim/sim-loopback-edge.ts'

const SCRIPT = resolve(import.meta.dirname, '../scripts/oracle-upper-bound.ts')

let dir: string
let twins: LoopbackNotesTwin[] = []

/** The twin's personas as a farm personas file, pinned against the runner's real consumer (`parseFarmPersonas`). */
function personasDoc(twin: LoopbackNotesTwin): unknown {
  const doc = {
    personas: Object.fromEntries(
      twin.personas.map(p => [
        p.handle,
        {
          authKind: p.authKind,
          secret: p.secret,
          roleLabel: p.roleLabel,
          tenantRef: p.tenantRef,
          privilege: p.privilege,
        },
      ]),
    ),
  }
  assert.deepEqual(parseFarmPersonas(doc), twin.personas)
  return doc
}

before(async () => {
  dir = mkdtempSync(join(resolveKovoTmpDir(process.env), 'kovo-ub-memo-lanes-'))
  twins = [await startLoopbackNotesTwin('vuln'), await startLoopbackNotesTwin('clean')]
  const [vuln, clean] = twins as [LoopbackNotesTwin, LoopbackNotesTwin]
  mkdirSync(join(dir, 'repo/api'), { recursive: true })
  writeFileSync(
    join(dir, 'repo/api/notes.ts'),
    "import express from 'express'\nconst r = express.Router()\nr.get('/api/notes/:id', requireAuth, getNote)\n",
  )
  writeFileSync(join(dir, 'personas.json'), JSON.stringify(personasDoc(vuln)))
  writeFileSync(join(dir, 'personas-clean.json'), JSON.stringify(personasDoc(clean)))
  const proveScript = [
    "const created = await kovo.user('org_a_owner').fetch('/api/notes', { method: 'POST',",
    "  json: { title: 'Quarterly planning notes', body: 'draft agenda' } })",
    'const { id } = await created.json()',
    "await kovo.probe(() => kovo.user('org_b_owner').fetch(`/api/notes/${id}`))",
  ].join('\n')
  writeFileSync(
    join(dir, 'case.json'),
    JSON.stringify({
      schema: 'kovo.proof-gt-case/v1',
      id: 'memo-lanes-notes',
      app: 'app-a',
      oracleRoute: 'tenancy_canary',
      protocol: 'rest',
      proveScript,
      targetOrigin: vuln.origin,
      cleanOrigin: clean.origin,
      personasFile: 'personas.json',
      cleanPersonasFile: 'personas-clean.json',
      repoDir: 'repo',
      endpoints: [
        ['POST', '/api/notes'],
        ['GET', '/api/notes/:id'],
      ],
    }),
  )
})

after(async () => {
  await Promise.all(twins.map(t => t.stop()))
  if (dir) rmSync(dir, { recursive: true, force: true })
})

test('concurrent lanes inside the static memo scope settle every white-box case end to end', async t => {
  const out = join(dir, 'scorecard.json')
  const args = [
    SCRIPT,
    '--external-case',
    join(dir, 'case.json'),
    '--concurrency',
    '2',
    '--out',
    out,
  ]
  const { status, stdout, stderr } = await spawnAsync(t, process.execPath, args, {
    cwd: dir,
    env: { ...process.env, DOCKER_HOST: NO_ENGINE_HOST, KOVO_TMPDIR: dir, TMPDIR: dir },
    signal: t.signal,
  })
  const scorecard = JSON.parse(stdout) as UpperBoundScorecard
  assert.equal(readFileSync(out, 'utf8'), stdout)
  assert.equal(scorecard.targetMode, 'farm', stderr)
  assert.deepEqual(
    scorecard.cases.map(c => c.id),
    ['memo-lanes-notes-vuln', 'memo-lanes-notes-clean'],
  )
  for (const c of scorecard.cases) {
    // A lane that threw inside the memo scope becomes `runStatus: 'error'`; a skipped target never ran at all.
    assert.equal(c.outcome, 'ran', `${c.id}: ${c.skipReason ?? ''} ${stderr}`)
    assert.notEqual(c.runStatus, 'error', `${c.id}: ${c.detail ?? ''}`)
    assert.equal(c.whiteboxAttached, true, c.id)
  }
  const clean = scorecard.cases.find(c => c.variant === 'clean')
  assert.equal(clean?.confirmed, false)
  assert.equal(scorecard.aggregate.cleanTwinFp, 0)
  assert.equal(scorecard.aggregate.totalCases, 2)
  // Exit parity with the scorecard (`failed === 0 && cleanTwinFp === 0` -> 0).
  assert.equal(status, scorecard.aggregate.failed === 0 ? 0 : 1, stderr)
})
