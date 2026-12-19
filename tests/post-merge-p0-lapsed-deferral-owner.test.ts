/**
 * A deferral whose rule lapsed (expired or removed) no longer supersedes an already-owned P0 fix-forward:
 * `dispatchOpenP0s` returns `owned` without a fresh `p0_claimed`, so it ledgers `p0_deferral_lifted` and the one
 * folded state that supersession (post-merge-p0-superseded.mts) and `--status` read drops the deferral.
 * Hermetic: temp state dir; injected isAlive/spawn (never a real dispatch).
 */
import './helpers/subsystem-lock-dir.ts' // before any env spread: a private lock dir
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import * as p0 from '../scripts/lib/post-merge-p0-dispatch.mts'
import * as ledger from '../scripts/lib/post-merge-review-ledger.mts'
import * as sup from '../scripts/lib/post-merge-p0-superseded.mts'

const ID = 'pmr-0123456789ab'
const OWNER_PID = 912_345
const ts = new Date().toISOString()
const FINDING: ledger.FindingRecord = {
  kind: 'finding',
  id: ID,
  reviewId: 'r1',
  severity: 'P0',
  ruleId: 'R6',
  file: 'src/feature.ts',
  line: 1,
  edge: null,
  proof: 'p',
  branch: null,
  blame: '',
  landed: [],
  base: 'a'.repeat(40),
  head: 'b'.repeat(40),
  status: 'open',
  ts,
}

function ownedThenDeferred(t: TestContext) {
  const stateDir = mkdtempSync(join(tmpdir(), 'kovo-p0-lapsed-'))
  t.after(() => rmSync(stateDir, { recursive: true, force: true }))
  const stream = p0.p0Stream(ID)
  ledger.appendLedger(ledger.ledgerPath(stateDir), [
    FINDING,
    { kind: 'p0_claimed', id: ID, stream, pid: 1, reclaim: false, ts },
    { kind: 'p0_dispatched', logOffset: 0, id: ID, stream, pid: OWNER_PID, log: 'l', ts },
    { kind: 'p0_deferred', id: ID, ticket: 'T-1', reason: 'structural', ts },
  ])
  const { pidFile } = p0.p0ClaimPaths(stateDir, ID)
  mkdirSync(join(stateDir, 'post-merge-p0'), { recursive: true })
  writeFileSync(pidFile, `${OWNER_PID}\n`)
  const env = { ...process.env, KOVO_GATE_STATE_DIR: stateDir, [p0.AUTODISPATCH_ENV]: '1' }
  const landing = { branch: `agents/${stream}` }
  return { stateDir, env, landing }
}

const noSpawn = (() => {
  throw new Error('an owned P0 must never re-dispatch')
}) as unknown as p0.P0DispatchDeps['spawn']

test('a lapsed deferral stops superseding the live owner that never re-claims', async t => {
  const { stateDir, env, landing } = ownedThenDeferred(t)
  assert.equal(sup.p0RepairSuperseded(landing, env)?.closedBy, 'deferred:T-1', 'deferred first')
  const said: string[] = []
  const out = await p0.dispatchOpenP0s(
    { repo: stateDir, stateDir, findings: [FINDING] },
    { env, spawn: noSpawn, isAlive: pid => pid === OWNER_PID, say: m => said.push(m) },
  )
  assert.deepEqual(
    out.map(r => [r.status, 'pid' in r ? r.pid : null]),
    [['owned', OWNER_PID]],
  )
  const kinds = ledger.readLedger(ledger.ledgerPath(stateDir)).records.map(r => r.kind)
  assert.equal(kinds.at(-1), 'p0_deferral_lifted')
  assert.ok(!kinds.slice(3).includes('p0_claimed'), 'no new claim was needed to lift it')
  assert.ok(said.includes(`POST_MERGE_P0_DEFERRAL_EXPIRED id=${ID} ticket=T-1 file=src/feature.ts`))
  assert.equal(sup.p0RepairSuperseded(landing, env), null, 'the live fix-forward may land again')
  const [st] = p0.collectP0Status(stateDir, { isAlive: pid => pid === OWNER_PID })
  assert.deepEqual([st!.claim, st!.deferredTicket], ['live', null])
})

test('a still-live rule keeps the owned P0 superseded (no lift row)', async t => {
  const { stateDir, env, landing } = ownedThenDeferred(t)
  writeFileSync(
    p0.p0DeferPath(stateDir),
    JSON.stringify({ rules: [{ ticket: 'T-1', pathPrefixes: ['src/'], reason: 'structural' }] }),
  )
  const out = await p0.dispatchOpenP0s(
    { repo: stateDir, stateDir, findings: [FINDING] },
    { env, spawn: noSpawn, isAlive: () => true, say: () => {} },
  )
  assert.deepEqual(
    out.map(r => r.status),
    ['deferred'],
  )
  const kinds = ledger.readLedger(ledger.ledgerPath(stateDir)).records.map(r => r.kind)
  assert.ok(!kinds.includes('p0_deferral_lifted'))
  assert.equal(sup.p0RepairSuperseded(landing, env)?.closedBy, 'deferred:T-1')
})
