/**
 * STRICT-CRITICAL: a post-merge review P0 is not an emergency. Only a red main preempts the train.
 *  (a) a head claiming an open post-merge P0 is admitted `high` (`p0_floor`), never `critical`;
 *  (b) an operator `p0` critical ticket is `chained`: the critical lane never claims it alone, the speculative
 *      critical wave claims it together with the other critical tickets;
 *  (c) only a `main_red` admission (lock present, or operator `main-red`) is `emergency`;
 *  (d) the P0 dispatcher passes `--merge-priority high`.
 * A stored legacy `open_p0` critical admission reads as `high` (merge-train-queue-store.mts `readQueue`).
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { admissionUrgency } from '../scripts/lib/merge-train-critical-scope.mts'
import { orphanDispatchArgs } from '../scripts/lib/merge-train-orphan-dispatch.mts'
import { admitTicketLane, laneAdmissionLine } from '../scripts/lib/merge-train-priority.mts'
import { isKernelFile, p0DispatchArgv } from '../scripts/lib/post-merge-p0-dispatch.mts'
import * as ledger from '../scripts/lib/post-merge-review-ledger.mts'
import { seedThisHostTrainRecord } from './helpers/merge-train-host-record.ts'

const QUEUE = resolve(
  dirname(fileURLToPath(import.meta.url)),
  '..',
  'scripts',
  'lib',
  'merge-train-queue.mjs',
)
const q = {
  ...(await import(pathToFileURL(QUEUE).href)),
  ...(await import(new URL('../scripts/lib/merge-train-queue-store.mts', import.meta.url).href)),
}
const OPEN_ID = 'pmr-open000000001'
const sha = (i: number) => i.toString(16).padStart(40, 'a')

function stateDir(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-strict-critical-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  seedThisHostTrainRecord(dir)
  return { dir, env: { ...process.env, KOVO_STATE_DIR: dir, KOVO_GATE_STATE_DIR: dir } }
}

function seedOpenP0(dir: string) {
  ledger.appendLedger(ledger.ledgerPath(dir), [
    {
      kind: 'finding',
      id: OPEN_ID,
      reviewId: 'r1',
      severity: 'P0',
      ruleId: 'R1',
      file: 'src/server/x.ts',
      line: 1,
      edge: null,
      proof: 'p',
      branch: null,
      blame: '',
      landed: [],
      base: 'a'.repeat(40),
      head: 'b'.repeat(40),
      status: 'open',
      ts: new Date().toISOString(),
    },
  ])
}

describe('open post-merge P0 floors to high', () => {
  test('a head claiming an open P0 is admitted high from any requested lane', t => {
    const { dir, env } = stateDir(t)
    seedOpenP0(dir)
    const ticket = { claimedP0s: [OPEN_ID] }
    const fromNormal = admitTicketLane(ticket, 'normal', null, env)
    assert.deepEqual(fromNormal, {
      kind: 'p0_floor',
      priority: 'high',
      from: 'normal',
      id: OPEN_ID,
    })
    assert.equal(
      laneAdmissionLine('agents/b', fromNormal),
      `PRIORITY_FLOOR branch=agents/b from=normal to=high reason=open_p0 id=${OPEN_ID}`,
    )
    const fromCritical = admitTicketLane(ticket, 'critical', null, env)
    assert.equal(fromCritical.priority, 'high')
    assert.equal(
      laneAdmissionLine('agents/b', fromCritical),
      `PRIORITY_CAPPED branch=agents/b from=critical to=high reason=open_p0 id=${OPEN_ID}`,
    )
    assert.equal(laneAdmissionLine('agents/b', admitTicketLane(ticket, 'high', null, env)), null)
  })

  test('an open P0 claim never blocks a real critical basis (operator reason, main-red lock)', t => {
    const { dir, env } = stateDir(t)
    seedOpenP0(dir)
    const op = admitTicketLane(
      { claimedP0s: [OPEN_ID], criticalReason: 'p0' },
      'critical',
      null,
      env,
    )
    assert.deepEqual(op.kind === 'critical' && op.via, { kind: 'operator', reason: 'p0' })
    writeFileSync(join(dir, 'main-red.lock'), '') // KOVO_GATE_STATE_DIR = dir
    const red = admitTicketLane({ claimedP0s: [OPEN_ID] }, 'critical', null, env)
    assert.deepEqual(red.kind === 'critical' && red.via, { kind: 'main_red' })
    // A stated reason is kept under the lock: a merge-infra fix is never landed as the red's own fix.
    const infra = admitTicketLane(
      { claimedP0s: [], criticalReason: 'merge-infra' },
      'critical',
      null,
      env,
    )
    assert.ok(infra.kind === 'critical')
    assert.deepEqual(infra.via, { kind: 'operator', reason: 'merge-infra' })
    assert.equal(admissionUrgency(infra.via), 'chained')
  })
})

describe('only a red main is an emergency', () => {
  test('main_red and operator main-red are emergency; operator p0 / merge-infra, tooling, legacy chain', () => {
    assert.equal(admissionUrgency({ kind: 'main_red' }), 'emergency')
    assert.equal(admissionUrgency({ kind: 'operator', reason: 'main-red' }), 'emergency')
    assert.equal(admissionUrgency({ kind: 'operator', reason: 'p0' }), 'chained')
    assert.equal(admissionUrgency({ kind: 'operator', reason: 'merge-infra' }), 'chained')
    assert.equal(admissionUrgency({ kind: 'train_tooling' }), 'chained')
    assert.equal(admissionUrgency(null), 'chained')
  })

  test('an operator p0 ticket is never claimed alone: it rides one critical wave with the others', t => {
    const { dir, env } = stateDir(t)
    const file = join(dir, 'merge-train-queue.json')
    const at = new Date(Date.now() - 60_000).toISOString()
    const entry = (branch: string, i: number, extra: object) => ({
      branch,
      sha: sha(i),
      state: 'queued',
      attempts: 0,
      infraFaults: 0,
      nonKernel: true,
      enqueuedAt: at,
      updatedAt: at,
      ...extra,
    })
    const critical = (via: object) => ({
      priority: 'critical',
      laneAdmission: { kind: 'critical', priority: 'critical', from: 'critical', via },
    })
    writeFileSync(
      file,
      JSON.stringify({
        schema: q.readQueue(join(dir, 'absent.json')).schema,
        entries: [
          entry('agents/op-p0', 1, critical({ kind: 'operator', reason: 'p0' })),
          entry('agents/tooling', 2, critical({ kind: 'train_tooling' })),
          // Stored by the retired `open_p0` admission: reads as high, never critical.
          entry('agents/legacy-p0', 3, critical({ kind: 'open_p0', id: OPEN_ID })),
        ],
      }),
    )
    assert.equal(q.criticalClaimable(file, 'emergency'), false)
    assert.equal(q.criticalClaimable(file, 'any'), true)
    const legacy = q
      .readQueue(file)
      .entries.find((e: { branch: string }) => e.branch === 'agents/legacy-p0')
    assert.equal(legacy.priority, 'high')
    assert.equal(legacy.laneAdmission.kind, 'p0_floor')
    const write = process.stderr.write.bind(process.stderr)
    process.stderr.write = (() => true) as typeof process.stderr.write
    let emergency: { branch: string }[]
    let wave: { branch: string }[]
    try {
      emergency = q.dequeueReadyBatch({
        file,
        env,
        soloSlots: 4,
        criticalOnly: 'emergency',
        max: 1,
      })
      wave = q.dequeueReadyBatch({ file, env, soloSlots: 4, criticalOnly: 'any' })
    } finally {
      process.stderr.write = write
    }
    assert.deepEqual(emergency, [])
    assert.deepEqual(wave.map(e => e.branch).sort(), ['agents/op-p0', 'agents/tooling'])
    const persisted = JSON.parse(readFileSync(file, 'utf8')).entries as {
      branch: string
      priority: string
    }[]
    assert.equal(persisted.find(e => e.branch === 'agents/legacy-p0')?.priority, 'high')
  })
})

test('the P0 dispatcher rides the high merge lane', () => {
  for (const kernel of [false, true]) {
    const argv = p0DispatchArgv('dag.json', { kernel, rawEvidence: false })
    const i = argv.indexOf('--merge-priority')
    assert.equal(argv[i + 1], 'high')
    assert.ok(!argv.includes('critical'))
  }
})

test('a run the host starts by itself takes no appended jobs: its exit is the P0 supervisor cue to retry', () => {
  const noAppend = (argv: readonly string[]) => argv[argv.indexOf('--append-window-sec') + 1]
  for (const kernel of [false, true]) {
    assert.equal(noAppend(p0DispatchArgv('dag.json', { kernel, rawEvidence: false })), '0')
    const brief = { text: '', allowRawSecurityTerms: false }
    const o = { manifestFile: 'dag.json', kernel, bounded: false, brief }
    assert.equal(noAppend(orphanDispatchArgs(o)), '0')
  }
})

test('isKernelFile matches the kernel manifest guard fence: src/server/kernel/** and the manifest itself', t => {
  const repo = mkdtempSync(join(tmpdir(), 'kovo-p0-kernel-fence-'))
  t.after(() => rmSync(repo, { recursive: true, force: true }))
  mkdirSync(join(repo, 'scripts'))
  writeFileSync(
    join(repo, 'scripts', 'kernel-manifest.json'),
    JSON.stringify({ files: ['src/server/kernel/listed.ts', 'src/server/elsewhere/listed.ts'] }),
  )
  assert.equal(isKernelFile(repo, 'src/server/kernel/unlisted.ts'), true)
  assert.equal(isKernelFile(repo, 'scripts/kernel-manifest.json'), true)
  assert.equal(isKernelFile(repo, 'src/server/kernel/listed.ts'), true)
  assert.equal(isKernelFile(repo, 'src/server/elsewhere/listed.ts'), true)
  assert.equal(isKernelFile(repo, 'src/server/elsewhere/other.ts'), false)
})
