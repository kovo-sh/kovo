/**
 * STRICT-CRITICAL: a post-merge review P0 is not an emergency. Only a red main preempts the train.
 *  (a) a head claiming an open post-merge P0 is admitted `high` (`p0_floor`), never `critical`;
 *  (b) an operator `p0` critical ticket is `chained`: the critical lane never claims it alone, the speculative
 *      critical wave claims it together with the other critical tickets;
 *  (c) only a `main_red` admission (lock present, or operator `main-red`) is `emergency`;
 *  (d) the P0 dispatcher passes `--merge-priority high`.
 *  (e) queue order only (P0-FIX-ORDER a): with no critical ticket waiting, the fix of an open P0 past its 60 min
 *      resolve target leads the next head batch, until its head fails once.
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
import { POST_MERGE_P0_RESOLVE_TARGET_MS } from '../scripts/lib/merge-train-overdue-p0.mts'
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
  ...(await import(new URL('../scripts/lib/merge-train-settlement.mts', import.meta.url).href)),
}
const OPEN_ID = 'pmr-open000000001'
const sha = (i: number) => i.toString(16).padStart(40, 'a')

function stateDir(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-strict-critical-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  seedThisHostTrainRecord(dir)
  return { dir, env: { ...process.env, KOVO_STATE_DIR: dir, KOVO_GATE_STATE_DIR: dir } }
}

function seedOpenP0(dir: string, id = OPEN_ID, openedAt = Date.now()) {
  ledger.appendLedger(ledger.ledgerPath(dir), [
    {
      kind: 'finding',
      id,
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
      ts: new Date(openedAt).toISOString(),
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

describe('an overdue P0 fix leads the next head batch (P0-FIX-ORDER a)', () => {
  const MIN = 60_000
  const NOW = Date.parse('2026-12-29T10:00:00Z')
  const ago = (min: number) => new Date(NOW - min * MIN).toISOString()
  interface Facts {
    readonly nonKernel: boolean
    readonly p0s?: readonly string[]
    readonly priority?: string
    readonly gateLane?: 'full' | 'scoped'
    readonly needsDocker?: boolean
  }

  /** The real queue over a temp state dir, clock at NOW: `p0` files an open P0, `add` enqueues a branch. */
  function train(t: TestContext) {
    const { dir, env: base } = stateDir(t)
    const env = { ...base, KOVO_PRIORITY_AGE_BOOST_SEC: '0' }
    const file = join(dir, 'merge-train-queue.json')
    const holdFacts = { nowMs: NOW, tipOnMain: () => false, liveDispatcher: () => false }
    const quiet = <T>(run: () => T): { out: T; stderr: string } => {
      const write = process.stderr.write.bind(process.stderr)
      let stderr = ''
      process.stderr.write = ((chunk: string | Uint8Array) => {
        stderr += String(chunk)
        return true
      }) as typeof process.stderr.write
      try {
        const out = run()
        return { out, stderr }
      } finally {
        process.stderr.write = write
      }
    }
    return {
      dir,
      p0: (id: string, minOpen: number) => seedOpenP0(dir, id, NOW - minOpen * MIN),
      add: (branch: string, i: number, minAgo: number, f: Facts, mainSha?: string) =>
        quiet(() =>
          q.enqueueBranch(
            {
              branch,
              sha: sha(i),
              nonKernel: f.nonKernel,
              claimedP0s: f.p0s ?? [],
              priority: f.priority ?? 'high',
              gateLane: f.gateLane ?? null,
              needsDocker: f.needsDocker ?? null,
              ...(f.priority === 'critical' ? { criticalReason: 'merge-infra' } : {}),
              ...(mainSha ? { mainSha } : {}),
            },
            { file, env, now: () => ago(minAgo) },
          ),
        ).out as { enqueued: boolean },
      claim: (o: object = {}) => {
        const { out, stderr } = quiet(() =>
          q.dequeueReadyBatch({ file, env, soloSlots: 4, now: () => NOW, holdFacts, ...o }),
        )
        const claims = out as { branch: string; sha: string; drumLead: boolean }[]
        return { claims, branches: claims.map(c => c.branch), log: stderr }
      },
      fits: () => q.fitsNextBatch({ file, env, soloSlots: 4, now: () => NOW }) as boolean,
      settle: (claims: readonly { branch: string; sha: string }[], status: string) =>
        quiet(() =>
          q.applyBatchResults(
            claims,
            claims.map(c => ({ branch: c.branch, status })),
            { file, mainSha: 'c'.repeat(40) },
          ),
        ),
    }
  }
  const REST: Facts = { nonKernel: true }
  const KERNEL: Facts = { nonKernel: false }

  test('an overdue kernel fix beats the rest head, with riders of its own class; the claim line says so', t => {
    const f = train(t)
    f.p0(OPEN_ID, 61)
    f.add('agents/rest1', 1, 50, REST)
    f.add('agents/k-older', 2, 40, KERNEL)
    f.add('agents/k-fix', 3, 10, { ...KERNEL, p0s: [OPEN_ID] })
    const head = f.claim()
    assert.deepEqual(head.branches, ['agents/k-fix', 'agents/k-older'])
    assert.deepEqual(
      head.claims.map(c => c.drumLead),
      [true, false],
      'a red gate ejects the riders first',
    )
    assert.match(
      head.log,
      new RegExp(`lead=overdue_p0 p0=${OPEN_ID} p0_age_min=61 lane=high n=2 \\(\\+1 high\\)`),
    )
    assert.deepEqual(f.claim().branches, ['agents/rest1'])
  })

  test('a P0 at the target or younger leaves the usual order; an overdue one leads a stacked candidate too', t => {
    const f = train(t)
    f.p0(OPEN_ID, POST_MERGE_P0_RESOLVE_TARGET_MS / MIN)
    f.add('agents/rest1', 1, 50, REST)
    f.add('agents/k-fix', 3, 10, { ...KERNEL, p0s: [OPEN_ID] })
    const head = f.claim()
    assert.deepEqual(head.branches, ['agents/rest1'])
    assert.doesNotMatch(head.log, /overdue_p0/i)

    const s = train(t)
    s.p0(OPEN_ID, 61)
    s.add('agents/rest1', 1, 50, REST)
    s.add('agents/k-fix', 3, 10, { ...KERNEL, p0s: [OPEN_ID] })
    const stacked = s.claim({ role: { kind: 'stacked', on: 'kernel' } })
    assert.deepEqual(stacked.branches, ['agents/k-fix'])
  })

  test('a waiting critical ticket still goes first', t => {
    const f = train(t)
    f.p0(OPEN_ID, 200)
    f.add('agents/k-fix', 1, 50, { ...KERNEL, p0s: [OPEN_ID] })
    f.add('agents/crit', 2, 1, { ...REST, priority: 'critical' })
    const head = f.claim({ max: 1 })
    assert.deepEqual(head.branches, ['agents/crit'])
    assert.doesNotMatch(head.log, /overdue_p0/i)
  })

  test('overdue fixes of both classes: the oldest P0 sets the class and gate lane, the other class is next', t => {
    const f = train(t)
    f.p0('pmr-000000000090', 90)
    f.p0('pmr-000000000140', 140)
    f.p0('pmr-000000000120', 120)
    f.add('agents/rest1', 1, 59, { ...REST, gateLane: 'full' })
    f.add('agents/rest-scoped', 2, 58, { ...REST, gateLane: 'scoped' })
    f.add('agents/k-fix', 3, 40, { ...KERNEL, p0s: ['pmr-000000000120'] })
    f.add('agents/r-fix90', 4, 30, { ...REST, p0s: ['pmr-000000000090'], gateLane: 'full' })
    f.add('agents/r-fix140', 5, 20, { ...REST, p0s: ['pmr-000000000140'], gateLane: 'full' })
    // Oldest P0 first, then the usual order; the scoped ticket never splits the lead's FULL batch.
    assert.deepEqual(f.claim().branches, ['agents/r-fix140', 'agents/r-fix90', 'agents/rest1'])
    assert.deepEqual(f.claim().branches, ['agents/k-fix'])
    assert.deepEqual(f.claim().branches, ['agents/rest-scoped'])
  })

  test('the overdue lead and a critical ticket still go first when their Docker side is the newer one', t => {
    const f = train(t)
    f.p0(OPEN_ID, 61)
    f.add('agents/plain', 1, 50, { ...REST, needsDocker: false })
    f.add('agents/docker', 2, 40, { ...REST, needsDocker: true })
    f.add('agents/fix', 3, 10, { ...REST, p0s: [OPEN_ID], needsDocker: true })
    const head = f.claim()
    assert.deepEqual(head.branches, ['agents/fix', 'agents/docker'])
    assert.match(head.log, / docker=yes\n/)
    f.add('agents/crit', 4, 1, { ...REST, priority: 'critical', needsDocker: true })
    assert.deepEqual(f.claim({ max: 1 }).branches, ['agents/crit'])
    assert.deepEqual(f.claim().branches, ['agents/plain'])
  })

  test('a head that failed its gate loses the lead until its sha changes', t => {
    const f = train(t)
    const fix = { ...KERNEL, p0s: [OPEN_ID] }
    f.p0(OPEN_ID, 100)
    f.add('agents/k-fix', 1, 50, fix)
    f.settle(f.claim().claims, 'GATE_FAILED')
    // Main moved: the same head re-arms as before, but the rest head leads again.
    assert.equal(f.add('agents/k-fix', 1, 30, fix, 'd'.repeat(40)).enqueued, true)
    f.add('agents/rest1', 2, 20, REST)
    const again = f.claim()
    assert.deepEqual(again.branches, ['agents/rest1'])
    f.settle(again.claims, 'MERGED')
    // The same commit under another branch name is the same failed head; a new head leads again.
    f.add('agents/k-renamed', 1, 15, fix)
    f.add('agents/rest2', 3, 14, REST)
    const renamed = f.claim()
    assert.deepEqual(renamed.branches, ['agents/rest2'])
    f.settle(renamed.claims, 'MERGED')
    f.add('agents/k-renamed', 4, 12, fix)
    f.add('agents/rest3', 5, 13, REST)
    assert.deepEqual(f.claim().branches, ['agents/k-renamed'])
  })

  test('a batch put back without a verdict of its own keeps the lead', t => {
    const f = train(t)
    f.p0(OPEN_ID, 100)
    f.add('agents/rest1', 2, 55, REST)
    f.add('agents/k-fix', 1, 50, { ...KERNEL, p0s: [OPEN_ID] })
    f.settle(f.claim().claims, 'BASE_MOVED')
    assert.deepEqual(f.claim().branches, ['agents/k-fix'])
  })

  test('a deferred or closed P0 never leads', t => {
    const f = train(t)
    const [closed, deferred] = ['pmr-00000000c105', 'pmr-00000000def3']
    const ts = ago(5)
    f.p0(closed, 300)
    f.p0(deferred, 300)
    ledger.appendLedger(ledger.ledgerPath(f.dir), [
      { kind: 'close', id: closed, by: 'b'.repeat(40), verdict: { kind: 'fix' }, ts },
      { kind: 'p0_deferred', id: deferred, ticket: 'T-1', reason: 'r', ts },
    ])
    f.add('agents/rest1', 1, 10, REST)
    f.add('agents/k-fix', 2, 50, { ...KERNEL, p0s: [closed, deferred] })
    assert.deepEqual(f.claim().branches, ['agents/rest1'])
  })

  test('an unreadable ledger keeps the usual order with one log line', t => {
    const f = train(t)
    f.p0(OPEN_ID, 100)
    f.add('agents/rest1', 1, 10, REST)
    f.add('agents/k-fix', 2, 50, { ...KERNEL, p0s: [OPEN_ID] })
    rmSync(ledger.ledgerPath(f.dir))
    mkdirSync(ledger.ledgerPath(f.dir)) // reading it throws EISDIR
    const head = f.claim()
    assert.deepEqual(head.branches, ['agents/rest1'])
    assert.equal(head.log.match(/OVERDUE_P0_UNREADABLE /g)?.length, 1)
  })

  test('fitsNextBatch asks the same composition', t => {
    const f = train(t)
    f.p0(OPEN_ID, 61)
    f.add('agents/k-fix', 1, 50, { ...KERNEL, p0s: [OPEN_ID] })
    f.add('agents/k2', 2, 40, KERNEL)
    assert.equal(f.fits(), true)
    f.add('agents/rest1', 3, 30, REST)
    assert.equal(f.fits(), false, 'the overdue kernel batch leaves the rest ticket behind')
    assert.deepEqual(f.claim().branches, ['agents/k-fix', 'agents/k2'])
    assert.equal(f.fits(), true)
    f.add('agents/rest-docker', 4, 20, { ...REST, needsDocker: true })
    assert.equal(f.fits(), true, 'a ticket without the Docker fact rides with it')
    f.add('agents/rest-plain', 5, 10, { ...REST, needsDocker: false })
    assert.equal(f.fits(), false, 'the other Docker side gates in a second batch')
  })
})
