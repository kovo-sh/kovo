import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { appendFileSync, mkdirSync, mkdtempSync, renameSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { type TestContext, after, describe, test } from 'node:test'
import {
  normalizeSniperVerify,
  parseSniperVerifyFlag,
  runSniperVerifyGate,
} from '../scripts/lib/kovo-dispatch-sniper-verify.mts'
import {
  type WarmFarmSniperRequestV1,
  type WarmFarmSniperVerdictV1,
  WarmFarmQueueError,
  enqueueWarmFarmSniperRequest,
  parseWarmFarmSniperRequestV1,
  parseWarmFarmSniperVerdictV1,
  readWarmFarmQueue,
  readWarmFarmVerdict,
  runWarmFarmSniperCheck,
  waitForWarmFarmVerdict,
} from '../scripts/lib/warm-farm-queue.mts'
import { spawnDisposable } from './helpers/disposable.ts'

const root = mkdtempSync(join(tmpdir(), 'warm-farm-queue-'))
after(() => rmSync(root, { recursive: true, force: true }))
let n = 0
const fresh = () => {
  const dir = join(root, `c${n++}`)
  mkdirSync(dir, { recursive: true })
  return {
    dir,
    queuePath: join(dir, 'q', 'warm-farm-queue.jsonl'),
    verdictDir: join(dir, 'v'),
    now: () => new Date(),
  }
}

const SHA = 'a'.repeat(40)
const INPUT = {
  branch: 'agents/s1',
  sha: SHA,
  app: 'demo-app',
  caseIds: ['case-1', 'case-2'],
  withDecoys: false,
  priority: 'high' as const,
  requestedBy: 'test',
}
const REPO = join(import.meta.dirname, '..')

const verdictFor = (
  req: WarmFarmSniperRequestV1,
  over: Partial<WarmFarmSniperVerdictV1> = {},
): WarmFarmSniperVerdictV1 => ({
  schema: 'warm_farm_sniper_verdict_v1',
  id: req.id,
  branch: req.branch,
  sha: req.sha,
  app: req.app,
  status: 'pass',
  fpCount: 0,
  caseResults: req.caseIds.map(caseId => ({ caseId, outcome: 'confirmed', rejectReason: null })),
  wallMs: 1234,
  completedAt: new Date().toISOString(),
  ...over,
})
const writeVerdict = (v: WarmFarmSniperVerdictV1, path: string) => {
  mkdirSync(dirname(path), { recursive: true })
  writeFileSync(`${path}.tmp`, JSON.stringify(v))
  renameSync(`${path}.tmp`, path)
}

/** A loopback "warm-farm poller": answers every new queue request with `answer(req)` (null = stay silent). */
function fakePoller(
  queuePath: string,
  answer: (r: WarmFarmSniperRequestV1) => WarmFarmSniperVerdictV1 | null,
) {
  const seen = new Set<string>()
  const timer = setInterval(() => {
    for (const req of readWarmFarmQueue(queuePath)) {
      if (seen.has(req.id)) continue
      seen.add(req.id)
      const v = answer(req)
      if (v) writeVerdict(v, req.resultPath)
    }
  }, 10)
  return () => clearInterval(timer)
}

describe('warm-farm queue contract', () => {
  test('enqueue appends one schema-valid line per request under concurrent writer processes', async t => {
    const c = fresh()
    const cli = join(REPO, 'scripts', 'warm-farm-sniper.mts')
    const env = { ...process.env, HOME: c.dir, KOVO_WARM_FARM_QUEUE: c.queuePath }
    const runs = Array.from(
      { length: 6 },
      (_, i) =>
        new Promise<number>(resolve => {
          const args = [
            cli,
            '--branch',
            `agents/s${i}`,
            '--sha',
            SHA,
            '--app',
            'demo-app',
            '--case-ids',
            'case-1',
            '--json',
          ]
          const { child } = spawnDisposable(t, process.execPath, args, {
            env,
            stdio: ['ignore', 'pipe', 'pipe'],
          })
          child.on('close', code => resolve(code ?? 1))
        }),
    )
    assert.deepEqual(await Promise.all(runs), [0, 0, 0, 0, 0, 0])
    const queue = readWarmFarmQueue(c.queuePath)
    assert.equal(queue.length, 6)
    assert.equal(new Set(queue.map(r => r.id)).size, 6)
    assert.deepEqual(
      new Set(queue.map(r => r.branch)),
      new Set([0, 1, 2, 3, 4, 5].map(i => `agents/s${i}`)),
    )
    for (const r of queue)
      assert.equal(
        r.resultPath,
        join(c.dir, '.config', 'kovo', 'warm-farm-verdicts', `${r.id}.json`),
      )
  })

  test('strict schema: unknown keys, bad sha/priority, empty or duplicate caseIds reject; nothing is written', () => {
    const c = fresh()
    const req = enqueueWarmFarmSniperRequest(INPUT, c)
    assert.equal(parseWarmFarmSniperRequestV1(req).ok, true)
    const bad = (over: Record<string, unknown>) => parseWarmFarmSniperRequestV1({ ...req, ...over })
    assert.equal(bad({ extra: 1 }).ok, false)
    assert.equal(bad({ sha: 'abc' }).ok, false)
    assert.equal(bad({ priority: 'urgent' }).ok, false)
    assert.equal(bad({ caseIds: [] }).ok, false)
    assert.equal(bad({ caseIds: ['x', 'x'] }).ok, false)
    assert.throws(
      () => enqueueWarmFarmSniperRequest({ ...INPUT, sha: 'nope' }, c),
      WarmFarmQueueError,
    )
    assert.equal(readWarmFarmQueue(c.queuePath).length, 1)
    const v = verdictFor(req)
    assert.equal(parseWarmFarmSniperVerdictV1(v).ok, true)
    assert.equal(parseWarmFarmSniperVerdictV1({ ...v, status: 'maybe' }).ok, false)
    assert.equal(parseWarmFarmSniperVerdictV1({ ...v, fpCount: -1 }).ok, false)
    assert.equal(parseWarmFarmSniperVerdictV1({ ...v, caseResults: [{ caseId: 'a' }] }).ok, false)
  })

  test('off-contract or torn queue lines throw instead of being skipped', () => {
    const c = fresh()
    enqueueWarmFarmSniperRequest(INPUT, c)
    appendFileSync(c.queuePath, '{"schema":"warm_farm_sniper_request_v1"}\n')
    assert.throws(() => readWarmFarmQueue(c.queuePath), /:2: /)
    const t = fresh()
    enqueueWarmFarmSniperRequest(INPUT, t)
    appendFileSync(t.queuePath, '{"schema":')
    assert.throws(() => readWarmFarmQueue(t.queuePath), /torn trailing line/)
    assert.deepEqual(readWarmFarmQueue(join(t.dir, 'absent.jsonl')), [])
  })

  test('verdict reads: missing, invalid JSON, off-contract', async () => {
    const c = fresh()
    const p = join(c.dir, 'v.json')
    assert.equal(readWarmFarmVerdict(p).kind, 'missing')
    writeFileSync(p, '{"schema":')
    assert.equal(readWarmFarmVerdict(p).kind, 'invalid')
    const got = await waitForWarmFarmVerdict(p, 1000, 10)
    assert.equal(got.kind, 'invalid')
  })
})

describe('runWarmFarmSniperCheck: polling + fail-closed judgement', () => {
  const check = async (
    answer: (r: WarmFarmSniperRequestV1) => WarmFarmSniperVerdictV1 | null,
    timeoutMs = 3000,
  ) => {
    const c = fresh()
    const stop = fakePoller(c.queuePath, answer)
    try {
      return await runWarmFarmSniperCheck(INPUT, c, { timeoutMs, pollIntervalMs: 10 })
    } finally {
      stop()
    }
  }

  test('pass: matching verdict, zero FPs, every case confirmed', async () => {
    const out = await check(r => verdictFor(r))
    assert.equal(out.ok, true)
  })

  test('fail: fpCount > 0 even with status pass', async () => {
    const out = await check(r => verdictFor(r, { fpCount: 1 }))
    assert.ok(!out.ok && out.code === 'SNIPER_VERIFY_FAIL' && /fpCount=1/.test(out.reason))
  })

  test('fail: a requested case did not confirm (wrong outcome or missing row)', async () => {
    const rejected = await check(r =>
      verdictFor(r, {
        caseResults: [
          { caseId: 'case-1', outcome: 'confirmed', rejectReason: null },
          { caseId: 'case-2', outcome: 'rejected', rejectReason: 'x' },
        ],
      }),
    )
    assert.ok(!rejected.ok && /unconfirmed case\(s\): case-2/.test(rejected.reason))
    const missing = await check(r =>
      verdictFor(r, {
        caseResults: [{ caseId: 'case-1', outcome: 'confirmed', rejectReason: null }],
      }),
    )
    assert.ok(!missing.ok && /case-2/.test(missing.reason))
  })

  test('fail: status fail/error, and a verdict for another sha', async () => {
    const failed = await check(r => verdictFor(r, { status: 'error', error: 'boom' }))
    assert.ok(!failed.ok && failed.code === 'SNIPER_VERIFY_FAIL' && /boom/.test(failed.reason))
    const other = await check(r => verdictFor(r, { sha: 'b'.repeat(40) }))
    assert.ok(!other.ok && other.code === 'SNIPER_VERIFY_MISMATCH')
  })

  test('timeout fails closed with SNIPER_VERIFY_TIMEOUT when no poller answers', async () => {
    const out = await check(() => null, 150)
    assert.ok(!out.ok && out.code === 'SNIPER_VERIFY_TIMEOUT' && out.verdict === null)
  })
})

describe('warm-farm-sniper CLI --wait (real process)', () => {
  const runCli = (t: TestContext, c: ReturnType<typeof fresh>, extra: readonly string[]) =>
    new Promise<{ code: number; stdout: string }>(resolve => {
      const cli = join(REPO, 'scripts', 'warm-farm-sniper.mts')
      const args = [
        cli,
        '--branch',
        'agents/s1',
        '--sha',
        SHA,
        '--app',
        'demo-app',
        '--case-ids',
        'case-1,case-2',
        '--wait',
        '--poll-ms',
        '20',
        ...extra,
      ]
      const env = { ...process.env, HOME: c.dir, KOVO_WARM_FARM_QUEUE: c.queuePath }
      const { child } = spawnDisposable(t, process.execPath, args, {
        env,
        stdio: ['ignore', 'pipe', 'pipe'],
      })
      let stdout = ''
      child.stdout?.on('data', d => (stdout += d))
      child.on('close', code => resolve({ code: code ?? 1, stdout }))
    })

  test('exit 0 on a confirming verdict, exit 1 with SNIPER_VERIFY_TIMEOUT when unanswered', async t => {
    const c = fresh()
    const stop = fakePoller(c.queuePath, r => verdictFor(r))
    const ok = await runCli(t, c, ['--json']).finally(stop)
    assert.equal(ok.code, 0, ok.stdout)
    assert.equal(JSON.parse(ok.stdout).status, 'pass')
    const quiet = fresh()
    const timedOut = await runCli(t, quiet, ['--timeout-sec', '1'])
    assert.equal(timedOut.code, 1)
    assert.ok(/^SNIPER_VERIFY_TIMEOUT id=wfs-/.test(timedOut.stdout), timedOut.stdout)
  })

  test('usage errors exit 2', () => {
    const r = spawnSync(
      process.execPath,
      [join(REPO, 'scripts', 'warm-farm-sniper.mts'), '--branch', 'main', '--sha', SHA],
      {
        encoding: 'utf8',
        timeout: 4500,
      },
    )
    assert.equal(r.status, 2, r.stderr)
  })
})

describe('kovo-dispatch sniperVerify', () => {
  class UErr extends Error {}
  test('job key + flag normalization', () => {
    assert.deepEqual(normalizeSniperVerify({ app: 'a', caseIds: ['x'] }, 'job', UErr), {
      app: 'a',
      caseIds: ['x'],
      timeoutSec: 600,
    })
    assert.throws(() => normalizeSniperVerify({ app: 'a', caseIds: [] }, 'job', UErr), UErr)
    assert.throws(
      () => normalizeSniperVerify({ app: 'a', caseIds: ['x'], timeoutSec: 0 }, 'job', UErr),
      UErr,
    )
    assert.throws(
      () => normalizeSniperVerify({ app: 'a', caseIds: ['x'], bogus: 1 }, 'job', UErr),
      UErr,
    )
    assert.deepEqual(parseSniperVerifyFlag('app:c1,c2', UErr), {
      app: 'app',
      caseIds: ['c1', 'c2'],
    })
    assert.throws(() => parseSniperVerifyFlag('nocolon', UErr), UErr)
  })

  test('job-done gate enqueues the branch head and fails closed on timeout / unresolved head', async () => {
    const c = fresh()
    const lines: string[] = []
    const job = {
      stream: 's1',
      branch: 'agents/s1',
      sniperVerify: { app: 'demo-app', caseIds: ['case-1'], timeoutSec: 1 },
    }
    const git = () => ({ code: 0, stdout: SHA, stderr: '' })
    const deps = {
      repoRoot: c.dir,
      git,
      env: { KOVO_WARM_FARM_QUEUE: c.queuePath },
      say: (l: string) => lines.push(l),
      pollIntervalMs: 20,
    }
    const stop = fakePoller(c.queuePath, r => verdictFor(r))
    const pass = await runSniperVerifyGate(job, deps).finally(stop)
    assert.deepEqual(pass, { ok: true, sha: SHA })
    const timeout = await runSniperVerifyGate(job, deps)
    assert.deepEqual(timeout, { ok: false, detail: 'SNIPER_VERIFY_TIMEOUT' })
    assert.ok(
      lines.some(l => l.startsWith('[kovo-dispatch] SNIPER_VERIFY_TIMEOUT job=s1')),
      lines.join('\n'),
    )
    assert.equal(readWarmFarmQueue(c.queuePath)[0]?.sha, SHA)
    const noHead = await runSniperVerifyGate(job, {
      ...deps,
      git: () => ({ code: 1, stdout: '', stderr: 'x' }),
    })
    assert.deepEqual(noHead, { ok: false, detail: 'SNIPER_VERIFY_ERROR' })
  })

  test('kovo-dispatch --validate accepts "sniperVerify" and rejects malformed ones (real process)', () => {
    const c = fresh()
    writeFileSync(
      join(c.dir, 'brief.md'),
      '# Task\nAdd a unit test for the queue helper and run node --test on it.\n',
    )
    const validate = (jobs: unknown, extra: readonly string[] = []) => {
      writeFileSync(join(c.dir, 'dag.json'), JSON.stringify(jobs))
      return spawnSync(
        process.execPath,
        [join(REPO, 'scripts', 'kovo-dispatch.mjs'), '--validate', '--dag', 'dag.json', ...extra],
        {
          cwd: c.dir,
          encoding: 'utf8',
          timeout: 4500,
        },
      )
    }
    const ok = validate([
      {
        stream: 'a',
        promptFile: 'brief.md',
        sniperVerify: { app: 'demo-app', caseIds: ['c1'], timeoutSec: 90 },
      },
    ])
    assert.equal(ok.status, 0, ok.stderr)
    assert.equal(JSON.parse(ok.stdout).ok, true)
    const bad = validate([
      { stream: 'a', promptFile: 'brief.md', sniperVerify: { app: 'demo-app', caseIds: [] } },
    ])
    assert.equal(bad.status, 2)
    assert.ok(/sniperVerify\.caseIds/.test(bad.stderr), bad.stderr)
    const single = spawnSync(
      process.execPath,
      [
        join(REPO, 'scripts', 'kovo-dispatch.mjs'),
        '--validate',
        '--stream',
        'a',
        '--prompt-file',
        'brief.md',
        '--sniper-verify',
        'demo-app:c1,c2',
      ],
      { cwd: c.dir, encoding: 'utf8', timeout: 4500 },
    )
    assert.equal(single.status, 0, single.stderr)
  })
})
