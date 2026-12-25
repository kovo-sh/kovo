/**
 * A reviewer route's capacity / quota outage ("503 connection capacity reached", a proxy "out of quota") is a typed
 * reviewer outage, even when other routes (remote nodes) answered "Not logged in": it is ledgered `transport_failed`
 * with a `reviewer_outage:` reason, recorded (review-proxy-outage.mts lane `reviewer`), and pauses auto-replay with
 * one line naming it and the next probe; once due, one probe replay runs, and a verdict re-opens replay. A real login
 * failure on every route stays `auth_missing`. `claude` is a PATH shim (real process, no network).
 */
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { EventEmitter } from 'node:events'
import { chmodSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { pathToFileURL } from 'node:url'
import type { spawn } from 'node:child_process'
import { createReviewRouter } from '../scripts/lib/opus-diff-review-remote.mts'
import type { ReviewRouteDeps } from '../scripts/lib/opus-diff-review-remote.mts'
import { R305_GEMINI_SPILLOVER_OPUS_RETRY_MS } from '../scripts/lib/opus-quota-outage.mts'
import { autoReplayErroredReviews } from '../scripts/lib/post-merge-review-auto-replay.mts'
import {
  type ReviewFn,
  classifyReviewError,
  reviewTierEnv,
  runPostMergeReview,
} from '../scripts/lib/post-merge-review.mts'
import { readOutage } from '../scripts/lib/review-proxy-outage.mts'

interface ReviewerResult {
  readonly ok: boolean
  readonly reason: string
  readonly outage?: boolean
  readonly authMissing?: boolean
}
interface OpusDiffReview {
  claudeReviewArgs(): string[]
  runReviewer(o: Record<string, unknown>): Promise<ReviewerResult>
}
const { claudeReviewArgs, runReviewer } = (await import(
  pathToFileURL(resolve('scripts/opus-diff-review.mjs')).href
)) as OpusDiffReview

const LOGIN = 'Not logged in · Please run /login'
const CAPACITY = 'API Error: 503 connection capacity reached'
const OUT_OF_QUOTA =
  'API Error: 429 {"type":"error","error":{"type":"rate_limit_error","message":"out of quota"}}'
const PROXY_URL = 'http://127.0.0.1:9/proxy'
const SHA = 'c'.repeat(40)
const frame = (result: string) =>
  JSON.stringify({ type: 'result', subtype: 'success', is_error: true, result })

/** `claude` shim answering `standard` (no proxy env) and the proxy route with their own error results. */
function sandbox(t: { after: (fn: () => void) => void }, standard: string, proxy: string) {
  const dir = mkdtempSync(join(tmpdir(), 'pmr-capacity-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const bin = join(dir, 'bin')
  mkdirSync(bin)
  writeFileSync(join(dir, 'standard.json'), `${frame(standard)}\n`)
  writeFileSync(join(dir, 'proxy.json'), `${frame(proxy)}\n`)
  const shim = [
    '#!/bin/sh',
    'cat >/dev/null',
    `if [ -n "$ANTHROPIC_BASE_URL" ]; then cat '${dir}/proxy.json'; else cat '${dir}/standard.json'; fi`,
    'exit 1',
    '',
  ].join('\n')
  writeFileSync(join(bin, 'claude'), shim)
  chmodSync(join(bin, 'claude'), 0o755)
  const host = Object.fromEntries(
    Object.entries(process.env).filter(([k]) => !k.startsWith('ANTHROPIC_')),
  )
  const env = {
    ...host,
    PATH: `${bin}:${process.env.PATH}`,
    KOVO_GATE_STATE_DIR: join(dir, 'state'),
    KOVO_OPUS_REVIEW_CMD: '',
    KOVO_OPUS_REVIEW_LOCAL: '',
  }
  return { dir, env }
}

const deps: ReviewRouteDeps = {
  loadPool: () => [],
  authWarning: () => null,
  proxyCustody: () => ({
    ok: true,
    model: 'claude-opus-5-6',
    authEnv: { ANTHROPIC_BASE_URL: PROXY_URL, ANTHROPIC_AUTH_TOKEN: 'test-token' },
  }),
  proxyOutage: () => ({ kind: 'none' }),
}

function review(s: ReturnType<typeof sandbox>) {
  const router = createReviewRouter(
    {
      env: s.env,
      claudeArgs: claudeReviewArgs(),
      killSwitchEnv: {},
      reviewed: { repoDir: '.', base: SHA, sha: SHA },
    },
    deps,
  )
  return runReviewer({
    cwd: s.dir,
    prompt: 'p',
    promptFile: join(s.dir, 'p.md'),
    ...{ base: SHA, head: SHA, env: s.env, router, stallSec: 10, ceilingSec: 10 },
  })
}

test('a capacity 503 is a typed outage even when another route answered "Not logged in"', async t => {
  const r = await review(sandbox(t, LOGIN, CAPACITY))
  assert.equal(r.ok, false)
  assert.equal(r.outage, true)
  assert.equal(r.authMissing, undefined)
  assert.match(r.reason, /^reviewer_outage: /)
  assert.match(r.reason, /local: auth_missing: Not logged in/) // the login failure stays named
  assert.match(
    r.reason,
    /proxy: reviewer_outage: http=503 type=unparsed_body: API Error: 503 connection capacity/,
  )
  const c = classifyReviewError(r.reason, r)
  assert.equal(c.errorClass, 'transport_failed')
  assert.match(c.reason, /^reviewer_outage: /)
})

test('a local capacity 503 and a proxy "out of quota" defer as an outage', async t => {
  const r = await review(sandbox(t, CAPACITY, OUT_OF_QUOTA))
  assert.equal(r.outage, true)
  assert.match(r.reason, /local: reviewer_outage: http=503/)
  assert.match(r.reason, /proxy: reviewer_outage: http=429 type=rate_limit_error/)
  assert.equal(classifyReviewError(r.reason, r).errorClass, 'transport_failed')
})

test('a real login failure on every route stays auth_missing', async t => {
  const r = await review(sandbox(t, LOGIN, LOGIN))
  assert.equal(r.outage, undefined)
  assert.equal(r.authMissing, true)
  assert.equal(classifyReviewError(r.reason, r).errorClass, 'auth_missing')
})

test('a recorded reviewer outage pauses auto-replay until one probe review re-opens it', async t => {
  const dir = mkdtempSync(join(tmpdir(), 'pmr-capacity-replay-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const outageReason =
    `reviewer_outage: every reviewer route is out of quota or unavailable ` +
    `(remote:node-a: auth_missing: ${LOGIN}; local: reviewer_outage: http=503 type=unparsed_body: ${CAPACITY})`
  const outage: ReviewFn = async () => ({
    verdict: 'DEGRADED_ASYNC',
    reason: outageReason,
    outage: true,
  })
  const pass: ReviewFn = async () => ({ verdict: 'PASS', findings: [] })
  const range = (n: number) => ({
    repo: dir,
    baseSha: `${n}`.repeat(40),
    headSha: `${n + 1}`.repeat(40),
    branches: [{ name: `agents/b${n}`, sha: `${n + 1}`.repeat(40) }],
    stateDir: dir,
    queueFile: join(dir, 'review-queue.json'),
  })
  const said: string[] = []
  const say = (m: string) => void said.push(m)
  for (const n of [1, 3]) {
    const { records } = await runPostMergeReview(range(n), { review: outage, say })
    assert.equal((records[0] as { errorClass?: string }).errorClass, 'transport_failed')
  }
  const recorded = readOutage(dir, 'reviewer')
  assert.equal(recorded.kind, 'outage')
  const spawned: string[][] = []
  const spawnChild = ((cmd: string, args: string[]) => {
    spawned.push([cmd, ...args])
    return Object.assign(new EventEmitter(), { unref: () => {}, pid: 1 })
  }) as unknown as typeof spawn
  const replay = (nowMs: number) =>
    autoReplayErroredReviews(
      { repo: dir, stateDir: dir, trainQueue: join(dir, 'train-queue.json') },
      {
        ...{ trigger: 'landing', env: { ...process.env, KOVO_GATE_STATE_DIR: dir }, nowMs },
        ...{ backstopSec: 60, preflight: () => ({ kind: 'ready' }), spawnChild, say },
        scopeProbe: {
          env: {},
          run: () => ({ status: 1, stdout: '', stderr: '' }),
          platform: 'darwin',
        },
      },
    )
  const checkedAt = Date.parse(recorded.kind === 'outage' ? recorded.checkedAt : '')
  // While the outage stands: nothing replays, one line names the outage and the next probe.
  said.length = 0
  const paused = await replay(checkedAt + 1000)
  assert.equal(paused.kind, 'outage')
  assert.equal(spawned.length, 0)
  const lines = said.filter(l => l.startsWith('REVIEWER_OUTAGE '))
  assert.equal(lines.length, 1, said.join('\n'))
  const nextProbe = new Date(checkedAt + R305_GEMINI_SPILLOVER_OPUS_RETRY_MS).toISOString()
  assert.match(lines[0]!, /auto_replay=0 errored=2 reviewer: outage since /)
  assert.ok(lines[0]!.includes(`next_probe=${nextProbe}`), lines[0])
  // The probe is due: exactly one range replays, and the outage is re-stamped so other triggers stay paused.
  const probeAt = checkedAt + R305_GEMINI_SPILLOVER_OPUS_RETRY_MS + 1000
  const probe = await replay(probeAt)
  assert.equal(probe.kind, 'replayed')
  assert.equal(probe.kind === 'replayed' && probe.reviewIds.length, 1)
  assert.equal(spawned.length, 1)
  assert.ok(
    said.some(l => l.startsWith('REVIEWER_OUTAGE_PROBE ') && l.includes('held=1')),
    said.join('\n'),
  )
  const restamped = readOutage(dir, 'reviewer')
  assert.equal(restamped.kind === 'outage' && restamped.checkedAt, new Date(probeAt).toISOString())
  assert.equal((await replay(probeAt + 1000)).kind, 'outage')
  // The probe review reaches a verdict: the outage clears and the next pass replays the rest.
  const probed = probe.kind === 'replayed' ? probe.reviewIds[0] : ''
  const probedRange = [1, 3].map(range).find(r => probed.includes(r.baseSha.slice(0, 10)))!
  await runPostMergeReview(probedRange, { review: pass, say })
  assert.equal(readOutage(dir, 'reviewer').kind, 'none')
  const rest = await replay(probeAt + 2000)
  assert.equal(rest.kind, 'replayed')
  assert.equal(rest.kind === 'replayed' && rest.reviewIds.length, 1)
  assert.notEqual(rest.kind === 'replayed' && rest.reviewIds[0], probed)
})

test('the safety-stop hop runs the claude-opus-5-6 reviewer on its own cyber custody pin, else fails closed', t => {
  const dir = mkdtempSync(join(tmpdir(), 'pmr-cyber-tier-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const file = join(dir, 'cyber.env')
  const tierEnv = (pins: string) => {
    writeFileSync(file, `ANTHROPIC_BASE_URL=${PROXY_URL}\nANTHROPIC_AUTH_TOKEN=test-token\n${pins}`)
    return reviewTierEnv('opus-cyber', { KOVO_CYBER_ENV_FILE: file })
  }
  // No pin, and a pin for the non-review opus-cyber (5-5) callers only: both run the reviewer model.
  for (const pins of ['', 'KOVO_CYBER_OPUS_MODEL=claude-opus-5-5\n']) {
    const r = tierEnv(pins)
    assert.equal(r.reason, null)
    assert.equal(r.env?.ANTHROPIC_BASE_URL, PROXY_URL)
    assert.equal(r.env?.KOVO_OPUS_REVIEW_LOCAL, '1')
  }
  const refused = tierEnv('KOVO_CYBER_OPUS56_MODEL=claude-opus-5-5\n')
  assert.equal(refused.env, null)
  assert.equal(
    refused.reason,
    'opus-cyber: pins claude-opus-5-5, not reviewer model claude-opus-5-6',
  )
})
