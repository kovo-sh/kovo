/**
 * A reviewer quota outage (`API Error: 503 {... pinned_account_unavailable}` in an `is_error` result) is a typed,
 * replayable reviewer outage (`transport_failed`, `reviewer_outage:` reason), never `review_failed`; an expired login
 * is `auth_missing`. The non-kernel reviewer runs on the regular Opus standard-login route first and uses the proxy
 * only behind it, skipping a proxy with a recorded quota outage. `claude` is a PATH shim (real process, no network).
 */
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { pathToFileURL } from 'node:url'
import { createReviewRouter, planReviewRoutes } from '../scripts/lib/opus-diff-review-remote.mts'
import type { ReviewRouteDeps } from '../scripts/lib/opus-diff-review-remote.mts'
import { classifyReviewError, runPostMergeReview } from '../scripts/lib/post-merge-review.mts'
import { readOutage } from '../scripts/lib/review-proxy-outage.mts'
import {
  QUEUE_MAX_ENTRIES,
  ReviewQueueFormatError,
  appendQueue,
  normalizeReviewQueue,
  readReviewQueue,
  updateReviewQueue,
} from '../scripts/lib/opus-review-queue.mts'
import {
  applyOverrides,
  mergeShardFindings,
  parseReviewerStdout,
} from '../scripts/lib/opus-review-verdict.mts'
import { SEAM_RULE_IDS } from '../scripts/lib/seam-rules-contract.mts'

const SCRIPT = resolve('scripts/opus-diff-review.mjs')
/** opus-diff-review.mjs ships no typings: the members read here, typed. */
interface ReviewerResult {
  readonly ok: boolean
  readonly reason: string
  readonly outage?: boolean
  readonly authMissing?: boolean
}
interface OpusDiffReview {
  claudeReviewArgs(): string[]
  parseReviewOutput(stdout: string): unknown
  runReviewer(o: Record<string, unknown>): Promise<ReviewerResult>
}
const { claudeReviewArgs, parseReviewOutput, runReviewer } = (await import(
  pathToFileURL(SCRIPT).href
)) as OpusDiffReview
const QUOTA =
  'API Error: 503 {"type":"error","error":{"type":"pinned_account_unavailable","message":"pinned account out of quota"}}'
const EXPIRED = 'Failed to authenticate: OAuth session expired and could not be refreshed'
const PASS = JSON.stringify({ verdict: 'PASS', findings: [] })
const frame = (isError: boolean, result: string) =>
  JSON.stringify({ type: 'result', subtype: 'success', is_error: isError, result })

/** Temp dir with a `claude` PATH shim printing `out` (one stream-json line), exiting `code`, logging its proxy env. */
function sandbox(t: { after: (fn: () => void) => void }, out: string, code: number) {
  const dir = mkdtempSync(join(tmpdir(), 'odr-quota-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const bin = join(dir, 'bin')
  mkdirSync(bin)
  const outFile = join(dir, 'frame.json')
  writeFileSync(outFile, `${out}\n`)
  const seen = join(dir, 'seen')
  writeFileSync(
    join(bin, 'claude'),
    `#!/bin/sh\ncat >/dev/null\necho "\${ANTHROPIC_BASE_URL:-standard}" >> '${seen}'\ncat '${outFile}'\nexit ${code}\n`,
  )
  chmodSync(join(bin, 'claude'), 0o755)
  const state = join(dir, 'state')
  // The host's own Claude env never leaks in: the shim reports which route's auth env it was given.
  const host = Object.fromEntries(
    Object.entries(process.env).filter(([k]) => !k.startsWith('ANTHROPIC_')),
  )
  const env: Record<string, string | undefined> = {
    ...host,
    PATH: `${bin}:${process.env.PATH}`,
    KOVO_GATE_STATE_DIR: state,
    KOVO_OPUS_REVIEW_CMD: '',
    KOVO_OPUS_REVIEW_LOCAL: '',
  }
  const seenRoutes = () => (existsSync(seen) ? readFileSync(seen, 'utf8').trim().split('\n') : [])
  return { dir, env, state, seenRoutes }
}

/** A git repo with one production-file commit: `{ repo, base, head }`. */
function repo(dir: string) {
  const r = join(dir, 'repo')
  mkdirSync(join(r, 'scripts'), { recursive: true })
  const git = (...a: string[]) =>
    spawnSync('git', ['-c', 'user.email=t@t', '-c', 'user.name=t', ...a], {
      cwd: r,
      encoding: 'utf8',
    }).stdout.trim()
  git('init', '-q')
  writeFileSync(join(r, 'README'), 'x\n')
  git('add', '.')
  git('commit', '-qm', 'base')
  const base = git('rev-parse', 'HEAD')
  writeFileSync(join(r, 'scripts', 'a.mjs'), 'export const a = 1\n')
  git('add', '.')
  git('commit', '-qm', 'head')
  return { repo: r, base, head: git('rev-parse', 'HEAD') }
}

function runCli(env: Record<string, string | undefined>, dir: string) {
  const { repo: cwd, base, head } = repo(dir)
  const args = [SCRIPT, '--base', base, '--head', head, '--cwd', cwd, '--json', '--local']
  const r = spawnSync(process.execPath, [...args, '--queue-file', join(dir, 'queue.json')], {
    cwd,
    env: { ...env, KOVO_OPUS_REVIEW_CACHE_DIR: join(dir, 'cache') },
    encoding: 'utf8',
  })
  return {
    code: r.status,
    out: JSON.parse(r.stdout.trim().split('\n').pop() || '{}'),
    stderr: r.stderr,
  }
}

test('a 503 pinned_account_unavailable reviewer result is the replayable outage class, not review_failed', t => {
  const s = sandbox(t, frame(true, QUOTA), 1)
  const r = runCli(s.env, s.dir)
  assert.equal(r.code, 0, r.stderr)
  assert.equal(r.out.verdict, 'DEGRADED_ASYNC')
  assert.equal(r.out.outage, true)
  assert.equal(r.out.authMissing, undefined)
  assert.match(r.out.reason, /reviewer_outage: http=503 type=pinned_account_unavailable/)
  assert.match(r.out.reason, /pinned account out of quota/) // the sanitized result text is kept
  const c = classifyReviewError(r.out.reason, r.out)
  assert.equal(c.errorClass, 'transport_failed')
  assert.match(c.reason, /^reviewer_outage: /)
})

test('an expired-login reviewer result is auth_missing', t => {
  const s = sandbox(t, frame(true, EXPIRED), 1)
  const r = runCli(s.env, s.dir)
  assert.equal(r.code, 77, r.stderr)
  assert.equal(r.out.authMissing, true)
  assert.equal(classifyReviewError(r.out.reason, r.out).errorClass, 'auth_missing')
})

test('is_error envelopes are typed by their result text, which stays in the reason', () => {
  const envelope = (result: string) =>
    JSON.stringify({ type: 'result', subtype: 'success', is_error: true, result })
  assert.throws(
    () => parseReviewOutput(envelope(QUOTA)),
    /reviewer_outage: http=503 type=pinned_account_unavailable/,
  )
  assert.throws(() => parseReviewOutput(envelope(EXPIRED)), /auth_missing: Failed to authenticate/)
  assert.throws(
    () => parseReviewOutput(envelope('tool loop\nbroke')),
    /\(success\): tool loop broke$/,
  )
  const other = classifyReviewError('reviewer error envelope (success): tool loop broke', {})
  assert.equal(other.errorClass, 'review_failed')
})

test('a reviewer outage is ledgered transport_failed without an in-process re-run', async t => {
  const dir = mkdtempSync(join(tmpdir(), 'odr-quota-pmr-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  let calls = 0
  const said: string[] = []
  const { records } = await runPostMergeReview(
    {
      repo: dir,
      baseSha: 'a'.repeat(40),
      headSha: 'b'.repeat(40),
      branches: [],
      stateDir: dir,
      queueFile: '',
    },
    {
      say: m => void said.push(m),
      review: async () => {
        calls += 1
        const reason = `reviewer_outage: every reviewer route is out of quota or unavailable (local: ${QUOTA})`
        return { verdict: 'DEGRADED_ASYNC', reason, outage: true, transportError: true }
      },
    },
  )
  assert.equal(calls, 1)
  assert.equal(records.length, 1)
  assert.equal((records[0] as { errorClass?: string }).errorClass, 'transport_failed')
  assert.ok(
    said.some(l => l.includes('class=transport_failed reason=reviewer_outage:')),
    said.join('\n'),
  )
})

const SHA = 'c'.repeat(40)
const proxyDeps = (over: ReviewRouteDeps): ReviewRouteDeps => ({
  loadPool: () => [],
  authWarning: () => null,
  proxyCustody: () => ({
    ok: true,
    model: 'claude-opus-5-6',
    authEnv: { ANTHROPIC_BASE_URL: 'http://127.0.0.1:9/proxy', ANTHROPIC_AUTH_TOKEN: 'test-token' },
  }),
  ...over,
})
const router = (env: Record<string, string | undefined>, deps: ReviewRouteDeps) =>
  createReviewRouter(
    {
      env,
      claudeArgs: claudeReviewArgs(),
      killSwitchEnv: {},
      reviewed: { repoDir: '.', base: SHA, sha: SHA },
    },
    deps,
  )
const review = (s: ReturnType<typeof sandbox>, r: ReturnType<typeof router>) =>
  runReviewer({
    cwd: s.dir,
    prompt: 'p',
    promptFile: join(s.dir, 'p.md'),
    base: SHA,
    head: SHA,
    env: s.env,
    router: r,
    stallSec: 10,
    ceilingSec: 10,
  })

test('with a working standard route the reviewer runs there first, the proxy only behind it', async t => {
  const s = sandbox(t, frame(false, PASS), 0)
  const r = router(s.env, proxyDeps({ proxyOutage: () => ({ kind: 'none' }) }))
  assert.deepEqual(
    (await r.plan()).routes.map(x => x.id),
    ['local', 'proxy'],
  )
  const rr = await review(s, r)
  assert.equal(rr.ok, true)
  assert.deepEqual(s.seenRoutes(), ['standard'])
})

test('a proxy quota outage is recorded, skips the proxy, and both routes down defers naming each', async t => {
  const s = sandbox(t, frame(true, QUOTA), 1)
  // No standard login here: the proxy is the only route and answers the quota outage.
  const first = await review(s, router(s.env, proxyDeps({ authWarning: () => 'no creds' })))
  assert.equal(first.ok, false)
  assert.equal(first.outage, true)
  assert.match(first.reason, /proxy: reviewer_outage: http=503/)
  assert.match(first.reason, /local: no claude credentials/)
  assert.deepEqual(s.seenRoutes(), ['http://127.0.0.1:9/proxy'])
  assert.equal(readOutage(s.state, 'proxy').kind, 'outage')
  // The standard route is back but also out of quota; the recorded proxy outage keeps the proxy out of the plan.
  const next = router(s.env, proxyDeps({}))
  const plan = await next.plan()
  assert.deepEqual(
    plan.routes.map(x => x.id),
    ['local'],
  )
  assert.ok(
    plan.notes.some(n => n.startsWith('proxy: outage since ')),
    plan.notes.join('; '),
  )
  const second = await review(s, next)
  assert.equal(second.outage, true)
  assert.match(
    second.reason,
    /^reviewer_outage: .*local: reviewer_outage: http=503.*proxy: outage since /,
  )
  assert.deepEqual(s.seenRoutes(), ['http://127.0.0.1:9/proxy', 'standard'])
})

/*
 * One reviewer finding outside the P0/P1 + seam-rule contract (a stray `P2`, an unknown ruleId) must not erase a valid
 * P0 in the same reviewer payload: before, `parseReviewerStdout` threw for the whole payload, `reviewShard` turned that
 * into `malformed reviewer output`, and a single-shard review degraded to DEGRADED_ASYNC with exit 0.
 */
const STRAY_P0 = {
  severity: 'P0',
  ruleId: 'R2',
  file: 'scripts/a.mjs',
  line: 1,
  proof: 'wordlist authz classifier',
}
const strayPayload = (stray: Record<string, unknown>) =>
  JSON.stringify({
    verdict: 'BLOCK',
    findings: [STRAY_P0, { ...stray, file: 'scripts/a.mjs', line: 1, proof: 'nit' }],
  })

test('a stray P2 finding beside a valid P0 keeps the P0 (parser level)', () => {
  const parsed = parseReviewerStdout(strayPayload({ severity: 'P2', ruleId: 'R5' }), {
    cwd: process.cwd(),
    expectedModel: 'claude-opus-5-6',
  })
  assert.equal(parsed.reviewerVerdict, 'BLOCK')
  assert.ok(parsed.findings.some(f => f.severity === 'P0' && f.ruleId === 'R2'))
})

test('an unknown ruleId beside a valid P0 keeps the P0 (parser level)', () => {
  const parsed = parseReviewerStdout(strayPayload({ severity: 'P1', ruleId: 'R99' }), {
    cwd: process.cwd(),
    expectedModel: 'claude-opus-5-6',
  })
  assert.ok(parsed.findings.some(f => f.severity === 'P0' && f.ruleId === 'R2'))
})

test('single-shard CLI review with a P0 plus a stray P2 BLOCKs (exit 1), never DEGRADED_ASYNC', t => {
  const dir = mkdtempSync(join(tmpdir(), 'odr-stray-sev-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const bin = join(dir, 'bin')
  mkdirSync(bin)
  const frame = JSON.stringify({
    type: 'result',
    subtype: 'success',
    is_error: false,
    result: strayPayload({ severity: 'P2', ruleId: 'R5' }),
  })
  writeFileSync(join(dir, 'frame.json'), `${frame}\n`)
  writeFileSync(
    join(bin, 'claude'),
    `#!/bin/sh\ncat >/dev/null\ncat '${join(dir, 'frame.json')}'\n`,
  )
  chmodSync(join(bin, 'claude'), 0o755)
  const r = join(dir, 'repo')
  mkdirSync(join(r, 'scripts'), { recursive: true })
  const git = (...a: string[]) =>
    spawnSync('git', ['-c', 'user.email=t@t', '-c', 'user.name=t', ...a], {
      cwd: r,
      encoding: 'utf8',
    }).stdout.trim()
  git('init', '-q')
  writeFileSync(join(r, 'README'), 'x\n')
  git('add', '.')
  git('commit', '-qm', 'base')
  const base = git('rev-parse', 'HEAD')
  writeFileSync(join(r, 'scripts', 'a.mjs'), 'export const a = 1\n')
  git('add', '.')
  git('commit', '-qm', 'head')
  const head = git('rev-parse', 'HEAD')
  const host = Object.fromEntries(
    Object.entries(process.env).filter(([k]) => !k.startsWith('ANTHROPIC_')),
  )
  const run = spawnSync(
    process.execPath,
    [
      SCRIPT,
      '--base',
      base,
      '--head',
      head,
      '--cwd',
      r,
      '--json',
      '--local',
      '--queue-file',
      join(dir, 'q.json'),
    ],
    {
      cwd: r,
      encoding: 'utf8',
      env: {
        ...host,
        PATH: `${bin}:${process.env.PATH}`,
        KOVO_GATE_STATE_DIR: join(dir, 'state'),
        KOVO_OPUS_REVIEW_CMD: '',
        KOVO_OPUS_REVIEW_LOCAL: '',
        KOVO_OPUS_REVIEW_CACHE_DIR: join(dir, 'cache'),
      },
    },
  )
  const out = JSON.parse(run.stdout.trim().split('\n').pop() || '{}')
  assert.notEqual(out.verdict, 'DEGRADED_ASYNC', `P0 dropped: ${out.reason}`)
  assert.equal(out.verdict, 'BLOCK')
  assert.equal(run.status, 1, run.stderr)
})

/**
 * Folded proof (tests/opus-review-out-of-contract-p0-drop): a reviewer shard that BLOCKs on a self-declared P0 with an
 * out-of-contract ruleId must never parse into a PASS-able finding list. Either the shard fails (caller degrades to
 * DEGRADED_ASYNC, no delta anchor) or the blocker survives; silently dropping it beside a valid P1 turns BLOCK into PASS.
 */
const dropOpts = { cwd: '', expectedModel: 'claude-opus-5-6' }
const dropValidRule = SEAM_RULE_IDS[0]
const dropP1 = {
  severity: 'P1',
  ruleId: dropValidRule,
  file: 'src/a.ts',
  line: 3,
  proof: 'advisory',
}

/** Shard outcome as opus-diff-review.mjs sees it: a thrown parse is a failed (degraded) shard. */
function shardVerdict(stdout: string): 'DEGRADED_ASYNC' | 'PASS' | 'BLOCK' {
  let parsed
  try {
    parsed = parseReviewerStdout(stdout, dropOpts)
  } catch {
    return 'DEGRADED_ASYNC'
  }
  return applyOverrides(mergeShardFindings([parsed.findings]), []).verdict as 'PASS' | 'BLOCK'
}

test('reviewer BLOCK with an out-of-contract P0 beside a valid P1 never settles PASS', () => {
  const stdout = JSON.stringify({
    verdict: 'BLOCK',
    findings: [
      { severity: 'P0', ruleId: 'R99-UNKNOWN', file: 'src/b.ts', line: 9, proof: 'blocker' },
      dropP1,
    ],
  })
  assert.notEqual(shardVerdict(stdout), 'PASS', 'self-declared P0 blocker was dropped into a PASS')
})

test('reviewer BLOCK with an out-of-contract P0 beside a valid P0 still BLOCKs, never DEGRADED_ASYNC', () => {
  const stdout = JSON.stringify({
    verdict: 'BLOCK',
    findings: [
      { severity: 'P0', ruleId: 'R99-UNKNOWN', file: 'src/b.ts', line: 9, proof: 'blocker' },
      STRAY_P0,
    ],
  })
  assert.equal(
    shardVerdict(stdout),
    'BLOCK',
    'a surviving in-contract P0 was degraded to non-blocking',
  )
})

test('clean twin: reviewer PASS with a stray P2 beside a valid P1 still parses to PASS', () => {
  const stdout = JSON.stringify({
    verdict: 'PASS',
    findings: [
      { severity: 'P2', ruleId: dropValidRule, file: 'src/c.ts', line: 1, proof: 'nit' },
      dropP1,
    ],
  })
  assert.equal(shardVerdict(stdout), 'PASS')
})

test('a node without a Claude login fails over on its probe alone, and is used once it has one', async t => {
  const dir = mkdtempSync(join(tmpdir(), 'odr-login-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const { repo: repoDir, base, head } = repo(dir)
  const home = join(dir, 'home')
  mkdirSync(join(home, '.claude'), { recursive: true })
  // A Linux node: a Mac keeps its login in the keychain, so there a missing file proves nothing.
  const bin = join(dir, 'bin')
  mkdirSync(bin)
  writeFileSync(join(bin, 'uname'), '#!/bin/sh\necho Linux\n', { mode: 0o755 })
  const ssh = join(dir, 'ssh')
  // `ssh … -- host script`: the script runs here under the node's own bare env.
  writeFileSync(
    ssh,
    `#!/bin/bash\necho call >> '${dir}/calls'\nexec env -i PATH="${bin}:$PATH" HOME='${home}' sh -c "\${@: -1}"\n`,
  )
  chmodSync(ssh, 0o755)
  const node = { name: 'n1', host: 'n1', layout: { repo: repoDir } }
  const deps = {
    loadPool: () => [node],
    probe: async () => ({ nodes: [{ ...node, online: true, hasClaude: true }] }),
    select: () => ({ action: 'wait' }),
    authWarning: () => 'none',
    proxyCustody: () => ({ ok: false, reason: 'cyber-env-missing', detail: 'test' }),
  } as unknown as ReviewRouteDeps
  const setup = async () => {
    const plan = await planReviewRoutes(
      {
        env: { PATH: process.env.PATH, KOVO_SSH_BIN: ssh },
        claudeArgs: [],
        killSwitchEnv: {},
        reviewed: { repoDir, base, sha: head },
      },
      deps,
    )
    assert.deepEqual(
      plan.routes.map(r => r.id),
      ['remote:n1'],
    )
    return plan.routes[0]!.materialise()
  }
  assert.equal(await setup(), 'auth_missing: no Claude login on this node')
  assert.equal(readFileSync(join(dir, 'calls'), 'utf8'), 'call\n', 'one probe, no head shipped')
  writeFileSync(join(home, '.claude', '.credentials.json'), '{}')
  assert.equal(await setup(), null, 'logged in and holding the head: ready')
})

test('a node reviews on the login its dispatched jobs source, probed once for all shards', async t => {
  const s = sandbox(t, frame(false, PASS), 0)
  const { repo: repoDir, base, head } = repo(s.dir)
  const home = join(s.dir, 'home')
  mkdirSync(join(home, '.config', 'kovo'), { recursive: true })
  writeFileSync(
    join(home, '.config', 'kovo', 'anthropic-env.sh'),
    'export ANTHROPIC_BASE_URL=http://node-login\nexport ANTHROPIC_AUTH_TOKEN=test-token\n',
  )
  const ssh = join(s.dir, 'ssh')
  const calls = join(s.dir, 'calls')
  // Each call logs its script's kind and runs it under the node's own bare env (no login of the caller's).
  writeFileSync(
    ssh,
    `#!/bin/bash\ncase "\${@: -1}" in *kovo-review-head*) echo probe;; *) echo review;; esac >> '${calls}'\n` +
      `exec env -i PATH="$PATH" HOME='${home}' sh -c "\${@: -1}"\n`,
  )
  chmodSync(ssh, 0o755)
  const env = { ...s.env, KOVO_SSH_BIN: ssh }
  const nodes = ['n1', 'n2'].map(name => ({ name, host: name, layout: { repo: repoDir } }))
  const shared = createReviewRouter(
    { env, claudeArgs: [], killSwitchEnv: {}, reviewed: { repoDir, base, sha: head } },
    {
      loadPool: () => nodes,
      probe: async () => ({ nodes: nodes.map(n => ({ ...n, online: true, hasClaude: true })) }),
      select: () => ({ action: 'wait' }),
      authWarning: () => 'none',
      proxyCustody: () => ({ ok: false, reason: 'cyber-env-missing', detail: 'test' }),
    } as unknown as ReviewRouteDeps,
  )
  const shard = () =>
    runReviewer({
      ...{ cwd: repoDir, prompt: 'p', promptFile: join(s.dir, 'p.md'), base, head, env },
      ...{ router: shared, stallSec: 10, ceilingSec: 10 },
    })
  for (const r of await Promise.all([shard(), shard()])) assert.equal(r.ok, true, r.reason)
  assert.deepEqual(readFileSync(calls, 'utf8').trim().split('\n'), ['probe', 'review', 'review'])
  assert.deepEqual(s.seenRoutes(), ['http://node-login', 'http://node-login'])
})

/** A not yet written review queue file in its own temp dir. */
function tempQueue(t: { after: (fn: () => void) => void }): string {
  const dir = mkdtempSync(join(tmpdir(), 'odr-queue-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return join(dir, 'review-queue.json')
}

test('review queue: append keeps the legacy waves history and other keys, and bounds entries to the newest', t => {
  const file = tempQueue(t)
  assert.deepEqual(readReviewQueue(file), { version: 1, entries: [], waves: [] })
  writeFileSync(file, JSON.stringify({ waves: ['w'], note: 'kept' }))
  appendQueue(
    file,
    Array.from({ length: QUEUE_MAX_ENTRIES + 1 }, (_, i) => i),
  )
  const { entries, ...rest } = JSON.parse(readFileSync(file, 'utf8'))
  assert.deepEqual(rest, { version: 1, waves: ['w'], note: 'kept' })
  assert.equal(entries.length, QUEUE_MAX_ENTRIES)
  assert.deepEqual([entries[0], entries.at(-1)], [1, QUEUE_MAX_ENTRIES])
  assert.deepEqual(normalizeReviewQueue(['legacy']), { version: 1, entries: ['legacy'], waves: [] })
})

test('review queue: a corrupt or mis-shaped queue file is refused and never overwritten', t => {
  const file = tempQueue(t)
  for (const bad of ['{not json', 'null', '{"entries":{}}', '{"waves":1}']) {
    writeFileSync(file, bad)
    assert.throws(() => updateReviewQueue(file, () => {}), ReviewQueueFormatError)
    assert.equal(appendQueue(file, ['x']), null)
    assert.equal(readFileSync(file, 'utf8'), bad)
  }
})
