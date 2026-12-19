/**
 * Bounded on-disk dispatch state + fail-closed usage-quota policy (BL-R3-SCRIPTS-B, operator approved):
 *  - `saveOpusFindings` keeps only the newest MAX_RETAINED_OPUS_FINDINGS_FILES `kovo-opus-findings/*.json` files;
 *  - `recordKernelReviewPass` compacts the kernel-review memo to MAX_RETAINED_KERNEL_REVIEW_MEMO_RECORDS records;
 *  - an existing-but-unreadable usage snapshot fails closed to `r305_only`; an unknown tier is refused.
 * Every truncation is logged. Hermetic: temp dirs, a temp git repo with real git, injected readers.
 */
import { after, describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import {
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  utimesSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import {
  MAX_RETAINED_KERNEL_REVIEW_MEMO_RECORDS,
  kernelReviewMemoPath,
  lookupKernelReviewMemo,
  recordKernelReviewPass,
  type MemoSpawnSync,
} from '../scripts/lib/kernel-review-memo.mts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const vel = await import(
  pathToFileURL(join(REPO_ROOT, 'scripts/lib/kovo-dispatch-velocity.mjs')).href
)
const dq = await import(pathToFileURL(join(REPO_ROOT, 'scripts/lib/pool-disk-quota.mjs')).href)

const roots: string[] = []
after(() => roots.forEach(r => rmSync(r, { recursive: true, force: true })))
const tmp = (tag: string) => {
  const dir = mkdtempSync(join(tmpdir(), `kovo-retention-${tag}-`))
  roots.push(dir)
  return dir
}

describe('opus findings retention', () => {
  const finding = { severity: 'P0', ruleId: 'R1', file: 'a.ts', line: 1, proof: 'p', edge: 'e' }

  it('prunes the oldest findings files beyond the cap, keeps the new one and non-json files', () => {
    const kt = tmp('opus')
    const env = { KOVO_TMPDIR: kt, TMPDIR: kt }
    const probe = vel.saveOpusFindings('agents/probe', [finding], { env, now: () => 1 })
    assert.ok(probe, 'probe save must succeed')
    const dir = dirname(probe)
    rmSync(probe)
    const max: number = vel.MAX_RETAINED_OPUS_FINDINGS_FILES
    const extra = 5
    for (let i = 0; i < max + extra; i++) {
      const p = join(dir, `agents_old-${i}.json`)
      writeFileSync(p, '{}\n')
      const t = new Date(Date.UTC(2026, 0, 1, 0, 0, i))
      utimesSync(p, t, t)
    }
    writeFileSync(join(dir, 'README.txt'), 'not a findings file\n')
    const said: string[] = []
    const path = vel.saveOpusFindings('agents/new', [finding], {
      env,
      say: (l: string) => said.push(l),
      now: () => 2,
    })
    const json = readdirSync(dir).filter(n => n.endsWith('.json'))
    assert.equal(json.length, max)
    assert.ok(json.includes('agents_new-2.json'), 'the just-written file survives')
    for (let i = 0; i <= extra; i++)
      assert.ok(!json.includes(`agents_old-${i}.json`), `old-${i} pruned`)
    assert.ok(json.includes(`agents_old-${extra + 1}.json`))
    assert.ok(readdirSync(dir).includes('README.txt'))
    assert.ok(
      said.some(l =>
        l.startsWith(
          `[kovo-dispatch] OPUS_FINDINGS_PRUNED dir=${dir} removed=${extra + 1} retained=${max}`,
        ),
      ),
      said.join('\n'),
    )
    assert.deepEqual(JSON.parse(readFileSync(path, 'utf8')).branch, 'agents/new')
  })

  it('logs nothing when the directory is under the cap', () => {
    const kt = tmp('opus-small')
    const said: string[] = []
    const path = vel.saveOpusFindings('agents/x', [finding], {
      env: { KOVO_TMPDIR: kt, TMPDIR: kt },
      say: (l: string) => said.push(l),
    })
    assert.ok(path)
    assert.deepEqual(said, [])
  })
})

describe('kernel review memo retention', () => {
  const K1 = 'src/server/evidence-provenance.ts'
  const MANIFEST = 'scripts/kernel-manifest.json'

  function repoWithReviewedBranch() {
    const root = tmp('memo')
    const repo = join(root, 'repo')
    mkdirSync(join(repo, 'src/server'), { recursive: true })
    mkdirSync(join(repo, 'scripts'), { recursive: true })
    const env: NodeJS.ProcessEnv = {
      ...process.env,
      GIT_AUTHOR_NAME: 'memo-test',
      GIT_AUTHOR_EMAIL: 'memo@test.local',
      GIT_COMMITTER_NAME: 'memo-test',
      GIT_COMMITTER_EMAIL: 'memo@test.local',
      GIT_CONFIG_GLOBAL: '/dev/null',
      GIT_CONFIG_NOSYSTEM: '1',
      KOVO_GATE_STATE_DIR: join(root, 'state'),
    }
    for (const k of ['GIT_DIR', 'GIT_WORK_TREE', 'GIT_INDEX_FILE']) delete env[k]
    const git = (...args: string[]) => {
      const r = spawnSync('git', ['-C', repo, ...args], { env, encoding: 'utf8' })
      assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    }
    git('init', '-q', '-b', 'main')
    writeFileSync(join(repo, MANIFEST), JSON.stringify({ files: [K1] }))
    writeFileSync(join(repo, K1), "export const a = 'base'\n")
    git('add', '-A')
    git('commit', '-q', '-m', 'base')
    git('checkout', '-q', '-b', 'agents/feat')
    writeFileSync(join(repo, K1), "export const a = 'feat'\n")
    git('commit', '-q', '-am', 'feat\n\nReviewed-by: claude-opus-5-5 retention-case')
    const run: MemoSpawnSync = (cmd, args, opts) => spawnSync(cmd, args, { ...opts, env })
    return {
      env,
      ctx: {
        repoRoot: repo,
        branch: 'agents/feat',
        base: 'main',
        env,
        spawnSync: run,
        kernel: new Set([K1]),
      },
    }
  }

  it('compacts an over-cap memo to the newest valid records (dropping malformed lines) and still hits', () => {
    const { env, ctx } = repoWithReviewedBranch()
    const path = kernelReviewMemoPath(env)
    mkdirSync(dirname(path), { recursive: true })
    const old = (i: number) =>
      JSON.stringify({
        fingerprint: `f${i}`,
        branch: 'agents/old',
        headSha: 'h',
        reviewerId: 'r',
        ts: `t${i}`,
      })
    const seeded = Array.from({ length: MAX_RETAINED_KERNEL_REVIEW_MEMO_RECORDS + 3 }, (_, i) =>
      old(i),
    )
    seeded.splice(2, 0, 'not json', '{"fingerprint":""}')
    writeFileSync(path, `${seeded.join('\n')}\n`, { mode: 0o600 })
    const warned: string[] = []
    const res = recordKernelReviewPass(
      ctx,
      () => new Date('2026-12-10T00:00:00Z'),
      l => warned.push(l),
    )
    assert.equal(res.kind, 'recorded')
    const lines = readFileSync(path, 'utf8').trim().split('\n')
    assert.equal(lines.length, MAX_RETAINED_KERNEL_REVIEW_MEMO_RECORDS)
    assert.equal(JSON.parse(lines.at(-1)!).branch, 'agents/feat', 'the new record is retained last')
    assert.equal(
      JSON.parse(lines[0]!).fingerprint,
      'f4',
      'the oldest valid records are dropped first',
    )
    assert.ok(
      warned.some(l =>
        l.startsWith(
          `[kovo-dispatch] KERNEL_REVIEW_MEMO_PRUNED path=${path} dropped=6 malformed=2 ` +
            `retained=${MAX_RETAINED_KERNEL_REVIEW_MEMO_RECORDS}`,
        ),
      ),
      warned.join('\n'),
    )
    assert.equal(lookupKernelReviewMemo(ctx).kind, 'hit')
  })

  it('leaves an under-cap memo untouched and silent', () => {
    const { env, ctx } = repoWithReviewedBranch()
    const warned: string[] = []
    assert.equal(recordKernelReviewPass(ctx, undefined, l => warned.push(l)).kind, 'recorded')
    assert.equal(readFileSync(kernelReviewMemoPath(env), 'utf8').trim().split('\n').length, 1)
    assert.deepEqual(warned, [])
  })
})

describe('usage-quota fail-closed policy', () => {
  const read = (contents: string | null, readFile?: () => string) => {
    const dir = tmp('quota')
    if (contents !== null) writeFileSync(join(dir, 'usage-quota.json'), contents)
    return dq.readUsageQuota({ env: { KOVO_STATE_DIR: dir }, ...(readFile ? { readFile } : {}) })
  }

  it('fails closed to r305_only on a present-but-corrupt, non-object, or unreadable snapshot', () => {
    for (const body of ['{"groups": [', 'null', '[]', '42']) {
      const q = read(body)
      assert.equal(q.tier, 'r305_only', body)
      assert.equal(q.source, 'unreadable', body)
    }
    const eacces = read(null, () => {
      throw Object.assign(new Error('denied'), { code: 'EACCES' })
    })
    assert.deepEqual([eacces.tier, eacces.source], ['r305_only', 'unreadable'])
    const gated = dq.quotaAdmission({ jobKind: 'coding-worker', lane: 'standard', quota: eacces })
    assert.deepEqual([gated.ok, gated.reason], [false, 'quota_r305_only'])
    assert.equal(
      dq.quotaAdmission({ jobKind: 'coding-worker', lane: 'r305-review', quota: eacces }).ok,
      true,
      'lane 0 reviews survive the fail-closed tier',
    )
  })

  it('an absent snapshot or a tracker-marked unavailable one stays advisory (full)', () => {
    assert.deepEqual([read(null).tier, read(null).source], ['full', 'missing'])
    const unavailable = read(JSON.stringify({ available: false }))
    assert.deepEqual([unavailable.tier, unavailable.source], ['full', 'unavailable'])
  })

  it('refuses Claude kinds under an unknown tier but never gates non-Claude kinds', () => {
    const quota = { tier: 'bogus' }
    const r = dq.quotaAdmission({ jobKind: 'coding-worker', lane: 'r305-review', quota })
    assert.deepEqual([r.ok, r.gated, r.reason], [false, true, 'unknown_tier'])
    assert.equal(dq.quotaAdmission({ jobKind: 'flash-scan', lane: 'standard', quota }).ok, true)
  })
})
