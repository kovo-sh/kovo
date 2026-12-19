// ENCODE-SPRINT-PRACTICES c: the train regenerates the derived ratchet baselines (bl-heuristic + unwired) through the
// ONE generated-JSON registry, shrink-only (never at enqueue: ENQUEUE-AUTOFIX-ATTEST). A regen that would add a key or
// raise a count fails a train merge closed (ledgered ratchet-growth for `merge-queue-daemon.mjs --status`); a conflict
// keeps both sides' ticketed unwired adds; a DAG lease naming an autofix-owned file is refused. Hermetic temp git
// repos, the real resolver CLI and the real DAG validator; generators are argv stubs.
import { describe, it, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { BL_HEURISTIC_BASELINE_REL } from '../scripts/lib/bl-audit-debt.mts'
import { AUTOFIX_OWNED_LEASE_PATHS } from '../scripts/lib/dispatch-lease-rules.mts'
import { readDispatchRejections } from '../scripts/lib/merge-queue-silent-failures.mts'
import {
  generatedJsonRegenCommands,
  isGeneratedJsonOnlyConflict,
  regenTriggeredBy,
} from '../scripts/lib/merge-train-manifest-conflict.mts'
import { ratchetRegenVerdict } from '../scripts/lib/ratchet-regen-fence.mts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const HELPER = join(ROOT, 'scripts/lib/merge-train-manifest-conflict.mts')
const BL = 'scripts/bl-heuristic-baseline.json'
const UNWIRED = 'scripts/unwired-baseline.json'
const { orderConcurrentLeases } = (await import(
  new URL('../scripts/lib/kovo-dispatch-dag-lease.mjs', import.meta.url).href
)) as {
  orderConcurrentLeases(nodes: unknown[], err: ErrorConstructor, ctx: object): unknown
}

const json = (v: unknown) => `${JSON.stringify(v, null, 2)}\n`
/** A bl-heuristic baseline whose only cluster is `<root>` (the fence is structural; the schema is not re-checked). */
const bl = (hits: Record<string, number>) => {
  const n = Object.values(hits).reduce((a, b) => a + b, 0)
  const counts = { regexHits: n, wordlistSets: 0 }
  const files = { regexHits: hits, wordlistSets: {} }
  return json({
    schema: 'kovo.bl-heuristic-baseline/v1',
    root: 'src/server',
    total: counts,
    subdirs: { '<root>': counts },
    files,
  })
}
const ta = (key: string) => ({
  key,
  owner: 'o',
  ticket: `T-${key.split('::')[1]}`,
  expires: '2099-01-01',
})
const unwired = (exports: string[], ticketed: string[] = []) =>
  json({
    version: 1,
    allowedCycles: [],
    keepUnwired: [],
    baselinedExports: exports,
    ...(ticketed.length ? { ticketedAdditions: ticketed.map(ta) } : {}),
  })
/** Generator stub: write `body` to `path` (cwd = the tree the row runs on). */
const writes = (path: string, body: string) =>
  JSON.stringify([
    process.execPath,
    '-e',
    `require('fs').writeFileSync(${JSON.stringify(path)}, ${JSON.stringify(body)})`,
  ])
/** Generator stub: edit the unwired baseline's `baselinedExports` in place (`drop` removed, `add` appended). */
const editsExports = (drop: string[], add: string[]) =>
  JSON.stringify([
    process.execPath,
    '-e',
    `const fs = require('fs'); const p = ${JSON.stringify(UNWIRED)}; const d = JSON.parse(fs.readFileSync(p, 'utf8'));` +
      `d.baselinedExports = d.baselinedExports.filter(k => !${JSON.stringify(drop)}.includes(k))` +
      `.concat(${JSON.stringify(add)}).sort(); fs.writeFileSync(p, JSON.stringify(d, null, 2) + '\\n')`,
  ])

type Files = Record<string, string>
function repoFixture(t: TestContext, main: Files) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-train-regen-ratchets-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const repo = join(dir, 'repo')
  mkdirSync(repo)
  const env: Record<string, string | undefined> = {
    ...process.env,
    GIT_AUTHOR_NAME: 't',
    GIT_AUTHOR_EMAIL: 't@t.local',
    GIT_COMMITTER_NAME: 't',
    GIT_COMMITTER_EMAIL: 't@t.local',
    GIT_CONFIG_GLOBAL: '/dev/null',
    GIT_CONFIG_NOSYSTEM: '1',
    KOVO_TMPDIR: join(dir, 'kovo-tmp'),
    KOVO_GATE_STATE_DIR: join(dir, 'gate-state'),
  }
  const git = (cwd: string, ...args: string[]) =>
    execFileSync('git', args, { cwd, encoding: 'utf8', env }).trim()
  const commit = (files: Files, msg: string) => {
    for (const [f, body] of Object.entries(files)) {
      mkdirSync(dirname(join(repo, f)), { recursive: true })
      writeFileSync(join(repo, f), body)
    }
    git(repo, 'add', '-A')
    git(repo, 'commit', '-q', '-m', msg)
    return git(repo, 'rev-parse', 'HEAD')
  }
  git(repo, 'init', '-q', '-b', 'main')
  commit(main, 'base')
  /** `agents/<name>` forked from main with `files` committed; main stays checked out. */
  const branch = (name: string, files: Files) => {
    git(repo, 'checkout', '-q', '-b', `agents/${name}`, 'main')
    const tip = commit(files, name)
    git(repo, 'checkout', '-q', 'main')
    return tip
  }
  const ledger = () => readDispatchRejections(env.KOVO_GATE_STATE_DIR!, Date.now()).list
  return { dir, repo, env, git, commit, branch, ledger }
}

describe('registry rows for the derived ratchet baselines', () => {
  it('bl-heuristic: a shrink-only regen of the ratchet file, fed by its scan root', () => {
    const rows = generatedJsonRegenCommands({})
    const row = rows.find(r => r.path === BL_HEURISTIC_BASELINE_REL)!
    assert.ok(row, 'the ratchet baseline is a regen row')
    assert.deepEqual(row.argv.slice(-2), [
      'scripts/check-bl-heuristic-ratchet.mts',
      '--write-baseline',
    ])
    assert.equal(row.fence, 'shrink-only')
    const committed = JSON.parse(readFileSync(join(ROOT, BL_HEURISTIC_BASELINE_REL), 'utf8')) as {
      root: string
    }
    assert.deepEqual(row.inputs, [committed.root], 'inputs = the scan root the ratchet records')
    assert.equal(regenTriggeredBy(row, `${committed.root}/kernel/a.ts`), true)
    assert.equal(regenTriggeredBy(row, 'src/client/a.ts'), false)
    assert.equal(isGeneratedJsonOnlyConflict([BL, UNWIRED]), true)
  })

  it('unwired: removal-only (never --allow-add-with-ticket), fed by check-unwired.ts scan dirs', () => {
    const row = generatedJsonRegenCommands({}).find(r => r.path === UNWIRED)!
    assert.deepEqual(row.argv.slice(-2), ['scripts/check-unwired.ts', '--write-baseline'])
    assert.equal(row.argv.includes('--allow-add-with-ticket'), false)
    assert.equal(row.fence, 'shrink-only')
    assert.deepEqual(row.inputs, ['src', 'scripts', 'worker', 'tests'])
  })
})

describe('ratchetRegenVerdict: per-key shrink-only fence', () => {
  const pre = bl({ 'a.ts': 3, 'b.ts': 1 })
  it('a lowered count or a removed key passes', () => {
    assert.deepEqual(ratchetRegenVerdict(bl({ 'b.ts': 1 }), pre, pre), { kind: 'shrink-only' })
    assert.deepEqual(ratchetRegenVerdict(bl({ 'a.ts': 2, 'b.ts': 1 }), pre, pre), {
      kind: 'shrink-only',
    })
  })
  it('a raised count or a new key over the pre-regen copy rejects', () => {
    const v = ratchetRegenVerdict(bl({ 'a.ts': 4, 'b.ts': 1 }), pre, pre)
    assert.equal(v.kind, 'growth')
    assert.ok(
      v.kind === 'growth' && v.growth.includes('pre-regen: files regexHits a.ts 3 -> 4'),
      JSON.stringify(v),
    )
    const added = ratchetRegenVerdict(bl({ 'a.ts': 3, 'b.ts': 1, 'c.ts': 0 }), pre, pre)
    assert.ok(added.kind === 'growth' && added.growth.includes('pre-regen: +files regexHits c.ts'))
  })
  it('growth the branch carried over its base copy rejects even when the regen kept it', () => {
    const raised = bl({ 'a.ts': 5, 'b.ts': 1 })
    const v = ratchetRegenVerdict(raised, raised, pre)
    assert.ok(
      v.kind === 'growth' && v.growth.includes('base: files regexHits a.ts 3 -> 5'),
      JSON.stringify(v),
    )
    const missing = ratchetRegenVerdict(pre, pre, null)
    assert.ok(
      missing.kind === 'growth' && missing.growth.some(l => l.startsWith('base: +')),
      'no base copy',
    )
  })
  it('a ticketed unwired add is reviewed history vs the base copy, never a generator add', () => {
    const base = unwired(['src/a.ts::old'])
    const withTicket = unwired(['src/a.ts::k', 'src/a.ts::old'], ['src/a.ts::k'])
    assert.deepEqual(ratchetRegenVerdict(withTicket, withTicket, base), { kind: 'shrink-only' })
    const bare = unwired(['src/a.ts::k', 'src/a.ts::old'])
    const v = ratchetRegenVerdict(bare, bare, base)
    assert.ok(
      v.kind === 'growth' && v.growth.includes('base: +baselinedExports ="src/a.ts::k"'),
      JSON.stringify(v),
    )
    const fromGenerator = ratchetRegenVerdict(withTicket, base, base)
    assert.ok(
      fromGenerator.kind === 'growth' &&
        fromGenerator.growth.some(l => l.startsWith('pre-regen: +')),
    )
  })
})

describe('merge train: unwired baseline conflict', { concurrency: 1 }, () => {
  const OLD = 'src/server/a.ts::old'
  const GONE = 'src/server/z.ts::gone'
  const KX = 'src/server/x.ts::kx'
  const KM = 'src/server/m.ts::km'

  /** Conflicted merge of agents/x onto main in a worktree, then the real resolver CLI (merge-stream.sh's call). */
  function conflictAndResolve(t: TestContext, regen: string) {
    const f = repoFixture(t, { [UNWIRED]: unwired([GONE, OLD], [OLD]), 'a.ts': 'a\n' })
    const branchSha = f.branch('x', { [UNWIRED]: unwired([GONE, OLD, KX], [OLD, KX]) })
    const base = f.commit({ [UNWIRED]: unwired([GONE, KM, OLD], [KM, OLD]) }, 'main side')
    const wt = join(f.dir, 'wt')
    f.git(f.repo, 'worktree', 'add', '-q', '--detach', wt, base)
    const m = spawnSync('git', ['merge', '--no-edit', '-q', branchSha], {
      cwd: wt,
      encoding: 'utf8',
      env: f.env,
    })
    assert.notEqual(m.status, 0, 'fixture merge must conflict')
    const env = {
      ...f.env,
      KOVO_MANIFEST_UNWIRED_REGEN_CMD: regen,
      KOVO_MANIFEST_UNWIRED_CHECK_CMD: JSON.stringify([process.execPath, '-e', '']),
      KOVO_MANIFEST_REVIEW_CMD: JSON.stringify([process.execPath, '-e', '', '--']),
    }
    const args = [
      HELPER,
      '--worktree',
      wt,
      '--base',
      base,
      '--branch',
      'agents/x',
      '--deps-source',
      f.repo,
    ]
    const r = spawnSync(process.execPath, args, { cwd: wt, encoding: 'utf8', env })
    return { f, r, wt, base }
  }

  it('two sides with distinct ticketed adds keep both; the regen prunes what the merged tree resolved', t => {
    const { f, r, wt } = conflictAndResolve(t, editsExports([GONE], []))
    assert.equal(r.status, 0, r.stderr)
    assert.match(
      r.stderr,
      new RegExp(`MANIFEST_AUTO_REGEN agents/x ${r.stdout.trim()} resolved=${UNWIRED}`),
    )
    const doc = JSON.parse(readFileSync(join(wt, UNWIRED), 'utf8')) as {
      baselinedExports: string[]
      ticketedAdditions: Array<{ key: string }>
    }
    assert.deepEqual(doc.baselinedExports, [KM, OLD, KX].sort())
    assert.deepEqual(doc.ticketedAdditions.map(e => e.key).sort(), [KM, OLD, KX].sort())
    assert.equal(f.git(wt, 'status', '--porcelain', '--untracked-files=no'), '')
    assert.deepEqual(f.ledger(), [])
  })

  it('a regen adding an unticketed export rejects the merge (worktree reset to base) and is ledgered', t => {
    const { f, r, wt, base } = conflictAndResolve(t, editsExports([], ['src/server/q.ts::sneak']))
    assert.equal(r.status, 1)
    assert.match(
      r.stderr,
      /MANIFEST_AUTO_REGEN_REJECTED agents\/x \(resolve scripts\/unwired-baseline\.json: ratchet-growth: scripts\/unwired-baseline\.json: pre-regen: \+baselinedExports ="src\/server\/q\.ts::sneak"/,
    )
    assert.equal(f.git(wt, 'rev-parse', 'HEAD'), base)
    const [rec] = f.ledger()
    assert.equal(rec!.record.where, 'merge-train')
    assert.equal(rec!.record.reason, 'ratchet-growth')
    assert.equal(existsSync(join(wt, '.git', 'MERGE_HEAD')), false)
  })
})

describe('DAG validation refuses a lease naming an autofix-owned file', () => {
  const node = (id: string, lease: string[]) => ({
    id,
    dependsOn: [],
    lease,
    job: { stream: id, mode: 'implement' },
  })
  const ctx = { repoRoot: ROOT, env: { NODE_TEST_CONTEXT: '1' }, say: () => {} }

  it('every owned file, literal or ./-prefixed, is refused with a pointer at the autofix', () => {
    assert.deepEqual([...AUTOFIX_OWNED_LEASE_PATHS].sort(), [
      'scripts/bl-heuristic-baseline.json',
      'scripts/fast-test-timings.json',
      'scripts/kernel-manifest.json',
      'scripts/unwired-baseline.json',
    ])
    for (const owned of AUTOFIX_OWNED_LEASE_PATHS) {
      for (const entry of [owned, ` ./${owned}`]) {
        assert.throws(
          () => orderConcurrentLeases([node('w', ['src/server/foo.ts', entry])], Error, ctx),
          /--dag: job w leases .*: ENQUEUE_AUTOFIX \(scripts\/lib\/enqueue-autofix\.mts\) and the merge train regenerate it/,
          entry,
        )
      }
    }
  })

  it('a glob that merely covers one is no claim', () => {
    assert.doesNotThrow(() => orderConcurrentLeases([node('w', ['scripts/*.json'])], Error, ctx))
  })
})
