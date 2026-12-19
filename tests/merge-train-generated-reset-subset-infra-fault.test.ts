/**
 * merge-train-generated-reset.mts `fenceReset` (QA baba2828c P1): the shrink-only subset check's status goes through
 * the ONE shell-status verdict map (merge-infra-verdict `gateVerdict`). 75 (INFRA_FAULT_EXIT: e.g. a remote run whose
 * nonce exit line never arrived) and 126 / 127 name no verdict: an infra fault (exit 75, tip unchanged, no baseline
 * write, no `ratchet-growth` blame row). Exit 1 is still the check's verdict: growth refused + blame row.
 * Real CLI on a hermetic temp git repo; generator + check are `envKey` stubs on the local route (KOVO_POOL_OFF).
 */
import { test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const CLI = join(ROOT, 'scripts', 'lib', 'merge-train-generated-reset.mts')
const UNWIRED = 'scripts/unwired-baseline.json'
const json = (v: unknown) => `${JSON.stringify(v, null, 2)}\n`
const baseline = (exports: string[]) =>
  json({ version: 1, baselinedExports: exports, ticketedAdditions: [], allowedCycles: [] })

/** regen: prunes resolved exports and re-emits a grandfathered cycle (growth); check: exits CHECK_RC. */
const STUB = `
const fs = require('fs')
const [mode, rc] = process.argv.slice(2)
if (mode === 'check') { console.error('subset check exit ' + rc); process.exit(Number(rc)) }
const live = fs.readFileSync('src/exports.txt', 'utf8').split('\\n').filter(Boolean)
const b = JSON.parse(fs.readFileSync('${UNWIRED}', 'utf8'))
b.baselinedExports = b.baselinedExports.filter((k) => live.includes(k))
b.allowedCycles = ['src/x.ts -> src/y.ts -> src/x.ts']
fs.writeFileSync('${UNWIRED}', JSON.stringify(b, null, 2) + '\\n')
`

function run(t: TestContext, checkRc: number) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-mtgr-subset-fault-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const repo = join(dir, 'repo')
  mkdirSync(join(repo, 'scripts'), { recursive: true })
  mkdirSync(join(repo, 'src'))
  const stub = join(dir, 'stub.cjs')
  writeFileSync(stub, STUB)
  const env: Record<string, string | undefined> = {
    ...process.env,
    GIT_AUTHOR_NAME: 't',
    GIT_AUTHOR_EMAIL: 't@t.local',
    GIT_COMMITTER_NAME: 't',
    GIT_COMMITTER_EMAIL: 't@t.local',
    GIT_CONFIG_GLOBAL: '/dev/null',
    GIT_CONFIG_NOSYSTEM: '1',
    KOVO_POOL_OFF: '1',
    KOVO_TMPDIR: join(dir, 'kovo-tmp'),
    KOVO_STATE_DIR: join(dir, 'state'),
    KOVO_GATE_STATE_DIR: join(dir, 'gate'),
    KOVO_MANIFEST_UNWIRED_REGEN_CMD: JSON.stringify([process.execPath, stub, 'regen']),
    KOVO_MANIFEST_UNWIRED_CHECK_CMD: JSON.stringify([
      process.execPath,
      stub,
      'check',
      String(checkRc),
    ]),
  }
  const git = (...args: string[]) => {
    const r = spawnSync('git', args, { cwd: repo, encoding: 'utf8', env })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  const commit = (files: Record<string, string>, msg: string) => {
    for (const [f, body] of Object.entries(files)) writeFileSync(join(repo, f), body)
    git('add', '-A')
    git('commit', '-q', '-m', msg)
    return git('rev-parse', 'HEAD')
  }
  git('init', '-q', '-b', 'main')
  const base = commit(
    {
      [UNWIRED]: baseline(['src/a.ts::a', 'src/b.ts::b']),
      'src/exports.txt': 'src/a.ts::a\nsrc/b.ts::b\n',
    },
    'base',
  )
  const tip = commit(
    { [UNWIRED]: baseline(['src/a.ts::a']), 'src/exports.txt': 'src/a.ts::a\n' },
    'prune',
  )
  const args = [CLI, '--repo', repo, '--base', base, '--tip', tip, '--branch', 'agents/prune']
  const r = spawnSync(process.execPath, args, { cwd: repo, encoding: 'utf8', env })
  const ledgerFile = join(dir, 'gate', 'dispatch-rejections.jsonl')
  const ledger = existsSync(ledgerFile)
    ? readFileSync(ledgerFile, 'utf8')
        .split('\n')
        .filter(Boolean)
        .map(l => JSON.parse(l) as { reason: string })
    : []
  return {
    r,
    base,
    tip,
    out: r.stdout.trim(),
    ledger,
    show: (rev: string) => git('show', `${rev}:${UNWIRED}`),
  }
}

for (const rc of [75, 126, 127])
  test(`subset check exit ${rc} is an infra fault: no verdict, no blame row, no baseline write`, t => {
    const f = run(t, rc)
    assert.equal(f.r.status, 75, f.r.stderr)
    assert.equal(f.out, f.tip, 'the composed tip is unchanged (no baseline written back)')
    assert.match(f.r.stderr, /GENERATED_RESET_FAILED path=scripts\/unwired-baseline\.json reason=/)
    assert.doesNotMatch(f.r.stderr, /GENERATED_RESET_RATCHET_REFUSED|ratchet-growth/)
    assert.deepEqual(
      f.ledger.filter(l => l.reason === 'ratchet-growth'),
      [],
      'no ratchet-growth blame row',
    )
  })

test('clean twin: subset check exit 1 is the verdict: growth refused, reset copy kept, blame row', t => {
  const f = run(t, 1)
  assert.equal(f.r.status, 0, f.r.stderr)
  assert.match(
    f.r.stderr,
    /GENERATED_RESET_RATCHET_REFUSED path=scripts\/unwired-baseline\.json reason=ratchet-growth: /,
  )
  assert.notEqual(f.out, f.tip)
  assert.equal(f.show(f.out), f.show(f.base), 'the reset (base) copy is kept')
  assert.deepEqual(
    f.ledger.map(l => l.reason),
    ['ratchet-growth'],
  )
})
