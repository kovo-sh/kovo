/**
 * Real-process guards: the arbitrary-caps, legacy-`.mjs`, unwired-export, security-optional and handle-teardown
 * ratchets refuse a branch that raises its own committed baseline relative to `KOVO_GATE_BASE_REF`
 * (`scripts/lib/ratchet-base-compare.ts`), and the arbitrary-caps `scripts/` scope scans `.mts` / `.cts` sources
 * (one-time bootstrap for a base baseline without `scriptExts`), never `.d.mts` declarations.
 * check-unwired also fails on repeated baseline entries (set-merged JSON) and `--write-baseline` dedupes them.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { copyFileSync, mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'

import {
  compareBaselineToBase,
  parseBaseline,
  runArbitraryCapsCheck,
} from '../scripts/check-no-arbitrary-caps.ts'
import { loadUnwiredBaseline, raisedUnwiredBaseline } from '../scripts/check-unwired.ts'
import { EMPTY_MOVE_LEDGER } from '../scripts/lib/path-aliases.ts'

const REPO_ROOT = resolve(fileURLToPath(new URL('..', import.meta.url)))
const script = (name: string): string => join(REPO_ROOT, 'scripts', name)

// Scratch repos never contain the gate's base commit, and git must not follow an outer repo's GIT_* overrides.
const CLEAN_ENV: NodeJS.ProcessEnv = Object.fromEntries(
  Object.entries(process.env).filter(([k]) => k !== 'KOVO_GATE_BASE_REF' && !k.startsWith('GIT_')),
)

function scratch(t: { after: (fn: () => void) => void }, files: Record<string, string>): string {
  const root = mkdtempSync(join(tmpdir(), 'kovo-ratchet-base-gates-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  put(root, files)
  return root
}

function put(root: string, files: Record<string, string>): void {
  for (const [rel, text] of Object.entries(files)) {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    writeFileSync(join(root, rel), text)
  }
}

function git(root: string, ...args: string[]): void {
  const identity = [
    '-c',
    'user.name=ratchet',
    '-c',
    'user.email=ratchet@example.invalid',
    '-c',
    'commit.gpgsign=false',
  ]
  const r = spawnSync('git', [...identity, ...args], {
    cwd: root,
    env: CLEAN_ENV,
    encoding: 'utf8',
  })
  assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
}

function commitAll(root: string, message: string): void {
  git(root, 'add', '-A')
  git(root, 'commit', '-q', '--no-verify', '-m', message)
}

function run(argv: readonly string[], baseRef?: string): { code: number | null; out: string } {
  const env = baseRef === undefined ? CLEAN_ENV : { ...CLEAN_ENV, KOVO_GATE_BASE_REF: baseRef }
  const r = spawnSync(process.execPath, argv, { env, encoding: 'utf8', timeout: 30_000 })
  return { code: r.status, out: `${r.stdout}${r.stderr}` }
}

const json = (v: unknown): string => `${JSON.stringify(v, null, 2)}\n`
const capsBaseline = (files: Record<string, Record<string, number>>, scriptExts?: string[]) =>
  json({
    version: 1,
    scopes: ['src/server', 'scripts'],
    ...(scriptExts ? { scriptExts } : {}),
    files,
  })
const teardownBaseline = (spawns: Record<string, number>) =>
  json({ 'HT-SERVER': {}, 'HT-SPAWN': spawns, 'HT-TIMER': {} })
const unwiredBaseline = (baselinedExports: string[], allowedCycles: string[] = []) =>
  json({ version: 1, allowedCycles, keepUnwired: [], baselinedExports })

test('arbitrary-caps scans scripts/**/*.mts (not .d.mts); a pre-scriptExts base bootstraps them once, then down-only', t => {
  const root = scratch(t, {
    'src/server/a.ts': 'export const ok = 1\n',
    'scripts/lib/new.mts': 'export const MAX_FOO = 3\nexport const MAX_BUFFER = 64 << 20\n',
    'scripts/lib/types.d.mts': 'export declare const MAX_DECL: 3\n',
    'scripts/arbitrary-caps-baseline.json': capsBaseline({}),
  })
  const report = runArbitraryCapsCheck(root, parseBaseline(capsBaseline({}), 'fixture'))
  assert.deepEqual(
    report.counts,
    { 'scripts/lib/new.mts': { 'COUNT-CAP-CONST': 2 } },
    'shift-built caps count; .d.mts skipped',
  )
  assert.equal(report.ok, false)

  git(root, 'init', '-q')
  commitAll(root, 'base without scriptExts')
  git(root, 'tag', 'base')
  put(root, {
    'scripts/arbitrary-caps-baseline.json': capsBaseline(
      { 'scripts/lib/new.mts': { 'COUNT-CAP-CONST': 2 } },
      ['ts', 'mts', 'cts', 'mjs'],
    ),
  })
  commitAll(root, 'bootstrap .mts')
  const caps = [script('check-no-arbitrary-caps.ts'), '--root', root]
  const boot = run(caps, 'base')
  assert.equal(boot.code, 0, boot.out)
  git(root, 'tag', 'booted')

  put(root, {
    'scripts/lib/other.mts': 'export const MAX_BAR = 1\n',
    'scripts/arbitrary-caps-baseline.json': capsBaseline(
      {
        'scripts/lib/new.mts': { 'COUNT-CAP-CONST': 2 },
        'scripts/lib/other.mts': { 'COUNT-CAP-CONST': 1 },
      },
      ['ts', 'mts', 'cts', 'mjs'],
    ),
  })
  commitAll(root, 'inflate')
  assert.equal(
    run(caps).code,
    0,
    'without a base ref the self-raised baseline passes (the blind spot)',
  )
  const raised = run(caps, 'booted')
  assert.equal(raised.code, 1, raised.out)
  assert.match(
    raised.out,
    /baseline raised above booted: scripts\/lib\/other\.mts COUNT-CAP-CONST 0 -> 1/,
  )

  const booted = parseBaseline(capsBaseline({}, ['ts', 'mts', 'cts', 'mjs']), 'booted')
  assert.deepEqual(compareBaselineToBase(booted, parseBaseline(capsBaseline({}), 'legacy')), [
    'scripts extension .mts dropped',
    'scripts extension .cts dropped',
  ])
})

test('legacy-.mjs, handle-teardown and unwired ratchets refuse a self-raised baseline vs KOVO_GATE_BASE_REF', t => {
  const root = scratch(t, {
    'src/server/a.ts': 'export const ok = 1\n',
    'scripts/old.mjs': '',
    'scripts/mjs-legacy-baseline.json': json({
      version: 1,
      generator: 't',
      description: 't',
      files: ['scripts/old.mjs'],
    }),
    'scripts/handle-teardown-baseline.json': teardownBaseline({}),
    'scripts/unwired-baseline.json': unwiredBaseline([]),
  })
  git(root, 'init', '-q')
  commitAll(root, 'base')
  git(root, 'tag', 'base')
  const mjs = [script('check-no-new-mjs.mts'), '--root', root]
  const teardown = [script('check-handle-teardown.ts'), '--root', root]
  const unwired = [script('check-unwired.ts'), '--root', root]
  assert.equal(run(mjs, 'base').code, 0)
  assert.equal(run(teardown, 'base').code, 0)

  put(root, {
    'scripts/new.mjs': '',
    'scripts/mjs-legacy-baseline.json': json({
      version: 1,
      generator: 't',
      description: 't',
      files: ['scripts/new.mjs', 'scripts/old.mjs'],
    }),
    'tests/leak.test.ts': "import { spawn } from 'node:child_process'\nspawn('true')\n",
    'scripts/handle-teardown-baseline.json': teardownBaseline({ 'tests/leak.test.ts': 1 }),
    'scripts/unwired-baseline.json': unwiredBaseline(
      ['src/server/a.ts::dead'],
      ['src/server/a.ts -> src/server/b.ts -> src/server/a.ts'],
    ),
  })
  commitAll(root, 'inflate')
  assert.equal(
    run(mjs).code,
    0,
    'without a base ref the self-raised .mjs baseline passes (the blind spot)',
  )
  assert.equal(
    run(teardown).code,
    0,
    'without a base ref the self-raised teardown baseline passes (the blind spot)',
  )

  const m = run(mjs, 'base')
  assert.equal(m.code, 1, m.out)
  assert.match(
    m.out,
    /baseline raised above base: scripts\/new\.mjs added to the legacy \.mjs baseline/,
  )
  const h = run(teardown, 'base')
  assert.equal(h.code, 1, h.out)
  assert.match(h.out, /baseline raised above base: HT-SPAWN tests\/leak\.test\.ts 0 -> 1/)
  const u = run(unwired, 'base')
  assert.equal(u.code, 1, u.out)
  assert.match(
    u.out,
    /allowedCycles \+ src\/server\/a\.ts -> src\/server\/b\.ts -> src\/server\/a\.ts/,
  )
  assert.match(u.out, /baselinedExports \+ src\/server\/a\.ts::dead \(no ticketedAdditions entry\)/)
  const missingRef = run(mjs, 'no-such-ref')
  assert.equal(missingRef.code, 2, 'an unresolvable base ref fails closed')

  // The sanctioned --allow-add-with-ticket path (a ticketedAdditions entry) is not a base-relative raise.
  const base = JSON.parse(unwiredBaseline([]))
  const ticketed = {
    ...JSON.parse(unwiredBaseline(['src/server/a.ts::dead'])),
    ticketedAdditions: [
      { key: 'src/server/a.ts::dead', owner: 'o', ticket: 'T-1', expires: '2099-01-01' },
    ],
  }
  assert.deepEqual(raisedUnwiredBaseline(base, ticketed, EMPTY_MOVE_LEDGER), [])
})

test('security-optional refuses a self-raised removal-only baseline vs KOVO_GATE_BASE_REF', t => {
  // The CLI scans the checkout that owns it, so the fixture repo carries its own copy of the script closure.
  const root = scratch(t, {
    'package.json': json({ private: true, type: 'module' }),
    'scripts/path-moves.json': json({ version: 1, moves: [] }),
    'scripts/security-optional-baseline.json': json({
      version: 1,
      description: 't',
      baselinedKeys: [],
    }),
    'src/server/a.ts': 'export const ok = 1\n',
  })
  for (const rel of [
    'scripts/check-security-optional.ts',
    'scripts/lib/path-aliases.ts',
    'scripts/lib/ratchet-base-compare.ts',
    'scripts/lib/ts-unwrap-expression.mts',
  ]) {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    copyFileSync(join(REPO_ROOT, rel), join(root, rel))
  }
  symlinkSync(join(REPO_ROOT, 'node_modules'), join(root, 'node_modules'))
  writeFileSync(join(root, '.gitignore'), 'node_modules\n')
  git(root, 'init', '-q')
  commitAll(root, 'base')
  git(root, 'tag', 'base')
  put(root, {
    'scripts/security-optional-baseline.json': json({
      version: 1,
      description: 't',
      baselinedKeys: ['src/server/a.ts::guard::allowAll'],
    }),
  })
  commitAll(root, 'inflate')
  const r = run([join(root, 'scripts', 'check-security-optional.ts')], 'base')
  assert.equal(r.code, 1, r.out)
  assert.match(
    r.out,
    /baseline raised above base: src\/server\/a\.ts::guard::allowAll added to the removal-only baseline/,
  )
})

test('check-unwired fails on duplicate baseline entries and --write-baseline dedupes them', t => {
  const ticket = { key: 'src/server/a.ts::dead', owner: 'o', ticket: 'T-1', expires: '2099-01-01' }
  const root = scratch(t, {
    'src/server.ts': "import { ok } from './server/a.ts'\nconsole.log(ok)\n",
    'src/server/a.ts': 'export const ok = 1\nexport const dead = 2\n',
    'scripts/unwired-baseline.json': json({
      version: 1,
      allowedCycles: [],
      keepUnwired: [],
      baselinedExports: ['src/server/a.ts::dead', 'src/server/a.ts::dead'],
      ticketedAdditions: [ticket, { ...ticket }],
    }),
  })
  const unwired = [script('check-unwired.ts'), '--root', root, '--now', '2026-12-15']
  const dup = run(unwired)
  assert.equal(dup.code, 1, dup.out)
  assert.match(
    dup.out,
    /FAIL \[duplicate-baseline-entry\]: baselinedExports: src\/server\/a\.ts::dead \(x2\)/,
  )
  assert.match(
    dup.out,
    /FAIL \[duplicate-baseline-entry\]: ticketedAdditions: src\/server\/a\.ts::dead \(x2\)/,
  )

  const write = run([...unwired, '--write-baseline'])
  assert.equal(write.code, 0, write.out)
  const written = loadUnwiredBaseline(join(root, 'scripts/unwired-baseline.json'))
  assert.deepEqual(written.baselinedExports, ['src/server/a.ts::dead'])
  assert.deepEqual(written.ticketedAdditions, [ticket])
  const clean = run(unwired)
  assert.equal(clean.code, 0, clean.out)
  assert.doesNotMatch(clean.out, /duplicate-baseline-entry/)
})

test('check-unwired never prune-fails: wired / deleted baseline entries only print a NOTE (no cross-branch hub)', t => {
  const root = scratch(t, {
    'src/server.ts': "import { ok, now } from './server/a.ts'\nconsole.log(ok, now)\n",
    'src/server/a.ts': 'export const ok = 1\nexport const now = 2\n',
    'ARCHITECTURE.md': 'The `orphan` helper is live.\n',
    'scripts/unwired-baseline.json': json({
      version: 1,
      allowedCycles: [],
      keepUnwired: [
        { key: 'src/server/a.ts::now', disposition: 'keep-unwired', ticket: 'T-2', reason: 'r' },
      ],
      baselinedExports: ['src/server/a.ts::gone', 'src/server/a.ts::ok'],
      ticketedAdditions: [],
    }),
  })
  const r = run([script('check-unwired.ts'), '--root', root, '--now', '2026-12-15'])
  assert.equal(r.code, 0, r.out)
  assert.match(r.out, /check-unwired: PASS/)
  assert.match(
    r.out,
    /NOTE: 3 baselined export\(s\) \/ keep-unwired entries are now wired or deleted/,
  )
  assert.doesNotMatch(r.out, /FAIL/)
})
