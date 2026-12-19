/**
 * Changed-files-only static scope + per-base-SHA warm `.tsbuildinfo` cache (THROUGHPUT-10X-LAYER2: c).
 *
 * Pins: a safe 2-file `src/` diff narrows file-local checks while global checks stay full-repo; any script /
 * baseline JSON change fails closed to a full-repo scan; the warm cache seeds copy-on-write (the shared slot is never
 * mutated) and evicts beyond the retained base count. Both CLIs run end to end in a real fixture git repo.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { delimiter, dirname, join, resolve } from 'node:path'
import { after, describe, test } from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  classifyStaticCheck,
  planChangedScope,
  selectChangedScopeSpecs,
} from '../scripts/lib/changed-file-static-scope.mts'
import {
  publishWarmTsbuildinfo,
  pruneWarmCache,
  seedWarmTsbuildinfo,
  WARM_TSBUILDINFO_RETAINED_BASES,
  warmSlotFile,
} from '../scripts/lib/warm-tsbuildinfo-cache.mts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const RUNNER = join(REPO_ROOT, 'scripts/run-static-checks.ts')
const WARM_CLI = join(REPO_ROOT, 'scripts/lib/warm-tsbuildinfo-cache.mts')
const TS_VERSION = '9.9.9-fixture'
const scratch = mkdtempSync(join(tmpdir(), 'kovo-changed-static-'))
after(() => rmSync(scratch, { recursive: true, force: true }))

const CHECK_IDS = [
  'check-no-semantic-regex',
  'check-no-arbitrary-caps',
  'check-status-literals',
  'check-unwired',
  'check-clones',
]

function git(cwd: string, ...args: string[]): string {
  const r = spawnSync(
    'git',
    ['-c', 'user.name=fixture', '-c', 'user.email=fixture@example.invalid', ...args],
    {
      cwd,
      encoding: 'utf8',
    },
  )
  assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
  return r.stdout.trim()
}

function write(root: string, rel: string, text: string): void {
  mkdirSync(dirname(join(root, rel)), { recursive: true })
  writeFileSync(join(root, rel), text)
}

/** Fixture repo: stub checks (print their id), a kernel manifest, `src/` files; base commit tagged `base`. */
function fixtureRepo(name: string): string {
  mkdirSync(join(scratch, name), { recursive: true })
  const root = realpathSync(join(scratch, name))
  git(root, 'init', '-q', '-b', 'main')
  for (const id of CHECK_IDS)
    write(root, `scripts/${id}.ts`, `process.stdout.write('RAN ${id}\\n')\n`)
  write(
    root,
    'scripts/kernel-manifest.json',
    JSON.stringify({ version: 1, files: ['src/server/kernel/k.ts'] }),
  )
  write(root, 'scripts/semantic-regex-ratchet.json', '{}\n')
  write(root, 'src/server/kernel/k.ts', 'export const k = 1\n')
  write(root, 'src/server/a.ts', 'export const a = 1\n')
  write(root, 'src/web/b.ts', 'export const b = 1\n')
  write(root, 'specs.tsv', CHECK_IDS.map(id => `${id}\tnode\tscripts/${id}.ts`).join('\n') + '\n')
  git(root, 'add', '-A')
  git(root, 'commit', '-qm', 'base')
  git(root, 'tag', 'base')
  return root
}

function runChangedOnly(
  root: string,
  env = process.env,
): { code: number | null; out: string; err: string } {
  const r = spawnSync(
    process.execPath,
    [RUNNER, '--specs', 'specs.tsv', '--changed-only', '--base', 'base'],
    {
      cwd: root,
      encoding: 'utf8',
      env,
      timeout: 60_000,
    },
  )
  return { code: r.status, out: r.stdout, err: r.stderr }
}

const ran = (out: string): string[] => [...out.matchAll(/^RAN (\S+)$/gm)].map(m => m[1]!).sort()

describe('changed-file static scope', () => {
  test('classification: file-local checks have scopes; graph checks and unknown ids are global', () => {
    assert.equal(classifyStaticCheck('check-no-semantic-regex').kind, 'file-local')
    assert.equal(classifyStaticCheck('check-status-literals').kind, 'file-local')
    for (const id of [
      'check-unwired',
      'check-layer-boundaries',
      'check-clones',
      'gen-kernel-manifest',
      'file-scc',
    ]) {
      assert.equal(classifyStaticCheck(id).kind, 'global', id)
    }
    assert.equal(classifyStaticCheck('check-strict-scope').kind, 'global')
    assert.equal(classifyStaticCheck('check-brand-new').kind, 'global')
  })

  test('plan: baseline JSON, scripts, path-moves and tsconfig changes fail closed to full-repo', () => {
    for (const f of [
      'scripts/semantic-regex-ratchet.json',
      'scripts/check-clones.ts',
      'path-moves.json',
      'tsconfig.strict.json',
      'package-lock.json',
    ]) {
      assert.equal(planChangedScope(['src/web/b.ts', f]).mode, 'full', f)
    }
    const plan = planChangedScope(['src/web/b.ts', 'src/web/c.mts', 'docs/x.md'])
    assert.deepEqual(plan, { mode: 'narrow', changedSources: ['src/web/b.ts', 'src/web/c.mts'] })
  })

  test('select: a src/server edit keeps src/server-scoped checks, a kernel edit keeps the manifest check', () => {
    const root = fixtureRepo('select')
    const ids = (changed: string[]) =>
      selectChangedScopeSpecs(CHECK_IDS, id => id, planChangedScope(changed), root).run
    assert.deepEqual(ids(['src/web/b.ts']), ['check-unwired', 'check-clones'])
    assert.deepEqual(ids(['src/server/a.ts']), [
      'check-no-semantic-regex',
      'check-no-arbitrary-caps',
      'check-unwired',
      'check-clones',
    ])
    assert.deepEqual(ids(['src/server/kernel/k.ts']), CHECK_IDS)
  })

  test('runner CLI: a safe 2-file src/ diff skips out-of-scope file-local checks, global checks stay full-repo', () => {
    const root = fixtureRepo('narrow')
    write(root, 'src/web/b.ts', 'export const b = 2\n')
    write(root, 'src/web/new.ts', 'export const n = 1\n') // untracked counts as changed
    const r = runChangedOnly(root)
    assert.equal(r.code, 0, r.out + r.err)
    assert.deepEqual(ran(r.out), ['check-clones', 'check-unwired'])
    assert.ok(
      /narrowed: 2 changed source file\(s\), 3 file-local check\(s\) skipped/.test(r.err),
      r.err,
    )
    assert.ok(r.out.includes('skipped (--changed-only, out of scope)'), r.out)
  })

  test('runner CLI: editing a baseline JSON or a check script fails closed to the full registry', () => {
    for (const rel of ['scripts/semantic-regex-ratchet.json', 'scripts/check-clones.ts']) {
      const root = fixtureRepo(`full-${rel.replace(/\W/g, '-')}`)
      write(root, 'src/web/b.ts', 'export const b = 2\n')
      write(root, rel, `${readFileSync(join(root, rel), 'utf8')}\n`)
      git(root, 'commit', '-qam', 'edit')
      const r = runChangedOnly(root)
      assert.equal(r.code, 0, r.out + r.err)
      assert.deepEqual(ran(r.out), [...CHECK_IDS].sort(), rel)
      assert.ok(r.err.includes('fell back to full-repo scan'), r.err)
    }
  })

  test('runner CLI: --changed-only refuses gate mode and an unresolvable base fails closed to full-repo', () => {
    const root = fixtureRepo('guards')
    const gate = spawnSync(
      process.execPath,
      [RUNNER, '--specs', 'specs.tsv', '--changed-only', '--base', 'base', '--log-dir', 'logs'],
      {
        cwd: root,
        encoding: 'utf8',
        timeout: 60_000,
      },
    )
    assert.equal(gate.status, 2, gate.stderr)
    const bad = spawnSync(
      process.execPath,
      [RUNNER, '--specs', 'specs.tsv', '--changed-only', '--base', 'no-such-ref'],
      {
        cwd: root,
        encoding: 'utf8',
        timeout: 60_000,
      },
    )
    assert.equal(bad.status, 0, bad.stderr)
    assert.deepEqual(ran(bad.stdout), [...CHECK_IDS].sort())
    assert.ok(bad.stderr.includes('changed set unavailable'), bad.stderr)
  })

  test('runner CLI: a killed git process falls back to every check and reports the signal', () => {
    const root = fixtureRepo('killed-git')
    const bin = join(scratch, 'killed-git-bin')
    mkdirSync(bin)
    writeFileSync(join(bin, 'git'), '#!/bin/sh\nkill -TERM "$$"\n', { mode: 0o755 })

    const r = runChangedOnly(root, {
      ...process.env,
      PATH: [bin, process.env.PATH].join(delimiter),
    })
    assert.equal(r.code, 0, r.out + r.err)
    assert.deepEqual(ran(r.out), [...CHECK_IDS].sort())
    assert.match(r.err, /fell back to full-repo scan .*killed by SIGTERM/)
  })
})

/** Checkout with a fake `node_modules/typescript` and a buildinfo tsc-seed accepts. */
function tscCheckout(name: string): { root: string; buildinfo: string } {
  const root = fixtureRepo(name)
  write(
    root,
    'node_modules/typescript/package.json',
    JSON.stringify({ name: 'typescript', version: TS_VERSION }),
  )
  const buildinfo = join(root, '.kovo/tsc.tsbuildinfo')
  write(
    root,
    '.kovo/tsc.tsbuildinfo',
    JSON.stringify({ version: TS_VERSION, fileNames: ['../src/server/a.ts'], program: {} }),
  )
  return { root, buildinfo }
}

const digest = (f: string): string => createHash('sha256').update(readFileSync(f)).digest('hex')

describe('warm tsbuildinfo cache', () => {
  test('seed is copy-on-write: the worktree copy is re-anchored, the shared slot bytes never change', () => {
    const dir = join(scratch, 'cache-cow')
    const origin = tscCheckout('cow-origin')
    const sha = git(origin.root, 'rev-parse', 'HEAD')
    const pub = publishWarmTsbuildinfo(origin.root, origin.buildinfo, sha, { dir, now: 1 })
    assert.equal(pub.published, true)
    const slot = warmSlotFile(dir, sha)
    const before = digest(slot)

    const worker = tscCheckout('cow-worker')
    rmSync(worker.buildinfo)
    const r = seedWarmTsbuildinfo(worker.root, worker.buildinfo, sha, { dir, now: 2 })
    assert.equal(r.installed, true, JSON.stringify(r))
    const local = JSON.parse(readFileSync(worker.buildinfo, 'utf8')) as { fileNames: string[] }
    assert.deepEqual(local.fileNames, ['../src/server/a.ts'])
    writeFileSync(worker.buildinfo, JSON.stringify({ version: TS_VERSION, fileNames: ['mutated'] }))
    assert.equal(digest(slot), before, 'slot must never be mutated by a worktree')
    assert.deepEqual(seedWarmTsbuildinfo(worker.root, worker.buildinfo, 'f'.repeat(40), { dir }), {
      installed: false,
      reason: `no_slot:${'f'.repeat(40)}`,
    })
  })

  test('LRU eviction keeps the most recently used base SHAs (with sidecars) beyond the retained count', () => {
    const dir = join(scratch, 'cache-lru')
    const origin = tscCheckout('lru-origin')
    const shas = Array.from({ length: WARM_TSBUILDINFO_RETAINED_BASES + 2 }, (_, i) =>
      String(i).repeat(40).slice(0, 40),
    )
    shas.forEach((sha, i) =>
      assert.equal(
        publishWarmTsbuildinfo(origin.root, origin.buildinfo, sha, { dir, now: 100 + i }).published,
        true,
      ),
    )
    const kept = readdirSync(dir)
      .filter(f => f.endsWith('.tsbuildinfo'))
      .map(f => f.slice(0, 40))
      .sort()
    assert.deepEqual(kept, shas.slice(2).sort())
    assert.equal(
      readdirSync(dir).some(f => f.startsWith(shas[0]!)),
      false,
      'evicted slot left a sidecar',
    )
    // Using an old slot refreshes it: the next eviction drops the now-oldest one instead.
    seedWarmTsbuildinfo(origin.root, join(origin.root, '.kovo/copy.tsbuildinfo'), shas[2]!, {
      dir,
      now: 1000,
    })
    assert.deepEqual(pruneWarmCache(dir, 4), [shas[3]!])
  })

  test('CLI: publish then seed a fresh worktree from --base, end to end', () => {
    const dir = join(scratch, 'cache-cli')
    const origin = tscCheckout('cli-origin')
    const pub = spawnSync(
      process.execPath,
      [
        WARM_CLI,
        'publish',
        '--root',
        origin.root,
        '--base',
        'HEAD',
        '--from',
        '.kovo/tsc.tsbuildinfo',
        '--dir',
        dir,
      ],
      {
        encoding: 'utf8',
        timeout: 30_000,
      },
    )
    assert.equal(pub.status, 0, pub.stderr)
    const sha = git(origin.root, 'rev-parse', 'HEAD')
    rmSync(origin.buildinfo)
    const seed = spawnSync(
      process.execPath,
      [WARM_CLI, 'seed', '--root', origin.root, '--base', 'base', '--dir', dir],
      {
        encoding: 'utf8',
        timeout: 30_000,
      },
    )
    assert.equal(seed.status, 0, seed.stderr)
    assert.ok(seed.stdout.startsWith(`installed=${warmSlotFile(dir, sha)}`), seed.stdout)
    assert.ok(existsSync(origin.buildinfo))
    const miss = spawnSync(
      process.execPath,
      [WARM_CLI, 'seed', '--root', origin.root, '--base', 'base', '--dir', join(scratch, 'empty')],
      {
        encoding: 'utf8',
        timeout: 30_000,
      },
    )
    assert.equal(miss.status, 1)
    assert.equal(miss.stdout.trim(), 'none')
  })
})
