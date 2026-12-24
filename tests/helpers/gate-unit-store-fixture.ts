/**
 * Gate unit coordinator store fixture (GATE-CACHE-S2b-2): a committed synthetic checkout (`app-a`) the coordinator
 * verifies pulled entries against, and `pulledBody`: a node PASS body as a dispatched gate on that checkout records
 * it (producer tree, harness key re-derived from the commit's tree, handshake runtime).
 */
import { execFileSync } from 'node:child_process'
import { mkdirSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { gateToolchain } from '../../scripts/lib/gate-toolchain.mts'
import { ENTRY_VERSION } from '../../scripts/lib/gate-unit-cache-store.mts'
import { gitTreeReader, harnessKey } from '../../scripts/lib/gate-unit-cache-tree.mts'

const git = (cwd: string, ...args: string[]): string =>
  execFileSync('git', ['-c', 'user.email=t@t', '-c', 'user.name=t', ...args], {
    cwd,
    encoding: 'utf8',
  }).trim()

/** `git init` + commit every file under `dir` (created when missing); returns the commit and its tree. */
export function commitCheckout(
  dir: string,
  files: Readonly<Record<string, string>> = {},
): { readonly sha: string; readonly tree: string } {
  mkdirSync(dir, { recursive: true })
  for (const [rel, text] of Object.entries(files)) {
    mkdirSync(join(dir, rel, '..'), { recursive: true })
    writeFileSync(join(dir, rel), text)
  }
  git(dir, 'init', '--quiet')
  git(dir, 'add', '-A')
  git(dir, 'commit', '--quiet', '--allow-empty', '-m', 'fixture')
  return { sha: git(dir, 'rev-parse', 'HEAD'), tree: git(dir, 'rev-parse', 'HEAD^{tree}') }
}

/**
 * Point `HOME` at `<scratch>/latched-home`, whose default custody dir holds a regression consult latch: a session env
 * that names no custody dir of its own then never consults. Returns the latch path and the `HOME` restore.
 */
export function plantLatchedHome(scratch: string): {
  readonly latch: string
  readonly restore: () => void
} {
  const home = join(scratch, 'latched-home')
  const custody = join(home, '.config', 'kovo', 'gate-unit-cache')
  mkdirSync(custody, { recursive: true })
  const latch = join(custody, 'consult-latch.json')
  writeFileSync(latch, JSON.stringify({ reason: 'full_sweep_regression', sha: 'a'.repeat(40) }))
  const prior = process.env.HOME
  process.env.HOME = home
  return {
    latch,
    restore: () => {
      if (prior === undefined) delete process.env.HOME
      else process.env.HOME = prior
    },
  }
}

/** A dispatched gate's PASS body on `repo` at `sha` (JSON text), with `over` applied last. */
export function pulledBody(
  repo: string,
  sha: string,
  producer: Readonly<Record<string, unknown>>,
  over: Readonly<Record<string, unknown>> = {},
): string {
  const t = gitTreeReader(repo, sha)
  const toolchain = gateToolchain(repo)
  const unit = typeof over.unit === 'string' ? over.unit : 'test:tests/a.test.ts'
  return JSON.stringify({
    v: ENTRY_VERSION,
    verdict: 'PASS',
    unit,
    key: 'a'.repeat(64),
    index: 'b'.repeat(64),
    toolchain,
    producer: { tree: t.tree, ...producer },
    harness: harnessKey(t.read, unit.slice(0, unit.indexOf(':')), {}),
    runtime: { node: toolchain.node, binary: 'e'.repeat(64) },
    reads: [{ kind: 'absent', path: 'x.json' }],
    cpuMs: 7,
    recordedAt: '2026-12-19T00:00:00.000Z',
    ...over,
  })
}
