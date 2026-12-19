/**
 * Lane-homogeneous merge-train claims (SPEEDUP-TRACKS d / Track D2): one FULL member makes its whole batch FULL, so
 * the enqueue records each ticket's gate lane hint (worker-gate.sh `--print-plan` `fastTestMode` of branch vs main,
 * merge-train-lane-hint.mts) and `composeClaim` keeps FULL and scoped tickets in separate claims, under the kernel
 * lane's starvation bound (NON_KERNEL_SWEEP_LIMIT). A ticket without a hint rides either lane, as it does today.
 * Hermetic: temp queue files driven through the real queue, plus the real `merge-train-queue.mjs enqueue` CLI over a
 * fixture repo whose `scripts/worker-gate.sh` is a `--print-plan` stub.
 */
import { describe, test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import {
  NON_KERNEL_SWEEP_LIMIT,
  composeClaim,
  selectPriorityBatch,
} from '../scripts/lib/merge-train-priority.mts'
import { seedThisHostTrainRecord } from './helpers/merge-train-host-record.ts'

const QUEUE = resolve(
  dirname(fileURLToPath(import.meta.url)),
  '..',
  'scripts',
  'lib',
  'merge-train-queue.mjs',
)
const q = await import(pathToFileURL(QUEUE).href)

const NOW = Date.parse('2026-12-17T08:30:00.000Z')
const MIN = 60_000
const AGING = { boostMs: 0, nowMs: NOW }
const iso = (msAgo: number) => new Date(NOW - msAgo).toISOString()
const sha = (i: number) => i.toString(16).padStart(40, '0')

type Hint = 'full' | 'scoped' | null
/** A queued non-kernel `normal` ticket `i` (older for smaller i) with gate lane hint `hint`. */
const ticket = (i: number, hint: Hint) => ({
  branch: `agents/${hint ?? 'unhinted'}-${i}`,
  sha: sha(i + 1),
  stream: `s-${i}`,
  priority: 'normal',
  nonKernel: true,
  ...(hint === null ? {} : { gateLane: hint }),
  state: 'queued',
  attempts: 0,
  enqueuedAt: iso(30 * MIN - i * 1000),
  updatedAt: iso(30 * MIN - i * 1000),
  status: null,
  failure: null,
})

function queueFile(t: TestContext, entries: object[], extra: Record<string, unknown> = {}) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-gate-lane-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const file = join(dir, 'merge-train-queue.json')
  const body = { schema: q.QUEUE_SCHEMA, updatedAt: null, entries, ...extra }
  writeFileSync(file, `${JSON.stringify(body)}\n`)
  return file
}
const saved = (file: string) => JSON.parse(readFileSync(file, 'utf8'))

/** One real claim from `file`, its stderr captured. */
function claim(file: string): { branches: string[]; stderr: string } {
  const lines: string[] = []
  const write = process.stderr.write
  process.stderr.write = ((chunk: string | Uint8Array) => {
    lines.push(String(chunk))
    return true
  }) as typeof process.stderr.write
  try {
    const got = q.dequeueReadyBatch({ file, now: () => NOW, soloSlots: 8 }) as { branch: string }[]
    return { branches: got.map(e => e.branch), stderr: lines.join('') }
  } finally {
    process.stderr.write = write
  }
}

/** Settle every in-flight ticket of `file` as landed (the batch merged). */
function landInFlight(file: string) {
  const body = saved(file)
  for (const e of body.entries) if (e.state === 'in_flight') e.state = 'landed'
  writeFileSync(file, `${JSON.stringify(body)}\n`)
}

describe('lane-homogeneous claims', () => {
  test('a mixed queue claims scoped and FULL tickets in separate batches', t => {
    const mixed = [ticket(0, 'full'), ticket(1, 'scoped'), ticket(2, 'full'), ticket(3, 'scoped')]
    const sel = selectPriorityBatch(mixed, null, Infinity, AGING, null)
    assert.deepEqual(
      composeClaim(sel, { nonKernel: 0, full: 0 }).tickets.map(e => e.branch),
      [mixed[1].branch, mixed[3].branch],
    )

    const file = queueFile(t, mixed)
    const first = claim(file)
    assert.deepEqual(first.branches, [mixed[1].branch, mixed[3].branch])
    assert.match(first.stderr, / gate_lane=scoped full_sweeps=1\n/)
    assert.equal(saved(file).consecutiveFullSweeps, 1, 'the claim passed over a ready FULL ticket')
    landInFlight(file)
    const second = claim(file)
    assert.deepEqual(second.branches, [mixed[0].branch, mixed[2].branch])
    assert.match(second.stderr, / gate_lane=full full_sweeps=0\n/)
  })

  test('a starving FULL ticket is still claimed within the existing bound', t => {
    const full = ticket(0, 'full')
    const sel = selectPriorityBatch([full, ticket(1, 'scoped')], null, Infinity, AGING, null)
    assert.deepEqual(
      composeClaim(sel, { nonKernel: 0, full: NON_KERNEL_SWEEP_LIMIT }).tickets.map(e => e.branch),
      [full.branch],
    )

    // A steady stream of scoped tickets: one fresh scoped ticket arrives after every claim.
    const file = queueFile(t, [full, ticket(1, 'scoped')])
    const claims: string[][] = []
    for (let i = 2; !claims.flat().includes(full.branch); i++) {
      assert.ok(
        claims.length <= NON_KERNEL_SWEEP_LIMIT,
        `FULL ticket starved: ${JSON.stringify(claims)}`,
      )
      claims.push(claim(file).branches)
      landInFlight(file)
      const body = saved(file)
      body.entries.push(ticket(i, 'scoped'))
      writeFileSync(file, `${JSON.stringify(body)}\n`)
    }
    assert.equal(claims.length, NON_KERNEL_SWEEP_LIMIT + 1)
    assert.deepEqual(claims.at(-1), [full.branch], 'the starved FULL ticket leads alone')
    assert.equal(saved(file).consecutiveFullSweeps, 0, 'the FULL claim resets the guard')
  })

  test('a ticket without a hint behaves as today', t => {
    // A queue written before the hint batches exactly as before: one claim, enqueue order, no counter movement.
    const legacy = [ticket(0, null), ticket(1, null), ticket(2, null)]
    const file = queueFile(t, legacy)
    const c = claim(file)
    assert.deepEqual(
      c.branches,
      legacy.map(e => e.branch),
    )
    assert.match(c.stderr, / gate_lane=- full_sweeps=0\n/)
    assert.equal(saved(file).consecutiveFullSweeps, 0)

    // An unhinted ticket rides whichever lane leads; it never forces a split.
    const mixed = [ticket(0, 'full'), ticket(1, null), ticket(2, 'scoped')]
    const sel = selectPriorityBatch(mixed, null, Infinity, AGING, null)
    const scoped = composeClaim(sel, { nonKernel: 0, full: 0 }).tickets.map(e => e.branch)
    assert.deepEqual(scoped, [mixed[1].branch, mixed[2].branch])
    const starved = composeClaim(sel, { nonKernel: 0, full: NON_KERNEL_SWEEP_LIMIT })
    assert.deepEqual(
      starved.tickets.map(e => e.branch),
      [mixed[0].branch, mixed[1].branch],
    )
  })

  test('a corrupt hint or counter fails closed', t => {
    assert.throws(
      () =>
        q.enqueueBranch(
          { branch: 'agents/x', sha: sha(1), gateLane: 'FULL' },
          { file: queueFile(t, []) },
        ),
      /illegal gateLane 'FULL'/,
    )
    assert.throws(
      () => claim(queueFile(t, [ticket(0, 'scoped')], { consecutiveFullSweeps: -1 })),
      /illegal consecutiveFullSweeps/,
    )
  })
})

/** `--print-plan` stub: docs-only for markdown-only diffs, else a full fast suite iff `core.ts` changed. */
const PLAN_STUB = `#!/usr/bin/env bash
[[ "$1" == --print-plan ]] || exit 2
mode=docs-only fast=skip
for f in $(git diff --name-only "$(git merge-base "$KOVO_GATE_BASE_REF" HEAD)" HEAD); do
  [[ "$f" == *.md ]] && continue
  mode=graph; [[ "$fast" == full ]] || fast=scoped
  [[ "$f" == core.ts ]] && mode=full fast=full
done
printf '{"mode":"%s","reason":"stub plan","fastTestMode":"%s"}\\n' "$mode" "$fast"
`

test('enqueue records the gate lane hint of the branch vs main plan', t => {
  const root = mkdtempSync(join(tmpdir(), 'kovo-gate-lane-enqueue-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const repo = join(root, 'repo')
  const state = seedThisHostTrainRecord(join(root, 'state'))
  mkdirSync(join(repo, 'scripts'), { recursive: true })
  const git = (...args: string[]) =>
    execFileSync('git', ['-c', 'user.email=t@t', '-c', 'user.name=t', ...args], {
      cwd: repo,
      encoding: 'utf8',
    }).trim()
  git('init', '-q', '-b', 'main')
  writeFileSync(join(repo, 'scripts', 'worker-gate.sh'), PLAN_STUB)
  writeFileSync(join(repo, 'README.md'), 'base\n')
  git('add', '-A')
  git('commit', '-qm', 'base')
  const branch = (name: string, file: string) => {
    git('checkout', '-qb', name, 'main')
    writeFileSync(join(repo, file), 'export {}\n')
    git('add', '-A')
    git('commit', '-qm', name)
    git('checkout', '-q', 'main')
    return git('rev-parse', name)
  }
  const env = {
    ...process.env,
    KOVO_STATE_DIR: state,
    KOVO_GATE_STATE_DIR: state,
    KOVO_TMPDIR: join(root, 'tmp'),
    KOVO_MERGE_NO_PUSH: '1',
  }
  const enqueue = (name: string, head: string) => {
    const r = spawnSync(
      process.execPath,
      [QUEUE, 'enqueue', '--branch', name, '--sha', head, '--repo', repo, '--skip-check'],
      { cwd: repo, env, encoding: 'utf8' },
    )
    assert.equal(r.status, 0, r.stderr)
    return r
  }
  const wide = enqueue('agents/wide', branch('agents/wide', 'core.ts'))
  assert.equal(JSON.parse(wide.stdout).gateLane, 'full')
  assert.match(
    wide.stderr,
    /DOCS_LANE branch=agents\/wide sha=\w{12} decision=code gate_lane=full\n/,
  )
  const narrow = enqueue('agents/narrow', branch('agents/narrow', 'leaf.ts'))
  assert.equal(JSON.parse(narrow.stdout).gateLane, 'scoped')
  const entries = q.readQueue(join(state, 'merge-train-queue.json')).entries as {
    branch: string
    gateLane: unknown
  }[]
  assert.deepEqual(
    entries.map(e => [e.branch, e.gateLane]),
    [
      ['agents/wide', 'full'],
      ['agents/narrow', 'scoped'],
    ],
  )
})
