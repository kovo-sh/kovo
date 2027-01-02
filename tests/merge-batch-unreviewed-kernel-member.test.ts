/**
 * A landing group that holds a kernel branch without a passed independent review (R3-05). Every branch is reviewed on
 * its own step and on the base it lands on, whatever path its group takes to main, so a reviewed sibling's trailer never
 * covers the unreviewed one: only that branch leaves, and the others land.
 *   - unreviewed from the start: it leaves before anything gates, also in a group gated ahead of time;
 *   - unreviewed since main moved: a landing that puts a file the branch edits into the kernel manifest makes it a kernel
 *     change while its group gates, is topped up, waits stacked on another head, or is pushed.
 * Real git repo, queue claim, train, runMergeBatch, review child and checker; only the gate and the parity lanes are
 * injected (and the answer of the model that names a red batch's culprit).
 */
import assert from 'node:assert/strict'
import { writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { claimOpts } from '../scripts/lib/merge-batch-top-up.mts'
import { branchLaneFacts } from '../scripts/lib/merge-train-git-facts.mts'
import { enqueueBranch, readQueue } from '../scripts/lib/merge-train-queue-store.mts'
import { applyBatchResults } from '../scripts/lib/merge-train-settlement.mts'
import type { GateRequest, GateResult } from '../scripts/lib/merge-train-speculative.mts'
import { HARMLESS, kernelRepo, ORACLE, OTHER, SHARED } from './helpers/kernel-review-first-repo.ts'

const SCRIPTS = fileURLToPath(new URL('../scripts', import.meta.url))
const load = (rel: string) => import(pathToFileURL(join(SCRIPTS, rel)).href)
const { defaultKernelReview, runMergeBatch, runQueuedBatch } = await load('merge-batch.mjs')
const { dequeueReadyBatch } = await load('lib/merge-train-queue.mjs')

const MODEL = 'claude-opus-5-6'
const VIA = 'src/server/via.ts' // imported by the oracle, not in the fixture's manifest yet
const MANIFEST = 'scripts/kernel-manifest.json'
type Files = Record<string, string>
interface Branch {
  readonly name: string
  readonly files: Files
  readonly message: string
  readonly ticket?: object
}

const pinFiles = (id: string): Files => ({
  [`tests/parity/corpus/${id}.json`]: JSON.stringify({
    id,
    side: 'fp',
    expected: { confirmed: false },
  }),
  [`tests/parity/pin-signatures/${id}.json`]: JSON.stringify({ id, signature: 's' }),
})
const reviewed = (subject: string, id: string) =>
  `${subject}\n\nReviewed-by: ${MODEL} ${id}\nAuthor-model: ${MODEL}`

const REST1: Branch = {
  name: 'agents/rest1',
  files: { 'docs/one.txt': 'one\n' },
  message: 'one',
}
const REST2: Branch = {
  name: 'agents/rest2',
  files: { 'docs/two.txt': 'two\n' },
  message: 'two',
}
/** Edits a file that is no kernel file until `promoteVia` lands. */
const LATE: Branch = {
  name: 'agents/rest-via',
  files: {
    [VIA]: `export { isForeign as foreign } from './proof/shared.ts'\nexport const added = 1\n`,
  },
  message: 'feat: one more export',
}
const UNREVIEWED: Branch = {
  name: 'agents/k-unreviewed',
  files: { [SHARED]: `export const isForeign = (owner: string): boolean => owner === 'you'\n` },
  message: 'kernel change nobody reviewed',
}
const REVIEWED: Branch = {
  name: 'agents/k-reviewed',
  files: { [OTHER]: 'export const other = 1\n', ...pinFiles('fp-sibling-case') },
  message: reviewed('fix(kernel): other', 'fp-sibling-case'),
}
/** A reviewed kernel landing that puts VIA into the manifest. */
const PROMOTION: Files = {
  [ORACLE]: HARMLESS,
  [MANIFEST]: JSON.stringify({
    version: 1,
    files: [ORACLE, OTHER, SHARED, VIA],
  }),
  ...pinFiles('fp-mover-case'),
}

type Row = { branch: string; status: string; note: string }
type Gate = (req: GateRequest) => GateResult | Promise<GateResult>

function rig(t: TestContext) {
  const k = kernelRepo(t)
  const state = k.env.KOVO_STATE_DIR!
  const file = join(state, 'merge-train-queue.json')
  const before = { ...process.env }
  Object.assign(process.env, k.env, { KOVO_SPECULATE_POLL_MS: '1' }) // the real review child inherits this environment
  delete process.env.KOVO_GATE_BASE_REF // names a commit of this checkout, not of the fixture
  t.after(() => {
    for (const key of Object.keys(process.env)) if (!(key in before)) delete process.env[key]
    Object.assign(process.env, before)
  })
  const log: string[] = []
  t.mock.method(process.stderr, 'write', (s: string | Uint8Array) =>
    Boolean(log.push(Buffer.from(s).toString('utf8'))),
  )
  k.git('checkout', '-q', 'main')
  let queued = 0
  const commit = (files: Files, message: string) => {
    for (const [f, text] of Object.entries(files)) k.write(f, text)
    return k.commit(message)
  }
  /** Build the branches off main, then queue them in order. */
  const prepare = (...branches: readonly Branch[]) => {
    const tickets = branches.map(({ name, files, message, ticket }) => {
      k.git('checkout', '-q', '-b', name, 'main')
      const sha = commit(files, message)
      k.git('checkout', '-q', 'main')
      // The enqueuer's own classifier decides `nonKernel`.
      return { ...branchLaneFacts(k.repo, 'main', sha), branch: name, sha, ...ticket }
    })
    return () => {
      for (const x of tickets) {
        const now = () => new Date(Date.now() - (60 - queued++) * 1000).toISOString()
        enqueueBranch(x, { file, now })
      }
    }
  }
  const promoteVia = () =>
    void commit(PROMOTION, reviewed('fix(kernel): via joins the kernel', 'fp-mover-case'))
  const rows = new Map<string, Row>()
  const gated: string[] = []
  const reviews: string[] = []
  const deps = (gate: Gate) => ({
    gate: async (req: GateRequest) => {
      gated.push(`${req.priorityLane}:${req.branches.join()}`)
      return gate(req)
    },
    kernelReview: (r: { branch: string }) => {
      reviews.push(r.branch)
      return defaultKernelReview(r)
    },
    landingChecks: async () => ({ ok: true, reason: '' }),
    rerunOnBase: async () => ({ kind: 'conclusive', value: {} }),
    flakyDispatch: { env: { KOVO_FLAKY_AUTODISPATCH: '0' } },
    skipSync: true,
  })
  const opts = { repo: k.repo, base: 'main', stateDir: state, opusReview: false }
  const note = (results: readonly Row[]) => {
    for (const r of results) rows.set(r.branch, r)
  }
  /** The next claim's batch: real claim, run and settlement. */
  const batch = async (gate: Gate, more: object = {}) => {
    const claims = dequeueReadyBatch({ file, soloSlots: 4, env: process.env })
    const at = { ...opts, remoteGate: 'off', ...more, ...claimOpts(claims) }
    const s = await runMergeBatch(at, deps(gate))
    note(s.results)
    applyBatchResults(claims, s.results, { file, mainSha: k.git('rev-parse', 'main') })
    return claims.map((c: { branch: string }) => c.branch) as string[]
  }
  /** The real train on the queue, until nothing is left to claim in its cycle. */
  const train = async (gate: Gate, more: object = {}) =>
    note((await runQueuedBatch(opts, { ...deps(gate), ...more }, { file })).results)
  const seen = () => JSON.stringify({ gated, reviews, rows: [...rows.values()], log }, null, 1)
  /** `out` is blocked for its review and not on main; every one of `landed` is. */
  const assertOnlyLeaves = (out: Branch, landed: readonly Branch[]) => {
    assert.equal(rows.get(out.name)?.status, 'BLOCKED_KERNEL_REVIEW', seen())
    assert.match(rows.get(out.name)!.note, /requires an independent "Reviewed-by:/)
    const states = readQueue(file).entries.map(e => [e.branch, e.state])
    const want = [...landed.map(b => [b.name, 'landed']), [out.name, 'failed']]
    for (const b of landed) assert.equal(rows.get(b.name)?.status, 'MERGED', seen())
    for (const [b, s] of want) assert.equal(Object.fromEntries(states)[b!], s, `${b}: ${seen()}`)
    for (const [b, on] of [[out, false], ...landed.map(b => [b, true] as const)] as const)
      for (const [f, text] of Object.entries(b.files))
        assert.equal(k.git('show', `main:${f}`) === text.trim(), on, `${f}: ${seen()}`)
  }
  return {
    ...k,
    state,
    prepare,
    promoteVia,
    batch,
    train,
    rows,
    gated,
    reviews,
    seen,
    commit,
    assertOnlyLeaves,
  }
}

test('only the kernel branch without a passed review leaves its group; the others land in one check', async t => {
  const r = rig(t)
  const members = [REST1, UNREVIEWED, REVIEWED, REST2]
  r.prepare(...members)()
  const claimed = await r.batch(() => ({ ok: true }))
  assert.deepEqual(
    claimed,
    members.map(b => b.name),
    'one claim holds all four',
  )
  const others = [REST1, REVIEWED, REST2]
  assert.deepEqual(r.gated, [`landing:${others.map(b => b.name).join()}`], r.seen())
  r.assertOnlyLeaves(UNREVIEWED, others)
})

test('a group on an unmoved base is reviewed once per branch, and not again at its landing', async t => {
  const r = rig(t)
  const members = [REST1, REVIEWED, REST2]
  r.prepare(...members)()
  await r.batch(() => ({ ok: true }))
  for (const b of members) assert.equal(r.rows.get(b.name)?.status, 'MERGED', r.seen())
  assert.deepEqual(r.reviews.sort(), members.map(b => b.name).sort())
})

/** The landing that promotes VIA comes while the first gate runs. */
const movedDuringFirstGate = (r: ReturnType<typeof rig>): Gate => {
  let moved = false
  return () => {
    if (!moved) r.promoteVia()
    moved = true
    return { ok: true }
  }
}

test('alone, an edit of a file that became kernel while it gated is blocked', async t => {
  const r = rig(t)
  r.prepare(LATE)()
  await r.batch(movedDuringFirstGate(r))
  r.assertOnlyLeaves(LATE, [])
})

const CRITICAL = { priority: 'critical', criticalReason: 'main-red' }
for (const [what, members] of [
  ['beside a reviewed kernel branch', [LATE, REVIEWED]],
  ['behind a critical reviewed kernel branch', [{ ...REVIEWED, ticket: CRITICAL }, LATE]],
  ['as the critical lead of a reviewed kernel branch', [{ ...LATE, ticket: CRITICAL }, REVIEWED]],
] as const)
  test(`${what}, it is blocked too and the reviewed one lands`, async t => {
    const r = rig(t)
    r.prepare(...members)()
    const claimed = await r.batch(movedDuringFirstGate(r))
    assert.deepEqual(
      claimed,
      members.map(b => b.name),
      'one claim holds both',
    )
    r.assertOnlyLeaves(LATE, [REVIEWED])
    const both = `landing:${claimed.join()}`
    assert.deepEqual(r.gated, [both, both, `landing:${REVIEWED.name}`], r.seen())
  })

test('a branch that joined the retest of a red batch after main moved is blocked, the kept one lands', async t => {
  const r = rig(t)
  const BAD = { ...REST1, name: 'agents/bad' }
  r.prepare(REVIEWED, BAD)()
  const queueLate = r.prepare(LATE)
  const logPath = join(r.state, 'red.log')
  writeFileSync(logPath, 'FAIL docs/one.txt\n  AssertionError: expected 1 got 2\n')
  const verdict = { branch: BAD.name, verdict: 'culprit', confidence: 'high', evidence: 'one.txt' }
  const model = async () => ({ ok: true, text: JSON.stringify({ members: [verdict] }) })
  await r.train(
    ({ branches }) => {
      if (!branches.includes(BAD.name)) return { ok: true }
      if (r.gated.length === 1) {
        queueLate()
        r.promoteVia()
      }
      return { ok: false, logPath }
    },
    { smartTriageModel: model },
  )
  const retest = `landing:${REVIEWED.name},${LATE.name}`
  assert.equal(r.gated.filter(g => g === retest).length, 2, r.seen())
  assert.equal(r.rows.get(BAD.name)?.status, 'GATE_FAILED', r.seen())
  r.assertOnlyLeaves(LATE, [REVIEWED])
})

/** REST1 heads the train; `stacked` gates on its tip once REST1's own gate is green, before REST1 lands. */
async function stackedOnHead(
  r: ReturnType<typeof rig>,
  stacked: readonly Branch[],
  io: object = {},
) {
  const queueStacked = r.prepare(...stacked)
  r.prepare(REST1)()
  const { promise: ended, resolve: end } = Promise.withResolvers<void>()
  await r.train(
    ({ priorityLane, branches, onStarted }) => {
      if (priorityLane !== 'landing') setImmediate(end) // once the train has seen the gate end
      else if (branches.join() === REST1.name) queueStacked()
      onStarted?.()
      return { ok: true }
    },
    {
      landingChecks: async ({ refs }: { refs: readonly string[] }) => {
        if (refs.join() === REST1.name) await ended
        return { ok: true, reason: '' }
      },
      speculative: io,
    },
  )
}

test('a stacked group that is the head when main moves once more: the same one is blocked', async t => {
  const r = rig(t)
  let moved = false
  /** The train asks for a tip's tree when it takes the group's own gate result: main moves right then. */
  const treeOf = (_repo: string, sha: string) => {
    const landed = r.git('log', '--format=%s', 'main').split('\n').includes(REST1.message)
    if (landed && !moved) {
      moved = true
      r.promoteVia()
    }
    return r.git('rev-parse', `${sha}^{tree}`)
  }
  await stackedOnHead(r, [LATE, REVIEWED], { treeOf })
  const both = `${LATE.name},${REVIEWED.name}`
  assert.deepEqual(
    r.gated,
    [REST1.name, both, both, REVIEWED.name].map((g, i) =>
      i === 1 ? `speculative:${g}` : `landing:${g}`,
    ),
    r.seen(),
  )
  r.assertOnlyLeaves(LATE, [REST1, REVIEWED])
})

test('a group gated ahead of time leaves the unreviewed branch out, so its gate counts for the others', async t => {
  const r = rig(t)
  await stackedOnHead(r, [UNREVIEWED, REVIEWED, REST2])
  assert.deepEqual(
    r.gated,
    [`landing:${REST1.name}`, `speculative:${REVIEWED.name},${REST2.name}`],
    r.seen(),
  )
  r.assertOnlyLeaves(UNREVIEWED, [REST1, REVIEWED, REST2])
})

test('a lost push: origin has the promotion the local main lacks, and the same one is blocked', async t => {
  const r = rig(t)
  // The fixture has no manifest generator: the merged tree's manifest is the promoted one.
  const write = `require('node:fs').writeFileSync(${JSON.stringify(MANIFEST)}, ${JSON.stringify(PROMOTION[MANIFEST])})`
  process.env.KOVO_MANIFEST_REGEN_CMD = JSON.stringify([process.execPath, '-e', write])
  process.env.KOVO_MANIFEST_CHECK_CMD = JSON.stringify(['true'])
  const origin = join(r.state, 'origin.git')
  r.git('clone', '-q', '--bare', r.repo, origin)
  r.git('remote', 'add', 'origin', origin)
  r.prepare(LATE, REVIEWED)()
  let moved = false
  await r.batch(
    () => {
      if (!moved) {
        moved = true
        r.promoteVia()
        r.git('push', '-q', 'origin', 'main')
        r.git('reset', '-q', '--hard', 'HEAD~1')
      }
      return { ok: true }
    },
    { push: true },
  )
  r.assertOnlyLeaves(LATE, [REVIEWED])
  assert.equal(
    r.git('ls-remote', origin, 'refs/heads/main').slice(0, 40),
    r.git('rev-parse', 'main'),
  )
})
