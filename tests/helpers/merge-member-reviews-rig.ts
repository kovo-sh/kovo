/**
 * A merge-train repo whose groups hold kernel branches with and without a passed independent review (R3-05). Real git repo,
 * queue claim, train, runMergeBatch, compose and review children and checker; only the gate and the parity lanes are
 * injected (and the answer of the model that names a red batch's culprit, and the kernel manifest's generator).
 */
import assert from 'node:assert/strict'
import { join } from 'node:path'
import type { TestContext } from 'node:test'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { claimOpts } from '../../scripts/lib/merge-batch-top-up.mts'
import { branchLaneFacts } from '../../scripts/lib/merge-train-git-facts.mts'
import { enqueueBranch, readQueue } from '../../scripts/lib/merge-train-queue-store.mts'
import { applyBatchResults } from '../../scripts/lib/merge-train-settlement.mts'
import type { GateRequest, GateResult } from '../../scripts/lib/merge-train-speculative.mts'
import { HARMLESS, kernelRepo, ORACLE, oracle, OTHER, SHARED } from './kernel-review-first-repo.ts'
import { withoutPrivateSources } from './private-sources.ts'

const SCRIPTS = fileURLToPath(new URL('../../scripts', import.meta.url))
const load = (rel: string) => import(pathToFileURL(join(SCRIPTS, rel)).href)
const { defaultKernelReview, runMergeBatch, runQueuedBatch } = await load('merge-batch.mjs')
const { dequeueReadyBatch } = await load('lib/merge-train-queue.mjs')

const MODEL = 'claude-opus-5-6'
export const VIA = 'src/server/via.ts' // imported by the oracle, not in the fixture's manifest yet
export const HELPER = 'src/server/helper.ts' // imported by no kernel file until IMPORTS_HELPER
export const MANIFEST = 'scripts/kernel-manifest.json'
type Files = Record<string, string>
export interface Branch {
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

export const REST1: Branch = {
  name: 'agents/rest1',
  files: { 'docs/one.txt': 'one\n' },
  message: 'one',
}
export const REST2: Branch = {
  name: 'agents/rest2',
  files: { 'docs/two.txt': 'two\n' },
  message: 'two',
}
/** Edits a file that is no kernel file until `promoteVia` lands. */
export const LATE: Branch = {
  name: 'agents/rest-via',
  files: {
    [VIA]: `export { isForeign as foreign } from './proof/shared.ts'\nexport const added = 1\n`,
  },
  message: 'feat: one more export',
}
export const UNREVIEWED: Branch = {
  name: 'agents/k-unreviewed',
  files: { [SHARED]: `export const isForeign = (owner: string): boolean => owner === 'you'\n` },
  message: 'kernel change nobody reviewed',
}
export const REVIEWED: Branch = {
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

/** The same landing as a branch of the train. */
export const PROMOTES: Branch = {
  name: 'agents/k-promotes',
  files: PROMOTION,
  message: reviewed('fix(kernel): via joins the kernel', 'fp-mover-case'),
}
/** A reviewed kernel branch whose oracle now imports HELPER; it leaves the manifest to the train. */
export const IMPORTS_HELPER: Branch = {
  name: 'agents/k-imports',
  files: {
    [ORACLE]: `import { limit } from '../helper.ts'\n${oracle('  if (t.status === limit) return false\n')}`,
    ...pinFiles('fp-imports-case'),
  },
  message: reviewed('fix(kernel): the oracle reads the limit', 'fp-imports-case'),
}
export const EDITS_HELPER: Branch = {
  name: 'agents/edits-helper',
  files: { [HELPER]: 'export const limit = 200\n' },
  message: 'feat: another limit',
}
/** gen-kernel-manifest for this fixture. `also`: a file its `write` lists and its `check` does not. */
const generator = (also = '') => `
const fs = require('node:fs')
const text = fs.readFileSync(${JSON.stringify(ORACLE)}, 'utf8')
const files = ${JSON.stringify([ORACLE, OTHER, SHARED])}
if (text === ${JSON.stringify(HARMLESS)}) files.push(${JSON.stringify(VIA)})
if (text.includes('helper.ts')) files.push(${JSON.stringify(HELPER)})
const check = process.argv[1] === 'check'
if (!check) files.push(...${JSON.stringify(also ? [also] : [])})
const json = JSON.stringify({ version: 1, files })
if (check) process.exit(fs.readFileSync(${JSON.stringify(MANIFEST)}, 'utf8') === json ? 0 : 1)
fs.writeFileSync(${JSON.stringify(MANIFEST)}, json)
`
export const generatorEnv = (also = '') => ({
  KOVO_MANIFEST_REGEN_CMD: JSON.stringify([process.execPath, '-e', generator(also), 'write']),
  KOVO_MANIFEST_CHECK_CMD: JSON.stringify([process.execPath, '-e', generator(), 'check']),
})

type Row = { branch: string; status: string; note: string }
export type Gate = (req: GateRequest) => GateResult | Promise<GateResult>

export function rig(t: TestContext) {
  const k = kernelRepo(t)
  const state = k.env.KOVO_STATE_DIR!
  const file = join(state, 'merge-train-queue.json')
  const before = { ...process.env }
  Object.assign(process.env, k.env, generatorEnv(), { KOVO_SPECULATE_POLL_MS: '1' }) // the real review child inherits this environment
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
  commit({ [HELPER]: 'export const limit = 204\n' }, 'a helper')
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
        // The entry reads commits of this checkout, which has none of the fixture's; the push of a landing checks them.
        enqueueBranch(x, { file, now, env: withoutPrivateSources() })
      }
    }
  }
  const promoteVia = () =>
    void commit(PROMOTION, reviewed('fix(kernel): via joins the kernel', 'fp-mover-case'))
  const rows = new Map<string, Row>()
  const gated: string[] = []
  const reviews: string[] = []
  const kernelReview = (r: { branch: string }) => {
    reviews.push(r.branch)
    return defaultKernelReview(r)
  }
  const deps = (gate: Gate) => ({
    gate: async (req: GateRequest) => {
      gated.push(`${req.priorityLane}:${req.branches.join()}`)
      return gate(req)
    },
    kernelReview,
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
  const batch = async (gate: Gate, more: object = {}, io: object = {}) => {
    const claims = dequeueReadyBatch({ file, soloSlots: 4, env: process.env })
    const at = { ...opts, remoteGate: 'off', ...more, ...claimOpts(claims) }
    const s = await runMergeBatch(at, { ...deps(gate), ...io })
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
    kernelReview,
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

export type Rig = ReturnType<typeof rig>
export const passes: Gate = () => ({ ok: true })
export const docs = (n: string): Branch => ({
  name: `agents/docs-${n}`,
  files: { [`docs/${n}.txt`]: `${n}\n` },
  message: n,
})
export function withOrigin(r: Rig): string {
  const origin = join(r.state, 'origin.git')
  r.git('clone', '-q', '--bare', r.repo, origin)
  r.git('remote', 'add', 'origin', origin)
  return origin
}
/** The promotion lands on origin; the local main lacks it. */
export const promoteOnOrigin = (r: Rig) => {
  r.promoteVia()
  r.git('push', '-q', 'origin', 'main')
  r.git('reset', '-q', '--hard', 'HEAD~1')
}
