/**
 * A landing group that holds a kernel branch without a passed independent review (R3-05): the preflight reviews each
 * member on its own range before anything gates, so only that branch leaves. The others, a reviewed kernel branch among
 * them, gate and land together in one check; the reviewed sibling's trailer never covers the unreviewed one.
 * Real git repo, queue claim, runMergeBatch, review child and checker; only the gate and the parity lanes are injected.
 */
import assert from 'node:assert/strict'
import { join } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { claimOpts } from '../scripts/lib/merge-batch-top-up.mts'
import { enqueueBranch, readQueue } from '../scripts/lib/merge-train-queue-store.mts'
import { applyBatchResults } from '../scripts/lib/merge-train-settlement.mts'
import { CASE_ID, HARMLESS, kernelRepo, ORACLE, OTHER } from './helpers/kernel-review-first-repo.ts'

const SCRIPTS = fileURLToPath(new URL('../scripts', import.meta.url))
const load = (rel: string) => import(pathToFileURL(join(SCRIPTS, rel)).href)
const { runMergeBatch } = await load('merge-batch.mjs')
const { dequeueReadyBatch } = await load('lib/merge-train-queue.mjs')

const UNREVIEWED = 'agents/k-unreviewed'
const REVIEWED = 'agents/k-reviewed'
const MODEL = 'claude-opus-5-6'

test('only the kernel branch without a passed review leaves its group; the others land in one check', async t => {
  const k = kernelRepo(t)
  const state = k.env.KOVO_STATE_DIR!
  const file = join(state, 'merge-train-queue.json')
  const before = { ...process.env }
  Object.assign(process.env, k.env) // the real review child inherits this process's environment
  t.after(() => {
    for (const key of Object.keys(process.env)) if (!(key in before)) delete process.env[key]
    Object.assign(process.env, before)
  })
  t.mock.method(process.stderr, 'write', () => true)

  const pin = { id: CASE_ID, side: 'fp', expected: { confirmed: false } }
  const members: [string, Record<string, string>, string][] = [
    ['agents/rest1', { 'docs/one.txt': 'one\n' }, 'one'],
    [UNREVIEWED, { [OTHER]: 'export const other = 1\n' }, 'kernel change nobody reviewed'],
    [
      REVIEWED,
      {
        [ORACLE]: HARMLESS,
        [`tests/parity/corpus/${CASE_ID}.json`]: JSON.stringify(pin),
        [`tests/parity/pin-signatures/${CASE_ID}.json`]: JSON.stringify({
          id: CASE_ID,
          signature: 's',
        }),
      },
      `reviewed kernel change\n\nReviewed-by: ${MODEL} ${CASE_ID}\nAuthor-model: ${MODEL}`,
    ],
    ['agents/rest2', { 'docs/two.txt': 'two\n' }, 'two'],
  ]
  for (const [i, [branch, files, message]] of members.entries()) {
    k.git('checkout', '-q', '-b', branch, 'main')
    for (const [f, text] of Object.entries(files)) k.write(f, text)
    const sha = k.commit(message)
    const now = () => new Date(Date.now() - (60 - i) * 1000).toISOString()
    enqueueBranch({ branch, sha, nonKernel: branch.startsWith('agents/rest') }, { file, now })
  }
  k.git('checkout', '-q', 'main')

  const claims = dequeueReadyBatch({ file, soloSlots: 4, env: process.env })
  assert.deepEqual(
    claims.map((c: { branch: string }) => c.branch),
    members.map(([branch]) => branch),
    'one claim holds all four',
  )
  const gated: string[][] = []
  const s = await runMergeBatch(
    {
      ...{ repo: k.repo, base: 'main', remoteGate: 'off', stateDir: state, opusReview: false },
      ...claimOpts(claims),
    },
    {
      gate: async ({ branches }: { branches: string[] }) => {
        gated.push([...branches])
        return { ok: true }
      },
      landingChecks: async () => ({ ok: true, reason: '' }),
      skipSync: true,
    },
  )
  const rows = new Map<string, { status: string; note: string }>(
    s.results.map((r: { branch: string }) => [r.branch, r]),
  )
  const others = ['agents/rest1', REVIEWED, 'agents/rest2']
  assert.deepEqual(gated, [others], JSON.stringify(s.results))
  assert.equal(rows.get(UNREVIEWED)?.status, 'BLOCKED_KERNEL_REVIEW')
  assert.match(
    rows.get(UNREVIEWED)?.note ?? '',
    /other\.ts\) requires an independent "Reviewed-by:/,
  )
  for (const b of others) assert.equal(rows.get(b)?.status, 'MERGED', rows.get(b)?.note ?? 'no row')
  assert.equal(k.git('show', `main:${OTHER}`), 'export const other = 0')
  assert.equal(k.git('show', `main:${ORACLE}`), HARMLESS.trim())

  applyBatchResults(claims, s.results, { file, mainSha: k.git('rev-parse', 'main') })
  const stateOf = (b: string) => readQueue(file).entries.find(e => e.branch === b)?.state
  assert.equal(stateOf(UNREVIEWED), 'failed')
  for (const b of others) assert.equal(stateOf(b), 'landed', b)
})
