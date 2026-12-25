import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { test } from 'node:test'
import { isConcreteReviewerModelId } from '../scripts/check-kernel-review.ts'

const { REVIEW_MODEL_CHOICES, selectKernelReviewer } = (await import(
  new URL('../scripts/lib/kovo-dispatch-kernel-review.mjs', import.meta.url).href
)) as {
  REVIEW_MODEL_CHOICES: readonly string[]
  selectKernelReviewer: (o?: string) => { kind: string; model: string; node: unknown }
}

test('pre-merge kernel review always selects regular Opus, never Gemini Neon', () => {
  assert.deepEqual([...REVIEW_MODEL_CHOICES], ['opus'])
  for (const override of [undefined, 'opus']) {
    const r = selectKernelReviewer(override)
    assert.equal(r.kind, 'opus')
    assert.equal(r.model, 'claude-opus-5-6')
    assert.equal(r.node, null)
  }
  assert.throws(() => selectKernelReviewer('neon'), /Opus-only/)
  assert.throws(() => selectKernelReviewer('auto'), /Opus-only/)
})

for (const model of ['neon', 'auto']) {
  test(`kovo-dispatch --review-model ${model} exits 2 with an Opus-only message`, () => {
    const r = spawnSync(
      process.execPath,
      ['scripts/kovo-dispatch.mjs', '--review-model', model, '--dry-run', 'x'],
      {
        encoding: 'utf8',
        env: { ...process.env, NODE_TEST_CONTEXT: '' },
      },
    )
    assert.equal(r.status, 2, r.stderr)
    assert.match(r.stderr, /kernel reviews are Opus-only/)
  })
}

test('Reviewed-by trailers of the historical and the current reviewer model are both accepted', () => {
  for (const id of ['claude-opus-5-5', 'claude-opus-5-6'])
    assert.equal(isConcreteReviewerModelId(id), true, id)
})
