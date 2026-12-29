import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { test } from 'node:test'

const { REVIEW_MODEL_CHOICES, selectKernelReviewer } = (await import(
  new URL('../scripts/lib/kovo-dispatch-kernel-review.mjs', import.meta.url).href
)) as {
  REVIEW_MODEL_CHOICES: readonly string[]
  selectKernelReviewer: (
    o: string | undefined,
    nodes: () => readonly unknown[],
  ) => { kind: string; model: string; node: unknown }
}

test('without a Neon node the reviewer is Opus, and a job can pin Opus but never Neon', () => {
  assert.deepEqual([...REVIEW_MODEL_CHOICES], ['opus'])
  for (const override of [undefined, 'opus']) {
    const r = selectKernelReviewer(override, () => [])
    assert.equal(r.kind, 'opus')
    assert.equal(r.model, 'claude-opus-5-6')
    assert.equal(r.node, null)
  }
  for (const other of ['neon', 'auto'])
    assert.throws(() => selectKernelReviewer(other, () => []), /may only pin opus/)
})

for (const model of ['neon', 'auto']) {
  test(`kovo-dispatch --review-model ${model} exits 2: a job may only pin opus`, () => {
    const r = spawnSync(
      process.execPath,
      ['scripts/kovo-dispatch.mjs', '--review-model', model, '--dry-run', 'x'],
      {
        encoding: 'utf8',
        env: { ...process.env, NODE_TEST_CONTEXT: '' },
      },
    )
    assert.equal(r.status, 2, r.stderr)
    assert.match(r.stderr, /a job may only pin opus/)
  })
}
