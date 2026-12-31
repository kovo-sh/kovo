/**
 * `scripts/static-invariants/one-state-per-waiting-object.mts`: code that waits keeps at most one loose state flag,
 * whether the code is old or new.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { describe, test } from 'node:test'
import type { TestContext } from 'node:test'
import { createRepoContext, type FixtureFiles } from '../scripts/check-repo-invariants.mts'
import { invariant } from '../scripts/static-invariants/one-state-per-waiting-object.mts'

const F = 'src/server/app/feed.ts'

/** `base` defaults to no files; the rule must not depend on it. */
function judge(t: TestContext, now: FixtureFiles, base: FixtureFiles = {}): readonly string[] {
  const root = mkdtempSync(join(tmpdir(), 'kovo-one-state-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  for (const [rel, text] of Object.entries({ 'src/server/app/other.ts': 'export {}\n', ...now })) {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    writeFileSync(join(root, rel), text)
  }
  return invariant.check(createRepoContext(root, { kind: 'files', files: base }))
}

/** A waiting function whose body starts with `lines`. */
const waits = (...lines: string[]) =>
  `export async function run(step: () => Promise<void>, on: () => void) {\n${lines.join('\n')}\n  await step()\n}\n`
const DONE = '  let done = false\n  const end = () => { if (!done) done = true }'
const BUSY = '  let busy = false\n  const go = () => { if (busy) return\n busy = true }'
const TIMER =
  '  let timer: Timer | null = null\n  const arm = () => { if (timer) timer = null\n else timer = make() }'

describe('two flags fail', () => {
  const second: Record<string, string> = {
    'a boolean': BUSY,
    'a slot that can be null, written twice': TIMER,
    'a string with two values':
      "  let mode = 'idle'\n  const go = () => { if (mode === 'idle') mode = 'busy' }",
    'a boolean known only from what is assigned':
      '  let gone = on.length\n  const go = () => { if (gone) gone = true }',
    'a field of a mutable record':
      '  const state = { busy: false }\n  const go = () => { if (!state.busy) state.busy = true }',
    'a field of a record typed in the file':
      '  const state: State = make()\n  const go = () => { while (state.last) state.last = undefined\n state.last = on }',
    'a slot tested only in a returned expression':
      '  let busy = false\n  const go = () => { busy = true }\n  const idle = () => !busy',
    'a slot written by destructuring':
      '  let busy = false\n  const go = () => { if (busy) [busy] = make() }',
  }
  for (const [what, lines] of Object.entries(second))
    test(what, t => {
      const types = 'interface State { last?: () => void }\n'
      const found = judge(t, { [F]: types + waits(DONE, lines) })
      assert.equal(found.length, 1, found.join('\n'))
      assert.match(
        found[0]!,
        /^src\/server\/app\/feed\.ts:2 `run` waits and keeps 2 loose state flags: done \(line 3\), \S+ \(line [15]\)\. /,
      )
      assert.match(found[0]!, /`phase` union.*lab-db-tap-sidecar\.ts.*RunScope.*await using/)
    })

  test('two flags hidden in one record, and two fields of a class', t => {
    const record =
      '  const s = { done: false, busy: false }\n  const go = () => { if (!s.done && s.busy) s.done = s.busy = true }'
    assert.match(judge(t, { [F]: waits(record) }).join(), /s\.done \(line 2\), s\.busy \(line 2\)/)
    const cls =
      'export class Feed {\n  #open = false\n  constructor(private timer?: Timer) {}\n' +
      '  async close() { if (this.#open) this.#open = false\n if (this.timer) this.timer = undefined\n' +
      ' await wait()\n this.timer = make() }\n}\n'
    assert.match(judge(t, { [F]: cls }).join(), /`Feed` .*this\.#open .*this\.timer/)
  })

  test('an old object in which nothing changed', t => {
    const old = { [F]: waits(DONE, BUSY) }
    assert.equal(judge(t, old, old).length, 1)
  })

  test('a moved object, and both halves of an object split in two', t => {
    const old = { [F]: waits(DONE, BUSY) }
    assert.equal(judge(t, { 'src/server/core/moved.ts': waits(DONE, BUSY) }, old).length, 1)
    const four = [DONE, BUSY, TIMER, DONE.replaceAll('done', 'sent')] as const
    const half = waits(four[2], four[3]).replace('run', 'rest')
    const split = judge(t, { [F]: waits(four[0], four[1]) + half }, { [F]: waits(...four) })
    assert.equal(split.length, 2, split.join('\n'))
  })

  for (const [what, line] of Object.entries({
    then: 'step().then(on)',
    timer: 'setTimeout(on, 5)',
    listener: "socket.on('end', on)",
    'await using': 'await using x = make()',
  }))
    test(`waiting by ${what}`, t => {
      const text = waits(DONE, BUSY).replace('await step()', line)
      assert.equal(judge(t, { [F]: text }).length, 1)
    })
})

describe('what passes', () => {
  const pass = (t: TestContext, now: FixtureFiles) => assert.deepEqual(judge(t, now), [])

  test('one flag', t => pass(t, { [F]: waits(DONE) }))
  test('a second flag in code that never waits', t =>
    pass(t, { [F]: waits(DONE, BUSY).replace('await step()', 'void step') }))
  test('text that only mentions waiting', t =>
    pass(t, {
      [F]: waits(DONE, BUSY).replace('await step()', "// await\n  log('setTimeout .then(')"),
    }))
  test('a value set once and kept', t =>
    pass(t, {
      [F]: waits(
        DONE,
        '  let peer: Peer | null = null\n  const go = () => { if (peer === null) peer = make() }',
      ),
    }))
  test('a field that only the constructor sets', t =>
    pass(t, {
      [F]:
        'export class Feed {\n  #open = false\n  #quiet: boolean\n  constructor(q: boolean) { this.#quiet = q }\n' +
        '  async go() { if (this.#quiet || this.#open) this.#open = true\n await wait() }\n}\n',
    }))
  test('a phase union with one mutable cell', t =>
    pass(t, {
      [F]:
        "type Phase = { phase: 'idle' } | { phase: 'open'; peer: Peer | null } | { phase: 'closed' }\n" +
        waits(
          "  let state: Phase = { phase: 'idle' }",
          "  const go = () => { if (state.phase === 'idle') state = { phase: 'open', peer: null } }",
          "  const end = () => { if (state.phase !== 'closed') state = { phase: 'closed' } }",
        ),
    }))
  test('another variable of the same name', t =>
    pass(t, {
      [F]: waits(
        DONE,
        '  let busy = false\n  const go = (busy: boolean) => { if (busy) busy = false }',
      ),
    }))
  test('the database tap, which the message shows as the example', t => {
    const rel = 'src/server/runtime/lab/lab-db-tap-sidecar.ts'
    pass(t, { [rel]: readFileSync(join(import.meta.dirname, '..', rel), 'utf8') })
  })
  test('the kernel', t => pass(t, { 'src/server/kernel/x.ts': waits(DONE, BUSY) }))
})
