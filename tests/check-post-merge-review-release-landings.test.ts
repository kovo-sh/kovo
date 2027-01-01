/**
 * `check-post-merge-review.mts --fail-on-open --commit <sha>`: a revert that one branch of a landing
 * brought, and a P0 of another branch.
 * Real CLI, real git history, real ledger (helpers/release-scope-rig.ts). The rest: tests/check-post-merge-review-release-scope.test.ts.
 */
import assert from 'node:assert/strict'
import { mkdirSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { type TestContext, test } from 'node:test'
import type { FindingRecord } from '../scripts/lib/post-merge-review-ledger.mts'
import {
  ABSENT,
  closed,
  fixture,
  p0,
  reasons,
  spawnCounter,
  why,
} from './helpers/release-scope-rig.ts'

const [OWN, REVERT] = ['agents/redirect-touch', 'agents/fix-p0']
const SESSION = 'src/transport/fork-session.ts'
const GATE = 'src/transport/liveness-gate.ts'

/**
 * `main` gets x after the release was cut, then one landing: `agents/fix-p0` reverts x and `agents/redirect-touch` brings
 * the defect. `over` changes one thing about the landing or the finding `p0`.
 */
function landing(
  t: TestContext,
  over: {
    /** What the revert commit does besides `Revert-of:`; by default it writes GATE. */
    readonly revert?: (f: ReturnType<typeof fixture>) => void
    /** The branch the revert is committed on. */
    readonly on?: string
    /** Commits more on the finding's branch, which is checked out. */
    readonly own?: (f: ReturnType<typeof fixture>) => void
    /** Merges the branches into main, which is checked out at x. */
    readonly merge?: (f: ReturnType<typeof fixture>, land: (branch: string) => void) => void
    readonly finding?: Partial<FindingRecord>
  } = {},
) {
  const f = fixture(t)
  mkdirSync(join(f.repo, 'src/transport'), { recursive: true })
  const body = (what: string) => `${what}\n${'a line both versions have\n'.repeat(20)}`
  for (const file of [SESSION, GATE]) f.write('main', file, body('old'), `add ${file}`)
  const release = f.git('rev-parse', 'main')
  const x = f.write('main', GATE, body('x'), 'x')
  const land = (branch: string) =>
    f.git('merge', '-q', '--no-ff', '-m', `Merge ${branch} (merge batch)`, branch)
  for (const branch of [OWN, REVERT]) f.git('branch', branch, x)
  f.write(OWN, SESSION, body('defect'), 'defect')
  f.git('checkout', '-q', OWN)
  over.own?.(f)
  f.git('checkout', '-q', over.on ?? REVERT)
  if (over.revert) over.revert(f)
  else writeFileSync(join(f.repo, GATE), body('old'))
  f.git('add', '-A')
  const revert = f.commit(`fix\n\nRevert-of: ${x}`)
  if (over.on) f.write(REVERT, 'other.txt', 'other', 'other work')
  f.git('checkout', '-q', 'main')
  if (over.merge) over.merge(f, land)
  else for (const branch of [REVERT, OWN]) land(branch)
  const finding = p0('p0', x, f.git('rev-parse', 'main'), {
    ...{ file: SESSION, branch: OWN, blame: 'blame', landed: [REVERT, OWN], ...over.finding },
  })
  f.file(finding)
  return { ...f, release, x, revert, finding }
}

const BACK = 'restored_by_revert'
const verdictOf = (t: TestContext, over: Parameters<typeof landing>[1]) => {
  const f = landing(t, over)
  return why(f, f.release)[0]
}

test('a revert another branch of the landing brought does not block a finding it has nothing to do with', t => {
  const f = landing(t)
  assert.deepEqual(why(f, f.release, f.x, f.revert), [null, null, 'partly_in_release'])
  f.file(closed('p0', ABSENT))
  assert.deepEqual(why(f, f.release, f.revert), [null, 'fix_not_in_release'], 'a closed one too')
})

test('what main brought into the branch of a finding is no change of that branch', t => {
  const same = (f: ReturnType<typeof fixture>) => writeFileSync(join(f.repo, 'main.txt'), 'same')
  const f = landing(t, {
    revert: same,
    own: g => {
      g.write('main', 'main.txt', 'same', 'before the landing')
      g.git('checkout', '-q', OWN)
      g.git('merge', '-q', '--no-ff', '-m', 'Merge main', 'main')
    },
  })
  assert.deepEqual(why(f, f.release), [BACK], 'it came with the branch when the range holds it')
  writeFileSync(f.ledger, '')
  f.file({ ...f.finding, base: f.git('rev-parse', 'main^^') })
  assert.deepEqual(why(f, f.release), [null])
})

/** The findings of `variants` that block the release of `landing(t)`, all filed at once. */
const blockingOf = (t: TestContext, variants: ReadonlyArray<Partial<FindingRecord>>) => {
  const f = landing(t)
  f.file(...variants.map((v, i) => ({ ...f.finding, ...v, id: `v${i}` })))
  const got = new Map(reasons(f.check('--commit', f.release).json).map(([id, why]) => [id, why]))
  return variants.map((v, i) => [v, got.get(`v${i}`) ?? null])
}

test('a revert of a landing counts unless git blame found the branch of the finding', t => {
  const other = ['none', 'hunk', 'file', 'single', 'git blame', ''].map(blame => ({ blame }))
  assert.deepEqual(blockingOf(t, [{ blame: 'blame' }, ...other]), [
    [{ blame: 'blame' }, null],
    ...other.map(v => [v, BACK]),
  ])
})

test('a revert of a landing counts unless another branch brought it', t => {
  const cases: Record<string, Parameters<typeof landing>[1]> = {
    'on the branch of the finding': { on: OWN },
    'on main itself': { on: 'main' },
    'on one of two branches of the finding': { finding: { branch: `${OWN},${REVERT}` } },
    'on a branch the finding has no name for': { finding: { branch: null } },
    'on a branch the landing does not name': { finding: { landed: [OWN] } },
    'on a branch that landed without a merge': {
      merge: (f, land) => {
        f.git('merge', '-q', '--ff-only', REVERT)
        land(OWN)
      },
    },
    'on a branch the one of the finding was built on': {
      own: f => f.git('branch', '-f', REVERT, OWN),
      merge: (f, land) => {
        f.git('checkout', '-q', OWN)
        f.git('merge', '-q', '--no-ff', '-m', 'take the other branch in', REVERT)
        f.commit('more')
        f.git('checkout', '-q', 'main')
        for (const branch of [REVERT, OWN]) land(branch)
      },
    },
  }
  for (const branch of [REVERT, OWN])
    cases[`beside a second merge of ${branch}`] = {
      merge: (f, land) => {
        for (const b of [REVERT, OWN]) land(b)
        f.write(branch, 'again.txt', 'again', 'again')
        land(branch)
      },
    }
  for (const [name, over] of Object.entries(cases)) assert.equal(verdictOf(t, over), BACK, name)
})

test('a revert of a landing counts when it touches a file the finding could name', t => {
  const names = [
    GATE,
    `${GATE}:42`,
    'transport/liveness-gate.ts',
    'liveness-gate.ts',
    'liveness-gate',
  ]
  const inText = [...names, `see (\`${GATE}\`), then`, 'Liveness-gate, line 3']
  const naming = ['file', 'edge', 'proof'].flatMap(k => inText.map(name => ({ [k]: name })))
  const others = ['my-liveness-gate.ts', 'liveness-gate-store', 'liveness', `${SESSION}:12`]
  const clear = ['file', 'edge', 'proof'].flatMap(k => others.map(name => ({ [k]: name })))
  assert.deepEqual(blockingOf(t, [...naming, ...clear]), [
    ...naming.map(v => [v, BACK]),
    ...clear.map(v => [v, null]),
  ])
  const renamed = (from: string, to: string) =>
    verdictOf(t, {
      revert: f => f.git('mv', from, to),
      finding: { proof: 'liveness-gate.ts' },
    })
  assert.equal(renamed(GATE, 'src/new-name.ts'), BACK, 'the old name of a renamed file')
  assert.equal(renamed('src/transport', 'src/moved'), BACK, 'in a renamed folder')
  const to = (f: ReturnType<typeof fixture>) => f.git('mv', GATE, 'src/new-name.ts')
  assert.equal(verdictOf(t, { revert: to, finding: { proof: 'new-name' } }), BACK, 'the new name')
  assert.equal(verdictOf(t, { revert: to }), null, 'neither name')
})

test('a revert of a landing counts when it touches a file the branch of the finding changed', t => {
  const change = (f: ReturnType<typeof fixture>, file: string, body: string) => {
    writeFileSync(join(f.repo, file), body)
    f.git('add', '-A')
    f.commit(`change ${file}`)
  }
  const shared = 'src/transport/shared.ts'
  const both = {
    revert: (f: ReturnType<typeof fixture>) => writeFileSync(join(f.repo, shared), 'same'),
  }
  assert.equal(verdictOf(t, both), null, 'only the revert touches it')
  const own = (f: ReturnType<typeof fixture>) => change(f, shared, 'same')
  assert.equal(verdictOf(t, { ...both, own }), BACK, 'both do')
  const undone = (f: ReturnType<typeof fixture>) => {
    change(f, shared, 'same')
    f.git('rm', '-q', shared)
    f.commit('and gone again')
  }
  assert.equal(verdictOf(t, { ...both, own: undone }), BACK, 'the branch took its change back')
  const inMerge = {
    merge: (f: ReturnType<typeof fixture>, land: (branch: string) => void) => {
      for (const branch of [REVERT, OWN]) land(branch)
      writeFileSync(join(f.repo, GATE), 'changed by the merge')
      f.git('commit', '-q', '-a', '--amend', '--no-edit')
    },
  }
  assert.equal(verdictOf(t, inMerge), BACK, 'the merge of the branch changed it')
})

test('one unrelated revert of a landing does not clear another one', t => {
  const f = landing(t, {
    merge: (g, land) => {
      const third = 'agents/third'
      g.git('branch', third, 'main')
      g.write(
        third,
        SESSION.replace('.ts', '.test.ts'),
        'old',
        `undo\n\nRevert-of: ${g.git('rev-parse', 'main')}`,
      )
      for (const branch of [REVERT, OWN, third]) land(branch)
    },
    finding: { landed: [REVERT, OWN, 'agents/third'] },
  })
  assert.deepEqual(why(f, f.release), [BACK])
  const [blocking] = f.check('--commit', f.release).json.releaseScope.blocking
  assert.match(blocking.detail, new RegExp(`^${f.git('rev-parse', 'agents/third')} reverts`))
})

test('the number of git processes does not grow with the findings that have an unrelated revert', t => {
  const f = landing(t)
  const spawns = spawnCounter(f, f.release)
  const one = spawns()
  assert.equal(one.blocking, 0)
  for (let i = 0; i < 50; i += 1) {
    f.file({ ...f.finding, id: `open-${i}` }, { ...f.finding, id: `closed-${i}` })
    f.file(closed(`closed-${i}`, ABSENT))
  }
  assert.deepEqual(spawns(), one)
})
