/**
 * find-red-culprit names a landing only when it is the right one: `judge` over drawn histories of main. A commit is a small
 * map of paths to text, merges are real three-way merges, and the file's state is computed from the map. So every history
 * knows which commit wrote what still breaks the red head, and the answer is checked against that.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import {
  judge,
  lineOf,
  type Answer,
  type Commit,
  type Seen,
} from '../scripts/lib/red-culprit-judge.mts'

type Tree = ReadonlyMap<string, string>
interface Drawn extends Commit {
  readonly tree: Tree
}

/** Repeatable numbers (mulberry32), so a failing seed can be run again. */
function numbers(seed: number) {
  let a = seed
  const next = () => {
    a = (a + 0x6d2b79f5) | 0
    let t = Math.imul(a ^ (a >>> 15), 1 | a)
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t
    return ((t ^ (t >>> 14)) >>> 0) / 2 ** 32
  }
  const below = (n: number) => Math.floor(next() * n)
  return {
    chance: (p: number) => next() < p,
    below,
    pick: <T>(xs: readonly T[]) => xs[below(xs.length)]!,
  }
}

/** Three-way merge per path; where both sides changed it, `ours` stays. */
function merge3(base: Tree, ours: Tree, theirs: Tree): Tree {
  const out = new Map(ours)
  for (const path of new Set([...base.keys(), ...theirs.keys()])) {
    const [b, t] = [base.get(path), theirs.get(path)]
    if (t === b || ours.get(path) !== b) continue
    if (t === undefined) out.delete(path)
    else out.set(path, t)
  }
  return out
}

/** A history of main. Text `broken <n>` breaks the test; so do `half u` and `half v` together. `test` holds its path. */
class History {
  readonly all = new Map<string, Drawn>()
  /** Commit that wrote a break -> the landing that brought it to main. */
  readonly owner = new Map<string, string>()
  readonly batches = new Map<string, ReadonlySet<string>>()
  /** The commit before the green one: the test fails on it. */
  readonly old: string
  readonly green: string
  main: string
  constructor(tree: Record<string, string>) {
    this.old = this.commit([], new Map(Object.entries({ ...tree, k0: 'broken c0' })), 'old')
    this.green = this.main = this.change(this.old, { k0: tree.k0! })
  }
  tree = (sha: string): Tree => this.all.get(sha)!.tree
  commit(parents: readonly string[], tree: Tree, subject: string): string {
    const sha = `c${this.all.size}-`.padEnd(40, '0')
    this.all.set(sha, { sha, parents, subject, tree })
    return sha
  }
  ancestors(sha: string): Set<string> {
    const seen = new Set<string>()
    for (const todo = [sha]; todo.length > 0;) {
      const at = todo.pop()!
      if (seen.has(at)) continue
      seen.add(at)
      todo.push(...this.all.get(at)!.parents)
    }
    return seen
  }
  /** One commit on top of `from`; `{sha}` in a text is the commit itself, and null removes the file. */
  change(from: string, files: Readonly<Record<string, string | null>>): string {
    const tree = new Map(this.tree(from))
    const sha = `c${this.all.size}-`.padEnd(40, '0')
    for (const [path, text] of Object.entries(files))
      if (text === null) tree.delete(path)
      else tree.set(path, text.replace('{sha}', sha))
    return this.commit([from], tree, 'change')
  }
  merge(into: string, other: string, subject: string): string {
    const shared = this.ancestors(into)
    // The histories below never have two best common ancestors with different content for one path that matters.
    const theirs = this.ancestors(other)
    const base = [...this.all.keys()].findLast(s => shared.has(s) && theirs.has(s))!
    return this.commit(
      [into, other],
      merge3(this.tree(base), this.tree(into), this.tree(other)),
      subject,
    )
  }
  private owns(landing: string, before: string, tip: string): void {
    const known = this.ancestors(before)
    for (const sha of this.ancestors(tip))
      if (!known.has(sha) && !this.owner.has(sha)) this.owner.set(sha, landing)
  }
  land(name: string, tip: string): string {
    const before = this.main
    this.main = this.merge(before, tip, `Merge agents/${name} (merge batch)`)
    this.owns(this.main, before, tip)
    this.owner.set(this.main, this.main)
    return this.main
  }
  /** Several branches merged into one, which lands with a single commit. */
  landBatch(name: string, tips: readonly string[]): string {
    let at = this.change(this.main, { [`docs/${name}`]: '{sha}' })
    const parts = tips.map((tip, i) => {
      const before = at
      at = this.merge(at, tip, `Merge agents/${name}-${i} (merge batch)`)
      this.owns(at, before, tip)
      this.owner.set(at, at)
      return at
    })
    this.land(name, at)
    const inside = this.ancestors(at)
    this.batches.set(
      this.main,
      new Set([...inside].filter(s => parts.includes(this.owner.get(s)!))),
    )
    return this.main
  }
  /** A branch takes main in and main then moves onto it: no merge commit says that it landed. */
  landFastForward(name: string, tip: string): string {
    const before = this.ancestors(this.main)
    const behind = !this.ancestors(tip).has(this.main)
    this.main = behind
      ? this.merge(tip, this.main, `Merge origin/main into agents/${name} (target sync)`)
      : tip
    const isOld = !this.ancestors(tip).has(this.green)
    for (const sha of this.ancestors(this.main))
      if (!before.has(sha)) this.owner.set(sha, isOld ? this.main : sha)
    return this.main
  }
  state(tree: Tree): Seen {
    const at = tree.get('test')
    if (at === undefined) return { kind: 'absent' }
    if (tree.get('skip') === 'yes') return { kind: 'untold', why: 'every case was skipped' }
    return { kind: this.causes(tree).length > 0 ? 'fail' : 'pass' }
  }
  /** What breaks the test on `tree`: each one with the texts it needs. */
  causes(tree: Tree): string[][] {
    const broken = [...tree].filter(([, text]) => text.startsWith('broken ')).map(([, t]) => [t])
    const halves = ['u', 'v'].map(k => tree.get(k)).filter(t => t?.startsWith('half '))
    return halves.length === 2 ? [...broken, halves as string[]] : broken
  }
}
const writer = (text: string) => text.split(' ')[1]!

/** The red head with the change of one commit really left out. */
const leftOut = (h: History, sha: string, parent: string): Tree =>
  merge3(h.tree(sha), h.tree(h.main), h.tree(parent))

interface Asked {
  readonly answer: Answer
  readonly runs: number
  /** The most runs it asked for at once. */
  readonly widest: number
}
/** Ask until there is an answer. `lost`: the runs that never come back. */
function ask(h: History, lost: (sha: string) => boolean = () => false): Asked {
  const old = h.ancestors(h.green)
  const made = new Map<string, string>()
  const without = (sha: string, parent: string): string | null => {
    if (sha === h.main) return parent
    if (made.has(sha)) return made.get(sha)!
    const tree = leftOut(h, sha, parent)
    if ([...tree].join() === [...h.tree(h.main)].join()) return null
    made.set(sha, h.commit([h.main], tree, `without ${sha}`))
    return made.get(sha)!
  }
  const range = new Map(
    [...h.ancestors(h.main)].filter(s => !old.has(s)).map(s => [s, h.all.get(s)!]),
  )
  const line = lineOf(range, h.green, h.main, without)
  const seen = new Map<string, Seen[]>()
  for (let [runs, widest] = [0, 0]; ;) {
    const step = judge(line, sha => seen.get(sha) ?? [])
    if (step.kind !== 'ask') return { answer: step, runs, widest }
    widest = Math.max(widest, step.shas.length)
    for (const sha of step.shas) {
      runs += 1
      const got: Seen = lost(sha) ? { kind: 'lost', why: 'no free node' } : h.state(h.tree(sha))
      seen.set(sha, [...(seen.get(sha) ?? []), got])
    }
  }
}

/** Null when `named` is right; else what is wrong with it. */
function wrong(h: History, { landing }: Answer & { kind: 'named' }): string | null {
  const fails = (sha: string) => h.state(h.tree(sha)).kind === 'fail'
  const { sha, parent } = landing
  if (h.state(leftOut(h, sha, parent)).kind !== 'pass')
    return 'the red head without it does not pass'
  // Nothing it merged fails, so what breaks the test first met in this merge.
  const met = fails(sha) && h.all.get(sha)!.parents.every(p => !fails(p))
  const has = (text: string) => [...h.tree(sha).values()].includes(text)
  const brought = (text: string) =>
    h.owner.get(writer(text)) === sha || h.batches.get(sha)?.has(writer(text))
  return h.causes(h.tree(h.main)).every(texts => texts.some(brought) || (met && texts.some(has)))
    ? null
    : 'the red head has a break it did not bring'
}

const FILES = ['k0', 'k1', 'k2', 'k3']
function drawn(seed: number, features: ReadonlySet<string>): History {
  const { chance, below, pick } = numbers(seed)
  const has = (f: string) => features.has(f)
  const start: Record<string, string> = Object.fromEntries(FILES.map(k => [k, 'fine']))
  if (!has('new') || chance(0.7)) start.test = 'tests/a.test.ts'
  const h = new History(start)
  /** The commits a new branch may start from: main as it was at some earlier landing. */
  const mains = [h.green]
  const edit = (from: string): string => {
    const tree = h.tree(from)
    const broken = FILES.filter(k => tree.get(k)!.startsWith('broken '))
    const kinds = ['harmless', 'harmless', 'break']
    if (has('repair') && broken.length > 0) kinds.push('repair', 'repair')
    for (const f of ['move', 'skip', 'halves']) if (has(f)) kinds.push(f)
    if (has('new') && !tree.has('test')) kinds.push('add', 'add', 'add and break')
    if (has('remove') && tree.has('test')) kinds.push('remove')
    switch (pick(kinds)) {
      case 'break':
        return h.change(from, { [pick(FILES)]: 'broken {sha}' })
      case 'repair':
        return h.change(from, { [pick(broken)]: 'fixed {sha}' })
      case 'move':
        return tree.has('test') ? h.change(from, { test: 'tests/moved/{sha}' }) : from
      case 'skip':
        return h.change(from, { skip: tree.get('skip') === 'yes' ? 'no' : 'yes' })
      case 'halves':
        return h.change(from, { [pick(['u', 'v'])]: 'half {sha}' })
      case 'add':
        return h.change(from, { test: 'tests/a.test.ts' })
      case 'add and break':
        return h.change(from, { test: 'tests/a.test.ts', [pick(FILES)]: 'broken {sha}' })
      case 'remove':
        return h.change(from, { test: null })
      default:
        return h.change(from, { [`docs/${h.all.size}`]: 'text' })
    }
  }
  const branch = (): string => {
    let tip = has('old') && chance(0.2) ? h.old : mains[Math.max(0, mains.length - 1 - below(3))]!
    for (let n = 1 + below(2); n > 0; n -= 1) tip = edit(tip)
    return tip === mains.at(-1) || h.ancestors(h.main).has(tip)
      ? h.change(h.main, { 'docs/x': '{sha}' })
      : tip
  }
  for (let n = 1 + below(6); n > 0; n -= 1) {
    const how = pick(['land', 'land', ...['batch', 'ff'].filter(has)])
    if (how === 'batch') h.landBatch(`batch${n}`, [branch(), branch(), branch()])
    else if (how === 'ff') h.landFastForward(`ff${n}`, branch())
    else h.land(`l${n}`, branch())
    mains.push(h.main)
  }
  return h
}

const EVERYTHING = new Set([
  'repair',
  'move',
  'skip',
  'halves',
  'new',
  'remove',
  'old',
  'batch',
  'ff',
])

describe('drawn histories', () => {
  it('a wrong landing is never named, whatever happened and whichever runs were lost', () => {
    const count = { named: 0, nobody: 0, open: 0 }
    for (let seed = 0; seed < 6000; seed += 1) {
      const h = drawn(seed, EVERYTHING)
      const { chance } = numbers(seed + 1e6)
      const gone = new Map<string, boolean>()
      const lossy = seed % 3 === 0
      const lost = (sha: string) => {
        if (!gone.has(sha)) gone.set(sha, lossy && chance(0.1))
        return gone.get(sha)!
      }
      const { answer } = ask(h, lost)
      count[answer.kind] += 1
      if (answer.kind === 'named') assert.equal(wrong(h, answer), null, `seed ${seed}`)
      if (answer.kind === 'open') assert.ok(lossy, `seed ${seed}: nothing was lost`)
    }
    for (const [kind, n] of Object.entries(count)) assert.ok(n > 200, `${kind}: ${n}`)
  })

  it('one break and nothing that hides it: its landing is always named', () => {
    let named = 0
    for (let seed = 0; seed < 3000; seed += 1) {
      const h = drawn(seed, new Set(['batch', 'ff', 'move', 'old']))
      const since = [...h.all.values()].filter(c => c.sha !== h.old)
      const wrote = new Set(since.flatMap(c => h.causes(c.tree).map(String)))
      if (wrote.size !== 1 || h.causes(h.tree(h.main)).length !== 1) continue
      const { answer } = ask(h)
      assert.equal(answer.kind, 'named', `seed ${seed}: ${JSON.stringify(answer)}`)
      assert.equal(wrong(h, answer as Answer & { kind: 'named' }), null, `seed ${seed}`)
      named += 1
    }
    assert.ok(named > 200, `${named}`)
  })

  it('a longer range adds no run beside the others, and halving it adds one for each doubling', () => {
    const range = (landings: number, hidden: boolean) => {
      const h = new History({ k0: 'fine', k1: 'fine', test: 'tests/a.test.ts' })
      const land = (files: Record<string, string>) => h.land('x', h.change(h.main, files))
      const broke = land({ k0: 'broken {sha}' })
      const second = hidden ? land({ k1: 'broken {sha}' }) : broke
      if (hidden) land({ k0: 'fixed {sha}' })
      while (h.ancestors(h.main).size < 2 * landings) land({ [`docs/${h.all.size}`]: 'text' })
      const { answer, runs, widest } = ask(h)
      assert.equal(answer.kind === 'named' && answer.landing.sha, second)
      return { runs, widest }
    }
    const [short, long] = [range(16, false), range(64, false)]
    assert.deepEqual(long, { runs: short.runs + 2, widest: short.widest })
    assert.equal(range(64, true).widest, range(16, true).widest)
  })
})
