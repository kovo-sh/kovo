/**
 * What the public tree already says (public-push-guard.mts): a run of words that also stands in the base tree is not
 * private, a word many of its files use is not rare, and a plain English app name it already contains says nothing. The
 * tree is read only when a range holds such a candidate, and only until every candidate is decided.
 */
import { tokenMatcher } from './private-names.mts'
import { RunIndex, wordsOf } from './private-report-text.mts'
import { isBinary, readTree } from './public-push-commits.mts'

/** The words of one distinct run found in a range. */
export interface RunWords {
  readonly hashes: Uint32Array
  /** Per word: is it a number? */
  readonly numbers: readonly boolean[]
}

/** A word is rarely used when at most one in this many files of the tree holds it. */
const FILES_PER_RARE_WORD = 1000

/** One distinct run, decided against the tree. */
interface Candidate {
  readonly run: number
  /** Distinct words of it that no more than the allowed number of files used so far. */
  rare: number
  open: boolean
}

/** The runs and common names of the range that count as private. */
export function resolveAgainstBase(o: {
  readonly repo: string
  readonly base: string | null
  /** Name of a run in the report index -> its words. */
  readonly runs: ReadonlyMap<number, RunWords>
  readonly runWords: number
  readonly rareWords: number
  readonly commonNames: ReadonlySet<string>
}): { readonly runs: ReadonlySet<number>; readonly names: ReadonlySet<string> } {
  const candidates: Candidate[] = []
  /** Per word: the candidates it is a rare word of, until the tree shows it is not. */
  const users = new Map<number, Candidate[]>()
  let open = 0
  for (const [run, { hashes, numbers }] of o.runs) {
    const words = new Set([...hashes].filter((_, i) => !numbers[i]))
    const c: Candidate = { run, rare: words.size, open: words.size >= o.rareWords }
    candidates.push(c)
    if (!c.open) continue
    open++
    for (const w of words) {
      const of = users.get(w)
      if (of) of.push(c)
      else users.set(w, [c])
    }
  }
  const names = new Set(o.commonNames)
  const close = (c: Candidate) => {
    if (!c.open) return
    c.open = false
    open--
  }
  if (o.base !== null && open + names.size > 0) {
    const texts = [...o.runs.values()].map(({ hashes: hash }) => ({
      ...{ hash, at: hash, count: hash.length },
    }))
    const index = new RunIndex(o.runWords, texts)
    /** Name of a run in `index` -> its candidate. */
    const byIndex = new Map<number, Candidate>()
    texts.forEach((t, i) => index.matches(t, run => void byIndex.set(run, candidates[i]!)))
    /** Per word: how many files hold it, and the last one counted. */
    const uses = new Map([...users.keys()].map(w => [w, { files: 0, last: -1 }]))
    const wanted = new Uint8Array(1 << 16)
    for (const w of users.keys()) wanted[w & 0xffff] = 1
    const match = tokenMatcher(names)
    const dropNames = (text: Uint8Array) => {
      if (names.size > 0) for (const { token } of match(text)) names.delete(token)
    }
    let allowed = 0
    let file = 0
    const onPaths = (paths: readonly string[]) => {
      allowed = paths.length / FILES_PER_RARE_WORD
      dropNames(Buffer.from(paths.join('\n')))
    }
    readTree(o.repo, o.base, onPaths, content => {
      file++
      if (isBinary(content)) return true
      dropNames(content)
      if (open > 0) {
        const words = wordsOf(content)
        for (let i = 0; i < words.count; i++) {
          const w = words.hash[i]!
          if (wanted[w & 0xffff] === 0) continue
          const use = uses.get(w)
          if (!use || use.last === file) continue
          use.last = file
          if (++use.files <= allowed || use.files - 1 > allowed) continue
          for (const c of users.get(w)!) if (--c.rare < o.rareWords) close(c)
        }
        index.matches(words, run => close(byIndex.get(run)!))
      }
      return open + names.size > 0
    })
  }
  return { runs: new Set(candidates.filter(c => c.open).map(c => c.run)), names }
}
