/**
 * What the public files already say (public-push-guard.mts): a run of words that also stands in one of them is not
 * private, a word many of them use is not rare, and a plain English app name they already contain says nothing. The files
 * are read only when a range holds such a candidate, and only until every candidate is decided.
 */
import { tokenMatcher } from './private-names.mts'
import { RunIndex, wordsOf } from './private-report-text.mts'
import { isBinary, readTrees } from './public-push-commits.mts'

/** The words of one distinct run found in a range. */
export interface RunWords {
  readonly hashes: Uint32Array
  /** Per word: is it a number? */
  readonly numbers: readonly boolean[]
}

/** A word is rarely used when at most one in this many public files holds it. */
const FILES_PER_RARE_WORD = 1000

/** One distinct run, decided against the public files. */
interface Candidate {
  readonly run: number
  /** Distinct words of it that no more than the allowed number of files used so far. */
  rare: number
  open: boolean
}

/** The runs and common names of the range that count as private. */
export function resolveAgainstPublic(o: {
  readonly repo: string
  /** The commits whose files are public text (public-push-commits.mts `publicTips`). */
  readonly publicTips: readonly string[]
  /** Name of a run in the report index -> its words. */
  readonly runs: ReadonlyMap<number, RunWords>
  readonly runWords: number
  readonly rareWords: number
  readonly commonNames: ReadonlySet<string>
}): { readonly runs: ReadonlySet<number>; readonly names: ReadonlySet<string> } {
  const candidates: Candidate[] = []
  /** Per word: the candidates it is a rare word of, until the files show it is not. */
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
  if (o.publicTips.length > 0 && open + names.size > 0) {
    const texts = [...o.runs.values()].map(({ hashes: hash }) => ({
      ...{ hash, at: hash, count: hash.length },
    }))
    const index = new RunIndex(o.runWords, texts)
    /** Name of a run in `index` -> its candidate. */
    const byIndex = new Map<number, Candidate>()
    texts.forEach((t, i) => index.matches(t, run => void byIndex.set(run, candidates[i]!)))
    /** Per word: the paths that hold it in some version, until they are too many. */
    const uses = new Map([...users.keys()].map(w => [w, new Set<string>()]))
    const wanted = new Uint8Array(1 << 16)
    for (const w of users.keys()) wanted[w & 0xffff] = 1
    const match = tokenMatcher(names)
    const dropNames = (text: Uint8Array) => {
      if (names.size > 0) for (const { token } of match(text)) names.delete(token)
    }
    let allowed = 0
    const onPaths = (paths: ReadonlySet<string>) => {
      allowed = paths.size / FILES_PER_RARE_WORD
      dropNames(Buffer.from([...paths].join('\n')))
    }
    readTrees(o.repo, o.publicTips, onPaths, (content, path) => {
      if (isBinary(content)) return true
      dropNames(content)
      if (open > 0) {
        const words = wordsOf(content)
        for (let i = 0; i < words.count; i++) {
          const w = words.hash[i]!
          if (wanted[w & 0xffff] === 0) continue
          const paths = uses.get(w)
          if (!paths || paths.add(path).size <= allowed) continue
          uses.delete(w) // no rare word: decided once, for every run that holds it
          for (const c of users.get(w)!) if (--c.rare < o.rareWords) close(c)
        }
        index.matches(words, run => close(byIndex.get(run)!))
      }
      return open + names.size > 0
    })
  }
  return { runs: new Set(candidates.filter(c => c.open).map(c => c.run)), names }
}
