/**
 * Runs the algebraic laws (`*.law.mts`, auto-discovered) and shrinks the first counterexample of each to a 1-minimal part
 * list. Every case draws from its own stream keyed by (root seed, law, index), so one case replays alone from its repro.
 */
import { readdirSync } from 'node:fs'
import { join } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { createRng, fnv1a, formatPrngSeed, type PrngSeed32 } from '../seeded-rng.mts'
import { assertWitness, ddminSync, renderRepro, type ShrinkRepro } from '../shrink-core.mts'
import {
  violated,
  type AlgebraicLaw,
  type DrawCase,
  type LawCase,
  type LawOutcome,
} from './law.mts'

const LAWS_DIR = fileURLToPath(new URL('./', import.meta.url))
const SUFFIX = '.law.mts'

export async function discoverLaws(): Promise<AlgebraicLaw[]> {
  const out: AlgebraicLaw[] = []
  for (const name of readdirSync(LAWS_DIR)
    .filter(n => n.endsWith(SUFFIX))
    .sort()) {
    const { law } = (await import(pathToFileURL(join(LAWS_DIR, name)).href)) as {
      law?: AlgebraicLaw
    }
    if (law?.id !== name.slice(0, -SUFFIX.length))
      throw new Error(`${name} must export \`law\` with its basename as id`)
    out.push(law)
  }
  return out
}

export interface Counterexample {
  readonly index: number
  readonly base: string
  readonly parts: readonly string[]
  readonly code: string
  readonly detail: string
  readonly repro: string
}
export interface LawReport {
  readonly law: string
  readonly cases: number
  readonly strata: ReadonlyMap<string, number>
  readonly counterexample: Counterexample | null
}

/** A throw is a violation of its own code: a crash never counts as a law that held. */
function judged(c: LawCase, kept: readonly number[]): LawOutcome {
  try {
    return c.judge(kept)
  } catch (err) {
    return violated('threw', err instanceof Error ? `${err.name}: ${err.message}` : String(err))
  }
}

/** `suite`: the script that parses these flags. */
const reproOf = (suite: string, law: string, seed: PrngSeed32, index: number): ShrinkRepro => {
  const s = formatPrngSeed(seed)
  return {
    kind: 'seeded',
    seed: s,
    command: `node ${suite} --seed ${s} --law ${law} --case ${index}`,
  }
}

function shrink(c: LawCase, code: string, repro: ShrinkRepro, index: number): Counterexample {
  const broken = (kept: readonly number[]): Extract<LawOutcome, { kind: 'violated' }> | null => {
    const r = judged(c, kept)
    return r.kind === 'violated' && r.code === code ? r : null
  }
  const kept = ddminSync([...c.parts.keys()], subset => broken(subset) !== null)
  const witness = broken(kept)
  assertWitness(witness !== null, `${c.base} (${code})`, repro)
  return {
    index,
    base: c.base,
    parts: kept.map(i => c.parts[i]!),
    code,
    detail: witness!.detail,
    repro: renderRepro(repro),
  }
}

/** Judge `law`'s cases at `indexes` for `suite` (named by the repro), drawn by `draw` (the law itself, or its broken seam), up to the first violation. */
export function runLaw(
  suite: string,
  law: AlgebraicLaw,
  seed: PrngSeed32,
  indexes: Iterable<number>,
  draw: DrawCase = law.draw,
): LawReport {
  const strata = new Map<string, number>()
  let cases = 0
  for (const index of indexes) {
    const c = draw(createRng((seed ^ fnv1a(`${law.id}#${index}`)) >>> 0), index)
    const outcome = judged(c, [...c.parts.keys()])
    cases += 1
    if (outcome.kind === 'violated') {
      const counterexample = shrink(c, outcome.code, reproOf(suite, law.id, seed, index), index)
      return { law: law.id, cases, strata, counterexample }
    }
    for (const s of new Set(outcome.strata)) strata.set(s, (strata.get(s) ?? 0) + 1)
  }
  return { law: law.id, cases, strata, counterexample: null }
}

export const renderCounterexample = (law: AlgebraicLaw, c: Counterexample): string =>
  [
    `${law.id} does not hold: ${law.statement}`,
    `  ${c.code}: ${c.detail}`,
    `  base: ${c.base}`,
    `  parts: ${c.parts.length === 0 ? '(none)' : c.parts.join(' ; ')}`,
    `  ${c.repro}`,
  ].join('\n')
