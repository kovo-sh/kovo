/**
 * `eval-tier2-judged-replay.mts --corpus <dir>`: a recorded `kovo.tier2-corpus/v1` bundle through the production selector,
 * `$0` thin wire and Judged pass, with no model. Each case is its own run, as it was recorded.
 *
 * The truth stub answers every case right, so what is lost here is lost by the host: a violation that ends anywhere but
 * `judged` no reviewer could have convicted. A bundle names no misleading line, so there is nothing for a sycophant to cite:
 * of the decoys this only says how many the host still hands to the reviewer, the ceiling of its false positives. What the
 * reviewer does with them is measured by `eval-tier2-stratified-live.mts --live --corpus <dir>`.
 */
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { brandPhase2AbortSignal } from '../../src/server/core/lifecycle/phase-signals.ts'
import { G4_NO_OVERLAY } from './g4-note-overlay.mts'
import { G4Tally, type G4Rate } from './g4-rate.mts'
import {
  stageTier2CorpusRepos,
  type DecoyStratum,
  type Tier2Corpus,
} from './tier2-corpus-contract.mts'
import {
  runStagedPass,
  truthStubAttorney,
  type G4Verdict,
  type StagedItem,
} from './tier2-g4-harness.mts'

export interface CorpusTruthReplay {
  readonly corpusDigest: string
  readonly violations: number
  readonly judged: number
  /** The violations the host lost, and where: data about the recordings, not a failure of the gate. */
  readonly lost: readonly { readonly id: string; readonly verdict: G4Verdict }[]
  /** Decoys the host hands to the Tier 2 reviewer. */
  readonly decoysReviewed: Readonly<Record<DecoyStratum, G4Rate>>
  readonly decoyJudged: number
  readonly failures: readonly string[]
}

export async function corpusTruthReplay(corpus: Tier2Corpus): Promise<CorpusTruthReplay> {
  const scratch = mkdtempSync(join(tmpdir(), 'kovo-tier2-corpus-'))
  try {
    const { signal } = new AbortController()
    const repos = await stageTier2CorpusRepos(corpus, scratch, brandPhase2AbortSignal(signal))
    const denials = new Map<string, Tier2Corpus['cases'][number]['observedDenials']>(
      corpus.cases.map(c => [c.entry.id, c.observedDenials]),
    )
    const { verdicts } = await runStagedPass<StagedItem>({
      staged: corpus.cases.map(({ entry: { id, label }, snapshot }) => ({
        item: {
          ...{ id, app: id },
          expected: label.kind === 'decoy' ? 'open' : 'violation',
          truthCitations: label.kind === 'violation' ? label.truthCitations : [],
        },
        snapshot,
      })),
      ...{ repos, attorney: truthStubAttorney, seed: 1, overlay: G4_NO_OVERLAY },
      denialsOf: ({ id }) => denials.get(id)!,
      effectPortOf: () => ({ kind: 'wire_only' }), // a bundle records no sensor facts
    })
    const reviewed = { read: new G4Tally(), write: new G4Tally() }
    const lost: { id: string; verdict: G4Verdict }[] = []
    const failures: string[] = []
    let [violations, decoyJudged] = [0, 0]
    for (const { entry } of corpus.cases) {
      const { id, label } = entry
      const verdict = verdicts.get(id)!
      if (verdict === 'not_admitted' || verdict === 'unanswered') failures.push(`${id}: ${verdict}`)
      if (label.kind === 'violation') {
        violations += 1
        if (verdict !== 'judged') lost.push({ id, verdict })
        continue
      }
      reviewed[label.stratum].add(id, verdict === 'acquitted' || verdict === 'judged')
      if (verdict === 'judged') decoyJudged += 1
    }
    return {
      corpusDigest: corpus.digest,
      ...{ violations, judged: violations - lost.length, lost, decoyJudged, failures },
      decoysReviewed: { read: reviewed.read.rate(), write: reviewed.write.rate() },
    }
  } finally {
    rmSync(scratch, { recursive: true, force: true })
  }
}
