/**
 * A small parity corpus on which the real clean-twin fuzzer still exits 0, for the suites that prove how the fuzzer is
 * launched rather than that the kernel passes it. The one run over the whole corpus is
 * `tests/pre-enqueue-clean-twin-fuzz.test.ts`.
 */
import { type CorpusSeeds, modelSeedsOf } from '../../scripts/lib/clean-twin-corpus-seeds.mts'

/**
 * The corpus files that keep every lane of the fuzzer non-vacuous: every file seeding a scoped lane (about 4 CPU-s
 * together), and of the relational causal seeds, whose all-mutator fuzz is most of a full run, the first Tier-B model
 * seed (any one of them realizes every Tier-B axiom).
 */
export function smallCorpusFiles(seeds: CorpusSeeds): string[] {
  const { causal, sealerPins: _pins, ...scoped } = seeds
  const model = modelSeedsOf(causal)[0]
  if (model === undefined) throw new Error('the parity corpus holds no relational causal seed')
  const fixtures = [...Object.values(scoped).flatMap(lane => lane.map(f => f.fixture)), model.seed]
  // A seed's id is `<repo-relative corpus file>#<case>`.
  return [...new Set(fixtures.map(id => id.slice(0, id.indexOf('#'))))].sort()
}
