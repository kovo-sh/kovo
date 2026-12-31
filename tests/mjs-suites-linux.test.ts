/** The `.test.mjs` suites with a `@linux-only` line (scripts/lib/mjs-suite-shards.mts), run as every other shard is. */
import { defineMjsSuiteShard } from './helpers/mjs-suite-run.ts'

defineMjsSuiteShard(import.meta.url)
