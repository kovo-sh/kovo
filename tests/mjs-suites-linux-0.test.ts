/** One shard of the `.test.mjs` suites with a `@linux-only` line (tests/helpers/mjs-suite-run.ts). */
import { defineMjsSuiteShard } from './helpers/mjs-suite-run.ts'

defineMjsSuiteShard(import.meta.url)
