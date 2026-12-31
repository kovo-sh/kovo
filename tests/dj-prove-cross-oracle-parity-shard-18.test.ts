/**
 * DJ-PROVE S4 cross-oracle 0 / N FP parity pin, one auto-discovered shard: the FP corpus fixtures whose file name
 * hashes to this file's index replay under every universal variant (tests/helpers/dj-prove-cross-oracle-parity.ts).
 */
import { defineCrossOracleParityShard } from './helpers/dj-prove-cross-oracle-parity.ts'

defineCrossOracleParityShard(import.meta.url)
