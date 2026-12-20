/**
 * DJ-PROVE S4 cross-oracle 0 / N FP parity pin of the universal `kovo-run --prove`, part 8 of its auto-discovered
 * parts: this file runs its round-robin slice of the variants (`tests/helpers/dj-prove-cross-oracle-parity.ts`), every
 * FP corpus transcript replayed through the REAL `CodingProveHost` and untouched kernel. Split only so each file stays
 * well inside the fast-gate per-file budget.
 */
import { defineCrossOracleParityPart } from './helpers/dj-prove-cross-oracle-parity.ts'

defineCrossOracleParityPart(import.meta.url)
