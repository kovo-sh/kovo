// @kernel
/**
 * R3-13 lateral same-CWE FP permutation sweep, part 3: the parity-corpus FP cases this part owns, relabeled into each
 * same-CWE single-hop sibling label, never confirm (tests/helpers/lateral-same-cwe-sweep.ts; floors and the partition
 * are pinned in tests/oracle-admission.test.ts).
 */
import { defineLateralSweepPart } from './helpers/lateral-same-cwe-sweep.ts'

defineLateralSweepPart(3)
