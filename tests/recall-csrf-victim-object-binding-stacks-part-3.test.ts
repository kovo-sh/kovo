/**
 * C103 recall pin: CSRF-carrier stacks keep the created-object binding, part 3 of the auto-discovered part files
 * (round-robin slice of the reported seeds; the pinned cross-product, rationale and residuals live in
 * `tests/helpers/tp-scenarios/recall-csrf-victim-object-binding.ts`). Real seam pool -> broker -> prove host ->
 * untouched kernel; 0 clean-twin FP. Split only so each file stays well inside the fast-gate per-file budget.
 */
import { defineCsrfVictimBindingPart } from './helpers/tp-scenarios/recall-csrf-victim-object-binding.ts'

defineCsrfVictimBindingPart(import.meta.url)
