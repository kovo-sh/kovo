/** Type surface for `run-batch-admission.mjs` consumed by `.mts` modules (extend when a typed caller needs more). */
import type { TicketPriority } from './merge-train-priority.mts'
/** A job's validated `priority` field: `{}` when absent; throws `UsageError` on an unknown lane. */
export declare function jobPriorityField(
  job: { readonly name: string; readonly priority?: unknown },
  UsageError: new (message: string) => Error,
): { readonly priority?: TicketPriority }
