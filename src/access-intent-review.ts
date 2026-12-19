/**
 * Observed access review cells (c88 W0-C). A host-recorded same-tenant allow that the confirmation
 * kernel could not judge against any role premise (no declared policy, verified guard, or live denial
 * witness) is an operator intent question, not a finding. A cell carries only host-attested wire facts
 * and is always `inconclusive`. It renders as an access-policy coverage row and never reaches
 * `FindingSink`. This module is separate from the UI-imported `access-policy.ts`, so that schema
 * (`expected.min(1)`) stays untouched.
 */
import { z } from 'zod'
import { maxAccessPolicyCases } from './access-policy.ts'

/** The zod brand is the only constructor: a cell exists only after a successful parse. */
export const observedAccessReviewCell = z
  .object({
    origin: z.string().min(1),
    method: z.string().min(1),
    pathTemplate: z.string().min(1),
    persona: z.string().min(1),
    tenant: z.string().min(1),
    role: z.string().min(1).nullable(),
    /** The probe's recorded 2xx answer: the allow that awaits the operator's intent. */
    observedStatus: z.number().int().min(200).max(299),
    status: z.literal('inconclusive'),
  })
  .brand<'ObservedAccessReviewCell'>()

export type ObservedAccessReviewCell = z.output<typeof observedAccessReviewCell>

/** Persisted cells beside an access record (absent on records written before the sink existed). */
export const observedAccessReviewCells = z
  .array(observedAccessReviewCell)
  .max(maxAccessPolicyCases)
  .default([])
