/**
 * The handle of a lab holds the lab's sealed id, and the search for its databases asks for that id. Checked by `tsc` only
 * (type-only; never executed). If a scan's id fits in one of these places, its `@ts-expect-error` goes unused (TS2578).
 * `lab-adoption-ids-negative.ts` holds those of `LabRunner` and of the copies, which the strict config does not cover.
 */
import type { LabRunId } from '../../src/shared/brands.ts'
import type { KovoLabDbScope } from '../../src/server/runtime/lab/lab-db-scope-kovo.ts'
import type { LabTargetHandle } from '../../src/server/runtime/lab/lab-runner-types.ts'

declare const handle: LabTargetHandle
declare const scanId: string
declare const lab: LabRunId

handle.runId satisfies LabRunId
// @ts-expect-error the id in a handle is no text, which a scan's id is
handle.runId satisfies string

void ({ kind: 'kovo_lab', labRunId: lab } satisfies KovoLabDbScope)
// @ts-expect-error the databases of a lab are not looked for under a scan's id
void ({ kind: 'kovo_lab', labRunId: scanId } satisfies KovoLabDbScope)
// @ts-expect-error nor under a text that does not say whose id it is
void ({ kind: 'kovo_lab', runId: scanId } satisfies KovoLabDbScope)
// A stack that Kovo did not start has no lab id: its helpers carry the scan's.
void ({ kind: 'attach_origin', runId: scanId, origin: '' } satisfies KovoLabDbScope)
