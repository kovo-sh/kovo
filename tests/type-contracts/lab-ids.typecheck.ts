/**
 * The sealed ids of a lab are no text, checked by `tsc` only (type-only; never executed). If one fits where text or the
 * other id is asked for, its `@ts-expect-error` goes unused and `tsc` fails with TS2578.
 */
import type { LabForkId, LabRunId } from '../../src/shared/brands.ts'
import type { textOf } from '../../src/server/core/ids/lab-ids.ts'

declare const lab: LabRunId
declare const copy: LabForkId
declare const scanId: string
declare const print: typeof textOf

declare const byText: Map<string, number>
declare const texts: Set<string>
declare const record: Record<string, number>
declare function openLog(runId: string): void
declare const byLab: Map<LabRunId, number>
declare function stopLab(id: LabRunId): void

// The same places take its text, and a map by lab takes the lab.
byText.get(print(lab))
texts.has(print(copy))
void record[print(lab)]
openLog(print(copy))
void (print(lab) === scanId)
byLab.get(lab)
stopLab(lab)

// @ts-expect-error a map by text is not asked with a lab id
byText.get(lab)
// @ts-expect-error nor with the id of a copy
byText.get(copy)
// @ts-expect-error a set of texts holds no lab id
texts.has(lab)
// @ts-expect-error nor the id of a copy
texts.add(copy)
// @ts-expect-error a record with text keys has none for a lab id
void record[lab]
// @ts-expect-error nor for the id of a copy
void record[copy]
// @ts-expect-error a function that takes text refuses a lab id
openLog(lab)
// @ts-expect-error and the id of a copy
openLog(copy)
// @ts-expect-error a lab id is never equal to a scan id
void (lab === scanId)
// @ts-expect-error nor is the id of a copy
void (copy === scanId)

// @ts-expect-error a map by lab is not asked with a scan id
byLab.get(scanId)
// @ts-expect-error a scan id names no lab
stopLab(scanId)
// @ts-expect-error a copy is not the lab it was made from
stopLab(copy)
// @ts-expect-error a cast does not make one from text
void (scanId as LabRunId)
