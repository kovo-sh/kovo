/**
 * The storage seam of the whole engine writes a run event only as fixed words or `HiddenText`, checked by `tsc` only (never
 * executed). It is no `.typecheck.ts` file: its import brings lab files with it that do not pass the strict check yet.
 */
import type { HiddenText } from '../../src/server/core/redact/hidden-text.ts'
import type { KovoScanRuntime } from '../../src/server/core/ports/kovo-scan-runtime.ts'
import type { V9Option7StorageSeam } from '../../src/server/engine/index.ts'
import type { Store } from '../../src/server/store.ts'

declare const seam: V9Option7StorageSeam
declare const telemetry: KovoScanRuntime['telemetry']
declare const store: Store
declare const plain: string
declare const hidden: HiddenText

seam.event('run', 'kind', 'Fork checkout settled.')
seam.event('run', 'kind', hidden, {})
// @ts-expect-error plain text may hold a secret
seam.event('run', 'kind', plain)
// @ts-expect-error nor may a template have a value in it
seam.event('run', 'kind', `Not stored: ${plain}.`)

telemetry.recordEvent('kind', hidden, {})
// @ts-expect-error an engine of its own writes through the same rule
telemetry.recordEvent('kind', plain, {})

export const fromStore: V9Option7StorageSeam = store
