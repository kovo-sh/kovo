/**
 * DJBLH W1-A1 `browser_clickjacking` projector (auto-discovered by `scripts/gen-oracle-module-index.mts`): the
 * kernel's `BrowserClickjackingInput` is the host browser stack's sealed CDP custody (framed document, OOPIF hit
 * test, dispatched click, action site, protected-state readbacks, frame survival and the unauthenticated framed
 * twin), so every field is sealed host custody. Settled by the untouched kernel and returned verbatim (no KIS codec
 * captures this family yet). Data only.
 */
import { evaluateBrowserClickjacking } from '../../../kernel/index.ts'
import type { BrowserClickjackingInput } from '../../../kernel/oracles/browser-clickjacking.ts'
import { defineGraphProjector } from '../projector/exchange-id-projector.ts'

export const projector = defineGraphProjector<'browser_clickjacking', BrowserClickjackingInput>({
  family: 'browser_clickjacking',
  inputs: {
    targetOrigin: 'required',
    embedderOrigin: 'required',
    browserContextId: 'required',
    childFrameId: 'required',
    beforeReadback: 'required',
    framedDocumentCdp: 'required',
    preClickStabilityReadback: 'required',
    hitTest: 'required',
    click: 'required',
    clickActionCdp: 'required',
    actionSite: 'required',
    afterReadback: 'required',
    dialogEventsCount: 'required',
    frameSurvival: 'required',
    unauthFramedTwin: 'optional',
  },
  pointers: {},
  sdkAliases: {},
  settle: input => ({ kind: 'direct', verdict: evaluateBrowserClickjacking(input) }),
})
