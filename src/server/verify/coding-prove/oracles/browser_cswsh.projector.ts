/**
 * `browser_cswsh` projector (auto-discovered by `scripts/gen-oracle-module-index.mts`): the kernel's
 * `BrowserCswshInput` is the host browser stack's sealed custody (the CDP-recorded principal_b WebSocket session and
 * its closed-world authority evidence with the credential-free twin socket), so every field is sealed host custody.
 * Settled by the untouched kernel and returned verbatim (no KIS codec captures this family yet). Data only.
 */
import { evaluateBrowserCswsh } from '../../../kernel/index.ts'
import type { BrowserCswshInput } from '../../../kernel/oracles/browser-cswsh.ts'
import { defineGraphProjector } from '../projector/exchange-id-projector.ts'

export const projector = defineGraphProjector<'browser_cswsh', BrowserCswshInput>({
  family: 'browser_cswsh',
  inputs: {
    targetOrigin: 'required',
    canaryOrigin: 'required',
    custody: 'required',
    principalB: 'required',
    evidence: 'required',
    roundTraffic: 'required',
  },
  pointers: {},
  sdkAliases: {},
  settle: input => ({ kind: 'direct', verdict: evaluateBrowserCswsh(input) }),
})
