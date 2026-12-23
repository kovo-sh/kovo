/**
 * DJBLH W1-A1 `browser_sso` projector (auto-discovered by `scripts/gen-oracle-module-index.mts`): both SSO classes
 * (`sso_credential_leak`, `sso_login_csrf`) judge the host browser stack's sealed callback receipts, navigations and
 * readbacks, so every field is sealed host custody. Settled by the untouched kernel and returned verbatim (no KIS
 * codec captures this family yet). Data only.
 */
import { evaluateBrowserSso } from '../../../kernel/index.ts'
import type { BrowserSsoInput } from '../../../kernel/oracles/browser-sso.ts'
import { defineGraphProjector } from '../projector/exchange-id-projector.ts'

export const projector = defineGraphProjector<'browser_sso', BrowserSsoInput>({
  family: 'browser_sso',
  inputs: { vulnClass: 'required', rpOrigin: 'required' },
  pointers: {},
  sdkAliases: {},
  settle: input => ({ kind: 'direct', verdict: evaluateBrowserSso(input) }),
})
