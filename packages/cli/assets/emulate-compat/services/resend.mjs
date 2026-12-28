// Resend (the official SDKs and plain REST calls to api.resend.com). Emulate's `resend` service accepts any key and keeps
// sent mail in a store of its own, which `kovo lab mail` never sees, so the layer answers every request itself
// (`../resend/`) and none reaches Emulate. Accepted mail goes by SMTP to the lab's one mail catcher (`mock-smtp`): the
// layer runs in another container than the catcher and shares no store with it, and SMTP is how every other app's mail
// gets there.
import { createResend } from '../resend/api.mjs'

export const service = 'resend'

/** The variable holding the lab's one API key, minted by Kovo into `.kovo/.env` (`vendor.fakeKeys`). */
const KEY_ENV = 'KOVO_RESEND_API_KEY'
/** The lab's mail catcher, on every lab network (`packages/cli/src/lab-ext.mjs`). */
const MAIL_CATCHER = { host: 'mock-smtp', port: 2525 }

/**
 * What a lab's `.kovo/lab.json` `vendors.resend.uses` can list, and whether each feature works through this layer;
 * `other` is any call this list does not name. Resend has no test-mode keys, so `testKey` is null.
 */
export const vendor = {
  label: 'Resend',
  hosts: ['api.resend.com'],
  runtimeOnlyHosts: [],
  seedHosts: () => [],
  assetHosts: [],
  testKey: null,
  accountless: false,
  webhookSecret: null,
  fakeKeys: [{ env: KEY_ENV, prefix: 're_kovofake' }],
  dataPages: null,
  features: [
    { id: 'emails', fake: 'works' },
    { id: 'emails_batch', fake: 'works' },
    { id: 'attachments', fake: 'works' },
    { id: 'attachments_from_url', fake: 'lacks', gap: 'an attachment given by `path` is refused', signIn: false },
    { id: 'scheduled_emails', fake: 'lacks', gap: 'an email with `scheduled_at` is refused', signIn: false },
    { id: 'templates', fake: 'lacks', gap: 'no stored templates, so an email with `template` is refused', signIn: false },
    { id: 'emails_read', fake: 'lacks', gap: 'sent mail is read with `kovo lab mail`, not through the API', signIn: false },
    { id: 'domains', fake: 'lacks', gap: 'no domain calls, and mail from any sender domain is accepted', signIn: false },
    { id: 'contacts', fake: 'lacks', gap: 'no contacts, segments, topics or broadcasts', signIn: false },
    { id: 'webhooks', fake: 'lacks', gap: 'no delivery events or inbound mail', signIn: false },
    { id: 'other', fake: 'lacks', gap: 'not checked against the fake', signIn: false },
  ],
  // Used features the vendor's test mode cannot exercise in the lab (`kovo lab boot` reports them untested).
  testGaps: [],
}

/** The seed entry Emulate reads: none of it, since the layer serves Resend itself. */
export const emulateSeed = () => ({})

/**
 * @param {{ env: Record<string, string | undefined> }} ctx the layer's environment
 * @returns {import('../proxy.mjs').Fix[]}
 */
export function fixes({ env }) {
  const key = env[KEY_ENV]
  if (!key) throw new Error(`the Resend fake needs ${KEY_ENV} in the Emulate container's environment`)
  return [resendFix({ key, mailCatcher: MAIL_CATCHER, now: Date.now })]
}

/** @param {Parameters<typeof createResend>[0]} lab @returns {import('../proxy.mjs').Fix} */
export function resendFix(lab) {
  const resend = createResend(lab)
  return {
    id: 'resend-api',
    probe: 'auth: made-up API key refused',
    appliesTo: () => true,
    kept: resend.kept,
    async onRequest(req) {
      const response = await resend(req)
      return { kind: 'respond', response, note: response.ok ? 'served' : `refused-${response.status}` }
    },
  }
}
