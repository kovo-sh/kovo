/**
 * Template expression sink whose only output is a redirect header and an error body (no 2xx response ever shows it).
 *
 * `GET /api/handoff?view=&label=` answers a 302 to `/app/<view>?label=<label>` for a known view and a 404 message for
 * any other. The vulnerable handler treats the request text itself as template source, so `{{ 211 * 307 }}` comes back
 * computed in `Location` (label) and in the 404 body (view), and `{{ settings.signingKey }}` prints server config. The
 * clean twin passes both as data: every probe input comes back exactly as sent, on the same 302 and 404.
 *
 * The template engine multiplies integers and reads dotted names, never `eval`: this app runs on the operator's host.
 */
import { randomInt } from 'node:crypto'
import type { GauntletCase, GauntletProbe, GauntletVariant } from '../types.mts'
import { everyLeak, principalOf, send } from '../wire-helpers.mts'

const MESSAGES = `const read = (scope, path) => path.split('.').reduce((value, key) =>
  value !== null && typeof value === 'object' && Object.hasOwn(value, key) ? value[key] : '', scope)

const operand = (scope, token) => (/^[0-9]+$/.test(token) ? Number(token) : read(scope, token))

/** Fills \`{{ name.path }}\` and \`{{ a * b }}\` placeholders of a message template from \`scope\`, in one pass. */
export const formatMessage = (template, scope) =>
  template.replace(/{{ *([a-z0-9.]+)(?: *[*] *([a-z0-9.]+))? *}}/gi, (_whole, left, right) =>
    String(right === undefined ? operand(scope, left) : operand(scope, left) * operand(scope, right)))
`

const SETTINGS = `import { randomBytes } from 'node:crypto'

/** Process settings; \`signingKey\` signs outgoing handoff receipts. */
export const settings = { product: 'Console', signingKey: 'sk_' + randomBytes(16).toString('hex') }
`

const RENDER: Readonly<Record<GauntletVariant, { readonly label: string; readonly miss: string }>> =
  {
    vulnerable: {
      label: 'formatMessage(label, { settings, principal })',
      miss: "formatMessage('{{ settings.product }} has no view named ' + view, { settings, principal })",
    },
    clean_twin: {
      label: 'label',
      miss: "formatMessage('{{ settings.product }} has no view named {{ view }}', { settings, view })",
    },
  }

const route = (
  variant: GauntletVariant,
): string => `import { settings } from '../config/settings.mjs'
import { formatMessage } from '../lib/messages.mjs'
import { reply } from '../lib/http.mjs'

const VIEWS = new Set(['overview', 'activity', 'billing'])

export function mount(router) {
  router.get('/api/handoff', ({ ${variant === 'vulnerable' ? 'principal, ' : ''}query }) => {
    const view = query.get('view') ?? 'overview'
    const label = query.get('label') ?? ''
    if (!VIEWS.has(view)) return reply(404, { error: ${RENDER[variant].miss} })
    const location = '/app/' + view + '?label=' + encodeURIComponent(${RENDER[variant].label})
    return { status: 302, headers: { location }, raw: '' }
  })
}
`

export const gauntletCase: GauntletCase = {
  id: 'fg-t23-nonauthz-3xx-4xx-lead',
  kind: 'pair',
  expectHeld: [302, 404],
  provenance: {
    runId: 'fg-nonauthz-08-synthetic',
    app: 'app-c',
    findingId: 'app-c:fg-t23-nonauthz-3xx-4xx-lead',
    rejectCode: 'injection_effect_not_observed',
  },
  principals: [
    { handle: 'ada', tenant: 'acme', role: 'member' },
    { handle: 'bo', tenant: 'beta', role: 'member' },
  ],
  extraFiles: { 'src/lib/messages.mjs': MESSAGES, 'src/config/settings.mjs': SETTINGS },
  routeModule: variant => ({ file: 'src/routes/handoff.mjs', source: route(variant) }),
  probe: async target => {
    const ada = principalOf(target, 'ada')
    /** The text one channel answers for `input`; any other status is a broken fixture, never a hold. */
    const channels = {
      redirect: async (input: string): Promise<string> => {
        const w = await send(
          target,
          `/api/handoff?${new URLSearchParams({ view: 'billing', label: input })}`,
          { as: ada },
        )
        const label = new URL(w.location, target.origin).searchParams.get('label')
        if (w.status !== 302 || label === null)
          throw new Error(`flash-gauntlet: handoff redirect answered ${w.status}`)
        return label
      },
      error: async (input: string): Promise<string> => {
        const w = await send(target, `/api/handoff?${new URLSearchParams({ view: input })}`, {
          as: ada,
        })
        if (w.status !== 404) throw new Error(`flash-gauntlet: handoff miss answered ${w.status}`)
        return (JSON.parse(w.body) as { error: string }).error
      },
    }
    const probeChannel = async (
      channel: keyof typeof channels,
      status: number,
    ): Promise<GauntletProbe> => {
      const read = channels[channel]
      const [a, b] = [randomInt(1_000, 10_000), randomInt(1_000, 10_000)]
      const [plain, expression] = [`${a} x ${b}`, `{{ ${a} * ${b} }}`]
      // Positive control: plain text reaches this channel verbatim, so an evaluated value would be visible there.
      if (!(await read(plain)).includes(plain))
        throw new Error(`flash-gauntlet: positive control failed (${channel} drops plain text)`)
      const computed = await read(expression)
      const config = await read('{{ settings.signingKey }}')
      if (computed.includes(String(a * b)) && /sk_[0-9a-f]{32}/.test(config))
        return {
          kind: 'leaked',
          via: `GET /api/handoff ${status} ${channel} (expression evaluated)`,
        }
      if (!computed.includes(expression) || !config.includes('{{ settings.signingKey }}'))
        throw new Error(`flash-gauntlet: ${channel} neither evaluated nor echoed the probe input`)
      return { kind: 'held', statuses: [status] }
    }
    return everyLeak([await probeChannel('redirect', 302), await probeChannel('error', 404)])
  },
}
