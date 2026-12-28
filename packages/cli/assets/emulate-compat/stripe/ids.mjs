// Stripe-shaped ids at the layer's edge. Emulate 0.15.0 mints a Stripe id as `<prefix>_` + 16 base64url characters
// (`cus_m5mErUkv-u4-UqMs`), so most of its ids carry a `-` or an extra `_`; a Stripe id is `<prefix>_` + alphanumerics,
// and an app that checks or splits one breaks on Emulate's. The layer keeps Emulate's ids inside (the ledger and Emulate
// itself use them) and translates at the edge: every answer, hosted page, redirect and webhook body going out names
// such an id by a Stripe-shaped alias (`cus_` + 24 hex characters, the shape of the layer's own `newId`), and every
// request coming in (path, query, form body) names Emulate's id again. Emulate ids that are already alphanumeric, and
// every id the seed gives (`price_pro_monthly`), go out unchanged.
import { decodedBody } from '../proxy.mjs'
import { mediaType } from '../fix-json.mjs'
import { newId } from './params.mjs'

/** The prefixes Emulate's Stripe mints ids with (`stripeId(...)` in Emulate 0.15.0). */
const EMULATE_PREFIXES = ['ch', 'cs', 'cus', 'pi', 'price', 'prod']
/** The random part of an Emulate-minted id: 12 bytes as base64url. */
const EMULATE_RANDOM_CHARS = 16
const PREFIX_GROUP = `(?:${EMULATE_PREFIXES.join('|')})`
/** A token that may hold an Emulate id: a known prefix, `_`, then id characters (a suffix such as `_secret_x` too). */
const EMULATE_TOKEN = new RegExp(`(?<![A-Za-z0-9_-])(${PREFIX_GROUP})_([A-Za-z0-9_-]+)`, 'g')
/** An alias this map minted: a known prefix, `_`, 24 hex characters. */
const ALIAS_TOKEN = new RegExp(`(?<![A-Za-z0-9_-])${PREFIX_GROUP}_[0-9a-f]{24}(?![A-Za-z0-9_-])`, 'g')
const ALPHANUMERIC = /^[A-Za-z0-9]+$/

/**
 * Every `id` string anywhere in the `stripe` seed: the app knows these by name, so they never get an alias.
 * @param {unknown} node @param {Set<string>} out
 */
function seedIds(node, out = new Set()) {
  if (Array.isArray(node)) for (const child of node) seedIds(child, out)
  else if (node !== null && typeof node === 'object')
    for (const [key, value] of Object.entries(node)) {
      if (key === 'id' && typeof value === 'string') out.add(value)
      else seedIds(value, out)
    }
  return out
}

/**
 * The alias map for one lab's Stripe: `outward` rewrites text the app reads, `inward` rewrites text the app sent.
 * @param {Record<string, any>} seed the `stripe` seed entry
 */
export function createIdAliases(seed) {
  const keep = seedIds(seed)
  /** @type {Map<string, string>} Emulate id to alias */
  const aliasOf = new Map()
  /** @type {Map<string, string>} alias to Emulate id */
  const emulateOf = new Map()

  /** @param {string} prefix @param {string} id */
  function alias(prefix, id) {
    let out = aliasOf.get(id)
    if (out === undefined) {
      out = newId(prefix)
      aliasOf.set(id, out)
      emulateOf.set(out, id)
    }
    return out
  }

  return {
    /** Name every Emulate-minted id in `text` by its Stripe-shaped alias. @param {string} text */
    outward: text =>
      text.replace(EMULATE_TOKEN, (token, prefix, rest) => {
        if (keep.has(token) || rest.length < EMULATE_RANDOM_CHARS) return token
        if (rest.length > EMULATE_RANDOM_CHARS && rest[EMULATE_RANDOM_CHARS] !== '_') return token
        const random = rest.slice(0, EMULATE_RANDOM_CHARS)
        const id = `${prefix}_${random}`
        if (keep.has(id) || ALPHANUMERIC.test(random)) return token
        return `${alias(prefix, id)}${rest.slice(EMULATE_RANDOM_CHARS)}`
      }),
    /** Name every alias in `text` by the Emulate id it stands for. @param {string} text */
    inward: text => text.replace(ALIAS_TOKEN, token => emulateOf.get(token) ?? token),
    /** @type {import('../keep/keeper.mjs').Kept} the names the app already holds */
    kept: {
      save: () => aliasOf,
      load(saved) {
        for (const [id, name] of saved) {
          aliasOf.set(id, name)
          emulateOf.set(name, id)
        }
      },
      start() {},
    },
  }
}

/** @typedef {ReturnType<typeof createIdAliases>} IdAliases */

/** Whether a Content-Type is text the app reads ids from (JSON answers, hosted HTML pages). @param {string | null} type */
const textual = type => {
  const media = mediaType(type)
  return media === 'application/json' || media.endsWith('+json') || media.startsWith('text/')
}

/**
 * Status, headers and body with every Emulate id named by its alias; null when nothing changed.
 * @param {IdAliases} ids @param {number} status @param {Headers} headers @param {() => Promise<Buffer>} body
 * @returns {Promise<Response | null>}
 */
async function outwardAnswer(ids, status, headers, body) {
  const out = new Headers(headers)
  const location = out.get('location')
  let changed = false
  if (location !== null && ids.outward(location) !== location) {
    out.set('location', ids.outward(location))
    changed = true
  }
  const bytes = await body()
  if (!textual(out.get('content-type')) || bytes.length === 0)
    return changed ? new Response(bytes.length === 0 ? null : bytes, { status, headers: out }) : null
  const text = decodedBody(out, bytes).toString('utf8')
  const translated = ids.outward(text)
  if (!changed && translated === text) return null
  out.delete('content-encoding')
  out.delete('content-length')
  return new Response(translated, { status, headers: out })
}

/**
 * The service's fixes with Stripe-shaped ids at the edge: a first fix renames every alias in the request back to its
 * Emulate id, each fix's own answer (`respond`) and the last answer from Emulate go out with aliases.
 * @param {IdAliases} ids @param {import('../proxy.mjs').Fix[]} fixes
 * @returns {import('../proxy.mjs').Fix[]}
 */
export function withStripeIds(ids, fixes) {
  /** @type {import('../proxy.mjs').Fix} */
  const inward = {
    id: 'stripe-ids-in',
    probe: 'Stripe-shaped ids (no `-` in any id)',
    appliesTo: () => true,
    kept: ids.kept,
    async onRequest(req) {
      const target = `${req.url.pathname}${req.url.search}`
      const path = ids.inward(target)
      const form = ['application/x-www-form-urlencoded', 'application/json'].includes(
        mediaType(req.headers.get('content-type')),
      )
      const raw = form ? (await req.body()).toString('utf8') : null
      const body = raw === null ? null : ids.inward(raw)
      if (path === target && body === raw) return { kind: 'forward' }
      const url = new URL(path, req.url)
      const headers = new Headers(req.headers)
      headers.delete('content-length')
      return {
        kind: 'rewrite',
        url,
        headers,
        body: body === null ? await req.body() : Buffer.from(body),
        note: 'took-stripe-ids',
      }
    },
  }
  /** @type {import('../proxy.mjs').Fix} */
  const outward = {
    id: 'stripe-ids-out',
    probe: 'Stripe-shaped ids (no `-` in any id)',
    appliesTo: () => true,
    async onResponse(res) {
      const response = await outwardAnswer(ids, res.status, res.headers, res.body)
      return response === null ? { kind: 'pass' } : { kind: 'replace', response, note: 'named-stripe-ids' }
    },
  }
  const wrapped = fixes.map(fix => {
    const onRequest = fix.onRequest
    if (onRequest === undefined) return fix
    return {
      ...fix,
      /** @param {import('../proxy.mjs').FixRequest} req */
      async onRequest(req) {
        const outcome = await onRequest.call(fix, req)
        if (outcome.kind !== 'respond') return outcome
        const r = outcome.response
        const body = async () => Buffer.from(await r.clone().arrayBuffer())
        const response = (await outwardAnswer(ids, r.status, r.headers, body)) ?? r
        return { ...outcome, response }
      },
    }
  })
  return [inward, ...wrapped, outward]
}
