/**
 * idp-shape-drift: does the lab's Google- and Microsoft-shaped sign-in fake still look like the real thing? Reads each
 * vendor's public discovery document and signing keys, asks the fake itself (`LabIdp`) for the same URLs, and compares.
 *
 *   node scripts/idp-shape-drift.mts [--mirror <base url>]
 *
 * JSON goes to stdout, a short summary to stderr. Exit 0: nothing a client library acts on differs; 1: something does
 * (an endpoint, a signing algorithm, or a value the fake offers and the vendor no longer does); 2: could not compare.
 * What the vendor offers beyond the fake is reported and passes. `--mirror` reads `https://<host>/<path>` from
 * `<base url>/<host>/<path>` instead of the vendor.
 *
 * It needs the network, so no merge gate runs it. The weekly timer in `scripts/host-control-plane.json` runs it on a pool
 * node (it needs npm packages) and `scripts/regular-look.mts` files what it finds as a backlog item;
 * `.github/workflows/idp-shape-drift.yml` runs it before a release and by hand.
 */
import { isDeepStrictEqual, parseArgs } from 'node:util'
import { z } from 'zod'
import { MockOidcProvider } from '../src/server/runtime/lab/ext-mock-oidc.ts'
import type { LabIdpVendorConfig } from '../src/server/runtime/lab/lab-idp-config.ts'
import { LabIdp } from '../src/server/runtime/lab/lab-idp.ts'

const FETCH_TIMEOUT_MS = 30_000

const client = {
  clientId: 'drift-check',
  clientSecret: 'drift-check',
  redirectUris: ['https://app.test/callback'],
}
const VENDORS: readonly { readonly config: LabIdpVendorConfig; readonly discovery: string }[] = [
  {
    config: { kind: 'google', client },
    discovery: 'https://accounts.google.com/.well-known/openid-configuration',
  },
  {
    config: { kind: 'microsoft', client, tenantId: '00000000-0000-4000-8000-000000000000' },
    discovery: 'https://login.microsoftonline.com/common/v2.0/.well-known/openid-configuration',
  },
]

const discoverySchema = z.looseObject({ issuer: z.string(), jwks_uri: z.url() })
type Discovery = z.infer<typeof discoverySchema>
const jwksSchema = z.object({
  keys: z
    .array(z.object({ kty: z.string(), alg: z.string().optional(), use: z.string().optional() }))
    .min(1),
})
type Key = z.infer<typeof jwksSchema>['keys'][number]

/** `added` / `removed`: the vendor has it and the fake does not / the reverse. */
interface Finding {
  readonly vendor: LabIdpVendorConfig['kind']
  readonly document: 'discovery' | 'jwks'
  readonly field: string
  readonly change: 'added' | 'removed' | 'changed'
  readonly breaking: boolean
  readonly fake: unknown
  readonly live: unknown
}
type Difference = Omit<Finding, 'vendor' | 'document'>

/** An issuer's host may differ; its path is what a token's `iss` is checked against. */
const comparable = (field: string, value: unknown): unknown =>
  field === 'issuer' && typeof value === 'string' && URL.canParse(value)
    ? new URL(value).pathname
    : value

function compareLists(
  field: string,
  fake: readonly unknown[],
  live: readonly unknown[],
): Difference[] {
  const removed = fake.filter(v => !live.includes(v))
  const added = live.filter(v => !fake.includes(v))
  // A new signing algorithm can be on the next token; any other extra value only adds choices.
  const addedBreaks = field === 'id_token_signing_alg_values_supported'
  return [
    ...(removed.length === 0
      ? []
      : [{ field, change: 'removed' as const, breaking: true, fake: removed, live: null }]),
    ...(added.length === 0
      ? []
      : [{ field, change: 'added' as const, breaking: addedBreaks, fake: null, live: added }]),
  ]
}

function compareDiscovery(fake: Discovery, live: Discovery): Difference[] {
  return [...new Set([...Object.keys(fake), ...Object.keys(live)])].flatMap(
    (field): Difference[] => {
      const [ours, theirs] = [fake[field], live[field]]
      if (ours === undefined)
        return [{ field, change: 'added', breaking: false, fake: null, live: theirs }]
      if (theirs === undefined)
        return [{ field, change: 'removed', breaking: true, fake: ours, live: null }]
      if (Array.isArray(ours) && Array.isArray(theirs)) return compareLists(field, ours, theirs)
      return isDeepStrictEqual(comparable(field, ours), comparable(field, theirs))
        ? []
        : [{ field, change: 'changed', breaking: true, fake: ours, live: theirs }]
    },
  )
}

/** The fake signs with one key; every live key must be of its kind. A key may leave `alg` and `use` out (RFC 7517). */
function compareKeys(fake: Key, live: readonly Key[]): Difference[] {
  return (['kty', 'alg', 'use'] as const).flatMap((field): Difference[] => {
    const ours = fake[field] ?? null
    const others = [...new Set(live.map(key => key[field] ?? null))].filter(v => v !== ours)
    return others.map(theirs =>
      theirs === null
        ? { field, change: 'removed', breaking: false, fake: ours, live: null }
        : { field, change: 'changed', breaking: true, fake: ours, live: theirs },
    )
  })
}

/** Every vendor's fake, exactly as a booted lab serves it. */
function fakeDocuments(): (url: string) => unknown {
  // Nobody signs in here: the smallest token lifetime and grant budget do.
  const primary = MockOidcProvider.create(
    { issuer: 'https://idp.test', tokenLifetimeSec: 1, grantBudgetBytes: 1 },
    Date.now,
  )
  const idp = LabIdp.configure(
    {
      providers: VENDORS.map(v => v.config),
      accounts: [],
      claimNames: { roles: 'roles', groups: 'groups' },
    },
    null,
    {
      primary,
      grantBudgetBytes: 1,
      nowMs: Date.now,
      log: () => undefined,
      sendMail: () => undefined,
    },
  )
  return url => {
    const { hostname, pathname } = new URL(url)
    const body = Buffer.alloc(0)
    const answer = idp.handle(hostname, { method: 'GET', path: pathname, headers: [], body })
    if (answer.status !== 200) throw new Error(`the fake answers ${answer.status} for ${url}`)
    return JSON.parse(answer.body)
  }
}

async function liveDocument(url: string, mirror: string | undefined): Promise<unknown> {
  const { protocol, host, pathname, search } = new URL(url)
  if (protocol !== 'https:') throw new Error(`refusing to read ${url}: not https`)
  const from = mirror === undefined ? url : `${mirror}/${host}${pathname}${search}`
  const response = await fetch(from, { signal: AbortSignal.timeout(FETCH_TIMEOUT_MS) })
  if (!response.ok) throw new Error(`HTTP ${response.status}`)
  return response.json()
}

async function readLive<T>(
  url: string,
  schema: z.ZodType<T>,
  mirror: string | undefined,
): Promise<T> {
  try {
    return schema.parse(await liveDocument(url, mirror))
  } catch (cause) {
    throw new Error(`cannot read ${url}`, { cause })
  }
}

async function compareVendor(
  { config, discovery }: (typeof VENDORS)[number],
  fake: (url: string) => unknown,
  mirror: string | undefined,
): Promise<Finding[]> {
  const ours = discoverySchema.parse(fake(discovery))
  const [ourKey] = jwksSchema.parse(fake(ours.jwks_uri)).keys
  if (ourKey === undefined) throw new Error('the fake serves no signing key')
  const theirs = await readLive(discovery, discoverySchema, mirror)
  const { keys } = await readLive(theirs.jwks_uri, jwksSchema, mirror)
  const vendor = config.kind
  return [
    ...compareDiscovery(ours, theirs).map(d => ({ vendor, document: 'discovery' as const, ...d })),
    ...compareKeys(ourKey, keys).map(d => ({ vendor, document: 'jwks' as const, ...d })),
  ]
}

function summaryLine(f: Finding): string {
  const at = `${f.breaking ? 'BREAKING' : 'note'}  ${f.vendor} ${f.document} ${f.field}`
  switch (f.change) {
    case 'added':
      return `${at}: only the vendor has ${JSON.stringify(f.live)}`
    case 'removed':
      return `${at}: only the fake has ${JSON.stringify(f.fake)}`
    case 'changed':
      return `${at}: fake ${JSON.stringify(f.fake)}, vendor ${JSON.stringify(f.live)}`
  }
}

async function main(): Promise<number> {
  const { mirror } = parseArgs({ options: { mirror: { type: 'string' } } }).values
  const fake = fakeDocuments()
  const findings = (await Promise.all(VENDORS.map(v => compareVendor(v, fake, mirror)))).flat()
  const breaking = findings.filter(f => f.breaking).length
  process.stdout.write(`${JSON.stringify({ ok: breaking === 0, findings }, null, 2)}\n`)
  for (const finding of findings) process.stderr.write(`${summaryLine(finding)}\n`)
  process.stderr.write(
    `idp-shape-drift: ${breaking === 0 ? 'OK' : 'DRIFT'} (${breaking} breaking, ${findings.length - breaking} notes)\n`,
  )
  return breaking === 0 ? 0 : 1
}

try {
  process.exitCode = await main()
} catch (error) {
  const cause =
    error instanceof Error && error.cause !== undefined ? `: ${String(error.cause)}` : ''
  process.stderr.write(`idp-shape-drift: could not compare: ${String(error)}${cause}\n`)
  process.exitCode = 2
}
