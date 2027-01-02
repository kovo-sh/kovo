/**
 * A lab's faked vendor routes (transparent mode): the vendor host names a local-lab project's lab routes to Kovo's
 * fakes (an app redirecting to `https://checkout.stripe.com` lands on Kovo's fake Stripe), the lab egress gate proxy
 * those hosts are reached through, and the lab CA certificate the fakes present. `kovo lab boot` registers them on
 * every boot (`packages/cli/src/lab-vendor-routes.mjs`); `none` clears a previous boot's routes.
 *
 * One entry is no outside vendor: `mock-idp`, the lab's own OpenID Connect provider ({@link LAB_OIDC_ISSUER}), reached
 * over plain HTTP on its own port. A one-label name exists only inside the lab, so it needs no certificate.
 *
 * Kovo's browsers and HTTP exchange path reach exactly these hosts through exactly this gate, trusting the CA only for
 * them, and only for the project's own lab contexts. A route host is navigable, never a scan target, and never
 * receives a persona credential.
 */
import { z } from 'zod'
import { id } from './primitives.ts'

/** The issuer of every lab's own OpenID Connect provider (`LAB_OIDC_ISSUER` in `packages/cli/src/lab-ext.mjs`). */
export const LAB_OIDC_ISSUER = 'http://mock-idp:8080'
const LAB_OIDC_URL = new URL(LAB_OIDC_ISSUER)

/** Where a registered host answers: the lab's own provider at its issuer, every faked vendor over HTTPS on 443. */
export type LabVendorEndpoint =
  | { readonly scheme: 'http'; readonly port: number }
  | { readonly scheme: 'https'; readonly port: 443 }

export function labVendorEndpoint(host: string): LabVendorEndpoint {
  return host === LAB_OIDC_URL.hostname
    ? { scheme: 'http', port: Number(LAB_OIDC_URL.port) }
    : { scheme: 'https', port: 443 }
}

/** The web origin of a registered host, where it answers. */
export function labVendorOrigin(host: string): string {
  const { scheme, port } = labVendorEndpoint(host)
  return new URL(`${scheme}://${host}:${port}`).origin
}

/** One faked vendor host: a bare lowercase DNS name, and the vendor faking it (for messages only). */
export interface LabVendorHost {
  readonly host: string
  readonly vendor: string
  readonly label: string
}

/** The lab egress gate proxy on the lab network the Kovo server joined: an IPv4 literal and its proxy port. */
export interface LabGateProxy {
  readonly host: string
  readonly port: number
}

export type LabVendorRoutes =
  | { readonly kind: 'none' }
  | {
      readonly kind: 'gate'
      readonly proxy: LabGateProxy
      /**
       * The lab CA certificate (PEM, public). Trusted only for `hosts`, only through `proxy`; null in a lab whose only
       * entry is its own provider, which has no certificate.
       */
      readonly caPem: string | null
      readonly hosts: readonly LabVendorHost[]
    }

/** Lowercase DNS label syntax (RFC 1123): structural host syntax only. */
// @syntactic-regex: one RFC 1123 DNS label (structural host syntax, never a classifier)
const DNS_LABEL = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/
// @syntactic-regex: an all-digit final label is an IPv4 literal, never a DNS name
const ALL_DIGITS = /^[0-9]+$/

/** A bare lowercase DNS host name (at least two labels, never an IP literal, port or trailing dot). */
function isBareDnsHost(host: string): boolean {
  const labels = host.split('.')
  return (
    host.length <= 253 &&
    labels.length >= 2 &&
    labels.every(l => DNS_LABEL.test(l)) &&
    !ALL_DIGITS.test(labels.at(-1) ?? '')
  )
}

const ipv4Literal = z
  .string()
  .trim()
  .refine(
    v => {
      const parts = v.split('.')
      return (
        parts.length === 4 &&
        parts.every(p => p !== '' && String(Number(p)) === p && Number(p) <= 255)
      )
    },
    { message: 'The lab gate proxy host is not an IPv4 literal.' },
  )

const vendorHost = z.object({
  host: z
    .string()
    .trim()
    .min(1)
    .max(253)
    .refine(h => h === LAB_OIDC_URL.hostname || isBareDnsHost(h), {
      message: 'A faked vendor host is not a bare lowercase DNS host name.',
    }),
  /** Taken as it is: the name decides what the host may be sent, so another spelling is no name of a vendor. */
  vendor: z
    .string()
    .min(1)
    .max(64)
    .refine(name => name === name.trim(), { message: 'A vendor name has spaces around it.' }),
  label: z.string().trim().min(1).max(64),
})

/**
 * What `labDatabase` (`packages/cli/src/lab-database.mjs`) calls a place where a lab keeps its data: `db (postgres:16)`, or
 * `a SQLite file in web`. The names come from a file in the user's repository and end up in a prompt, so nothing but a
 * service name (at most one DNS label long) and an image reference (a name of 255 and a tag of 128 characters) fits.
 */
// @syntactic-regex: compose service name and OCI image reference characters (structural syntax only)
const LAB_DATA_STORE = /^(?:[\w.-]{1,63} \([\w./:-]{1,384}\)|a SQLite file in [\w.-]{1,63})$/

export const isLabDataStore = (place: string): boolean => LAB_DATA_STORE.test(place)

const PEM_CERT = '-----BEGIN CERTIFICATE-----'

/** `registerLabVendorRoutes` (called by `kovo lab boot`): replace the project's routes, listed hosts and data stores. */
export const registerLabVendorRoutesSchema = z.object({
  requestId: id,
  projectId: id,
  routes: z.discriminatedUnion('kind', [
    z.object({ kind: z.literal('none') }),
    z
      .object({
        kind: z.literal('gate'),
        proxy: z.object({ host: ipv4Literal, port: z.number().int().min(1).max(65535) }),
        caPem: z
          .string()
          .refine(v => v.trim().startsWith(PEM_CERT) && !v.includes('PRIVATE KEY'), {
            message: 'The lab CA is not one PEM certificate.',
          })
          .nullable(),
        hosts: z.array(vendorHost).min(1),
      })
      .refine(
        r => r.caPem !== null || r.hosts.every(h => labVendorEndpoint(h.host).scheme === 'http'),
        { message: 'A faked vendor host needs the lab CA certificate.' },
      ),
  ]),
  /**
   * The outside hosts the lab file lists (`externalServices`), which the lab's containers reach for real. The sign-in browser
   * loads page parts from them (`sign-in-listed-hosts.ts`). An older CLI sends none.
   */
  listedHosts: z
    .array(
      z.string().refine(host => URL.parse(`https://${host}`)?.hostname === host, {
        message: 'A listed host is not a bare lowercase host name.',
      }),
    )
    .default([]),
  /**
   * Where the lab keeps its data. Not checked here: the server leaves out what is not {@link isLabDataStore}, so an odd name
   * never fails a boot. An older CLI sends none.
   */
  dataStores: z.array(z.string()).default([]),
})
