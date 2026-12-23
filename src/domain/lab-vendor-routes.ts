/**
 * A lab's faked vendor routes (transparent mode): the vendor host names a local-lab project's lab routes to Kovo's
 * fakes (an app redirecting to `https://checkout.stripe.com` lands on Kovo's fake Stripe), the lab egress gate proxy
 * those hosts are reached through, and the lab CA certificate the fakes present. `kovo lab boot` registers them on
 * every boot (`packages/cli/src/lab-vendor-routes.mjs`); `none` clears a previous boot's routes.
 *
 * Kovo's browsers and HTTP exchange path reach exactly these hosts through exactly this gate, trusting the CA only for
 * them, and only for the project's own lab contexts. A route host is navigable, never a scan target, and never
 * receives a persona credential.
 */
import { z } from 'zod'
import { id } from './primitives.ts'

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
      /** The lab CA certificate (PEM, public). Trusted only for `hosts`, only through `proxy`. */
      readonly caPem: string
      readonly hosts: readonly LabVendorHost[]
    }

/** Lowercase DNS label syntax (RFC 1123): structural host syntax only. */
// @syntactic-regex: one RFC 1123 DNS label (structural host syntax, never a classifier)
const DNS_LABEL = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/
// @syntactic-regex: an all-digit final label is an IPv4 literal, never a DNS name
const ALL_DIGITS = /^[0-9]+$/

/** A bare lowercase DNS host name (at least two labels, never an IP literal, port or trailing dot). */
export function isBareDnsHost(host: string): boolean {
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
      return parts.length === 4 && parts.every(p => p !== '' && String(Number(p)) === p && Number(p) <= 255)
    },
    { message: 'The lab gate proxy host is not an IPv4 literal.' },
  )

const vendorHost = z.object({
  host: z
    .string()
    .trim()
    .min(1)
    .max(253)
    .refine(isBareDnsHost, { message: 'A faked vendor host is not a bare lowercase DNS host name.' }),
  vendor: z.string().trim().min(1).max(64),
  label: z.string().trim().min(1).max(64),
})

const PEM_CERT = '-----BEGIN CERTIFICATE-----'

/** `registerLabVendorRoutes` (called by `kovo lab boot`): replace the project's routes. */
export const registerLabVendorRoutesSchema = z.object({
  requestId: id,
  projectId: id,
  routes: z.discriminatedUnion('kind', [
    z.object({ kind: z.literal('none') }),
    z.object({
      kind: z.literal('gate'),
      proxy: z.object({ host: ipv4Literal, port: z.number().int().min(1).max(65535) }),
      caPem: z
        .string()
        .refine(v => v.trim().startsWith(PEM_CERT) && !v.includes('PRIVATE KEY'), {
          message: 'The lab CA is not one PEM certificate.',
        }),
      hosts: z.array(vendorHost).min(1),
    }),
  ]),
})
