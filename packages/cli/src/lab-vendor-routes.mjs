// Kovo's own browsers follow a lab's faked vendor pages (transparent mode, `lab-ca.mjs`): an app that redirects a
// signed-in persona to `https://checkout.stripe.com` expects the browser to land on Kovo's fake, exactly as the app's
// own containers reach it. `kovo lab boot` registers the lab's routing with the Kovo server once the lab answers:
//
//   proxy  the lab's egress gate proxy on the entry network the Kovo container joined (`http://<gate>:3128`). The
//          gate sends a CONNECT to a faked host's port 443 to the Emulate sidecar's HTTPS front, never out, so the
//          server's browsers use the same routing source as the app's containers.
//   hosts  the faked vendor host names (`lab-vendors.mjs` `fakeVendorRoutes`), the only names the server routes there.
//   ca     the lab CA certificate (public; its key never leaves `<kovoHome>/labs/<project>.ca/`). The server trusts it
//          only for those host names and only in that lab project's browser contexts.
//
// The lab's own OpenID Connect issuer (`http://mock-idp:8080`, `labIssuerHosts`) is listed too when an app signs in there:
// the gate reaches it by its lab name, without TLS, so a lab with nothing else to route has no CA here.
//
// A lab with no faked vendor registers an empty route list, so routes a previous boot registered never outlive it.
import { randomUUID } from 'node:crypto'
import { GATE_PORT } from './lab-egress.mjs'

/**
 * @typedef {import('./lab-ca.mjs').TransparentPlan} TransparentPlan
 * @typedef {import('./lab-register.mjs').LabRpc} LabRpc
 * @typedef {{ kind: 'registered', hosts: string[] } | { kind: 'failed', reason: string }} VendorRouteRegistration
 */

/**
 * The `registerLabVendorRoutes` request for a boot: every faked host (one entry per host, sorted) and, when any, the
 * gate's proxy on the entry network plus the lab CA certificate.
 * @param {string} projectId @param {TransparentPlan} transparent @param {string} gateAddress the gate's fixed IPv4
 *   address on the entry network (`planLabSubnets` `subnets.lab[key].gate`)
 * @param {{ host: string, vendor: string, label: string }[]} issuers `labIssuerHosts`
 */
export function vendorRoutesRequest(projectId, transparent, gateAddress, issuers) {
  const faked = transparent.kind === 'on' ? transparent.routes : []
  if (faked.length + issuers.length === 0) return { requestId: randomUUID(), projectId, routes: { kind: 'none' } }
  const byHost = new Map([...faked, ...issuers].map(r => [r.host, { host: r.host, vendor: r.vendor, label: r.label }]))
  const hosts = [...byHost.values()].sort((a, b) => a.host.localeCompare(b.host))
  const caPem = transparent.kind === 'on' ? transparent.caPem : null
  return {
    requestId: randomUUID(),
    projectId,
    routes: { kind: 'gate', proxy: { host: gateAddress, port: GATE_PORT }, caPem, hosts },
  }
}

/**
 * Register the lab's faked vendor routes with the Kovo server (replacing the last boot's).
 * @param {LabRpc} rpc @param {ReturnType<typeof vendorRoutesRequest>} request @returns {Promise<VendorRouteRegistration>}
 */
export async function registerLabVendorRoutes(rpc, request) {
  try {
    const res = await rpc('registerLabVendorRoutes', request)
    if (Array.isArray(res?.hosts) && res.hosts.every(h => typeof h === 'string')) return { kind: 'registered', hosts: res.hosts }
    return { kind: 'failed', reason: "The Kovo server did not confirm the lab's faked vendor routes." }
  } catch (error) {
    return { kind: 'failed', reason: `The Kovo server refused the lab's faked vendor routes: ${String(error?.message ?? error)}` }
  }
}
