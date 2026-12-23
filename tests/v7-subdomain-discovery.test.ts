import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { Store } from '../src/server/store.ts'
import { collectCtHosts, rankAndCapCandidates } from '../src/server/discovery/surface/subdomain-discovery-candidates.ts'
import {
  apexDomainOfHost,
  applyDiscoveredSubdomainsToRun,
  classifyThirdPartyCname,
  CLERK_FRONTEND_API_VENDOR,
  discoverSubdomainsForOrigins,
  extractDiscoverableApex,
  autoAdmitAnchorForOrigin,
  matchesAutoAdmitAnchor,
  type SubdomainDnsResolver,
} from '../src/server/discovery/surface/subdomain-discovery.ts'

function tempStore(prefix: string): { dir: string; store: Store } {
  const dir = mkdtempSync(join(tmpdir(), prefix))
  return { dir, store: new Store(dir) }
}

test('local-lab, localhost, IP literals, and internal suffixes skip with zero network calls; public HTTP and non-443 origins stay discoverable', async () => {
  let fetchCalls = 0
  let dnsCalls = 0
  const stubFetch: typeof fetch = async () => {
    fetchCalls += 1
    return new Response('[]', { status: 200 })
  }
  const stubDns: SubdomainDnsResolver = async () => {
    dnsCalls += 1
    return { cnames: [], addresses: ['93.184.216.34'] }
  }

  const skippedInputs = [
    'http://localhost:3000',
    'https://localhost',
    'http://127.0.0.1:4101',
    'https://127.0.0.1',
    'https://[::1]',
    'https://10.0.0.15',
    'https://shopflow.local',
    'https://api.service.internal',
    'https://app.acme.test',
    'https://staging.acme.invalid',
  ]

  for (const origin of skippedInputs) {
    assert.equal(extractDiscoverableApex(origin), null, `expected ${origin} to be skipped`)
  }
  assert.equal(extractDiscoverableApex('https://app.example.com'), 'example.com')
  // Public http:// and explicit non-443 origins are preserved by design (see
  // tests/wavea-psl-subdomain.test.ts "non-443 staging ports and http scheme").
  assert.equal(extractDiscoverableApex('http://example.com'), 'example.com')
  assert.equal(extractDiscoverableApex('https://example.com:8443'), 'example.com')
  assert.equal(extractDiscoverableApex('https://app.acme.co.uk'), 'acme.co.uk')
  assert.equal(apexDomainOfHost('api.shop.example.com'), 'example.com')

  const result = await discoverSubdomainsForOrigins(skippedInputs, {
    fetchImpl: stubFetch,
    dnsResolver: stubDns,
  })
  assert.equal(fetchCalls, 0)
  assert.equal(dnsCalls, 0)
  assert.deepEqual(result.queriedApexes, [])
  assert.deepEqual(result.discovered, [])
  assert.equal(result.skippedOrigins.length, skippedInputs.length)
})

test('crt.sh candidate pipeline normalizes wildcards, dedupes, filters invalid/foreign hosts, collapses sprawl, and caps', () => {
  const entries = [
    { name_value: '*.api.acme.example\napi.acme.example\nAPP.ACME.EXAMPLE.', common_name: 'auth.acme.example' },
    { name_value: 'evil.otherdomain.example\nnot a host\nuser@acme.example\nacme.example' },
    ...Array.from({ length: 30 }, (_, i) => ({ name_value: `pr-${i + 1}.acme.example` })),
    ...Array.from({ length: 80 }, (_, i) => ({
      name_value: `svc-${String.fromCharCode(97 + Math.floor(i / 26), 97 + (i % 26))}.acme.example`,
    })),
  ]

  const excluded = new Set(['acme.example'])
  const candidates = rankAndCapCandidates(collectCtHosts(entries, 'acme.example', excluded), 'acme.example', 40)

  assert.equal(candidates.length, 40)
  assert.equal(new Set(candidates).size, 40)
  assert.ok(candidates.includes('api.acme.example'))
  assert.ok(candidates.includes('app.acme.example'))
  assert.ok(candidates.includes('auth.acme.example'))
  assert.equal(candidates.filter(h => h.startsWith('pr-')).length <= 1, true, 'preview sprawl collapses to one representative')
  assert.equal(candidates.some(h => h.includes('*') || h.includes('@') || !h.endsWith('.acme.example')), false)
  assert.equal(candidates.includes('acme.example'), false)
})

test('classifyThirdPartyCname flags cross-apex CNAMEs by apex mismatch while keeping first-party hosting/CDN CNAMEs first-party', () => {
  // No vendor wordlist: any CNAME into a foreign registrable apex is third-party via apex ownership.
  const crossApex = classifyThirdPartyCname(['acme.example-saas.test'], 'help.acme.co.uk')
  assert.equal(crossApex.thirdParty, true)
  assert.equal(crossApex.externalCname, true)
  assert.equal(crossApex.matchedVendor, 'example-saas.test')
  assert.equal(crossApex.cnameTarget, 'acme.example-saas.test')
  assert.equal(classifyThirdPartyCname(['lb.acme.co.uk'], 'help.acme.co.uk').thirdParty, false)

  // First-party PaaS / CDN hosting CNAMEs must remain thirdParty: false
  const firstPartyCnames = [
    'cname.vercel-dns.com',
    'my-app.vercel.app',
    'd111111abcdef8.cloudfront.net',
    'acme-api.onrender.com',
    'acme-web.fly.dev',
    'acme-prod.netlify.app',
    'dualstack.a.sni.global.fastly.net',
    'example.com.cdn.cloudflare.net',
    'acme-api.us-east-1.elb.amazonaws.com',
    'acme-portal.azurewebsites.net',
    'acme-svc-abc-uc.a.run.app',
  ]
  for (const cname of firstPartyCnames) {
    const res = classifyThirdPartyCname([cname])
    assert.equal(res.thirdParty, false, `expected first-party PaaS/CDN ${cname} to stay thirdParty: false`)
    assert.equal(res.matchedVendor, null)
    assert.equal(res.cnameTarget, cname)
  }
})

test('numbered Vercel per-project DNS apexes (*.vercel-dns-NNN.com) stay first-party; look-alike apexes do not', () => {
  for (const cname of ['05a3dddf27bd1086.vercel-dns-016.com', 'cname.vercel-dns-017.com.', 'abc.vercel-dns.com']) {
    const res = classifyThirdPartyCname([cname], 'api.dyad-like.example')
    assert.equal(res.thirdParty, false, `expected Vercel ${cname} to stay first-party`)
    assert.equal(res.matchedVendor, null)
  }
  for (const cname of ['x.vercel-dns-evil.com', 'x.myvercel-dns-016.com', 'x.vercel-dns-016.net']) {
    assert.equal(classifyThirdPartyCname([cname], 'api.dyad-like.example').thirdParty, true, `${cname} is not Vercel`)
  }
})

test('Clerk auth proxies classify third-party: *.clerk.services CNAMEs and Cloudflare-flattened clerk.<apex>', () => {
  const services = classifyThirdPartyCname(['accounts.clerk.services'], 'accounts.dyad-like.example')
  assert.equal(services.thirdParty, true)
  assert.equal(services.matchedVendor, 'clerk.services')
  assert.equal(classifyThirdPartyCname(['frontend-api.clerk.services.'], 'clerk.dyad-like.example').thirdParty, true)
  assert.equal(classifyThirdPartyCname(['x.clerk.accounts.dev'], 'auth.dyad-like.example').thirdParty, true)

  // Proxied FAPI host: resolver sees no CNAME, the `clerk.<registrable apex>` label is the signal.
  for (const host of ['clerk.dyad-like.example', 'clerk.acme.co.uk']) {
    const res = classifyThirdPartyCname([], host)
    assert.equal(res.thirdParty, true, `${host} is a Clerk Frontend API proxy`)
    assert.equal(res.matchedVendor, CLERK_FRONTEND_API_VENDOR)
    assert.equal(res.externalCname, false)
  }

  // Conservative: generic auth labels and nested `clerk.` labels are never inferred third-party.
  for (const host of ['login.dyad-like.example', 'accounts.dyad-like.example', 'clerk.api.dyad-like.example', 'myclerk.dyad-like.example']) {
    assert.equal(classifyThirdPartyCname([], host).thirdParty, false, `${host} must stay first-party`)
  }
  assert.equal(classifyThirdPartyCname([]).thirdParty, false)
})

test('discoverSubdomainsForOrigins tags numbered-Vercel apps first-party and Clerk proxies third-party', async () => {
  const ctHosts = ['api', 'hub', 'clerk', 'accounts'].map(label => `${label}.dyad-like.example`)
  const stubFetch: typeof fetch = async input =>
    String(input).includes('crt.sh')
      ? new Response(JSON.stringify([{ name_value: ctHosts.join('\n') }]), { status: 200 })
      : new Response('[]', { status: 200 })
  const dnsTable: Record<string, { cnames: string[]; addresses: string[] }> = {
    'api.dyad-like.example': { cnames: ['05a3dddf27bd1086.vercel-dns-016.com'], addresses: ['216.198.79.1'] },
    'hub.dyad-like.example': { cnames: ['9f1c2d3e4b5a6978.vercel-dns-017.com'], addresses: ['216.198.79.65'] },
    'clerk.dyad-like.example': { cnames: [], addresses: ['104.18.1.1'] },
    'accounts.dyad-like.example': { cnames: ['accounts.clerk.services'], addresses: ['104.18.2.2'] },
  }
  const stubDns: SubdomainDnsResolver = async host => dnsTable[host] ?? { cnames: [], addresses: [] }
  const res = await discoverSubdomainsForOrigins(['https://dyad-like.example'], {
    fetchImpl: stubFetch,
    dnsResolver: stubDns,
    retryDelayMs: 0,
  })
  const byHost = new Map(res.discovered.map(d => [d.hostname, d]))
  assert.equal(byHost.get('api.dyad-like.example')?.thirdParty, false)
  assert.equal(byHost.get('hub.dyad-like.example')?.thirdParty, false)
  assert.equal(byHost.get('clerk.dyad-like.example')?.thirdParty, true)
  assert.equal(byHost.get('clerk.dyad-like.example')?.thirdPartyVendor, CLERK_FRONTEND_API_VENDOR)
  assert.equal(byHost.get('accounts.dyad-like.example')?.thirdParty, true)
  assert.equal(byHost.get('accounts.dyad-like.example')?.thirdPartyVendor, 'clerk.services')
})

test('discoverSubdomainsForOrigins degrades gracefully on crt.sh 429/5xx and resolves live DNS with CNAME classification', async () => {
  // crt.sh and HackerTarget rate-limited; Certspotter still reports the live host.
  const stubFetch429: typeof fetch = async input =>
    String(input).includes('certspotter')
      ? new Response(JSON.stringify([{ dns_names: ['www.acme.example'] }]), { status: 200 })
      : new Response('Rate limited', { status: 429 })
  const stubDns: SubdomainDnsResolver = async host => {
    if (host === 'www.acme.example') return { cnames: ['cname.vercel-dns.com'], addresses: ['76.76.21.21'] }
    return { cnames: [], addresses: [] }
  }

  const degraded = await discoverSubdomainsForOrigins(['https://acme.example'], {
    fetchImpl: stubFetch429,
    dnsResolver: stubDns,
  })
  assert.deepEqual(degraded.queriedApexes, ['acme.example'])
  assert.equal(degraded.warnings.length, 1)
  assert.ok(degraded.warnings[0]!.includes('429'))
  assert.ok(degraded.warnings[0]!.includes('crt.sh') && degraded.warnings[0]!.includes('hackertarget'))
  assert.equal(degraded.discovered.length, 1)
  assert.equal(degraded.discovered[0]!.origin, 'https://www.acme.example')
  assert.equal(degraded.discovered[0]!.thirdParty, false)
})

test('wildcard *.domain opt-in auto-admits first-party subdomains while keeping third-party CNAMEs unapproved candidates', async () => {
  const { dir, store } = tempStore('kovo-sub-wildcard-')
  try {
    const proj = store.createProject({
      requestId: randomUUID(),
      name: 'Wildcard SaaS',
      seeds: ['https://acme.example'],
      environment: 'public',
      includeSubdomains: true,
    })

    // Seed asset must have includeSubdomains persisted as true
    const detail = store.projectDetail(proj.id)
    assert.equal(detail.assets.length, 1)
    assert.equal(detail.assets[0]!.includeSubdomains, true)

    const created = store.createRun({
      requestId: randomUUID(),
      projectId: proj.id,
      goal: 'Assess acme.example and subdomains',
      sourceMode: 'public',
      capabilityTier: 1,
      budgetUsd: 5,
      budgetRequests: 0,
      maxRpsPerOrigin: 3,
      workerConcurrency: 2,
      workerMaxTurns: 20,
    })
    store.command({ requestId: randomUUID(), runId: created.id, action: 'discover', consent: true })
    const reviewRun = store.run(created.id)
    const seedCand = reviewRun.candidates.find(c => c.origin === 'https://acme.example')!
    store.command({
      requestId: randomUUID(),
      runId: created.id,
      action: 'scope',
      assetIds: [seedCand.id],
      expectedScopeRevision: reviewRun.scopeRevision,
      consent: true,
      saveProject: false,
      capabilityTier: 1,
      approvalPolicy: 'auto_review',
      approvedPersonaIds: [],
      budgetUsd: 5,
      budgetRequests: 0,
      maxRpsPerOrigin: 3,
    })

    const ctPayload = [
      { name_value: 'api.acme.example\napp.acme.example\nwww.acme.example\ndocs.acme.example\nshop.acme.example\ndead.acme.example' },
    ]
    const stubFetch: typeof fetch = async () => new Response(JSON.stringify(ctPayload), {
      status: 200,
      headers: { 'content-type': 'application/json' },
    })
    const stubDns: SubdomainDnsResolver = async host => {
      switch (host) {
        case 'api.acme.example': return { cnames: ['acme-api.onrender.com'], addresses: ['216.24.57.1'] }
        case 'app.acme.example': return { cnames: ['cname.vercel-dns.com'], addresses: ['76.76.21.21'] }
        case 'www.acme.example': return { cnames: [], addresses: ['93.184.216.34'] }
        case 'docs.acme.example': return { cnames: ['hosting.gitbook.io'], addresses: ['104.18.0.1'] }
        case 'shop.acme.example': return { cnames: ['shops.myshopify.com'], addresses: ['23.227.38.74'] }
        default: return { cnames: [], addresses: [] } // NXDOMAIN / dead
      }
    }

    const approvedOrigins = new Set(['https://acme.example'])
    const discovered = await discoverSubdomainsForOrigins([...approvedOrigins], {
      fetchImpl: stubFetch,
      dnsResolver: stubDns,
    })
    const applied = applyDiscoveredSubdomainsToRun(store, created.id, discovered, approvedOrigins)

    // First-party live subdomains (including PaaS/CDN CNAMEs) are auto-admitted
    assert.deepEqual([...applied.admittedOrigins].sort(), [
      'https://api.acme.example',
      'https://app.acme.example',
      'https://www.acme.example',
    ])
    for (const origin of applied.admittedOrigins) {
      assert.equal(approvedOrigins.has(origin), true)
    }

    // Third-party SaaS CNAMEs stay UNAPPROVED candidates with externalAliases recorded
    assert.deepEqual([...applied.thirdPartyOrigins].sort(), [
      'https://docs.acme.example',
      'https://shop.acme.example',
    ])
    assert.equal(approvedOrigins.has('https://docs.acme.example'), false)
    assert.equal(approvedOrigins.has('https://shop.acme.example'), false)

    const updatedRun = store.run(created.id)
    const approvedOriginSet = new Set(
      updatedRun.candidates.filter(c => updatedRun.approved.includes(c.id)).map(c => c.origin),
    )
    assert.equal(approvedOriginSet.has('https://api.acme.example'), true)
    assert.equal(approvedOriginSet.has('https://app.acme.example'), true)
    assert.equal(approvedOriginSet.has('https://docs.acme.example'), false)
    assert.equal(approvedOriginSet.has('https://shop.acme.example'), false)

    const docsCand = updatedRun.candidates.find(c => c.origin === 'https://docs.acme.example')
    assert.ok(docsCand)
    assert.equal(docsCand.thirdParty, true)
    assert.equal(docsCand.source, 'phase0_ct_discovery')
    assert.deepEqual(docsCand.dnsSource?.externalAliases, ['hosting.gitbook.io'])

    // Project assets persist the CNAME metadata and allow explicit operator approval later
    const postAssets = store.projectDetail(proj.id).assets
    const docsAsset = postAssets.find(a => a.origin === 'https://docs.acme.example')
    assert.ok(docsAsset)
    assert.equal(docsAsset.thirdParty, true)
    assert.equal(store.project(proj.id).defaultScope.includes('https://docs.acme.example'), false)

    const approvedRes = store.updateProjectAssetScope({
      requestId: randomUUID(),
      projectId: proj.id,
      assetId: docsAsset.id,
      approveInDefaultScope: true,
    })
    assert.equal(approvedRes.approvedInDefaultScope, true)
    assert.equal(store.project(proj.id).defaultScope.includes('https://docs.acme.example'), true)

    // phase0.subdomains_discovered event emitted with structured counts
    const subEvent = store.client
      .prepare('SELECT kind, detail FROM events WHERE run_id = ? AND kind = ?')
      .get(created.id, 'phase0.subdomains_discovered') as { kind: string; detail: string | null } | undefined
    assert.ok(subEvent)
    const data = JSON.parse(subEvent.detail ?? '{}') as Record<string, unknown>
    assert.equal(data.admittedCount, 3)
    assert.equal(data.thirdPartyCount, 2)
  } finally {
    store.close()
    rmSync(dir, { recursive: true, force: true })
  }
})

test('strict single-host mode (includeSubdomains: false) keeps discovered subdomains as unapproved candidates only', async () => {
  const { dir, store } = tempStore('kovo-sub-strict-')
  try {
    const proj = store.createProject({
      requestId: randomUUID(),
      name: 'Strict Host',
      seeds: ['https://strict.example'],
      environment: 'public',
    })
    assert.equal(store.projectDetail(proj.id).assets[0]!.includeSubdomains, false)

    const created = store.createRun({
      requestId: randomUUID(),
      projectId: proj.id,
      goal: 'Assess strict.example only',
      sourceMode: 'public',
      capabilityTier: 1,
      budgetUsd: 5,
      budgetRequests: 0,
      maxRpsPerOrigin: 3,
      workerConcurrency: 2,
      workerMaxTurns: 20,
    })
    store.command({ requestId: randomUUID(), runId: created.id, action: 'discover', consent: true })
    const reviewRun = store.run(created.id)
    const seedCand = reviewRun.candidates[0]!
    store.command({
      requestId: randomUUID(),
      runId: created.id,
      action: 'scope',
      assetIds: [seedCand.id],
      expectedScopeRevision: reviewRun.scopeRevision,
      consent: true,
      saveProject: false,
      capabilityTier: 1,
      approvalPolicy: 'auto_review',
      approvedPersonaIds: [],
      budgetUsd: 5,
      budgetRequests: 0,
      maxRpsPerOrigin: 3,
    })

    const stubFetch: typeof fetch = async () => new Response(JSON.stringify([
      { name_value: 'api.strict.example' },
    ]), { status: 200, headers: { 'content-type': 'application/json' } })
    const stubDns: SubdomainDnsResolver = async host => ({
      cnames: [],
      addresses: host.endsWith('.strict.example') ? ['93.184.216.34'] : [],
    })

    const approvedOrigins = new Set(['https://strict.example'])
    const discovered = await discoverSubdomainsForOrigins([...approvedOrigins], {
      fetchImpl: stubFetch,
      dnsResolver: stubDns,
    })
    const applied = applyDiscoveredSubdomainsToRun(store, created.id, discovered, approvedOrigins)

    // Zero auto-admissions in strict single-host mode
    assert.deepEqual(applied.admittedOrigins, [])
    assert.equal(approvedOrigins.size, 1)
    assert.ok(applied.candidateOrigins.includes('https://api.strict.example'))

    const updatedRun = store.run(created.id)
    assert.equal(updatedRun.approved.length, 1)
    assert.ok(updatedRun.candidates.some(c => c.origin === 'https://api.strict.example'))
  } finally {
    store.close()
    rmSync(dir, { recursive: true, force: true })
  }
})

test('RFC 4592: a wildcard registrable apex keeps discovery anchored at the seed host and never widens', async () => {
  const fetched: string[] = []
  const ctFetch: typeof fetch = async input => {
    const url = String(input)
    fetched.push(url)
    if (url.includes('crt.sh')) {
      return new Response(JSON.stringify([
        { name_value: 'api.acme.example-saas.example\nother-tenant.example-saas.example' },
      ]), { status: 200, headers: { 'content-type': 'application/json' } })
    }
    if (url.includes('certspotter')) return new Response('[]', { status: 200 })
    return new Response('', { status: 200 })
  }
  const order: string[] = []
  const wildcardDns: SubdomainDnsResolver = async host => {
    order.push(`dns:${host}`)
    if (host === 'api.acme.example-saas.example') return { cnames: [], addresses: ['198.51.100.7'] }
    if (host.endsWith('.example-saas.example')) return { cnames: [], addresses: ['198.51.100.1'] }
    return { cnames: [], addresses: [] }
  }
  const tracingFetch: typeof fetch = async (input, init) => {
    order.push(`fetch:${String(input)}`)
    return ctFetch(input, init)
  }

  const res = await discoverSubdomainsForOrigins(['https://acme.example-saas.example'], {
    fetchImpl: tracingFetch,
    dnsResolver: wildcardDns,
    retryDelayMs: 0,
    wildcardProbeLabel: 'kovo-nx-anchor',
  })
  assert.deepEqual(res.queriedApexes, ['acme.example-saas.example'])
  assert.ok(res.wildcardApexes?.includes('example-saas.example'))
  assert.ok(fetched.every(url => url.includes('acme.example-saas.example')), 'CT is queried for the seed host only')
  const apexProbe = order.indexOf('dns:kovo-nx-anchor.example-saas.example')
  const firstFetch = order.findIndex(step => step.startsWith('fetch:'))
  assert.ok(apexProbe >= 0 && apexProbe < firstFetch, 'apex wildcard probe completes before any CT query')
  assert.deepEqual(res.discovered.map(d => d.hostname), ['api.acme.example-saas.example'])
  assert.equal(autoAdmitAnchorForOrigin('https://acme.example-saas.example'), 'acme.example-saas.example')
  assert.equal(matchesAutoAdmitAnchor('other-tenant.example-saas.example', 'acme.example-saas.example'), false)

  // Local wildcard seed (`allowLocal`): anchored at the seed, zero public CT calls.
  fetched.length = 0
  const localDns: SubdomainDnsResolver = async host =>
    host.endsWith('.example-saas.test') && host !== 'acme.example-saas.test'
      ? { cnames: [], addresses: ['10.0.0.9'] }
      : { cnames: [], addresses: [] }
  const local = await discoverSubdomainsForOrigins(['https://acme.example-saas.test'], {
    fetchImpl: ctFetch,
    dnsResolver: localDns,
    allowLocal: true,
    wildcardProbeLabel: 'kovo-nx-anchor',
  })
  assert.deepEqual(local.queriedApexes, ['acme.example-saas.test'])
  assert.ok(local.wildcardApexes?.includes('example-saas.test'))
  assert.deepEqual(local.discovered, [])
  assert.deepEqual(fetched, [])
})

test('RFC 4592: a non-wildcard first-party seed still widens to its registrable apex', async () => {
  const fetched: string[] = []
  const ctFetch: typeof fetch = async input => {
    const url = String(input)
    fetched.push(url)
    if (url.includes('crt.sh')) {
      return new Response(JSON.stringify([{ name_value: 'billing.acme.co.uk' }]), {
        status: 200,
        headers: { 'content-type': 'application/json' },
      })
    }
    if (url.includes('certspotter')) return new Response('[]', { status: 200 })
    return new Response('', { status: 200 })
  }
  const dns: SubdomainDnsResolver = async host =>
    host === 'billing.acme.co.uk' || host === 'app.acme.co.uk'
      ? { cnames: [], addresses: ['198.51.100.20'] }
      : { cnames: [], addresses: [] }
  const res = await discoverSubdomainsForOrigins(['https://app.acme.co.uk'], {
    fetchImpl: ctFetch,
    dnsResolver: dns,
    retryDelayMs: 0,
    wildcardProbeLabel: 'kovo-nx-widen',
  })
  assert.deepEqual(res.queriedApexes, ['acme.co.uk'])
  assert.deepEqual(res.wildcardApexes, [])
  assert.ok(fetched.some(url => url.includes('crt.sh') && url.includes('acme.co.uk')))
  assert.deepEqual(res.discovered.map(d => d.hostname), ['billing.acme.co.uk'])
  assert.equal(res.discovered[0]?.wildcardOnly, undefined)
})
