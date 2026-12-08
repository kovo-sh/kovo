// kovo:oracle=oob_custody
// kovo:mode=ssrf
// kovo:args=persona,path,param,mintKind
//
// Out-of-band / file-boundary custody check (host-minted sentinel):
//   kovo.mint('oobCanary') (oracle oob_custody) or kovo.mint('fsSentinel')
//   (oracle file_boundary) returns an OPAQUE handle bound to a fresh per-round
//   secret. Send a benign control first, then the sentinel; settlement is done by
//   the kernel against the host fact log, never by this script's return value.
// Example args: { persona: 'anonymous', path: '/api/fetch', param: 'src', mintKind: 'oobCanary' }
const { persona, path, param, mintKind } = kovo.args
const sentinel = kovo.mint(mintKind)
const urlFor = value => `${path}?${encodeURIComponent(param)}=${encodeURIComponent(value)}`
await kovo.http(persona, { method: 'GET', url: urlFor('control'), role: 'control' })
await kovo.http(persona, { method: 'GET', url: urlFor(sentinel), role: 'probe' })
