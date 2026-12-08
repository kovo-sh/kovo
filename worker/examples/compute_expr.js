// kovo:oracle=compute_expr
// kovo:mode=ssti
// kovo:args=persona,path,param
//
// Server-side expression evaluation (host-minted math challenge):
//   kovo.mint('mathChallenge') returns OPAQUE handles for a benign control literal
//   and an expression whose evaluated product only the host knows. Send the benign
//   control first, then the expression. Response bodies are scrubbed of minted
//   secrets, so the script never sees the expected product; the kernel compares.
// Example args: { persona: 'anonymous', path: '/api/render', param: 'v' }
const { persona, path, param } = kovo.args
const challenge = kovo.mint('mathChallenge')
const urlFor = value => `${path}?${encodeURIComponent(param)}=${encodeURIComponent(value)}`
await kovo.http(persona, { method: 'GET', url: urlFor(challenge.benign), role: 'control' })
await kovo.http(persona, { method: 'GET', url: urlFor(challenge.expr), role: 'probe' })
