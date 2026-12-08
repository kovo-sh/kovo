// kovo:oracle=query_differential
// kovo:mode=sqli_boolean
// kovo:args=persona,path,param,baseValue,style
//
// Query differential (host-minted boolean pair):
//   kovo.mint('booleanPair') returns OPAQUE handles for the base value and a
//   true-arm / false-arm variant; the host substitutes the real values on the wire.
//   The kernel confirms only when base ~ true-arm and true-arm != false-arm in BOTH
//   rounds (each round mints fresh arms). Never hand-write the arms.
// Example args: { persona: 'anonymous', path: '/api/rows', param: 'id', baseValue: '1', style: 'numeric' }
const { persona, path, param, baseValue, style } = kovo.args
const pair = kovo.mint('booleanPair', { baseValue: String(baseValue), style, param })
const urlFor = value => `${path}?${encodeURIComponent(param)}=${encodeURIComponent(value)}`
await kovo.http(persona, { method: 'GET', url: urlFor(pair.base), role: 'baseline' })
await kovo.http(persona, { method: 'GET', url: urlFor(pair.trueArm) })
await kovo.http(persona, { method: 'GET', url: urlFor(pair.falseArm) })
