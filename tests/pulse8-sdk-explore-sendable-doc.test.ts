/** PULSE8-P0 S3: the rendered `kovo.d.ts` states the explore-round `exploreSendable` contract (<5s, `$0`, no I/O). */
import assert from 'node:assert/strict'
import { it } from 'node:test'

import { renderKovoSdkDts } from '../src/server/verify/coding-prove/kovo-sdk-dts.ts'

it('kovo.d.ts documents exploreSendable and kovo.user persona_reserved_for_prove', () => {
  const dts = renderKovoSdkDts()
  const persona = dts.slice(dts.indexOf('interface KovoPersona {'))
  const field = persona.slice(0, persona.indexOf('readonly exploreSendable: boolean'))
  assert.match(field, /kovo\.round === 0[\s\S]*persona_reserved_for_prove[\s\S]*kovo\.prove\(/)
  const user = dts.slice(0, dts.indexOf('user: (id: KovoPersonaId | KovoUserSlot) => KovoUser'))
  assert.match(
    user.slice(user.lastIndexOf('/**')),
    /exploreSendable: false[\s\S]*persona_reserved_for_prove/,
  )
})
