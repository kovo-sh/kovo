/** A throwaway loopback TLS certificate this process trusts for one test (certificate checks stay on). */
import { execFileSync } from 'node:child_process'
import { mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import type { TestContext } from 'node:test'
import { getCACertificates, setDefaultCACertificates } from 'node:tls'

/** Mint a certificate naming only `subjectAltName` (`DNS:localhost`, `IP:::1`): another host name fails its check. */
export function trustedLoopbackCert(
  t: TestContext,
  subjectAltName: string,
): { readonly key: string; readonly cert: string } {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-tls-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const [key, cert] = [join(dir, 'key.pem'), join(dir, 'cert.pem')]
  execFileSync(
    'openssl',
    [
      ...['req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1', '-nodes'],
      ...['-keyout', key, '-out', cert, '-days', '1', '-subj', '/CN=loopback'],
      ...['-addext', `subjectAltName=${subjectAltName}`],
    ],
    { stdio: 'ignore' },
  )
  const pem = { key: readFileSync(key, 'utf8'), cert: readFileSync(cert, 'utf8') }
  const trusted = getCACertificates()
  setDefaultCACertificates([...trusted, pem.cert])
  t.after(() => setDefaultCACertificates(trusted))
  return pem
}
