// Linux Kovo-VM artifacts: download Alpine's own signed, musl-built QEMU (plus its full shared-library closure, the
// musl loader and QEMU's firmware/ROM data dir) and Alpine's official cloud-init guest image, all pinned by exact
// version and SHA-256, into `~/.kovo`. Kovo publishes nothing: every byte comes from the official Alpine CDN.
// QEMU runs through Alpine's musl loader (`ld-musl-<arch>.so.1 --library-path <dirs> <binary>`), so there is no
// host glibc floor. Zero dependencies and zero child processes: `.apk` files are concatenated gzip tar segments,
// unpacked here with node:zlib and a small tar reader. Every download and file write goes through the injected `ctx`.
import { createHash } from 'node:crypto'
import { constants } from 'node:fs'
import { arch as osArch } from 'node:os'
import { dirname, join, posix } from 'node:path'
import { gunzipSync } from 'node:zlib'

/** Agent-facing resume command (the setup step machine re-enters at the `runtime` step). */
const RESUME_COMMAND = 'kovo setup --json'
const ALPINE_CDN = 'https://dl-cdn.alpinelinux.org/alpine'
const ALPINE_BRANCH = 'v3.25'
const STAMP_FILE = '.kovo-vm-artifacts.json'
const READ_CHUNK_BYTES = 1 << 20

/**
 * @typedef {'x86_64' | 'aarch64'} VmArch
 * @typedef {{ name: string, version: string, repo: 'main' | 'community', size: number, sha256: string }} PinnedApk
 * @typedef {{ file: string, size: number, sha256: string, sha512: string }} PinnedImage
 * @typedef {{ path: string, sha256: string }} PinnedExecutable an unpacked file Kovo executes, relative to the root
 * @typedef {{ arch: VmArch, qemuVersion: string, apks: readonly PinnedApk[], executables: readonly PinnedExecutable[],
 *   image: PinnedImage }} VmManifest
 * @typedef {{ name: string, binary: string }} MuslLauncher `bin/<name>` runs `binary` through the musl loader
 * @typedef {VmManifest & { launchers: readonly MuslLauncher[] }} SnapshotHostManifest
 * @typedef {{ title: string, command: string }} Remediation
 * @typedef {{ argv: string[], env: Record<string, string> }} Launcher
 * @typedef {{ kind: 'ready', arch: VmArch, qemu: Launcher, qemuImg: Launcher, baseImage: string,
 *   firmware: string }} VmArtifactsReady
 * @typedef {{ kind: 'failed', reason: string, remediation: Remediation[] }} VmArtifactsFailed
 * @typedef {VmArtifactsReady | VmArtifactsFailed} VmArtifactsResult
 * @typedef {{ kind: 'ready', arch: VmArch, qemu: Launcher, qemuImg: Launcher, baseImage: string, firmware: string,
 *   launchers: Record<string, string> }} SnapshotHostReady `launchers`: absolute wrapper path by name
 * @typedef {'unsupported_arch' | 'kvm_absent' | 'kvm_denied' | 'bundle_missing' | 'executable_missing'
 *   | 'executable_sha256_mismatch' | 'launcher_invalid' | 'guest_image_missing' | 'guest_image_sha256_mismatch'} SnapshotGapReason
 * @typedef {{ reason: SnapshotGapReason, detail: string }} SnapshotGap
 * @typedef {{ kind: 'kvm_snapshot', host: SnapshotHostReady }
 *   | { kind: 'cold_docker_only', reason: SnapshotGapReason, gaps: SnapshotGap[] }} SnapshotHostReadiness
 * @typedef {{ step: 'download', file: string, bytes: number, totalBytes: number, overallBytes: number,
 *     overallTotalBytes: number }
 *   | { step: 'verify', file: string }
 *   | { step: 'extract', file: string }
 *   | { step: 'ready', overallTotalBytes: number }} VmArtifactsProgress
 * @typedef {{ get: (name: string) => string | null }} HeaderBag
 * @typedef {{ ok: boolean, status: number, headers: HeaderBag, body: AsyncIterable<Uint8Array> | null }} FetchResponse
 * @typedef {{ write: (data: Uint8Array) => Promise<unknown>, close: () => Promise<void>,
 *   read: (buf: Uint8Array, offset: number, length: number, position: number | null) => Promise<{ bytesRead: number }> }} FileHandleLike
 * @typedef {{
 *   fetch: (url: string, init: { headers: Record<string, string> }) => Promise<FetchResponse>,
 *   fs: typeof import('node:fs/promises'),
 *   log: (line: string) => void,
 * }} VmArtifactsCtx
 * @typedef {{ kovoHome: string, onProgress: (event: VmArtifactsProgress) => void }} VmArtifactsOpts
 */

/** @returns {PinnedApk} */
function apk(name, version, repo, size, sha256) {
  return Object.freeze({ name, version, repo, size, sha256 })
}

/** @returns {PinnedExecutable} */
function executable(path, sha256) {
  return Object.freeze({ path, sha256 })
}

/**
 * Alpine v3.25 pins. The closure was resolved from the official APKINDEX (`so:` dependencies of qemu-system-<arch>,
 * qemu-img, the `qemu` data package that carries `usr/share/qemu` (SeaBIOS, iPXE `efi-*.rom`, kvmvapic) and musl);
 * each apk was checked against its APKINDEX `C:Q1` control-segment SHA-1 and size, then its SHA-256 recorded here.
 * `executables` pins the SHA-256 of each unpacked file Kovo runs, taken from those verified apks.
 * The image SHA-512 is Alpine's published `<image>.sha512`; its SHA-256 was computed from that verified download.
 * @type {Readonly<Record<VmArch, VmManifest>>}
 */
export const VM_MANIFESTS = Object.freeze({
  x86_64: Object.freeze({
    arch: 'x86_64',
    qemuVersion: '11.1.4-r0',
    apks: Object.freeze([
      apk('brotli-libs', '1.2.1-r0', 'main', 429441, 'c67ba30081a2718359e979d9985e5c2cc361eab02ec050d8a24e74ead74e44e4'),
      apk('capstone', '5.0.9-r0', 'community', 991931, '75c5a95f37327c31a229a87c8a1afb33910cc33c08c18015c96582a3dc13ee02'),
      apk('e2fsprogs-libs', '1.47.4-r0', 'main', 209318, 'fcb06a8568fda76828ce397e9b521cb30161adb9d9aebb93fd32784caaf810d5'),
      apk('gdbm', '1.26-r0', 'main', 31903, 'de5d5cfcfd3cc5039e7e4f546cd681f8e00c47e8d824559634c44f279c5d31b4'),
      apk('glib', '2.90.2-r0', 'main', 2070494, '5a41e523a576a8da396dc083ffeb2125320c27975058024845e5fd67403a27e5'),
      apk('gmp', '6.3.0-r4', 'main', 220072, '2f453d0d7f508170a311cd49bf23024eb36079c2626919fd0d251918d64cde98'),
      apk('gnutls', '3.8.14-r0', 'main', 971433, 'ec16381af082be5338d4f7323dadfcc0e82d0031c30143d89c606867c6a4789e'),
      apk('libaio', '0.3.113-r3', 'main', 4355, '93dbc99188f9a6bec25396946dee679a0ba32628a8d8b851b116e952720c8e3c'),
      apk('libblkid', '2.42.4-r3', 'main', 98450, '8d8dba04a09fb82112933432d3e254b6a11a4f12022da3845eb4a50772a7e03a'),
      apk('libbpf', '1.8.0-r0', 'main', 178022, 'f7f5b0a0a833e3a3b150bdca1f852fca6f8fbefa66aa3cc3a1d7fe32dcced09a'),
      apk('libbz2', '1.0.8-r6', 'main', 35469, '054648db79954c365dd7013697e0c33b065dece1d1cf70119e58f8ec5a11d840'),
      apk('libcap-ng', '0.9.6-r0', 'main', 12694, 'a8ec10ceaa63dfe07efded59510ad71bba632d287099407711532c2be736930d'),
      apk('libcom_err', '1.47.4-r0', 'main', 6096, 'cabba48c794d9cf74f74b6d2455c3337ccda190aa328e3ddc51f3c920b72a1cf'),
      apk('libdw', '0.195-r0', 'main', 235772, 'd2e45bba8b42e7d34b955c7ce79faf8ced544fe4d0a672ab4794e27a3b481255'),
      apk('libeconf', '0.8.8-r0', 'main', 26407, 'fc55659af035ee48370ec45d60e14d4c5d4aa332fd9836663216e96663fce587'),
      apk('libelf', '0.195-r0', 'main', 43470, '3a4d6cc35d04d7bc671c0d95aff95d128849a2928fd437eff0d149a1ecaafe66'),
      apk('libfdt', '1.7.2-r2', 'main', 18514, '07f63bc38b836a96609f07dbd9e0fd7a681e3e444b9065ad5b0cc68c748d5935'),
      apk('libffi', '3.8.3-r0', 'main', 22828, '85f6ea7727424c3f9102b5f5809c8b191e211471ff60c765877427c44f38ec36'),
      apk('libgcc', '15.2.0-r9', 'main', 80348, 'fa47fc50c5b1e8d99a4419203b64042d8c022e2d51d53c3770e3931a0ee68c16'),
      apk('libidn2', '2.3.8-r0', 'main', 104624, 'a94195a91e5b8fabdd36d15512c105ac57e4ed4e5f17fe9df9a640ab9912d119'),
      apk('libintl', '1.0-r0', 'main', 39528, '815a91dcb0ddedd4825485da4d155fb9f3b627ad7ce4cc22b1e7c70d0d769e8c'),
      apk('libjpeg-turbo', '3.1.3-r0', 'main', 203550, 'ab54454a732754905d97938baf7d72e6caecfb12c4c5bdf2a97187a94c458f41'),
      apk('libmount', '2.42.4-r3', 'main', 136070, 'a00a33f48275be8fc56011524c9ea0451be7de8d146d908a1d94dd7068ca2d23'),
      apk('libnl3', '3.12.0-r0', 'main', 341051, '542557a58cd907f1a8d7ce86db0310d9c57735d69d718d721a24773e7e201522'),
      apk('libpng', '1.6.59-r0', 'main', 95871, 'bbd461b3dd0532db36f8775276159d7146f03b387a3e1302b26ac8e1810936da'),
      apk('libsasl', '2.1.28-r9', 'main', 65848, '8bc62819ad4a2e90d1bc966865798800eee1ee8ed23134af1bbf0772e67191c9'),
      apk('libseccomp', '2.6.2-r0', 'main', 51089, '5a065c202c104fde8d4a80273e50366f92a7b1c26af40fc0aa9a0f9b0064d9fb'),
      apk('libslirp', '4.9.8-r0', 'community', 62108, 'a6a407aae9733a5692a8414ccb5a8ad476e09a18a7496573bf9597aa9a0221ac'),
      apk('libstdc++', '15.2.0-r9', 'main', 961412, 'f4929ec367086be137ccf13149faae1675e3a6d5affaa9ed3bb21d8202c3f37f'),
      apk('libtasn1', '4.21.0-r1', 'main', 33222, '79cd7384a0cb528865f03f7a34d411f44fa588e7da5533fe22a3fedbb303726f'),
      apk('libunistring', '1.4.2-r0', 'main', 743688, '395e8f8778d969718746266339546d9333afec1129993b732f3bacb7ab5254e7'),
      apk('liburing', '2.15-r0', 'main', 12120, 'dddaf5f9138914c0e4208acc0032b94c98e90ab8afb399c2c2b28a5114a0b4b0'),
      apk('libuuid', '2.42.4-r3', 'main', 14268, 'd1a8276a8f57514f5a35dc8fca7b6ecea109ce5f6e228ebd6278eca5aa8ec561'),
      apk('lz4-libs', '1.10.0-r1', 'main', 79083, 'fa9a17f0881ea53b8023db58ecfead825a425422649e159dde078c4a0c34b37d'),
      apk('lzo', '2.10-r5', 'main', 85091, '02d8b148da7b65647093ce54596b8bef58d819639d8fbe7b79fa6acf53ecd484'),
      apk('musl', '1.2.6-r7', 'main', 415472, '0edad905e671af26699520066eef10cb49d07345fe4d9752c16aa1219f9cd664'),
      apk('musl-fts', '1.2.7-r7', 'main', 7580, '9c8991d21920307140327b4c78ef07f8517f5b92c371021843476c417d985191'),
      apk('nettle', '3.10.2-r0', 'main', 343075, '93c350f70de46842e31c885547d795436f1a651005e5381593669a5fcfed6c3b'),
      apk('numactl', '2.0.19-r0', 'main', 20033, '536b7c707f0651a376ca0e9cca798d75c7f4f62c1b2cdd49023affa72b59281e'),
      apk('p11-kit', '0.26.2-r1', 'main', 399701, '186009965d1c2fa9bbc565652f8d12cddc952e06a5eb04dfc4a4e84ecf9826f0'),
      apk('pcre2', '10.49-r0', 'main', 323100, '84902f21a0c62429d59e06e5a1f572619eee7da3770c07070bdb66dea395b85c'),
      apk('pixman', '0.46.4-r0', 'main', 240295, '821b1678eb356644615e25ba4306dc70caa57620064e77d1e2b7358299fdb492'),
      apk('qemu', '11.1.4-r0', 'community', 6852846, '7e34e58e346549d7b7f41794a0f9c82c6d267cf9479f293c216431b0afa6b6bf'),
      apk('qemu-img', '11.1.4-r0', 'community', 3964007, 'a1237b3456a7ccb8a384687f589b3f7fe64e49f9f290fd3c4cdfdbe974227714'),
      apk('qemu-system-x86_64', '11.1.4-r0', 'community', 9041277, 'f9ce97cbefb05e321c12512a48672d1657672d392e87aa98f4fbab3dd41070f2'),
      apk('snappy', '1.2.2-r0', 'main', 24060, '0800d2536a808fbc413335e90c6634fb145455987461bef437f5bea040869270'),
      apk('vde2-libs', '2.3.3-r7', 'community', 27376, 'c2d78e1de4cb51ae4d55d033068b360636505f26f95fbf5dca1291bbe1595f02'),
      apk('xen-libs', '4.22.1-r4', 'main', 703219, 'e3ca2cd19b2a93b25ee4fbc5610d5351b4e1fccb21ea6e47eb99449e5737358b'),
      apk('xz-libs', '5.8.5-r0', 'main', 120378, 'b83186e63e847012ac95f2edd34e61ccf8a6e117079902d576df775846884d5b'),
      apk('yajl', '2.1.0-r9', 'main', 14477, '038d59c90465c0e63a110928c013344f627602c915e45800da9a8085d37bde02'),
      apk('zlib', '1.4-r0', 'main', 56759, 'c81f2e580754a6bebb9b3a17034082d35cfa275723d5a27c47e8bfdfab18aca7'),
      apk('zstd-libs', '1.6.0-r1', 'main', 346565, 'caf4a298cda1f30b9c538dc51cd6871993f4595d2e05c95d611dab305a713b7b'),
    ]),
    executables: Object.freeze([
      executable('usr/bin/qemu-system-x86_64', '579cfb65b930f582a8e55e4faba4f03fe4d1e31ab0bbdec15e973601473468d8'),
      executable('usr/bin/qemu-img', 'ade67689420e774baeeb684e632f2496d1ce7c96a6bcb209a202c4e6e37a71d2'),
      executable('lib/ld-musl-x86_64.so.1', 'cc3e02006173e4d7c11c5d37deded8749cfe7786f71a70a5c87fa6f509714647'),
    ]),
    image: Object.freeze({
      file: 'alpine-3.25.1-x86_64-cloudinit-r0.qcow2',
      size: 172359680,
      sha256: 'd4b629ff291d20b96d4d8a2bd136bdd355faee3e48fe4352926f68c2a8503c58',
      sha512:
        '4d63904efaf98fa2ac46b15a5ba5260e961e8638c328705ff410aa7246211d4c68c91b736d2a442b562cf3521ea7428b107a08d97b7de60db2610db8fd5bf641',
    }),
  }),
  aarch64: Object.freeze({
    arch: 'aarch64',
    qemuVersion: '11.1.4-r0',
    apks: Object.freeze([
      apk('brotli-libs', '1.2.1-r0', 'main', 424996, '9f485a46db3e67d0a624f0c5962af08766726cab2c88df7faa0efdfd2f619ac3'),
      apk('capstone', '5.0.9-r0', 'community', 972415, '4dfada25df02fa4bf79cac59533e8b74f6338587812fcdcb02c84c3af34805b1'),
      apk('e2fsprogs-libs', '1.47.4-r0', 'main', 216701, '7aa40ef1621ddafceba50b5f2a7c7936629fd302710816b355d8a0471e7098cd'),
      apk('gdbm', '1.26-r0', 'main', 33830, '2c77dce55ddb6f62ad9c6e24683fa79e0658f93fce32cb7cc018fb5c8bd32b29'),
      apk('glib', '2.90.2-r0', 'main', 1988077, 'd3ec88221047146884832095b62cce14815842b9b3ceb302626a182b6a2ac2e3'),
      apk('gmp', '6.3.0-r4', 'main', 221014, 'f194e0b1b9626876f82190eb6157a20eb8680cb1a97b8943b10e8010dbe51a2b'),
      apk('gnutls', '3.8.14-r0', 'main', 905338, '8873e587ea28efcba3da97eff835eb0a2f2d2144e833571909ee6ae581069acb'),
      apk('libaio', '0.3.113-r3', 'main', 4681, '98fc62900b7ffc803f43ec20d95fc3863feeb8c1587c61c8470c58cca54bfe19'),
      apk('libblkid', '2.42.4-r3', 'main', 97142, '6533b671a5eaa5c2ff6403c3ebaf4ee58edfda3ac2dff2273aa201103b89be14'),
      apk('libbpf', '1.8.0-r0', 'main', 179850, 'b97ce33faba40fee422976c1456212fc9c2df862a336e421a7050cc5d22cf57f'),
      apk('libbz2', '1.0.8-r6', 'main', 34259, '2a1e8266e98a2007c8b58a70c09226029d86bfcfea9ab075435626a38160d7cb'),
      apk('libcom_err', '1.47.4-r0', 'main', 6575, '423e33ca0772f9a0b889b3d566e5a4f197518580fe315b99e5d4ea4cd84ae266'),
      apk('libdw', '0.195-r0', 'main', 235353, 'e9d3a9e74e1a3358ab5821ceb3275683291f7a6078736e29cf7d5ec3db6bf44d'),
      apk('libeconf', '0.8.8-r0', 'main', 27622, '9fc6f6a163a84104a09cea3bf2b482ccf011dd891ee181d5dba3d0288de50360'),
      apk('libelf', '0.195-r0', 'main', 44724, 'f779928a2af51c4d93d3a0c549b55d1119a198836b6ea0cd385afc08e6471c6b'),
      apk('libfdt', '1.7.2-r2', 'main', 19380, '302ba3f61b320023c4e2b8b12237f8f2943af2f13d3d0d87e680dc3bcc1f0338'),
      apk('libffi', '3.8.3-r0', 'main', 20722, '85c50043a8715625e008c2f1ee84d60797b8dcadc3be467dfe21c36be27567d5'),
      apk('libgcc', '15.2.0-r9', 'main', 66314, 'd6f0e4e381dc6b91d80d5d9b4754737d31b91397e708a02709eb4bec4fc0c30d'),
      apk('libidn2', '2.3.8-r0', 'main', 105432, '8d2e2970cbfa3476dfbcd2c22f5989d558bb6964606a01fd601e13014fe39a4f'),
      apk('libintl', '1.0-r0', 'main', 41479, '2494e90c936d5902c33e938841f7211c6fcf2f1557e81e5aab633ae4cea7ebb9'),
      apk('libjpeg-turbo', '3.1.3-r0', 'main', 225377, 'cd38d33a3106f2c03ecf2948a21b91a37c99032647e3aee45ce2c7ff86ac5366'),
      apk('libmount', '2.42.4-r3', 'main', 129849, '1bf855470db4d8d7c2e0ecc64481fee827b84b4f690a9d249a7b87ef4b96a2cf'),
      apk('libnl3', '3.12.0-r0', 'main', 341748, 'fc38892ec1ceaf4838e6a814f60a4ea217d5267e67a94fca0c6617f00b9d19ad'),
      apk('libpng', '1.6.59-r0', 'main', 97461, '74a7ac68ee23375aaa56421538d43bd9b47eb2470b16786d63550b1123943e9d'),
      apk('libsasl', '2.1.28-r9', 'main', 77533, '8c669568c0052c7c32548cff3df407e81ea7a34dcc8f12c2633208fe5fdb797d'),
      apk('libseccomp', '2.6.2-r0', 'main', 52163, '48ba28d9fc30ddb82e3c332145d5079bb6edd9020b6eebf606d209ee04115b42'),
      apk('libslirp', '4.9.8-r0', 'community', 62687, '494b99ea0d4e1d4f158628e767660418db75a1942b92487157539505a5965b83'),
      apk('libstdc++', '15.2.0-r9', 'main', 908698, 'c43039a3fcb19da9d81497b1a6143e77815ad84ec473ca3b63e11de5d8704775'),
      apk('libtasn1', '4.21.0-r0', 'main', 34162, 'fd34c7496c8c9c12b1eed1e88881b75d2aaa3a496291bd2c92778c25cbc2f177'),
      apk('libunistring', '1.4.2-r0', 'main', 746257, '801fc51e2b6dcdbff14b2a0617598cea071473517710e2fafa6b021cb269503b'),
      apk('liburing', '2.15-r0', 'main', 12926, 'd6f72b6145c3173b73512bb549356d51a98a45cef08d1ce2958d6ba048148b24'),
      apk('libuuid', '2.42.4-r3', 'main', 15393, '178ff521fb3bce904d3d4f3d6147dc5295379f9938fa82639c98a4605aa936dc'),
      apk('lzo', '2.10-r5', 'main', 90161, '2bf5cc478a4f60e191a071c15e67e46c7a814772ced21317e09b904ece3139a6'),
      apk('musl', '1.2.6-r7', 'main', 417720, '1940044c6e276d36caa76b930eed6b091509c0e016c8bad63ca7f39937bc25ec'),
      apk('musl-fts', '1.2.7-r7', 'main', 7639, '1ef0838b24f93823646879f0c24c64ca8146461ac6853ee772bf8bca453184d3'),
      apk('nettle', '3.10.2-r0', 'main', 356334, 'dd8c75dbcd923a288d322301aed4343673e84c7ec599d20a47445487592e6f02'),
      apk('numactl', '2.0.19-r0', 'main', 21287, 'cd5749f4b9985599d490013e51818c4fffe49c5b99dfa2b32854c1943cd05177'),
      apk('p11-kit', '0.26.2-r1', 'main', 361493, '0e0e79d54d72307780d24a65e85e0aa393a23e5d906351f55a39558c1c08f0a3'),
      apk('pcre2', '10.49-r0', 'main', 320291, '7d05ae7554ef131759c854469af8229ee9ba23ce0cd6f382f1b91a1ec1781430'),
      apk('pixman', '0.46.4-r0', 'main', 180839, '64c6f3069d5603290e5fc6145d4f3a0845e4a74b8d90ae9de973ee36192684a2'),
      apk('qemu', '11.1.4-r0', 'community', 6343590, '66c2f3aee634b16b085ac22d1ca111440d1945b1ace7c62f47adda8abf1ef031'),
      apk('qemu-img', '11.1.4-r0', 'community', 3818497, 'd7c7a43821039ff3a2d77b0054315a707b2e57bdc0811db92d5073ee16f4c45f'),
      apk('qemu-system-aarch64', '11.1.4-r0', 'community', 8092749, 'a81df81ad9a639e8d9c43f56a1692ccb604d36df7cf85b5a958e082bd9c91542'),
      apk('snappy', '1.2.2-r0', 'main', 24123, '97b6d49cd55765cf586336b0c4bac01fe91598a2b698cadc7dcbb5129baac9dc'),
      apk('vde2-libs', '2.3.3-r7', 'community', 38508, '2c08368b28df2af6ec9c881d005789079e4a588457129d292f26e0b6c95d5916'),
      apk('xen-libs', '4.22.1-r3', 'main', 617291, '37c4fcb3e38533ad1e0fa4983f4747b0b0465376bbda84540f8851987f175596'),
      apk('xz-libs', '5.8.5-r0', 'main', 122000, '0027edbb58efe14f964de95a2fdda496b34abd195c3ba3c32254f768688a0200'),
      apk('yajl', '2.1.0-r9', 'main', 15202, '38074bfd0fc2fc20f47378d1d7b02db093db5250b4d2f510fd284f6832f01fa7'),
      apk('zlib', '1.4-r0', 'main', 55053, 'dd5fd78f4a41e92bb11a06c8895dd1f751ed77b12b17a8e9df4a7920520f8bb0'),
      apk('zstd-libs', '1.6.0-r1', 'main', 339016, '550368c84713ae0b199e2acdeb2151310b97688f2c8cc89f71ffa8870dc03d30'),
    ]),
    executables: Object.freeze([
      executable('usr/bin/qemu-system-aarch64', 'c099ff4d89262d3476c53724a56ba5c665bd1db74d211150b259e56da4b86983'),
      executable('usr/bin/qemu-img', 'd17d1ab57ec27ab32c8b817aefd5927130d5d148894660278752fa11f3924349'),
      executable('lib/ld-musl-aarch64.so.1', '4723e4caefd84b40d4164d62762360d3e7ab0b968eae16ea4aa6781e6d59141e'),
    ]),
    image: Object.freeze({
      file: 'alpine-3.25.1-aarch64-cloudinit-r0.qcow2',
      size: 217579520,
      sha256: '14f19b593d903232e40f874d28fe63b4f32b726f1ac9ac92887b97c94b00e612',
      sha512:
        '159a1f9902105e22e678798c7a5ab841c20373db275d5465ad7d9cef5b051673ade25f374c1a1c63ce7d75dd1f9e09b4b58158df9ad6a2a2582daa50ec48c8f1',
    }),
  }),
})

/**
 * The snapshot host (a pool node that forks KVM guests) runs the same pinned QEMU and guest image, plus socat with its
 * own closure (OpenSSL, readline, ncurses). It is a separate manifest under its own root: adding packages to
 * `VM_MANIFESTS` would change the CLI's `manifestDigest` and make every installed CLI download QEMU again.
 * @param {VmManifest} base @param {readonly PinnedApk[]} added a name already in `base` replaces that pin
 * @param {string} socatSha256 @returns {SnapshotHostManifest}
 */
function snapshotHost(base, added, socatSha256) {
  const names = new Set(added.map(p => p.name))
  return Object.freeze({
    ...base,
    apks: Object.freeze([...base.apks.filter(p => !names.has(p.name)), ...added]),
    executables: Object.freeze([...base.executables, executable('usr/bin/socat1', socatSha256)]),
    // Alpine ships `usr/bin/socat` as a symlink to `socat1`. A bare musl binary fails with ENOENT on a glibc host.
    launchers: Object.freeze([Object.freeze({ name: 'socat', binary: 'usr/bin/socat1' })]),
  })
}

/** @type {Readonly<Record<VmArch, SnapshotHostManifest>>} */
export const SNAPSHOT_HOST_MANIFESTS = Object.freeze({
  x86_64: snapshotHost(VM_MANIFESTS.x86_64, [
    apk('libcrypto3', '3.5.10-r0', 'main', 1981258, '9c3030ec11ed1e93de79ed2075e2621d3f40595581df91fe75935d70b68a7b1a'),
    apk('libncursesw', '6.6_p20261114-r0', 'main', 161284, '8b587a65d09ecbd5d83ad02bec88eaacf7c7420539bf4a8597b42c541216dceb'),
    apk('libssl3', '3.5.10-r0', 'main', 383412, '6a470f7a398d115425f2e0393408f5e13e6eba2eebb11091f488e51c91e5d5da'),
    apk('ncurses-terminfo-base', '6.6_p20261114-r0', 'main', 22600, '6649525d0ab6e6e0654b7a91b06295e72b97e79cd9b875280680f6fc6a687f4b'),
    apk('readline', '8.3.3-r1', 'main', 127192, '066658219a8e18f88abefff0dd71d44fabf30b65acb5ed28de03d56edc1d117a'),
    apk('socat', '1.8.1.3-r1', 'main', 218926, '519155fee94c32d86cc960470795de541d7491c9f13a83defc59cf665f8a1e25'),
  ], 'c61d2f0492b6420b71dc1007950fd93ad96cbf9840f75bfc6d532710942ab8cb'),
  // Alpine replaced the aarch64 libtasn1 and xen-libs builds pinned above (HTTP 404), so this closure pins the new ones.
  aarch64: snapshotHost(VM_MANIFESTS.aarch64, [
    apk('libcrypto3', '3.5.10-r0', 'main', 2288414, '9f0041b9f4cebf0399316e305523bf36cc68db124c4ccfec9de989c7bf39b4ae'),
    apk('libncursesw', '6.6_p20261114-r0', 'main', 163842, '33a6a5597ced274e2db7de049b19a186444e166b405037646bf69e2280caa170'),
    apk('libssl3', '3.5.10-r0', 'main', 374379, '599e7da3c161853553e3c8ab372b8517afdf3465dd1331684b61a34207e74570'),
    apk('libtasn1', '4.21.0-r1', 'main', 34160, '103e00b2450990f6936dde1c362e8abe505e600428bd8d49d984d767e1ea5bb3'),
    apk('ncurses-terminfo-base', '6.6_p20261114-r0', 'main', 22566, 'cd4968a52a48151b77f4b836dfe66e0126f84d8291c7253e2de8df69095cf478'),
    apk('readline', '8.3.3-r1', 'main', 129706, 'cb6835c250e155df7dc6a183e676a01c7e8858c08119769c167dd64a397e79da'),
    apk('socat', '1.8.1.3-r1', 'main', 221783, '7280fa24fba1a9724f664eba9940564d3bfec979999f3c191038f91f9b20f604'),
    apk('xen-libs', '4.22.1-r4', 'main', 617306, 'ce304e822401d58d2938013d9e21f6a34c49ca40a97392a48f2111faec2dbadd'),
  ], 'e5ea681c32b6d9026b62b985454853f32ad4f1475dfce200a20aaeb9e3170d85'),
})

const RETRY = Object.freeze({ title: 'Retry the VM download (Kovo resumes or restarts it cleanly)', command: RESUME_COMMAND })

/** @param {string} reason @returns {VmArtifactsFailed} */
function failed(reason) {
  return { kind: 'failed', reason, remediation: [{ ...RETRY }] }
}

/** @param {string} nodeArch @returns {VmArch | null} */
export function vmArch(nodeArch) {
  if (nodeArch === 'x64') return 'x86_64'
  if (nodeArch === 'arm64') return 'aarch64'
  return null
}

/**
 * Download, verify and unpack the pinned QEMU + guest image for this host's CPU into `kovoHome`. Idempotent and
 * resumable: completed pieces are reused after a full SHA-256 re-check, a `.part` download resumes with an HTTP Range
 * request, and nothing is extracted or returned until its SHA-256 (and, for the image, Alpine's published SHA-512) matches.
 * @param {VmArtifactsCtx} ctx @param {VmArtifactsOpts} opts @returns {Promise<VmArtifactsResult>}
 */
export function ensureVmArtifacts(ctx, opts) {
  const arch = vmArch(osArch())
  if (arch === null) {
    return Promise.resolve(failed(unsupportedArch()))
  }
  return ensureVmArtifactsFor(ctx, opts, VM_MANIFESTS[arch])
}

/**
 * Same as {@link ensureVmArtifacts} over an explicit manifest (tests pass small fake pins whose bytes they control).
 * @param {VmArtifactsCtx} ctx @param {VmArtifactsOpts} opts @param {VmManifest} manifest
 * @returns {Promise<VmArtifactsResult>}
 */
export async function ensureVmArtifactsFor(ctx, opts, manifest) {
  const root = join(opts.kovoHome, 'vm', 'qemu', manifest.qemuVersion)
  const installed = await ensureBundle(ctx, opts, manifest, { root, launchers: [] })
  return installed.kind === 'failed' ? installed : ready(manifest, root, installed.imagePath)
}

/**
 * {@link ensureVmArtifacts} for a snapshot host: the same QEMU and guest image plus the musl socat launcher.
 * @param {VmArtifactsCtx} ctx @param {VmArtifactsOpts} opts @returns {Promise<SnapshotHostReady | VmArtifactsFailed>}
 */
export function ensureSnapshotHost(ctx, opts) {
  const arch = vmArch(osArch())
  if (arch === null) return Promise.resolve(failed(unsupportedArch()))
  return ensureSnapshotHostFor(ctx, opts, SNAPSHOT_HOST_MANIFESTS[arch])
}

/**
 * @param {VmArtifactsCtx} ctx @param {VmArtifactsOpts} opts @param {SnapshotHostManifest} manifest
 * @returns {Promise<SnapshotHostReady | VmArtifactsFailed>}
 */
export async function ensureSnapshotHostFor(ctx, opts, manifest) {
  const root = snapshotHostRoot(opts.kovoHome, manifest)
  const installed = await ensureBundle(ctx, opts, manifest, { root, launchers: manifest.launchers })
  return installed.kind === 'failed' ? installed : snapshotHostReady(manifest, root, installed.imagePath)
}

/**
 * Read-only: can this host fork KVM snapshots from the pinned artifacts? Hashes them all and writes nothing.
 * @param {Pick<VmArtifactsCtx, 'fs'>} ctx @param {{ kovoHome: string }} opts @returns {Promise<SnapshotHostReadiness>}
 */
export function checkSnapshotHost(ctx, { kovoHome }) {
  const arch = vmArch(osArch())
  if (arch === null) return Promise.resolve(coldDockerOnly([{ reason: 'unsupported_arch', detail: unsupportedArch() }]))
  return checkSnapshotHostFor(ctx, { kovoHome, kvmPath: '/dev/kvm' }, SNAPSHOT_HOST_MANIFESTS[arch])
}

/**
 * Read-only: why the QEMU and socat bundle Kovo would launch here differs from its pins (empty: it does not).
 * @param {Pick<VmArtifactsCtx, 'fs'>} ctx @param {{ kovoHome: string }} opts @returns {Promise<SnapshotGap[]>}
 */
export async function snapshotBundleGaps(ctx, { kovoHome }) {
  const arch = vmArch(osArch())
  if (arch === null) return [{ reason: 'unsupported_arch', detail: unsupportedArch() }]
  const manifest = SNAPSHOT_HOST_MANIFESTS[arch]
  return bundleGaps(ctx, snapshotHostRoot(kovoHome, manifest), manifest, manifest.launchers)
}

/**
 * @param {Pick<VmArtifactsCtx, 'fs'>} ctx @param {{ kovoHome: string, kvmPath: string }} opts
 * @param {SnapshotHostManifest} manifest @returns {Promise<SnapshotHostReadiness>}
 */
export async function checkSnapshotHostFor(ctx, { kovoHome, kvmPath }, manifest) {
  const root = snapshotHostRoot(kovoHome, manifest)
  const imagePath = guestImagePath(kovoHome, manifest)
  /** @type {SnapshotGap[]} */
  const gaps = []
  try {
    await ctx.fs.access(kvmPath, constants.R_OK | constants.W_OK)
  } catch (err) {
    gaps.push({ reason: isMissing(err) ? 'kvm_absent' : 'kvm_denied', detail: errText(err) })
  }
  gaps.push(...(await bundleGaps(ctx, root, manifest, manifest.launchers)))
  const image = await pinState(ctx, imagePath, manifest.image.sha256)
  if (image !== 'match') {
    gaps.push({ reason: image === 'missing' ? 'guest_image_missing' : 'guest_image_sha256_mismatch', detail: imagePath })
  }
  return gaps.length > 0 ? coldDockerOnly(gaps) : { kind: 'kvm_snapshot', host: snapshotHostReady(manifest, root, imagePath) }
}

/** @param {SnapshotGap[]} gaps at least one @returns {SnapshotHostReadiness} */
function coldDockerOnly(gaps) {
  return { kind: 'cold_docker_only', reason: gaps[0].reason, gaps }
}

function unsupportedArch() {
  return `The Kovo VM supports x86_64 and aarch64 Linux hosts; this CPU is ${osArch()}.`
}

/** @param {string} kovoHome @param {VmManifest} manifest */
function snapshotHostRoot(kovoHome, manifest) {
  return join(kovoHome, 'vm', 'snapshot-host', manifest.qemuVersion)
}

/** @param {string} kovoHome @param {VmManifest} manifest */
function guestImagePath(kovoHome, manifest) {
  return join(kovoHome, 'vm', 'images', manifest.image.file)
}

/**
 * Install (or fully re-verify) one manifest's packages at `root` and its guest image.
 * @param {VmArtifactsCtx} ctx @param {VmArtifactsOpts} opts @param {VmManifest} manifest
 * @param {{ root: string, launchers: readonly MuslLauncher[] }} bundle
 * @returns {Promise<{ kind: 'installed', imagePath: string } | VmArtifactsFailed>}
 */
async function ensureBundle(ctx, { kovoHome, onProgress }, manifest, { root, launchers }) {
  const cacheDir = join(kovoHome, 'cache', 'vm')
  const imagePath = guestImagePath(kovoHome, manifest)
  const apkBytes = manifest.apks.reduce((sum, p) => sum + p.size, 0)
  const overallTotalBytes = apkBytes + manifest.image.size
  const progress = { done: 0, total: overallTotalBytes, onProgress }
  await ctx.fs.mkdir(cacheDir, { recursive: true })

  const stale = await bundleGaps(ctx, root, manifest, launchers)
  if (stale.length === 0) {
    log(ctx, `qemu ${manifest.qemuVersion} already unpacked and verified at ${root}`)
    progress.done += apkBytes
  } else {
    log(ctx, `unpacking qemu ${manifest.qemuVersion}: ${gapText(stale)}`)
    const unpacked = await installQemu(ctx, manifest, { cacheDir, qemuRoot: root, launchers, progress })
    if (unpacked) return unpacked
    const bad = await bundleGaps(ctx, root, manifest, launchers)
    if (bad.length > 0) return failed(`The unpacked QEMU ${manifest.qemuVersion} does not match its pins: ${gapText(bad)}.`)
  }

  const cached = await pinState(ctx, imagePath, manifest.image.sha256)
  if (cached === 'match') {
    log(ctx, `guest image ${manifest.image.file} verified at ${imagePath}`)
  } else {
    if (cached === 'mismatch') {
      log(ctx, `guest image ${imagePath} no longer matches its pinned SHA-256; downloading it again`)
      await ctx.fs.rm(imagePath, { force: true })
    }
    const url = `${ALPINE_CDN}/${ALPINE_BRANCH}/releases/cloud/${manifest.image.file}`
    const got = await download(ctx, { url, file: manifest.image.file, cacheDir, pin: manifest.image, progress })
    if (got.kind === 'failed') return got
    await ctx.fs.mkdir(dirname(imagePath), { recursive: true })
    await ctx.fs.rename(got.path, imagePath)
    // Hash it where the VM will read it, so a file altered after its download check is never booted.
    if ((await pinState(ctx, imagePath, manifest.image.sha256)) !== 'match') {
      await ctx.fs.rm(imagePath, { force: true })
      return alteredAfterCheck(manifest.image.file)
    }
  }
  onProgress({ step: 'ready', overallTotalBytes })
  return { kind: 'installed', imagePath }
}

/**
 * What stops the bundle at `root` from being used as is: its stamp, then the bytes of every file Kovo executes.
 * @returns {Promise<SnapshotGap[]>}
 */
async function bundleGaps(ctx, root, manifest, launchers) {
  if (!(await stampMatches(ctx, root, manifestDigest(manifest)))) return [{ reason: 'bundle_missing', detail: root }]
  /** @type {SnapshotGap[]} */
  const gaps = []
  for (const { path, sha256 } of manifest.executables) {
    const file = join(root, path)
    const state = await pinState(ctx, file, sha256)
    if (state === 'match') continue
    gaps.push({ reason: state === 'missing' ? 'executable_missing' : 'executable_sha256_mismatch', detail: file })
  }
  for (const launcher of launchers) {
    const file = launcherPath(root, launcher)
    if (!(await launcherMatches(ctx, file, launcherScript(manifest, root, launcher)))) {
      gaps.push({ reason: 'launcher_invalid', detail: file })
    }
  }
  return gaps
}

/** @param {SnapshotGap[]} gaps */
function gapText(gaps) {
  return gaps.map(g => `${g.reason} ${g.detail}`).join(', ')
}

/** @param {string} root @param {MuslLauncher} launcher */
function launcherPath(root, { name }) {
  return join(root, 'bin', name)
}

/** A `/bin/sh` wrapper that runs a musl binary through the bundled loader. @returns {string} */
function launcherScript(manifest, root, { binary }) {
  const quote = text => `'${text.replaceAll("'", "'\\''")}'`
  const { loader, libraryPath } = muslLoader(manifest, root)
  return `#!/bin/sh\nexec ${quote(loader)} --library-path ${quote(libraryPath)} ${quote(join(root, binary))} "$@"\n`
}

async function launcherMatches(ctx, file, script) {
  try {
    const st = await ctx.fs.lstat(file)
    return st.isFile() && (st.mode & 0o777) === 0o700 && (await ctx.fs.readFile(file, 'utf8')) === script
  } catch (err) {
    if (isMissing(err)) return false
    throw err
  }
}

function muslLoader(manifest, root) {
  return {
    loader: join(root, 'lib', `ld-musl-${manifest.arch}.so.1`),
    libraryPath: `${join(root, 'lib')}:${join(root, 'usr', 'lib')}`,
  }
}

/** @param {SnapshotHostManifest} manifest @param {string} root @param {string} imagePath @returns {SnapshotHostReady} */
function snapshotHostReady(manifest, root, imagePath) {
  const launchers = Object.fromEntries(manifest.launchers.map(l => [l.name, launcherPath(root, l)]))
  return { ...ready(manifest, root, imagePath), launchers }
}

/** @param {VmManifest} manifest @param {string} root @param {string} imagePath @returns {VmArtifactsReady} */
function ready(manifest, root, imagePath) {
  const { loader, libraryPath } = muslLoader(manifest, root)
  // Run via the loader, /proc/self/exe is ld-musl, so QEMU cannot find its data or module dirs on its own.
  const env = { QEMU_MODULE_DIR: join(root, 'usr', 'lib', 'qemu') }
  const launcher = binary => ({ argv: [loader, '--library-path', libraryPath, join(root, 'usr', 'bin', binary)], env: { ...env } })
  return {
    kind: 'ready',
    arch: manifest.arch,
    qemu: launcher(`qemu-system-${manifest.arch}`),
    qemuImg: launcher('qemu-img'),
    baseImage: imagePath,
    firmware: join(root, 'usr', 'share', 'qemu'),
  }
}

/**
 * Download + verify every apk, unpack into a staging dir, then atomically rename it to `qemuRoot`.
 * @returns {Promise<VmArtifactsFailed | null>}
 */
async function installQemu(ctx, manifest, { cacheDir, qemuRoot, launchers, progress }) {
  /** @type {{ path: string, pin: PinnedApk }[]} */
  const verified = []
  for (const pin of manifest.apks) {
    const file = `${pin.name}-${pin.version}.apk`
    const url = `${ALPINE_CDN}/${ALPINE_BRANCH}/${pin.repo}/${manifest.arch}/${file}`
    const got = await download(ctx, { url, file, cacheDir, pin, progress })
    if (got.kind === 'failed') return got
    verified.push({ path: got.path, pin })
  }
  const staging = `${qemuRoot}.staging`
  await ctx.fs.rm(staging, { recursive: true, force: true })
  await ctx.fs.mkdir(staging, { recursive: true })
  for (const { path, pin } of verified) {
    const file = posix.basename(path)
    progress.onProgress({ step: 'extract', file })
    // Hash the very bytes that are unpacked, so a file altered after its download check is never used.
    const bytes = await ctx.fs.readFile(path)
    if (createHash('sha256').update(bytes).digest('hex') !== pin.sha256) {
      await ctx.fs.rm(path, { force: true })
      await ctx.fs.rm(staging, { recursive: true, force: true })
      return alteredAfterCheck(file)
    }
    let entries
    try {
      entries = tarEntries(gunzipSync(bytes))
    } catch (err) {
      await ctx.fs.rm(staging, { recursive: true, force: true })
      return failed(`Unpacking ${file} failed (${errText(err)}); nothing from it was used.`)
    }
    const bad = await writeEntries(ctx, staging, entries)
    if (bad) {
      await ctx.fs.rm(staging, { recursive: true, force: true })
      return failed(`Unpacking ${file} failed: ${bad}; nothing from it was used.`)
    }
  }
  for (const launcher of launchers) {
    const file = launcherPath(staging, launcher)
    await ctx.fs.mkdir(dirname(file), { recursive: true })
    await ctx.fs.writeFile(file, launcherScript(manifest, qemuRoot, launcher), { mode: 0o700 })
    await ctx.fs.chmod(file, 0o700)
  }
  await ctx.fs.writeFile(join(staging, STAMP_FILE), `${JSON.stringify({ manifestDigest: manifestDigest(manifest) })}\n`)
  await ctx.fs.rm(qemuRoot, { recursive: true, force: true })
  await ctx.fs.rename(staging, qemuRoot)
  for (const { path } of verified) await ctx.fs.rm(path, { force: true })
  log(ctx, `qemu ${manifest.qemuVersion}: unpacked ${verified.length} packages into ${qemuRoot}`)
  return null
}

/**
 * Fetch `url` into `<cacheDir>/<file>`, resuming a `.part` with a Range request, then verify size + SHA-256 (and
 * SHA-512 when pinned). A verified file only ever appears under its final name; a mismatch deletes the partial. A
 * cached file is reused only when its full SHA-256 still matches; callers hash the bytes again where they use them.
 * @param {VmArtifactsCtx} ctx
 * @param {{ url: string, file: string, cacheDir: string, pin: { size: number, sha256: string, sha512?: string },
 *   progress: { done: number, total: number, onProgress: VmArtifactsOpts['onProgress'] } }} req
 * @returns {Promise<{ kind: 'ok', path: string } | VmArtifactsFailed>}
 */
async function download(ctx, { url, file, cacheDir, pin, progress }) {
  const final = join(cacheDir, file)
  const part = `${final}.part`
  const cached = await pinState(ctx, final, pin.sha256)
  if (cached === 'match') {
    progress.done += pin.size
  } else {
    if (cached === 'mismatch') {
      log(ctx, `${file}: the cached copy no longer matches its pinned SHA-256; downloading it again`)
      await ctx.fs.rm(final, { force: true })
    }
    const fetched = await fetchInto(ctx, { url, file, part, size: pin.size, progress })
    if (fetched) return fetched
    progress.onProgress({ step: 'verify', file })
    const actual = await hashFile(ctx, part, ['sha256', 'sha512'])
    const mismatch = actual.sha256 !== pin.sha256 ? ['SHA-256', pin.sha256, actual.sha256]
      : pin.sha512 !== undefined && actual.sha512 !== pin.sha512 ? ['SHA-512', pin.sha512, actual.sha512]
      : null
    if (mismatch || actual.size !== pin.size) {
      await ctx.fs.rm(part, { force: true })
      const [algo, want, got] = mismatch ?? ['size', String(pin.size), String(actual.size)]
      return failed(
        `The download of ${file} from ${url} did not match its pinned ${algo} (expected ${want}, got ${got}). ` +
          'Kovo deleted it and used nothing from it; a retry downloads it again from scratch.',
      )
    }
    await ctx.fs.rename(part, final)
    log(ctx, `${file}: verified sha256 ${actual.sha256} (${actual.size} bytes)`)
  }
  return { kind: 'ok', path: final }
}

/** @param {string} file @returns {VmArtifactsFailed} */
function alteredAfterCheck(file) {
  return failed(`The cached ${file} no longer matches its pinned SHA-256; Kovo deleted it. Retry to download it again.`)
}

/** Stream the remaining bytes of `url` into `part`. @returns {Promise<VmArtifactsFailed | null>} */
async function fetchInto(ctx, { url, file, part, size, progress }) {
  let have = await fileSize(ctx, part)
  if (have > size) {
    await ctx.fs.rm(part, { force: true })
    have = 0
  }
  const base = progress.done
  const report = bytes => {
    progress.done = base + bytes
    progress.onProgress({
      step: 'download', file, bytes, totalBytes: size, overallBytes: progress.done, overallTotalBytes: progress.total,
    })
  }
  if (have === size) {
    report(have)
    return null
  }
  log(ctx, `download ${file}: ${url}${have > 0 ? ` (resuming at byte ${have})` : ''}`)
  let res
  try {
    res = await ctx.fetch(url, { headers: have > 0 ? { Range: `bytes=${have}-` } : {} })
  } catch (err) {
    return failed(`Downloading ${file} from ${url} failed (${errText(err)}). Check the network connection, then retry.`)
  }
  const resumed = have > 0 && res.status === 206 && rangeStart(res.headers.get('content-range')) === have
  if (!resumed && res.status !== 200) {
    if (res.status === 206) await ctx.fs.rm(part, { force: true })
    return failed(
      res.status === 404
        ? `Alpine no longer serves ${file} at ${url} (HTTP 404). Alpine replaces package builds in place, so this ` +
            "Kovo build's pinned VM packages are out of date; a newer Kovo carries fresh pins."
        : `Downloading ${file} from ${url} failed with HTTP ${res.status}. Retry in a moment.`,
    )
  }
  if (!res.body) return failed(`Downloading ${file} from ${url} returned no body (HTTP ${res.status}). Retry in a moment.`)
  let received = resumed ? have : 0
  const out = await ctx.fs.open(part, resumed ? 'a' : 'w')
  /** @type {unknown} */
  let streamError = null
  try {
    for await (const chunk of res.body) {
      if (received + chunk.length > size) {
        received += chunk.length
        break
      }
      await out.write(chunk)
      received += chunk.length
      report(received)
    }
  } catch (err) {
    streamError = err
  } finally {
    await out.close()
  }
  if (received > size) {
    await ctx.fs.rm(part, { force: true })
    return failed(`Downloading ${file} from ${url} returned more than its pinned ${size} bytes; Kovo deleted it.`)
  }
  if (streamError !== null) {
    return failed(
      `Downloading ${file} was interrupted at ${received} of ${size} bytes (${errText(streamError)}). ` +
        'The partial file is kept; a retry resumes it.',
    )
  }
  if (received !== size) {
    return failed(
      `Downloading ${file} stopped at ${received} of ${size} bytes. The partial file is kept; a retry resumes it.`,
    )
  }
  return null
}

/** @param {string | null} header e.g. `bytes 100-199/200` @returns {number} start offset, or -1 */
function rangeStart(header) {
  if (!header?.startsWith('bytes ')) return -1
  const start = Number.parseInt(header.slice('bytes '.length), 10)
  return Number.isFinite(start) ? start : -1
}

/** @param {readonly ('sha256' | 'sha512')[]} algorithms @returns {Promise<{ size: number, sha256?: string, sha512?: string }>} */
async function hashFile(ctx, path, algorithms) {
  const hashes = algorithms.map(name => ({ name, hash: createHash(name) }))
  const fh = await ctx.fs.open(path, 'r')
  const buf = Buffer.alloc(READ_CHUNK_BYTES)
  let size = 0
  try {
    for (;;) {
      const { bytesRead } = await fh.read(buf, 0, buf.length, null)
      if (bytesRead === 0) break
      for (const { hash } of hashes) hash.update(buf.subarray(0, bytesRead))
      size += bytesRead
    }
  } finally {
    await fh.close()
  }
  return { size, ...Object.fromEntries(hashes.map(({ name, hash }) => [name, hash.digest('hex')])) }
}

/**
 * @typedef {{ kind: 'file', path: string, mode: number, data: Buffer }
 *   | { kind: 'dir', path: string }
 *   | { kind: 'symlink', path: string, target: string }
 *   | { kind: 'hardlink', path: string, target: string }} TarEntry
 */

/**
 * Parse a (possibly concatenated) ustar/pax stream. Alpine apks are three gzip members (signature, control, data)
 * whose tar segments carry no end-of-archive marker between them, so zero blocks are skipped, not terminal.
 * Top-level dot entries (`.PKGINFO`, `.SIGN.*`, install scripts) are apk metadata and are dropped.
 * @param {Buffer} tar @returns {TarEntry[]}
 */
function tarEntries(tar) {
  /** @type {TarEntry[]} */
  const entries = []
  /** @type {Record<string, string>} */
  let pax = {}
  let longName = null
  let longLink = null
  let off = 0
  while (off + 512 <= tar.length) {
    const header = tar.subarray(off, off + 512)
    off += 512
    if (header.every(b => b === 0)) continue
    const size = Number.parseInt(cstr(header, 124, 12).trim() || '0', 8)
    if (!Number.isFinite(size) || off + size > tar.length) throw new Error('truncated tar entry')
    const body = tar.subarray(off, off + size)
    off += Math.ceil(size / 512) * 512
    const type = header[156] === 0 ? '0' : String.fromCharCode(header[156])
    if (type === 'x') pax = parsePax(body)
    else if (type === 'L') longName = cstr(body, 0, body.length)
    else if (type === 'K') longLink = cstr(body, 0, body.length)
    if (type === 'x' || type === 'g' || type === 'L' || type === 'K') continue
    const prefix = cstr(header, 345, 155)
    const name = pax.path ?? longName ?? (prefix ? `${prefix}/${cstr(header, 0, 100)}` : cstr(header, 0, 100))
    const link = pax.linkpath ?? longLink ?? cstr(header, 157, 100)
    pax = {}
    longName = null
    longLink = null
    const path = name.replace(/^(\.\/)+/, '').replace(/\/+$/, '')
    if (path === '' || isApkMetadata(path)) continue
    if (type === '0' || type === '7') {
      entries.push({ kind: 'file', path, mode: Number.parseInt(cstr(header, 100, 8).trim() || '644', 8) & 0o755, data: body })
    } else if (type === '5') entries.push({ kind: 'dir', path })
    else if (type === '2') entries.push({ kind: 'symlink', path, target: link })
    else if (type === '1') entries.push({ kind: 'hardlink', path, target: link.replace(/^(\.\/)+/, '') })
  }
  return entries
}

/** `.PKGINFO`, `.SIGN.*`, `.pre-install`: top-level dot names only; `..` traversal is left for the root check. */
function isApkMetadata(path) {
  return path.startsWith('.') && !path.startsWith('..') && !path.includes('/')
}

/** @param {Buffer} buf @returns {string} NUL-terminated field text */
function cstr(buf, start, length) {
  const field = buf.subarray(start, start + length)
  const nul = field.indexOf(0)
  return field.subarray(0, nul === -1 ? field.length : nul).toString('utf8')
}

/** @param {Buffer} body `<len> <key>=<value>\n` records @returns {Record<string, string>} */
function parsePax(body) {
  /** @type {Record<string, string>} */
  const out = {}
  let i = 0
  while (i < body.length) {
    const space = body.indexOf(0x20, i)
    if (space === -1) break
    const len = Number.parseInt(body.subarray(i, space).toString(), 10)
    if (!(len > 0)) break
    const record = body.subarray(space + 1, i + len - 1).toString('utf8')
    const eq = record.indexOf('=')
    if (eq > 0) out[record.slice(0, eq)] = record.slice(eq + 1)
    i += len
  }
  return out
}

/** Write entries under `root`, refusing any path or link that would leave it. @returns {Promise<string | null>} */
async function writeEntries(ctx, root, entries) {
  for (const entry of entries) {
    const rel = posix.normalize(entry.path)
    if (!insideRoot(rel)) return `it contains an unsafe path "${entry.path}"`
    const dest = join(root, rel)
    if (entry.kind === 'dir') {
      await ctx.fs.mkdir(dest, { recursive: true })
      continue
    }
    await ctx.fs.mkdir(dirname(dest), { recursive: true })
    await ctx.fs.rm(dest, { force: true })
    if (entry.kind === 'file') {
      await ctx.fs.writeFile(dest, entry.data, { mode: entry.mode })
      await ctx.fs.chmod(dest, entry.mode)
    } else if (entry.kind === 'symlink') {
      const resolved = entry.target.startsWith('/') ? entry.target.slice(1) : posix.join(posix.dirname(rel), entry.target)
      if (!insideRoot(posix.normalize(resolved))) return `it contains a link "${entry.path}" that points outside its root`
      // Absolute targets (`/lib/...`) are rewritten relative to the unpack root, never to the host's filesystem.
      const target = entry.target.startsWith('/') ? posix.relative(posix.dirname(rel), resolved) || '.' : entry.target
      await ctx.fs.symlink(target, dest)
    } else if (entry.kind === 'hardlink') {
      const target = posix.normalize(entry.target)
      if (!insideRoot(target)) return `it contains a hard link "${entry.path}" that points outside its root`
      await ctx.fs.copyFile(join(root, target), dest)
    } else {
      assertNever(entry)
    }
  }
  return null
}

/** @param {string} rel a posix-normalized relative path @returns {boolean} */
function insideRoot(rel) {
  return rel !== '..' && !rel.startsWith('../') && !rel.startsWith('/') && rel !== '.'
}

/** @param {never} value @returns {never} */
function assertNever(value) {
  throw new Error(`unexpected tar entry: ${JSON.stringify(value)}`)
}

/** @param {VmManifest} manifest @returns {string} */
function manifestDigest(manifest) {
  return createHash('sha256').update(JSON.stringify({ arch: manifest.arch, apks: manifest.apks })).digest('hex')
}

async function stampMatches(ctx, root, digest) {
  try {
    const stamp = JSON.parse(await ctx.fs.readFile(join(root, STAMP_FILE), 'utf8'))
    return stamp.manifestDigest === digest
  } catch (err) {
    if (isMissing(err) || err instanceof SyntaxError) return false
    throw err
  }
}

async function fileSize(ctx, path) {
  try {
    return (await ctx.fs.stat(path)).size
  } catch (err) {
    if (isMissing(err)) return 0
    throw err
  }
}

/** Hash every byte of `path` against its pin. @returns {Promise<'match' | 'missing' | 'mismatch'>} */
async function pinState(ctx, path, sha256) {
  try {
    return (await hashFile(ctx, path, ['sha256'])).sha256 === sha256 ? 'match' : 'mismatch'
  } catch (err) {
    if (isMissing(err)) return 'missing'
    throw err
  }
}

function isMissing(err) {
  return err instanceof Error && 'code' in err && err.code === 'ENOENT'
}

function errText(err) {
  return err instanceof Error ? err.message : String(err)
}

function log(ctx, msg) {
  ctx.log(`[runtime/vm-artifacts] ${msg}`)
}
