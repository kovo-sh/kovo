// The pinned Linux Kovo-VM manifests: every Alpine package, unpacked executable and guest image `vm-artifacts.mjs` may
// install, by exact version, size and SHA-256. Data only. The CLI's `manifestDigest` hashes `arch` and `apks`, so any
// change to them (even key order) makes every installed CLI download its VM bundle again.

/**
 * @typedef {'x86_64' | 'aarch64'} VmArch
 * @typedef {{ name: string, version: string, repo: 'main' | 'community', size: number, sha256: string }} PinnedApk
 * @typedef {{ file: string, size: number, sha256: string, sha512: string }} PinnedImage
 * @typedef {{ path: string, sha256: string }} PinnedExecutable an unpacked file Kovo executes, relative to the root
 * @typedef {{ arch: VmArch, qemuVersion: string, apks: readonly PinnedApk[], executables: readonly PinnedExecutable[],
 *   image: PinnedImage }} VmManifest
 * @typedef {{ name: string, binary: string }} MuslLauncher `bin/<name>` runs `binary` through the musl loader
 * @typedef {VmManifest & { launchers: readonly MuslLauncher[] }} SnapshotHostManifest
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
