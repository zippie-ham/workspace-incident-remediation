/**
 * Google Workspace Incident Remediation
 * ----------------------------------------------
 * Workflows and flowcharts by the Ottawa Area ISD Cyber Security Operations Center (CSOC).
 * Two workflows, each with its own open case:
 *  - Compromised account: follows the guide "Google Workspace User Compromise
 *    Remediation" (last updated 09/03/2026) and its decision flowchart.
 *  - Phishing email: follows the guide "Google Workspace Phishing
 *    Remediation" (last updated 09/04/2026) and its decision flowchart.
 *
 * Runs as an Apps Script web app with "Execute as: User accessing the web app",
 * so every API call uses the signed-in admin's own Google Workspace privileges.
 * Live data comes from the Admin SDK Directory and Reports APIs. Steps that need
 * user impersonation (Gmail settings, Drive files, mail, calendar, chat) are
 * handled by building GAM commands for the analyst to run on their GAM workstation.
 *
 * Required Script Property:
 *   ALLOWED_ANALYSTS  comma-separated list of staff emails allowed to use the tool
 * Optional Script Property:
 *   ALLOWED_DOMAINS   comma-separated domains a case account may belong to (e.g. district.org)
 */

var APP_TITLE = 'Workspace Incident Remediation';
var REPORT_APPS = ['login', 'user_accounts', 'token', 'drive', 'gmail', 'calendar', 'chat', 'takeout'];
var MAX_PAGES = 5; // up to 5,000 events per log pull
var CASE_KEY = 'currentCase';
var CASE_KEYS = { compromise: CASE_KEY, phish: 'currentPhishCase' };
var PHISH_MAX_PAGES = 20; // domain-wide searches: up to 20,000 events

/* ---------------- Web app entry ---------------- */

var BUILD = '2026-12-11i';
var INDEX_SHA256 = '9c7b0caa150eff5ad338ad81beb3e5ec917f8550525370f4714acce44d9f28c3'; // fingerprint of the delivered Index.html (CR removed, trailing whitespace trimmed)
var INDEX_LENGTH = 132960;
// Short fingerprint of every line of the delivered Index.html (6 hex characters per line), so ?diag=1 can name damaged lines.
var INDEX_LINE_HASHES = 'c77e51876b0ace519cdd00780dadde3ddf337681f5bdde13c559fe10b399ba90f0ed959b737db1607b30fdf2d5b13660f53cbed27b620807b7153970ab6a5d17af7b8acff814796fa4526bfaf8b543a45744781aa9580a7aea7a7ebd00949626012569df6d11a93f45d1d81cc667584266af583181acc11fe28a72f789622c7fd6a22f6036a92d41797d6d742c87c2df94f4b0a9f69354f7bd05a47f32cfdc6962cb8d83e98880559e9317dc0b90feaef49c4d6ca27b35d96f7905af160f8e7f79a5b63a30f76eb9ad1a9a17492e6e7715fb221be24ee531dceedfb41d300b462eda7f0bfc6315c5a704856df21481bb06d09648d803f5be765a59c338acd8d2b4a1cc346e2f067c984d71cecc3d835a46950f798455ef35a4cd3e16663b2deb6637c40eb6f11f61594373d28239f042a7f985420af66e5a9640e24907510f9dd896482dea46c2481eb3e93e1f71eb4771f24fe3e73a83b6a9f9f9c20a0b846b937fc5da238e04b0c84e22dec27253c91a5e411769eb319aabfdd837ae6dfc7f90b94e3e0a4c5034f238499f117f7683e24c45aee0aac32641d2b0e3b0c45b63e5807837dded8b46c2f40955a2df398261229b63b9fd29576b3f963b5dfe422008dd6c96565b63e5f155ed4b56c7e3b0c4ebfe7bad36fca4469612f10cd80d5e9003906fc9bf10bd046a051b08bc604eaaf96356367ea1e6f4acc1b46246a914afeb974a8ef28b01f2f609264717bff8e1999726f5411ca73ce00d55ec47a8ad93c7728f5022a21181a79d778361359281f78f3ded719868be872a18635e9649e04dc9a851b61b61b16b7ead7eeeec432a897f104edf5ad701ffab00023aada2196e475619e9a65de06127ec9b91d6354f8d17d36b853dd334c0399ca8ff316ba510f5dfa17dcb367c5ff5a7043f15fbc88143c23c150bb830381ab445cc83b69b3dd13af98bfa4c6c08054a24714106e835ada2190c77ed533f7591b67edd38d0845edf3141165479e9553691ac6e53c1054b59cc5567658115e788f97cdd16271f8da685cb8737bc3539ff7fa2532e4c1e7839705fb3a7270470c406e9a779c01965b3ae095d7f25358ba3e3b0c41b3b2ce3b0c4daef1c240863fee7c305fe99e655553f064aa9b0e78f44f987e0024b33c8be65a7ba1e96d60363c601abf83bb884ff097fe276a45abc8920702dc7050be07a10d7db8d20a8de2d2e710482941a49e262089d803503612e8f256520c41dcee5dcb2e397e4a27a107fb68829bd35761793ad3b1344dc5b861b561337f4c8dc5cae69a338bc35200f2f6cb3c21ad4df676458b7c8beba7e2619ea3a6eadecb2c4bbe5e418aeb46690ceb671dfaeffc13500db269a8d0b4833d8ed57de9dc8102b8f052d04d06b3bca7ddc13a78d11392bba9227b3ae095d7f25358ba3ffd34fe3b0c4492f2418172ce3b0c4e7990bdfeae772689f2d846be634e3a4494ea6cd3b589d97e2d4e4b8bf421a3c7ec2b7d3a5d38ae44bcbe3b0c4027180dab4f9a8ab2d2d695c80f9a492b3743af982f673185a9870e3b0c42f11da5b6a2d90039e48318eab20802ae4b1d0f50236846be3b0c421e54c8ea6cf2bc0c1fa3b14f0f8bda1aa5969e1a68961ede3b0c453e66a398841f17384c6140720b5fd1e13337b3595348845e3b0c4ec3709398841135ea67ed65e6ee62298d6ad348845e3b0c4ffe0723988418aed11b65e1e49f537f65603eae5d4f1b174aafe22348845e3b0c409e65c47e36bfa311b22f436c56c8894d15f82393d737d1c0e3835271e2250380fc100ab81baea941a67a940701fe76dfa4d62e3b0c4d9a5ead48121e9f568e3b0c4680ba2dab4f98650dc29f4be2a8260b351475a9870e3b0c434e7103b7987589d971f99eedb86ef5e3f10f70bc45cb56be3b0c4e79e335b6a2d44ce8ec203dabb31d47fbcc5c56bace943bce3b0c4e72321fa311b12c2e0bb3a9cd07f6a5ca857437a47bdb6cb86aff2a74a1056c1281fe76d39884199cb6de0e770b5856c8ac0c5348845e3b0c4fd391ee705ef3f5d7303b65ba2b27a3ae850b1461aa6bf376c48c729a02fe3b0c4c705b2dab4f92f6214bbdb7f6095969e02b45a9870e3b0c4621b7e3988419067bb66d5d7714d205ad1810903a7abadb8de02c2348845114a01e3b0c4c1100adab4f963d22bfb865584b57470fbbdce087dee41c15a9870ac8649dab4f920a34993fe3b5a09cc6c4e3f72a39aaa63c2e3b0c44b94b4e3b0c41c6547e3b0c48f11e6843f84295159e28fbca51bdd79cc848be288f812a3eb505285c313d781fa8d6f54f7afdbc1b7f7df3982e3b0c4b0b134016f1729cca4f5823ffba1b1dc42ba90c38101f423f24892ef545bf140499e43cdc737a5f9ac0fef545b851018275509367fbeef545bdd65804f3b6171ab502a1a7eef545b51b57ef3435bcaa8dd89cd84ef545b72b7364e651d88d8333e08f6ef545b001c8f433be079c89c317a88337802ef545bb05109d2de847dd778922845ef545b0c2aef0eaf4ef5f30eef545b94ba4f94e0e9cc165667e900df3982e3b0c4a113aef862ce64dbdf67be07358ba3e3b0c416958ce3b0c41ef67d294298e3b0c49271f9238f30dcdb273bb56fc9b44ebad3ef14d7671e2b2e4885e55a15afd7689dcda28cd10b36615cd44848616dd88ed10b36e3b0c4a60d05083363e3b0c4a63d9d342fb268818368fb4320364c737db16192de56ee74f2c2ec891820d10b36e3b0c4f8ab6b45710c265247e3b0c4d6a6396d8239e3b0c4f57c794a657931860167e979239b691b2aeff0fe721ce5c9d10b36e3b0c4cf1eadbc14381684061b04d088d8abd10b36e3b0c4069c0d24d52426120f8f98409e778261695d87ff1ae06ecf737db1dd5b748f9264981585a7f0b1737db103a259b52ab7d10b36d8bb06e3b0c435940d11e29532b343e391c43fdc693a53c9891820256bffba0bc0e5089842f6fff8e84c8c26abd10b36e3b0c4fcbe81e3b0c4dda4999c5470dd8be2b132746ac1dba5105e7426b970cd869cf01a104e727e590ddb547ddcafecb03a77c8836469e9a491b1c68c4a87fe2152d52fb365fe4ef67a8ef559fadbb7011502e3349c8e1009e42c4e83f0c1e49e968ec85817d10b36e3b0c41e9262fb8028b9efa72a4e0322361e7eecaed10b36e3b0c4b710ef5b94d62046f8e14dd5dd68a10add59e3c7f4aafebc88d4df0cba01b6494761dee6ab0794d0e339f47cd2a04778d611b6ec142c737db1953397fd32a5623b9d0db2c4cfe84896903fa4b77b4c57a81f136a19fbc45036ced4a0d23e90acddf2797dc8d3014252d284944c57a8d1c341ed1cda5182c24c57a8df382dd10b36e3b0c4370a5ae3b0c41e83fb665fcf13932d4612310315edff0e4e5d642fc327a1008c084d1d86b33505b6b85f606f512009a85c0254e5b29db16016aee08c196c315c0254f8aa37b0caae5008970830c8aaffbad10b36e3b0c4632724feabd0115ff7d10b363f1ee7b666fb26120f72cf1ddd5b74dc44f51eaf9727b793a3a1ea4a0af3a9d88527c3fd737db13fcc783d88350477969d8c39d7daef8b77f7e382c912f975036cde737db1f10cafd10b36e3b0c40eb1ca6884925f79bed10b36e3b0c40985427761e6af0fafd10b36e3b0c457e1bf0aeb3a7b4522abfc7f89fc3122b4b84a15bdf277c2d76640b9cb50bac46c7dc8d3767ddda1a86e7c8580b90b93737db119cec9da9d3802781e18b0aabdbd9a1e7bcd32983efbdbe4d10b36e3b0c4213f55266cc2926de5ce4ae1190c19bc23e7dffac2a4fc65d38ac1fbdbe4d10b36e3b0c4a6c58df6f39108b02754bae489fc311a1e204b1deedaefa211b7c8e6abf3737db1f10cafd10b36e3b0c4a47edfaa1ec3ecee6f3df42ee27a79d10b3612a00c75937a2febb365cbbfd10b36e3b0c4e9763bf9a347aa4495683d6f1a0b497d89c89e1a8b26b0d85c9809d10b363c5694a0241f98427ad5097a0dc4dba7780f326f08deb7afd10b36d0bbce797f592257c89ca629fe969bbe66428dad539b855829576be3b0c4160c6e386db1451b51d10b36c4dda7e3b0c49bb6ef13bf52e49a031adf1fd20af823545040340823bacd2bad8b737db130dcdba6514ed7b387f920cf167c33bbd131b088eb56334a63ef2266b0aea96b224102e3d188e547757a4afa22ecb98f113cbd08cf5f6cbc2d1a644909c377ce775a1c4f0c290ef7e683b944d442d6dbccd4d9ed5c4cdecbcec9c27a979a78761251808918205109e7d10b36e3b0c4084cc09b881bbd72447ac229876b71737db116fde7d10b36876f87d8bfd36620c334127990fb8dd143ceda137b54d4ae2c50cc8918202889aad10b36e3b0c40d82ce8b48f890f9cad4d215c35b70777c7038fb73ef9b0e774588aae14c9e2d229f2392f6056a891820f10cafd10b36e3b0c41278bf5bc6ddc408da98fb30d10b363b27f51cfa58619692a6a1f13ace424347f9358ba30efb6b420b089f87c16ed549fc42b8c5ef968a4f0489182097f54e0135668e97dddde290f529937c70a2a2e970a420f1b9b6ab987f916214d3724cc00ab0dcd10b36e3b0c4869f3556366d71cc5f0d72aa7cd57be3b0c405df345b94d6cafad22850e3a62b7818537e5d0e895f9fd33a749df8a3a9a86341757b2d3a495f5177b7694ff6737db195339704a00babf4478a429d7ec536c5e6f99dc2e21b97d15d1484101ddc74ef8399f5e28afcb87d71196167c4e827bd68228ec5801e8b1a38c6cf6c39bef084fad4a98b45166b3ed10b36e3b0c42465eb665fcf0fd0b0461231bb8dc9ff0e4e5d642f722433386ac5e1722a1d964763b6265c02549cf3306d6bb35ed1c9773ddb5c0254e5b29db16016aee08cca50d55c0254f8aa370691030971cad10b36e3b0c40a062b9533970f92b5fb621638c3eed10b36e3b0c4dfc68f1f8582304f315e878ac54fde9881144e48449fd38375621dd10b364e0093d6d33b1c4f0ce476c07f3ca6736ade891820f381600e24b1d10b362141b8e3b0c417cd700ab08a5bfaa635e939c71f152edce6e2f0e03ea680695abb4d145f96f05dbec487f631cba9721ed51fa1e6a16a151a0526351856af008d930e88a2f328d8670d7d7a737db1fbdbe4d10b36e3b0c42a8aecc87365c10559886c043532abd10b36e3b0c45bd262ffe7e16abf671a87168b1976a80b843092b2d1f73ed10b36e3b0c40cbaa0c5cab017c26a872f703b8d6c32399f56e427392b1de90198d9f583c90dbb4a3332138ead0a6232eacd7d31ea2d406fe6a64ca3a8a05f4bfb8c659fbbb747d9f9900ffe313cf4fe18fbdbe4d10b36e3b0c41702fac178ade1511d244878e83cf98f8daaf8c718d10b36e3b0c4d2313c45f05b6fd988cb112ee910f5d10b36e3b0c445b286953397e5a85c02ee47fb44e1e1f95d7074ae9c292593af08d10b36e3b0c40403d671050cb9520a36886b0b948a2be70ad10b36e3b0c4825617f8db3d015978c37a0fc0e29a545100e3546da112edccf0ce75a7c3ce17f5d10b36e3b0c4ce958c7b54a8cd074ce8b4cbdb6560eba0e98fd266347929e2f72f6f7cb44923d4f10cafd10b36e3b0c4bfe1ba384db7f8db3d2f47655fae18ef3b20c33715ce17f5d10b36e3b0c46f5efba53a4853165370d2a1b3723c9f7a788fa55dd10b36e3b0c4e5517f69a42ff6d1f0b13f266922e4d10b36890ce72ce26a3e46f329576be3b0c4f63d86e3b0c41d9a7eacd2e2af8b1343955b9dd9b0ca0641235823da222e7251fcf8ee285c4c9ce081d25009421d5d465c0254d10b36e3b0c4ae03bdd182aba73d7cd10b36e3b0c417b8b6acd2e2f144cc78dd15d10b36e3b0c4e67cda3cbc6798f38f2d422b5680410168b5d788eba7b3613288a14ff9c6a78e4300810ce1d2cf1310ab834005bd4c2b4c4de2f4d75d42e40bc9a01162ffc98307d97db047cb5cfd2ed1a1d94cf1f18ab0809099df3982e3b0c440df81665fcfb1327431c0725affcd885bc9a75d6189182031d1407abdbf824f02320b4289182015e7f0f66c22243ef3e562ad891820195c2fbff60d580db48254658918207feba698e7c3ae21005ee944555c294df29c428d61891820cc2f9086983e17452549243b11aab4891820daa01bc926621b440f891820c7eaf26db42b0f5e81bb39fd4a4c9530d84ae4715614d9eec07fb3af16d9c26857891820cef92fe2854a9bdb81ffd08b4a25a8cd858bc1f69eb6dcdda05014f23fbc9bf421ceab98d3bfc048738a88e1af1786be6b8300e41944a9d347ea2606ef5a054fb2e5a59d231c9cb56229b327f438891820c7df2f3116d6d10b36e3b0c4817f6b5f1415a659c5343b4c975664b5c2665d71abd0f48d5327c8e530ff86eee6559f6ae098326b997044d5cec12354997e7e5b85fd5c0254d4d179bdc5906544a443e5e69083d2d6e6e95c0254b2da1116766afe275694d43c81dec8484a81ce3a08a52599ff0efd4de4a0089981e0511c7bc0a90de860371c4c1a5d4f6f964d56818d1e24c921624458c49459bd51c1a2179c2d84af0952f2ada90978e100046cb0b950ddd18c67ff938e42762c69b32455c0906547ff08cc15d0cd56aed229b34ca5ab38dbabf6ee5affceeee0ad1f3c457c826bb520fc7bed7f5a6b895ef85766be4bb5f92b446f3e26715c02549f49d5e3b0c44620dd3fe95c757899f7224a93470f9b8229664463494695d502bb6379f1d9bad0ace3e16d6cdc73eae67c8bed25af2eb699568b69f9a1f8e28d9223fbbb9273eae6c8c773737db19f49d56c9656124207fdfe09';

function doGet(e) {
  // Diagnostic page: open the /exec URL with ?diag=1 appended. Server-side only, no page script.
  if (e && e.parameter && e.parameter.diag) return diagPage_(e);
  return HtmlService.createHtmlOutputFromFile('Index')
    .setTitle(APP_TITLE)
    .addMetaTag('viewport', 'width=device-width, initial-scale=1')
    // Allows embedding in Google Sites (Insert > Embed > By URL).
    .setXFrameOptionsMode(HtmlService.XFrameOptionsMode.ALLOWALL);
}

function diagPage_(e) {
  var lines = ['Incident Remediation diagnostics', 'Server build: ' + BUILD, ''];
  function check(label, fn) {
    try { lines.push('OK    ' + label + (function (r) { return r ? ': ' + r : ''; })(fn())); }
    catch (err) { lines.push('FAIL  ' + label + ': ' + (err && err.message || err)); }
  }
  var me = '';
  check('Signed-in account detected', function () { me = Session.getActiveUser().getEmail(); if (!me) throw new Error('blank: check that the deployment is "Execute as: User accessing the web app"'); return 'yes'; });
  check('ALLOWED_ANALYSTS is set', function () { var n = csv_('ALLOWED_ANALYSTS').length; if (!n) throw new Error('missing: add it under Project Settings > Script Properties'); return n + ' analyst(s)'; });
  check('You are on ALLOWED_ANALYSTS', function () { if (csv_('ALLOWED_ANALYSTS').indexOf(me.toLowerCase()) < 0) throw new Error('not listed (check spelling, commas, no quotes)'); return 'yes'; });
  check('HTML file named "Index" exists', function () { HtmlService.createHtmlOutputFromFile('Index'); return 'yes'; });
  check('Index file is complete', function () { var h = HtmlService.createHtmlOutputFromFile('Index').getContent(); if (h.indexOf('(async function init()') < 0 || h.indexOf('</html>') < 0) throw new Error('the end of the file is missing: paste the whole Index.html again'); return Math.round(h.length / 1024) + ' KB'; });
  check('Index file matches this build', function () { if (HtmlService.createHtmlOutputFromFile('Index').getContent().indexOf(BUILD) < 0) throw new Error('Index.html is from a different build than Code.gs: update both files'); return 'yes'; });
  var content = '';
  try { content = HtmlService.createHtmlOutputFromFile('Index').getContent().replace(/\r/g, '').replace(/\s+$/, ''); } catch (err) {}
  check('Index file identical to delivered file', function () {
    var bytes = Utilities.computeDigest(Utilities.DigestAlgorithm.SHA_256, content, Utilities.Charset.UTF_8);
    var hex = bytes.map(function (b) { return ('0' + (b & 255).toString(16)).slice(-2); }).join('');
    if (hex !== INDEX_SHA256) throw new Error('differs from the delivered file (' + content.length + ' characters here, ' + INDEX_LENGTH + ' expected). Something changed it during copy/paste.');
    return 'yes';
  });
  check('Damaged lines (compared line by line)', function () {
    var want = INDEX_LINE_HASHES.match(/.{6}/g) || [], have = content.split('\n').map(function (l) { return l.replace(/\s+$/, ''); });
    var hash = function (s) { return Utilities.computeDigest(Utilities.DigestAlgorithm.SHA_256, s, Utilities.Charset.UTF_8).slice(0, 3).map(function (b) { return ('0' + (b & 255).toString(16)).slice(-2); }).join(''); };
    var hv = have.map(hash);
    var top = 0; while (top < hv.length && top < want.length && hv[top] === want[top]) top++;
    if (top === hv.length && top === want.length) return 'none (any difference is only spacing at line ends, which is harmless)';
    var tail = 0; while (tail < hv.length - top && tail < want.length - top && hv[hv.length - 1 - tail] === want[want.length - 1 - tail]) tail++;
    var a = top + 1, b = hv.length - tail, ea = top + 1, eb = want.length - tail;
    lines.push('', 'Damaged section: lines ' + a + (b >= a ? '-' + b : ' (missing here)') + ' in Apps Script; lines ' + ea + '-' + eb + ' in the delivered Index.html (' + have.length + ' lines here, ' + want.length + ' expected).');
    lines.push('First damaged line as stored in Apps Script:');
    for (var n = Math.max(1, a - 2); n <= Math.min(have.length, a + 3); n++) lines.push((n === a ? '>> ' : '   ') + n + ': ' + have[n - 1].slice(0, 200));
    // Lines that exist here but match no line of the delivered file were altered (not just removed). These are what to look at.
    var known = {}; want.forEach(function (w) { known[w] = true; });
    var altered = []; hv.forEach(function (x, i) { if (!known[x]) altered.push(i); });
    lines.push('', 'Altered lines (stored here, not in the delivered file): ' + altered.length + (altered.length > 40 ? ' (first 40 shown)' : ''));
    altered.slice(0, 40).forEach(function (i) { lines.push('   ' + (i + 1) + ': ' + have[i].slice(0, 200)); });
    lines.push('');
    throw new Error('lines ' + ea + '-' + eb + ' of the delivered file did not arrive intact (details above)');
  });
  var blocks = content.split('<script>').slice(1).map(function (s) { return s.split('</script>')[0]; });
  check('Page script syntax (checked on the server)', function () {
    blocks.forEach(function (b, i) {
      try { new Function(b); } catch (err) {
        if (err instanceof SyntaxError) throw new Error('script block ' + (i + 1) + ': ' + err.message);
        throw new Error('could not run the check: ' + err.message);
      }
    });
    return blocks.length + ' script block(s) compile';
  });
  var want = Number(e && e.parameter && e.parameter.line);
  if (want > 0) {
    var show = function (title, text) {
      var ls = text.split('\n');
      lines.push('', title + ' around line ' + want + ':');
      for (var n = Math.max(1, want - 4); n <= Math.min(ls.length, want + 4); n++) lines.push((n === want ? '>> ' : '   ') + n + ': ' + ls[n - 1].slice(0, 300));
    };
    show('Whole Index file', content);
    if (blocks[1]) show('Main script block', blocks[1]);
  }
  check('Admin SDK Directory service enabled', function () { if (typeof AdminDirectory === 'undefined') throw new Error('not enabled: Services (+) > Admin SDK API, or use the provided appsscript.json'); return 'yes'; });
  check('Admin SDK Reports service enabled', function () { if (typeof AdminReports === 'undefined') throw new Error('not enabled'); return 'yes'; });
  check('Directory read access (your own account)', function () { AdminDirectory.Users.get(me); return 'yes'; });
  check('IP lookup: PROXYCHECK_KEY (optional)', function () { return props_().getProperty('PROXYCHECK_KEY') ? 'set' : 'not set: IP lookup buttons will explain how to turn it on'; });
  check('Home state for IP flags (HOME_STATE)', function () { var h = homeState_(); return h.name + (props_().getProperty('HOME_STATE') ? '' : ' (default; set HOME_STATE to change)'); });
  check('GUIDE_URL (optional)', function () { var raw = props_().getProperty('GUIDE_URL'); if (!raw) return 'not set: the in-app User guide still works'; if (!guideUrl_()) throw new Error('must be a https://docs.google.com, sites.google.com or drive.google.com link'); return 'set'; });
  lines.push('', 'Tip: add &line=NUMBER to this address (the line number from a page error) to see that line as stored in Apps Script.');
  return HtmlService.createHtmlOutput('<pre style="font:14px monospace;white-space:pre-wrap">' +
    lines.join('\n').replace(/&/g, '&amp;').replace(/</g, '&lt;') + '</pre>').setTitle('Diagnostics');
}

/* ---------------- Guards & helpers ---------------- */

function props_() { return PropertiesService.getScriptProperties(); }

function csv_(name) {
  return (props_().getProperty(name) || '')
    .split(',').map(function (s) { return s.trim().toLowerCase(); }).filter(String);
}

/** Only analysts listed in ALLOWED_ANALYSTS may use the tool. Fails closed. */
function assertAnalyst_() {
  var me = (Session.getActiveUser().getEmail() || '').toLowerCase();
  if (!me) throw new Error('Could not identify your account. Open the tool while signed in to your district Google account.');
  var allowed = csv_('ALLOWED_ANALYSTS');
  if (!allowed.length) throw new Error('Setup needed: add the Script Property ALLOWED_ANALYSTS (comma-separated staff emails).');
  if (allowed.indexOf(me) < 0) throw new Error('Your account is not on this tool\'s analyst list.');
  return me;
}

function validEmail_(email) {
  email = String(email || '').trim().toLowerCase();
  if (!/^[a-z0-9._%+'\-]+@[a-z0-9.\-]+\.[a-z]{2,}$/.test(email)) throw new Error('Enter a valid account email.');
  var domains = csv_('ALLOWED_DOMAINS');
  if (domains.length && domains.indexOf(email.split('@')[1]) < 0) throw new Error('That account is not in an allowed district domain.');
  return email;
}

function validIp_(ip) {
  ip = String(ip || '').trim();
  var v4 = /^(\d{1,3}\.){3}\d{1,3}$/.test(ip) && ip.split('.').every(function (o) { return +o <= 255; });
  var v6 = /^[0-9a-fA-F:]+$/.test(ip) && ip.indexOf(':') >= 0;
  if (!v4 && !v6) throw new Error('Not a valid IP address: ' + ip);
  return ip;
}

/** Which workflow a call is for: 'compromise' (default) or 'phish'. */
function kind_(kind) {
  kind = kind || 'compromise';
  if (!CASE_KEYS[kind]) throw new Error('Unknown workflow.');
  return kind;
}

function getCase_(kind) {
  var raw = PropertiesService.getUserProperties().getProperty(CASE_KEYS[kind_(kind)]);
  return raw ? JSON.parse(raw) : null;
}

function saveCase_(c) {
  PropertiesService.getUserProperties().setProperty(CASE_KEYS[kind_(c.kind)], JSON.stringify(c));
  return c;
}

function requireCase_(kind) {
  var c = getCase_(kind);
  if (!c) throw new Error(kind_(kind) === 'phish' ? 'Open a phishing case first.' : 'Open a case first.');
  return c;
}

/**
 * Destructive actions must be confirmed by retyping the account email.
 * Compromise case: only the case account. Phishing case: only users on the case's "users who interacted" list.
 */
function requireConfirm_(c, email, confirm) {
  email = validEmail_(email);
  if (c.kind === 'phish') {
    if (!(c.affected || []).some(function (a) { return a.email === email; })) throw new Error('Actions are limited to users on this phishing case\'s "users who interacted" list.');
  } else if (email !== c.email) throw new Error('Actions are limited to the account in the open case.');
  if (String(confirm || '').trim().toLowerCase() !== email) throw new Error('Confirmation did not match the account email. Nothing was changed.');
  return email;
}

function tz_() { return Session.getScriptTimeZone() || 'America/Detroit'; }

function log_(c, step, action, detail, result, account) {
  try {
    var sh = SpreadsheetApp.openById(c.sheetId).getSheetByName('Action log');
    sh.appendRow([new Date(), Session.getActiveUser().getEmail(), step, action, account || c.email || '', detail || '', result || 'OK']);
  } catch (e) {
    console.error('Could not write case log: ' + e);
  }
}

function friendly_(e) {
  var m = String(e && e.message || e);
  if (/Not Authorized|403|insufficient/i.test(m)) return 'Google denied this request. Your admin role may not include this privilege. (' + m + ')';
  if (/Resource Not Found|404/i.test(m)) return 'Google could not find that item or account. (' + m + ')';
  return m;
}

/* ---------------- Bootstrap & case management ---------------- */

/** Optional Script Property GUIDE_URL: link to the Google Doc copy of the user guide. */
function guideUrl_() {
  var u = String(props_().getProperty('GUIDE_URL') || '').trim();
  return /^https:\/\/(docs|sites|drive)\.google\.com\/[^\s"'<>]+$/.test(u) ? u : '';
}

function getBootstrap() {
  var me = assertAnalyst_();
  var home; try { home = homeState_(); } catch (e) { home = { code: '', name: '', error: e.message }; }
  return { me: me, caseData: getCase_('compromise'), phishCase: getCase_('phish'), tz: tz_(), guideUrl: guideUrl_(), homeState: home };
}

/**
 * input: { email, ips: [..], start: ISO string, end: ISO string, ticket: string }
 */
function openCase(input) {
  var me = assertAnalyst_();
  if (getCase_('compromise')) throw new Error('A compromise case is already open. Close it before opening another.');
  var email = validEmail_(input.email);
  var ips = (input.ips || []).map(validIp_);
  var start = new Date(input.start), end = input.end ? new Date(input.end) : new Date();
  if (isNaN(start) || isNaN(end) || start >= end) throw new Error('Enter a valid investigation window (start before end).');

  var stamp = Utilities.formatDate(new Date(), tz_(), 'yyyyMMdd-HHmm');
  var caseId = 'CASE-' + stamp;
  // File title holds no student/staff name; the account is recorded inside the restricted sheet only.
  var ss = SpreadsheetApp.create('Compromise remediation ' + caseId + ' (CONFIDENTIAL)');
  var summary = ss.getActiveSheet().setName('Summary');
  summary.getRange(1, 1, 8, 2).setValues([
    ['Case ID', caseId],
    ['Account', email],
    ['Ticket / reference', input.ticket || ''],
    ['Window start', start],
    ['Window end', end],
    ['Malicious IPs', ips.join(', ')],
    ['Opened by', me],
    ['Opened', new Date()]
  ]);
  ss.insertSheet('Action log').appendRow(['Time', 'Analyst', 'Step', 'Action', 'Account', 'Detail', 'Result']);
  ss.insertSheet('Evidence').appendRow(['Saved', 'Analyst', 'Log', 'Event time', 'Actor', 'IP', 'Malicious IP', 'Events', 'Parameters (JSON)', 'IP lookup flags']);
  ss.insertSheet('Decisions').appendRow(['Time', 'Analyst', 'Question', 'Answer', 'Note']);
  ss.insertSheet('Notes').appendRow(['Time', 'Analyst', 'Section', 'Note']);
  ss.getSheets().forEach(function (s) { s.setFrozenRows(1); });

  var c = {
    kind: 'compromise', caseId: caseId, email: email, ips: ips, ticket: input.ticket || '',
    start: start.toISOString(), end: end.toISOString(),
    sheetId: ss.getId(), sheetUrl: ss.getUrl(),
    decisions: {}, checks: {}, opened: new Date().toISOString(), openedBy: me
  };
  saveCase_(c);
  log_(c, 'Case', 'Opened case', 'Window ' + c.start + ' to ' + c.end + '; IPs: ' + ips.join(', '));
  // Escalated from a phishing case ("Unauthorized access? Yes"): record the link in both case logs.
  var p = getCase_('phish');
  if (input.fromPhish && p && input.fromPhish === p.caseId) {
    log_(c, 'Case', 'Opened from phishing case', p.caseId);
    log_(p, 'Users who interacted', 'Escalated to compromise case', caseId, 'OK', email);
  }
  return c;
}

/** Writes a value next to a label on the Summary tab (adds the row if the label is missing). */
function setSummary_(c, label, value) {
  var sh = SpreadsheetApp.openById(c.sheetId).getSheetByName('Summary');
  var labels = sh.getRange(1, 1, Math.max(sh.getLastRow(), 1), 1).getValues();
  for (var i = 0; i < labels.length; i++) {
    if (labels[i][0] === label) { sh.getRange(i + 1, 2).setValue(value); return; }
  }
  sh.appendRow([label, value]);
}

function updateCaseWindow(input, kind) {
  assertAnalyst_();
  var c = requireCase_(kind);
  var ips = (input.ips || []).map(validIp_);
  var start = new Date(input.start), end = new Date(input.end);
  if (isNaN(start) || isNaN(end) || start >= end) throw new Error('Enter a valid investigation window.');
  c.ips = ips; c.start = start.toISOString(); c.end = end.toISOString();
  saveCase_(c);
  setSummary_(c, 'Window start', start);
  setSummary_(c, 'Window end', end);
  setSummary_(c, c.kind === 'phish' ? 'Suspicious sign-in IPs' : 'Malicious IPs', ips.join(', '));
  log_(c, 'Case', 'Updated window / IPs', c.start + ' to ' + c.end + '; IPs: ' + ips.join(', '));
  return c;
}

function closeCase(kind) {
  assertAnalyst_();
  var c = requireCase_(kind);
  log_(c, 'Case', 'Closed case in tool', 'Case sheet kept as record');
  PropertiesService.getUserProperties().deleteProperty(CASE_KEYS[kind_(kind)]);
  return true;
}

function recordDecision(key, question, answer, note, kind) {
  assertAnalyst_();
  var c = requireCase_(kind);
  if (['yes', 'no', 'unsure', ''].indexOf(answer) < 0) throw new Error('Invalid answer.');
  c.decisions[key] = answer;
  saveCase_(c);
  SpreadsheetApp.openById(c.sheetId).getSheetByName('Decisions')
    .appendRow([new Date(), Session.getActiveUser().getEmail(), question, answer || '(cleared)', note || '']);
  return c;
}

function recordCheck(key, label, done, kind) {
  assertAnalyst_();
  var c = requireCase_(kind);
  c.checks[key] = !!done;
  saveCase_(c);
  log_(c, 'Checklist', done ? 'Completed' : 'Unchecked', label);
  return c;
}

function addNote(section, text, kind) {
  assertAnalyst_();
  var c = requireCase_(kind);
  text = String(text || '').slice(0, 5000);
  if (!text.trim()) throw new Error('Note is empty.');
  SpreadsheetApp.openById(c.sheetId).getSheetByName('Notes')
    .appendRow([new Date(), Session.getActiveUser().getEmail(), section, text]);
  return true;
}

/** Records that a GAM command was prepared/copied (documentation only). */
function recordGamCommand(step, command, kind) {
  assertAnalyst_();
  var c = requireCase_(kind);
  log_(c, step, 'GAM command copied', String(command).slice(0, 1000), 'Prepared (run outside tool)');
  return true;
}

function getCaseRecord(kind) {
  assertAnalyst_();
  var c = requireCase_(kind);
  var ss = SpreadsheetApp.openById(c.sheetId);
  function rows(name) {
    var v = ss.getSheetByName(name).getDataRange().getDisplayValues();
    return v.slice(1);
  }
  return { caseData: c, log: rows('Action log'), decisions: rows('Decisions'), notes: rows('Notes') };
}

/* ---------------- Live data: Directory ---------------- */

function getUserStatus(email) {
  assertAnalyst_();
  email = validEmail_(email);
  try {
    var u = AdminDirectory.Users.get(email, { projection: 'basic', viewType: 'admin_view' });
    return {
      primaryEmail: u.primaryEmail,
      fullName: u.name && u.name.fullName,
      suspended: !!u.suspended,
      suspensionReason: u.suspensionReason || '',
      isEnrolledIn2Sv: !!u.isEnrolledIn2Sv,
      isEnforcedIn2Sv: !!u.isEnforcedIn2Sv,
      lastLoginTime: u.lastLoginTime || '',
      orgUnitPath: u.orgUnitPath || '',
      isAdmin: !!u.isAdmin,
      changePasswordAtNextLogin: !!u.changePasswordAtNextLogin
    };
  } catch (e) { throw new Error(friendly_(e)); }
}

function listTokens(email) {
  assertAnalyst_();
  email = validEmail_(email);
  try {
    var r = AdminDirectory.Tokens.list(email);
    return (r.items || []).map(function (t) {
      return { clientId: t.clientId, displayText: t.displayText || '', scopes: t.scopes || [], nativeApp: !!t.nativeApp, anonymous: !!t.anonymous };
    });
  } catch (e) { throw new Error(friendly_(e)); }
}

function listAsps(email) {
  assertAnalyst_();
  email = validEmail_(email);
  try {
    var r = AdminDirectory.Asps.list(email);
    return (r.items || []).map(function (a) {
      return { codeId: a.codeId, name: a.name || '', creationTime: a.creationTime || '', lastTimeUsed: a.lastTimeUsed || '' };
    });
  } catch (e) { throw new Error(friendly_(e)); }
}

/* ---------------- Live data: Reports (audit logs) ---------------- */

function flattenParams_(params, prefix) {
  var out = {};
  (params || []).forEach(function (p) {
    var k = (prefix ? prefix + '.' : '') + p.name;
    if (p.value !== undefined) out[k] = p.value;
    else if (p.boolValue !== undefined) out[k] = p.boolValue;
    else if (p.intValue !== undefined) out[k] = p.intValue;
    else if (p.multiValue) out[k] = p.multiValue.join(', ');
    else if (p.multiIntValue) out[k] = p.multiIntValue.join(', ');
    else if (p.messageValue) {
      var sub = flattenParams_(p.messageValue.parameter, k);
      Object.keys(sub).forEach(function (s) { out[s] = sub[s]; });
    } else if (p.multiMessageValue) {
      p.multiMessageValue.forEach(function (m, i) {
        var sub2 = flattenParams_(m.parameter, k + '[' + i + ']');
        Object.keys(sub2).forEach(function (s) { out[s] = sub2[s]; });
      });
    }
  });
  return out;
}

function toRow_(a, bad) {
  return {
    time: a.id && a.id.time,
    actor: (a.actor && a.actor.email) || '',
    ip: a.ipAddress || '',
    malicious: !!bad[a.ipAddress],
    events: (a.events || []).map(function (ev) {
      return { type: ev.type || '', name: ev.name || '', params: flattenParams_(ev.parameters) };
    })
  };
}

/**
 * Pulls audit events for one account from one Reports API application within the case window.
 * Compromise case: the case account. Phishing case: a user on the "users who interacted" list.
 * Events from case IPs are flagged.
 */
function getActivities(app, user, kind) {
  assertAnalyst_();
  var c = requireCase_(kind);
  if (REPORT_APPS.indexOf(app) < 0) throw new Error('Unsupported log: ' + app);
  var who = c.email;
  if (c.kind === 'phish') {
    who = validEmail_(user);
    if (!(c.affected || []).some(function (a) { return a.email === who; })) throw new Error('Add the user to "users who interacted" first.');
  }
  var items = [], pageToken = null, pages = 0, truncated = false;
  try {
    do {
      var opts = { startTime: c.start, endTime: c.end, maxResults: 1000 };
      if (pageToken) opts.pageToken = pageToken;
      var r = AdminReports.Activities.list(who, app, opts);
      items = items.concat(r.items || []);
      pageToken = r.nextPageToken;
      pages++;
    } while (pageToken && pages < MAX_PAGES);
    truncated = !!pageToken;
  } catch (e) {
    throw new Error('Could not load the ' + app + ' log. ' + friendly_(e));
  }
  var bad = {};
  (c.ips || []).forEach(function (ip) { bad[ip] = true; });
  var rows = items.map(function (a) { return toRow_(a, bad); });
  return { app: app, user: who, rows: rows, truncated: truncated, pulled: new Date().toISOString() };
}

function saveEvidence(app, rows, kind) {
  assertAnalyst_();
  var c = requireCase_(kind);
  if (!rows || !rows.length) throw new Error('Select at least one event to save.');
  var me = Session.getActiveUser().getEmail();
  var values = rows.slice(0, 2000).map(function (r) {
    return [new Date(), me, app, r.time, r.actor, r.ip, r.malicious ? 'YES' : '',
      (r.events || []).map(function (e) { return e.name; }).join(', '),
      JSON.stringify((r.events || []).map(function (e) { return e.params; })).slice(0, 49000),
      String(r.ipFlags || '').slice(0, 200)];
  });
  var sh = SpreadsheetApp.openById(c.sheetId).getSheetByName('Evidence');
  if (!sh.getRange(1, 10).getValue()) sh.getRange(1, 10).setValue('IP lookup flags'); // older case Sheets
  sh.getRange(sh.getLastRow() + 1, 1, values.length, values[0].length).setValues(values);
  log_(c, 'Evidence', 'Saved ' + values.length + ' ' + app + ' event(s) to Evidence tab', '');
  return values.length;
}

/* ---------------- Containment actions (Directory API) ---------------- */

/** Flowchart: "Reset passwords and revoke active sessions". Also guide: revoke sessions for 2SV accounts. */
function signOutUser(email, confirm, kind) {
  assertAnalyst_();
  var c = requireCase_(kind);
  email = requireConfirm_(c, email, confirm);
  try {
    AdminDirectory.Users.signOut(email);
    log_(c, 'Disable the threat', 'Revoked active sessions (sign out)', '', 'OK', email);
    return 'All web and device sessions were signed out. Sign-in cookies are reset.';
  } catch (e) { log_(c, 'Disable the threat', 'Sign out FAILED', friendly_(e), 'ERROR'); throw new Error(friendly_(e)); }
}

/** Guide: for accounts not protected with 2SV, suspend the account. */
function suspendUser(email, confirm) {
  assertAnalyst_();
  var c = requireCase_();
  email = requireConfirm_(c, email, confirm);
  try {
    AdminDirectory.Users.update({ suspended: true }, email);
    log_(c, 'Disable the threat', 'Suspended account', '');
    return 'Account suspended.';
  } catch (e) { log_(c, 'Disable the threat', 'Suspend FAILED', friendly_(e), 'ERROR'); throw new Error(friendly_(e)); }
}

/** Restore access at the end of remediation. */
function unsuspendUser(email, confirm) {
  assertAnalyst_();
  var c = requireCase_();
  email = requireConfirm_(c, email, confirm);
  try {
    AdminDirectory.Users.update({ suspended: false }, email);
    log_(c, 'Restore access', 'Unsuspended account', '');
    return 'Account unsuspended.';
  } catch (e) { log_(c, 'Restore access', 'Unsuspend FAILED', friendly_(e), 'ERROR'); throw new Error(friendly_(e)); }
}

/**
 * Flowchart: "Reset passwords". Sets a random temporary password and requires a change at next sign-in.
 * The password is returned once to the analyst's screen and is never written to the case record.
 */
function resetPassword(email, confirm, kind) {
  assertAnalyst_();
  var c = requireCase_(kind);
  email = requireConfirm_(c, email, confirm);
  var pw = randomPassword_(16);
  try {
    AdminDirectory.Users.update({ password: pw, changePasswordAtNextLogin: true }, email);
    log_(c, 'Disable the threat', 'Reset password (change required at next sign-in)', 'Temporary password not recorded', 'OK', email);
    return { message: 'Password reset. Give this temporary password to the user in person or by phone, never by email to the compromised account.', tempPassword: pw };
  } catch (e) { log_(c, 'Disable the threat', 'Password reset FAILED', friendly_(e), 'ERROR'); throw new Error(friendly_(e)); }
}

function randomPassword_(len) {
  var chars = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#%*-_=+';
  var bytes = Utilities.computeDigest(Utilities.DigestAlgorithm.SHA_256, Utilities.getUuid() + Utilities.getUuid() + Date.now());
  var out = '';
  for (var i = 0; i < len; i++) out += chars.charAt((bytes[i % bytes.length] + 256 + i * 31) % chars.length);
  // Guarantee each character class.
  return out.slice(0, len - 4) + 'Q' + 'k' + '7' + '#';
}

/** Guide: remove 2SV methods added by the attacker. The API can only turn 2SV off entirely. */
function turnOff2sv(email, confirm) {
  assertAnalyst_();
  var c = requireCase_();
  email = requireConfirm_(c, email, confirm);
  try {
    AdminDirectory.TwoStepVerification.turnOff(email);
    log_(c, 'New MFA registrations', 'Turned off 2SV (all methods removed)', 'User must re-enroll');
    return '2-Step Verification was turned off and all of the user\'s 2SV methods were removed. Have the user re-enroll once the account is clean.';
  } catch (e) { log_(c, 'New MFA registrations', 'Turn off 2SV FAILED', friendly_(e), 'ERROR'); throw new Error(friendly_(e)); }
}

function deleteAsp(email, codeId, confirm) {
  assertAnalyst_();
  var c = requireCase_();
  email = requireConfirm_(c, email, confirm);
  try {
    AdminDirectory.Asps.remove(email, Number(codeId));
    log_(c, 'New MFA registrations', 'Deleted app-specific password', 'codeId ' + codeId);
    return 'App-specific password deleted.';
  } catch (e) { log_(c, 'New MFA registrations', 'Delete ASP FAILED', friendly_(e), 'ERROR'); throw new Error(friendly_(e)); }
}

/** Guide: OAuth – revoke access where applicable (same effect as `gam user x delete token clientid y`). */
function revokeToken(email, clientId, confirm) {
  assertAnalyst_();
  var c = requireCase_();
  email = requireConfirm_(c, email, confirm);
  if (!/^[\w.\-]+$/.test(String(clientId))) throw new Error('Invalid client ID.');
  try {
    AdminDirectory.Tokens.remove(email, clientId);
    log_(c, 'New OAuth permissions', 'Revoked OAuth token', 'clientId ' + clientId);
    return 'Access for that app was revoked.';
  } catch (e) { log_(c, 'New OAuth permissions', 'Revoke token FAILED', friendly_(e), 'ERROR'); throw new Error(friendly_(e)); }
}

/* ---------------- IP lookup (location + VPN/proxy) ----------------
 * Flags IPs outside the home state (Script Property HOME_STATE, default MI).
 * Provider: proxycheck.io API v2 over HTTPS. Off until the Script Property PROXYCHECK_KEY is set.
 * Only IP addresses are sent: no names, emails, or log content. Runs only when an analyst clicks a lookup button.
 * Results are stored in the case Sheet's "IP lookups" tab and reused, so each IP is looked up once per case.
 */
var IP_SHEET = 'IP lookups';

/* Home state for the "Outside <state>" flag. Script Property HOME_STATE = two-letter code; MI when not set. */
var US_STATES = { AL: 'Alabama', AK: 'Alaska', AZ: 'Arizona', AR: 'Arkansas', CA: 'California', CO: 'Colorado', CT: 'Connecticut',
  DE: 'Delaware', DC: 'District of Columbia', FL: 'Florida', GA: 'Georgia', HI: 'Hawaii', ID: 'Idaho', IL: 'Illinois', IN: 'Indiana',
  IA: 'Iowa', KS: 'Kansas', KY: 'Kentucky', LA: 'Louisiana', ME: 'Maine', MD: 'Maryland', MA: 'Massachusetts', MI: 'Michigan',
  MN: 'Minnesota', MS: 'Mississippi', MO: 'Missouri', MT: 'Montana', NE: 'Nebraska', NV: 'Nevada', NH: 'New Hampshire',
  NJ: 'New Jersey', NM: 'New Mexico', NY: 'New York', NC: 'North Carolina', ND: 'North Dakota', OH: 'Ohio', OK: 'Oklahoma',
  OR: 'Oregon', PA: 'Pennsylvania', RI: 'Rhode Island', SC: 'South Carolina', SD: 'South Dakota', TN: 'Tennessee', TX: 'Texas',
  UT: 'Utah', VT: 'Vermont', VA: 'Virginia', WA: 'Washington', WV: 'West Virginia', WI: 'Wisconsin', WY: 'Wyoming' };

function homeState_() {
  var code = String(props_().getProperty('HOME_STATE') || 'MI').trim().toUpperCase();
  if (!US_STATES[code]) throw new Error('The HOME_STATE setting must be a two-letter US state code, such as MI or OH.');
  return { code: code, name: US_STATES[code] };
}
var IP_HEADERS = ['Looked up', 'Analyst', 'IP', 'Flags', 'Country', 'Region', 'City', 'Provider / ASN', 'Proxy', 'Type', 'Source'];

function isPrivateIp_(ip) {
  if (ip.indexOf(':') >= 0) return /^(::1$|fe80:|fc|fd)/i.test(ip);
  var o = ip.split('.').map(Number);
  return o[0] === 10 || o[0] === 127 || (o[0] === 172 && o[1] >= 16 && o[1] <= 31) || (o[0] === 192 && o[1] === 168) ||
    (o[0] === 169 && o[1] === 254) || (o[0] === 100 && o[1] >= 64 && o[1] <= 127);
}

function ipSheet_(c) {
  var ss = SpreadsheetApp.openById(c.sheetId);
  var sh = ss.getSheetByName(IP_SHEET);
  if (!sh) { sh = ss.insertSheet(IP_SHEET); sh.appendRow(IP_HEADERS); sh.setFrozenRows(1); }
  return sh;
}

function readIpSheet_(sh) {
  var out = {};
  sh.getDataRange().getDisplayValues().slice(1).forEach(function (r) {
    if (!r[2]) return;
    out[r[2]] = { ip: r[2], flags: r[3] ? r[3].split(', ') : [], country: r[4], region: r[5], city: r[6], provider: r[7], proxy: r[8], type: r[9], source: r[10] };
  });
  return out;
}

/** Turns one proxycheck.io answer into a record with flags. Accepts the v2 shape and, defensively, a nested shape. */
function normalizeIp_(ip, r) {
  var home = homeState_();
  var loc = r.location || {}, net = r.network || {}, det = r.detections || {};
  var iso = String(r.isocode || loc.country_code || '').toUpperCase();
  var country = r.country || loc.country_name || '';
  var region = r.region || loc.region_name || '';
  var regionCode = String(r.regioncode || loc.region_code || '').toUpperCase();
  var city = r.city || loc.city_name || '';
  var provider = [r.provider || r.organisation || net.provider || net.organisation || '', r.asn || net.asn || ''].filter(String).join(' / ');
  var type = String(r.type || (det.vpn ? 'VPN' : det.tor ? 'TOR' : det.hosting ? 'Hosting' : det.proxy ? 'Proxy' : '') || '');
  var proxy = r.proxy === 'yes' || !!det.proxy || !!det.vpn || !!det.tor;
  var flags = [];
  var located = !!(iso || country);
  if (!located) flags.push('Location unknown');
  else if (!(iso === 'US' && (regionCode === home.code || String(region).toLowerCase() === home.name.toLowerCase()))) flags.push(iso === 'US' && !region && !regionCode ? 'US, state unknown' : 'Outside ' + home.name);
  if (/vpn/i.test(type) || det.vpn) flags.push('VPN');
  else if (proxy) flags.push('Proxy');
  if (/tor/i.test(type) || det.tor) flags.push('TOR');
  if (/hosting/i.test(type) || det.hosting) flags.push('Hosting/datacenter');
  return { ip: ip, flags: flags, country: country, region: region, city: city, provider: provider, proxy: proxy ? 'yes' : 'no', type: type, source: 'proxycheck.io' };
}

function getIpIntel(kind) {
  assertAnalyst_();
  var c = getCase_(kind);
  if (!c) return { configured: !!props_().getProperty('PROXYCHECK_KEY'), intel: {} };
  var sh = SpreadsheetApp.openById(c.sheetId).getSheetByName(IP_SHEET);
  return { configured: !!props_().getProperty('PROXYCHECK_KEY'), intel: sh ? readIpSheet_(sh) : {} };
}

/** Looks up IPs not already in the case's "IP lookups" tab. Returns records for every IP asked about. */
function lookupIps(ips, kind) {
  assertAnalyst_();
  var c = requireCase_(kind);
  homeState_(); // stop early if HOME_STATE is invalid
  var seen = {};
  ips = (ips || []).map(validIp_).filter(function (ip) { if (seen[ip]) return false; seen[ip] = true; return true; }).slice(0, 200);
  if (!ips.length) throw new Error('No IP addresses to look up.');
  var sh = ipSheet_(c), known = readIpSheet_(sh), me = Session.getActiveUser().getEmail(), now = new Date(), rows = [];
  var priv = ips.filter(function (ip) { return !known[ip] && isPrivateIp_(ip); });
  var need = ips.filter(function (ip) { return !known[ip] && !isPrivateIp_(ip); });
  priv.forEach(function (ip) {
    known[ip] = { ip: ip, flags: ['Private network'], country: '', region: '', city: '', provider: '', proxy: '', type: 'Private', source: 'not sent (private address)' };
    rows.push(known[ip]);
  });
  if (need.length) {
    var key = props_().getProperty('PROXYCHECK_KEY');
    if (!key) throw new Error('IP lookup is not set up. Add the Script Property PROXYCHECK_KEY (a proxycheck.io API key) after the district approves the service.');
    var resp;
    try {
      resp = UrlFetchApp.fetch('https://proxycheck.io/v2/?key=' + encodeURIComponent(key) + '&vpn=1&asn=1',
        { method: 'post', payload: { ips: need.join(',') }, muteHttpExceptions: true });
    } catch (e) { throw new Error('Could not reach proxycheck.io: ' + e.message); }
    if (resp.getResponseCode() !== 200) throw new Error('proxycheck.io answered HTTP ' + resp.getResponseCode() + '.');
    var data = JSON.parse(resp.getContentText());
    if (data.status && data.status !== 'ok' && data.status !== 'warning') throw new Error('proxycheck.io: ' + (data.message || data.status));
    need.forEach(function (ip) {
      if (!data[ip]) return;
      known[ip] = normalizeIp_(ip, data[ip]);
      rows.push(known[ip]);
    });
  }
  if (rows.length) {
    var values = rows.map(function (k) { return [now, me, k.ip, k.flags.join(', '), k.country, k.region, k.city, k.provider, k.proxy, k.type, k.source]; });
    sh.getRange(sh.getLastRow() + 1, 1, values.length, IP_HEADERS.length).setValues(values);
    var flagged = rows.filter(function (k) { return k.flags.length && k.flags[0] !== 'Private network'; }).length;
    log_(c, 'IP lookup', 'Looked up ' + rows.length + ' IP(s); ' + flagged + ' flagged', need.length ? 'Sent ' + need.length + ' IP(s) to proxycheck.io' : 'No external lookup needed');
  }
  var out = {};
  ips.forEach(function (ip) { if (known[ip]) out[ip] = known[ip]; });
  return out;
}

/* ---------------- Phishing remediation workflow ----------------
 * Follows the guide "Google Workspace Phishing Remediation" (last updated 09/04/2026) and its flowchart.
 * One phishing case can be open at the same time as one compromise case.
 * Live data: domain-wide Gmail and Calendar audit logs (Reports API, userKey "all"), sign-in logs for users
 * who interacted, and revoke sessions / reset password for those users. Mailbox, calendar and Drive changes
 * are GAM commands built in the page.
 */

function cleanMessageId_(v) {
  v = String(v || '').trim().replace(/^<|>$/g, '');
  if (v && !/^[\w.@+=\-$%#]+$/.test(v)) throw new Error('The Message-ID contains characters that are not allowed. Copy it from "Show original" without the < > brackets.');
  return v;
}

/** The sender may be outside the district, so only the address format is checked. */
function cleanSender_(v) {
  v = String(v || '').trim().toLowerCase();
  if (v && !/^[a-z0-9._%+'\-]+@[a-z0-9.\-]+\.[a-z]{2,}$/.test(v)) throw new Error('Enter the sender as a plain email address.');
  return v;
}

/**
 * input: { messageId, sender, subject, start, end, ticket }
 * At least a Message-ID, or a sender or subject, is needed to search the logs.
 */
function openPhishCase(input) {
  var me = assertAnalyst_();
  if (getCase_('phish')) throw new Error('A phishing case is already open. Close it before opening another.');
  var messageId = cleanMessageId_(input.messageId), sender = cleanSender_(input.sender);
  var subject = String(input.subject || '').trim().slice(0, 300);
  if (!messageId && !sender && !subject) throw new Error('Enter the Message-ID, or at least the sender or subject, so the logs can be searched.');
  var start = new Date(input.start), end = input.end ? new Date(input.end) : new Date();
  if (isNaN(start) || isNaN(end) || start >= end) throw new Error('Enter a valid search window (start before end).');

  var caseId = 'PHISH-' + Utilities.formatDate(new Date(), tz_(), 'yyyyMMdd-HHmm');
  var ss = SpreadsheetApp.create('Phishing remediation ' + caseId + ' (CONFIDENTIAL)');
  ss.getActiveSheet().setName('Summary').getRange(1, 1, 11, 2).setValues([
    ['Case ID', caseId],
    ['Case type', 'Phishing email'],
    ['Message-ID', messageId],
    ['Sender', sender],
    ['Subject', subject],
    ['Ticket / reference', input.ticket || ''],
    ['Window start', start],
    ['Window end', end],
    ['Suspicious sign-in IPs', ''],
    ['Opened by', me],
    ['Opened', new Date()]
  ]);
  ss.insertSheet('Action log').appendRow(['Time', 'Analyst', 'Step', 'Action', 'Account', 'Detail', 'Result']);
  ss.insertSheet('Evidence').appendRow(['Saved', 'Analyst', 'Log', 'Event time', 'Actor', 'IP', 'Malicious IP', 'Events', 'Parameters (JSON)', 'IP lookup flags']);
  ss.insertSheet('Decisions').appendRow(['Time', 'Analyst', 'Question', 'Answer', 'Note']);
  ss.insertSheet('Notes').appendRow(['Time', 'Analyst', 'Section', 'Note']);
  ss.insertSheet('Users who interacted').appendRow(['Updated', 'Analyst', 'User', 'Change', 'Entered information']);
  ss.getSheets().forEach(function (s) { s.setFrozenRows(1); });

  var c = {
    kind: 'phish', caseId: caseId, messageId: messageId, sender: sender, subject: subject, ticket: input.ticket || '',
    start: start.toISOString(), end: end.toISOString(), ips: [], affected: [],
    sheetId: ss.getId(), sheetUrl: ss.getUrl(),
    decisions: {}, checks: {}, opened: new Date().toISOString(), openedBy: me
  };
  saveCase_(c);
  log_(c, 'Case', 'Opened phishing case', 'Window ' + c.start + ' to ' + c.end + (messageId ? '; Message-ID ' + messageId : ''), 'OK', sender);
  return c;
}

/** Changes the message details used for log searches. */
function updatePhishMessage(input) {
  assertAnalyst_();
  var c = requireCase_('phish');
  var messageId = cleanMessageId_(input.messageId), sender = cleanSender_(input.sender);
  var subject = String(input.subject || '').trim().slice(0, 300);
  if (!messageId && !sender && !subject) throw new Error('Keep at least a Message-ID, sender or subject.');
  c.messageId = messageId; c.sender = sender; c.subject = subject;
  saveCase_(c);
  setSummary_(c, 'Message-ID', messageId); setSummary_(c, 'Sender', sender); setSummary_(c, 'Subject', subject);
  log_(c, 'Case', 'Updated message details', 'Message-ID ' + messageId + '; subject ' + subject, 'OK', sender);
  return c;
}

/**
 * Adds, updates, or removes a user on the "users who interacted" list.
 * op: 'add' | 'remove' | 'entered' | 'notEntered'
 */
function setAffectedUser(email, op) {
  assertAnalyst_();
  var c = requireCase_('phish');
  email = validEmail_(email);
  c.affected = c.affected || [];
  var cur = c.affected.filter(function (a) { return a.email === email; })[0];
  if (op === 'add') { if (!cur) c.affected.push({ email: email, entered: null }); }
  else if (op === 'remove') c.affected = c.affected.filter(function (a) { return a.email !== email; });
  else if (op === 'entered' || op === 'notEntered') {
    if (!cur) throw new Error('Add the user first.');
    cur.entered = op === 'entered';
  } else throw new Error('Unknown change.');
  saveCase_(c);
  var label = { add: 'Added', remove: 'Removed', entered: 'Marked: entered information', notEntered: 'Marked: did not enter information' }[op];
  SpreadsheetApp.openById(c.sheetId).getSheetByName('Users who interacted')
    .appendRow([new Date(), Session.getActiveUser().getEmail(), email, label, op === 'entered' ? 'YES' : (op === 'notEntered' ? 'no' : '')]);
  log_(c, 'Users who interacted', label, '', 'OK', email);
  return c;
}

/** True if any flattened parameter whose name matches keyRe has a value that passes test. */
function paramMatch_(params, keyRe, test) {
  return Object.keys(params).some(function (k) { return keyRe.test(k) && test(String(params[k])); });
}

/** Builds a matcher for the case message. Message-ID wins when known; otherwise sender AND/OR subject. */
function phishMatcher_(c, app) {
  var id = (c.messageId || '').toLowerCase(), sender = (c.sender || '').toLowerCase(), subj = (c.subject || '').toLowerCase();
  return function (row) {
    return row.events.some(function (ev) {
      var p = ev.params;
      if (app === 'calendar') {
        var t = subj && paramMatch_(p, /(^|\.)event_title$/, function (v) { return v.toLowerCase().indexOf(subj) >= 0; });
        var o = sender && (row.actor.toLowerCase() === sender || paramMatch_(p, /organizer|calendar_id$/, function (v) { return v.toLowerCase() === sender; }));
        return !!(t || o);
      }
      if (id) return paramMatch_(p, /rfc2822_message_id$/, function (v) { return v.toLowerCase().replace(/^<|>$/g, '') === id; });
      var okS = !sender || paramMatch_(p, /(source\.address|from_header_address|(^|\.)from)$/, function (v) { return v.toLowerCase() === sender; });
      var okT = !subj || paramMatch_(p, /(^|\.)subject$/, function (v) { return v.toLowerCase().indexOf(subj) >= 0; });
      return okS && okT;
    });
  };
}

/**
 * Determine scope: searches the domain-wide Gmail (or Calendar) audit log in the case window for events
 * about the case message. The Reports API has no message search, so events are read page by page and
 * matched here; narrow the window to the hours around delivery for large domains.
 */
function searchPhish(app) {
  assertAnalyst_();
  var c = requireCase_('phish');
  if (['gmail', 'calendar'].indexOf(app) < 0) throw new Error('Unsupported log: ' + app);
  var match = phishMatcher_(c, app), bad = {};
  (c.ips || []).forEach(function (ip) { bad[ip] = true; });
  var rows = [], pageToken = null, pages = 0, scanned = 0, began = Date.now(), stoppedForTime = false;
  try {
    do {
      var opts = { startTime: c.start, endTime: c.end, maxResults: 1000 };
      if (pageToken) opts.pageToken = pageToken;
      var r = AdminReports.Activities.list('all', app, opts);
      (r.items || []).forEach(function (a) {
        scanned++;
        var row = toRow_(a, bad);
        if (match(row)) rows.push(row);
      });
      pageToken = r.nextPageToken;
      pages++;
      if (Date.now() - began > 240000) { stoppedForTime = !!pageToken; break; } // stay inside the 6-minute Apps Script limit
    } while (pageToken && pages < PHISH_MAX_PAGES);
  } catch (e) {
    throw new Error('Could not search the ' + app + ' log. ' + friendly_(e));
  }
  log_(c, 'Determine scope', 'Searched domain ' + app + ' log', scanned + ' event(s) read; ' + rows.length + ' matched' + (pageToken ? '; stopped early' : ''), 'OK', '');
  return { app: app, rows: rows.slice(0, 3000), matched: rows.length, scanned: scanned, truncated: !!pageToken, stoppedForTime: stoppedForTime, pulled: new Date().toISOString() };
}
