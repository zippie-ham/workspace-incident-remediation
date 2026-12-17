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
 * Optional Script Properties:
 *   ALLOWED_DOMAINS   comma-separated domains a case account may belong to (e.g. district.org)
 *   SETTINGS_ADMINS   comma-separated analyst emails who may change settings on the in-app Settings page
 *   ALERT_AUTO_LOOKUP 'on' looks up sign-in alert IPs when the Sign-in alerts page opens (Settings page; default off)
 * Created by the tool: CASE_INDEX_ID (the case index Sheet; a user property when no case folder is set).
 * Set on the Settings page (stored as Script Properties):
 *   CASE_FOLDER_ID    Google Drive folder where new case Sheets are filed
 *   CASE_SUBFOLDERS   'on' (default) puts each case in its own subfolder; 'off' files Sheets directly
 *   HOME_STATE        two-letter US state for the IP "outside home state" flag (default MI)
 *   GUIDE_URL         link to the Google Doc copy of the user guide
 *   DISTRICT_NAME     shown in the header and in notices to other organizations
 *   CASE_PREFIX       optional 2-8 letters/digits put in front of case IDs (e.g. XYZ-CASE-20261212-0930)
 *   HEADER_COLOR      optional colour band across the top of the page (a preset name or #rrggbb), for branding
 *   KNOWN_IPS         JSON list of the district's own public IPs or ranges: [{"ip":"192.0.2.10","label":"Main"}]
 */

var APP_TITLE = 'Workspace Incident Remediation';
var REPORT_APPS = ['login', 'user_accounts', 'token', 'drive', 'gmail', 'calendar', 'chat', 'takeout'];
var MAX_PAGES = 5; // up to 5,000 events per log pull
var CASE_KEY = 'currentCase';
var CASE_KEYS = { compromise: CASE_KEY, phish: 'currentPhishCase' };
var PHISH_MAX_PAGES = 20; // one-page-at-a-time domain search (fallback): up to 20,000 events
var PHISH_MAX_EVENTS = 300000; // parallel domain search: up to 300,000 events (the 4-minute stop still applies)

/* ---------------- Web app entry ---------------- */

var BUILD = '2026-12-17e';
var INDEX_SHA256 = '6f728e577f65b0190480c02e32502b240f677a83789a3edf7bf0d5e79f65fe70'; // fingerprint of the delivered Index.html (CR removed, trailing whitespace trimmed)
var INDEX_LENGTH = 264738;
// Short fingerprint of every line of the delivered Index.html (6 hex characters per line), so ?diag=1 can name damaged lines.
var INDEX_LINE_HASHES = 'c77e51876b0ace519cdd00780dadde3ddf337681f5bdde13c559fe10b399ba90f074f117deb550540593ed959b737db1998f1011f02bd024bd2321faa01c333c26f7f23f5711928b737db1ca249c3d6edf95f9c8df19ed1c9f2bd8a81c994013737db1ab7a525759cc1bca16acd675bd6e2a74aa9b505d89fd92f2c559fe10b399ba90f074f117deb550540593dd3348607b30fdf2d5b13660f53cbed27b620807b7153970ab6a5d17af7b5b80e4458767debc06faf8b543a45715767da9580a7aea7a7ebd00949626012569df6d11a93f45d1d81cc667584266af583181acc11fe28a724f6dae2c7fd63fae6836a92d41797d6d742c87c2df319c7ba9f693995d4a05a47f4f924b99b4068d83e98880559e9317dc0b90f81b9e3682350a48b87a8ba817b3980f8e7f79a5b63a30f76eb9ad1a9a17492e6e78a04c221be24ee531ea2d09eb7b258b199da68df3fc63151b74c73401ed4f454fc95f5fedda9c14210ac5a704856df21481bbe4666536cd4ff5be76555ddf38acd8d2b4a1cc346e2f067ca9e0f1cecc3d835a46950f79f23dfd9b1d12bb2d363b2deb6637c43895a41a42844373d246efc47d08ca3820058239f042a7f985420af66e5a9640e24907510f9dd82d0741ea46c2481eb3e93e1f71eb4771f24fe3e73a2d5c28c70c4083b6a9c2c4a7d400c16b937f56409438e56625188645859eef5e9ca860bd59bafa26f891f7c5993eec4b1b4e1db5d61dedbe067cf70540746c3f9eca5b42040e1195408c2b6112b20520b51beda9dfd92b35f114cd0a4171b3d7a01f8b9987a0b0780b1de0a73ba0846a48e3e4fb61670f12463b46b1f22817332c0b510b09d339d6e3b9eac6ae3248250736c2666d488c34971c21d271eb17ebc043c84e227823c509cbb25e411769eb319aabfdd837ae6dfc7f90b94e3e0a4c5034f23fa7a7465429117f7683e24c581704aac32641d2b0e3b0c45b63e5807837dded8b46c2f40955a2df398261229b63b9fd29576b3f963b5dfe422008dd6c96565b63e5f155ed4b56c7e3b0c4ebfe7ba2f3ace092ab35d591ad36fca4469612f10cd80d5e9003906fc9bf10bd046a051b08bc604eaaf963563633ff76f4acc1b46246a914afeb974a8ef28b01f2f6dc9c3417bff8e1999726f5411ca73ce00d55ec47a84b22d4728f5022a21181a79d778361359281f78f3ded719868be872a18635e9649e04dc9a851b61b61b16b7ead7eeeec432a897f104edf5ad701ffab00023aada2196e475619e9a65de06127ec9b91d6354f8d17d36b853dd334524e5ea8ff316ba510f5dfa17dcb367c5ff5a7043f15fbc88143c23c150bb830381ab445cc83b69b3dd13af98bfa4c6c08054a24714106e835ada2190c77ed533f7591b67edd38d0845edf3141165479e9553691ac6e53c1054b59cc5567658115e788f97cdd16271f8da685cb8737bc3539ff7fa2532e4c1e7839e94b0da7270470c406e9a779c01965b3ae09ef542aedb2e5358ba3e3b0c41b3b2ce3b0c4daef1ca2f3ace092ab35d591240863fee7c305fe99e655553f064aa9b0e78f44f987e0024b33c8be65a7ba1e96d60363c601abf83bb884ff097fe276a45abc8920702dc7050be07a10d7db8d20a8de2d2e710482941a49e262089d803503612e8f256520c41dcee5dcb2e397e4a27a107fb68829bd35761793ad3b1344dc5b861b561337259dab5cae69d2d4ca35200f040febc21ad4df676458b7c8beba7e2619ea3a6eadecb2c4bbe5e418aeb46690ceb671dfaeffc13500db269a8d0b4833d8ed57de9dc8102b8f052d04d06b3bca7ddc13a78d11392b92b22bb3ae09ef542aedb2e5358ba3ffd34fe3b0c4018c4418172ce3b0c4e7990bdfeae772689f2d846be634e36b1971a6cd3b589d97e2d4e4b8bf421a3c7ec2b7d3a5d38ae44bcbe3b0c4027180dab4f9a8ab2d2d695c80f9a492b3743af982f673185a98707f0bb87afded3cbe86663652d16e21921f94e1c416b299d70f74f96434cfe3b0c43428f335c75f046ed00703c530ba6e3895ec64a35ee3b0c4ee3e59a77bad3f795f11cf5643132de5f4ecd2c03ddb837f0d43868e7789201130e3b0c4a6f6ab7828c1b48760c0a5f10db677dafe0add60988b7a57e3b0c42f11da5b6a2d90039e48318eab2080dce3d621ac6af765e0d0f502d161c5e3b0c421e54c8ea6cf2bc0c16b1080592d68f0f8bd31da5d69e1a68961ede3b0c453e66a905f5e2657eebcb8368a1888398841f17384c6140720b5fd1e13337b3595348845e3b0c4ec3709398841135ea67ed65e6ee62298d6ad348845e3b0c4ffe0723988418aed11b65e1e49f537f65603eae5d4f1b174aafe22348845e3b0c409e65c47e36bfa311b22f436c56c8894d15f82393d737d1c0e3835271e2250380fc100ab81baea941a67a940701fe76dfa4d62e3b0c4d9a5ead48121e9f568e3b0c4680ba2dab4f98650dc29f4be2a8260b351475a9870e3b0c434e7103b7987589d971f99eedb86ef5e3f10f70bc45cb56be3b0c4e79e335b6a2d44ce8ec203dabb31d47fbcc5c56bace943bce3b0c4e72321fa311b12c2e0bb3a9cd07f6a5ca857437a47bdb6cb9b79aabf300156c1281fe76d39884126ab5be0e770b5856c8ac0c5348845e3b0c4fd391ee705ef3f5d7303b65ba2b27a3ae850b1461aa6bf376c48c729a02fe3b0c4c705b2dab4f92f6214bbdb7f6095969e02b45a9870e3b0c4621b7e3988419067bb66d5d7714d205ad1810903a7abadb8de02c2348845114a01e3b0c4c1100adab4f963d22bfb865584b57470fbbdce087dee41c15a9870ac8649dab4f920a34993fe3b5a09cc6c4e3f72a39aaa63c2e3b0c44b94b4e3b0c41c6547e3b0c48f11e6843f84295159e28fbca51bdd79cc848be288f812a3eb505285c313d781fa8d6f54f7afdbc1b7f7df3982e3b0c4b0b134016f1729cca4f5823ffba1b1dc42ba90c38101f423f24892ef545bf140499e43cdc737a5f9ac0fef545b851018275509367fbeef545bdd65804f3b6171ab502a1a7eef545b51b57ef3435bcaa8dd89cd84ef545b72b7364e651d88d8333e08f6ef545b001c8f433be079c89c317a88337802ef545bb05109d2de847dd778922845ef545b0c2aef0eaf4ef5f30eef545b94ba4f94e0e9cc165667e900df3982e3b0c4a113aef862ce64dbdf67be07358ba3e3b0c416958ce3b0c4087f2d294298e3b0c40bd637457b4ddcdb273bb56fc9b44ebad3ef14d7671e2b2e4885e55a15afd7689dcda28cd10b36196a12342bc141bf2d97420fd777b22fff1633dd0c997714dde2fae1f8342403d2cef2ec7f961d98c23bd10b36a488b51d04396098c8d77b71e55daa9c1f1cd10b364492aadacc2fcc505927510fb1c1c69ae485d10b36aae84f57ab5d83b91a326b84bb3c060d9cebc622ed554bc4c670ad0f238e66047a970daf882eed14f349f19760d7c2dad10b368e1b30c2022780ff5b90bf6e3884410b71b91f2a1e6661a2737db18b40b2b047d32dd791df0b614fd8f2277cb86a2110099088d10b3625477dee8ca9e662fdc20227908a772a86b936031729576b890ce7d298478dafaf29576b2094374d4ac477964f8a56f76e8641cd9dc187fc8a67101af193a6673e738254650fff48d10b36615cd44848616dd88ed10b36e3b0c40c8fc9083363e3b0c45cb47e342fb268818368fb4320364c737db11b23f8d10b36465cdc6192de56ee74f2c2ec891820d10b36499101a63d9d5af28316c7cef796cad10b36eb3558b1a06fd60867dec66031e8cfe747e2851a99b40421bed45fbfec5531e8cf6ac2d5a70902891820d10b36e3b0c43235d7e8c60c1a7b1bceebce9f382fb62d67f85a46ddd94ea7f759b88d02d10b361abc46f8ab6b45710c265247e3b0c4945cc88da0b92b68e59bdea553067e8b5e75d10b366d8239e3b0c4f57c794a657931860167e979239b691b2aeff0fe721ce5c9d10b36e3b0c4cf1eadbc143816840690aee4d31aa0b32701f7b166608c56d10b36e3b0c4069c0d24d52426120f8f98409e778261695d87ff1ae06ecf737db1dd5b748f9264981585a7f0b1737db103a259b52ab7d10b36d8bb06e3b0c435940d11e29532b343e391c4da3d4a0cebfb891820256bffba0bc0e5089842f6ff3e6fbeba5e46f8e84c5ca13b8c26abaa5baed539ccbba7637d7135737db1d10b3660dd857b574cc2e695679d9e27affc337204d10b3661f2f721ca88cbb705f2017ee3b0c429e5a8e3b0c4dda4999c5470dd8be2b132746c4b119a8b896a52d7c0510b45a8d97426b9d340864ba2f3ac25783f584970cd869cf01a104e727e590d8370bd7ef8efb03a77c8836469e9a491b1c68c4a87fe2152d52fb365fe4ef67a8ef559fadbb7011502e3349c8e1009e444b1642c4e83f0c1e49e968ec85817d10b36e3b0c4ea53007d8434dd37394ca570ecee6fcf496d31824ae5ed3aa8be6e6a9a8c737db183db1d2eaa7af11fc456ceef09b833d10b362bd3212dd631722f0e83ce3ad10b368bdf4576a7e213f2522c306b9c9db60724558cd8e58fef2d305c59ae9a2c9fec578e54c27d4bde4e47565c0254920163286572d10b36571de2a1cd01b0349341bf2dc644a8dc7c6c92354e1d64898a2364652ed698c23bd10b361e9262fb8028b9efa72a4e0322361ee97d34d10b36e3b0c4b710ef5b94d62046f8e14dd5dd68a1f6e0640306706f10bc169e0faafebc88d4df0cba01b6494761dee6ab0794d0e339f47cd2b64947c6e6aa66ecd5d0e339384257d611b6ec142c737db1953397fd32a5623b9d0db2c4cfe848b9c083a4b77bfd39e1ec2ef04c57a81f136a19fbc45036ced4a0d23e90acddf2797dc8d3d4a0d27a807bc62eb67dc8d3014252d284944c57a88e578ad1c3417660275182c24c57a8fdc1eed10b36e3b0c4370a5ae3b0c41e83fb665fcf13932d4612310315edff0e4e5d642fc327a14efac46861738ed396b33505b6b85f606f512009a85c0254e5b29db1601682b66be222d2b9b184ed62ad5c0254f8aa37cfdfffa792b00830c8aaffbad10b36e3b0c4632724feabd0115ff7d10b363f1ee754430bfeabd0daddeafec2ef8f4484d10b36b84b6bd05e551743ecb4c78e444dae363f9ee0b122bc61399f884b89182041677d04f0e84f3b4d44152ed10b36e3b0c4b666fb26120f72cf1ddd5b74dc44f51eaf9727b793a3a1ea4a0af3a9d88527c3fd737db13fcc783d88350477969d8c39d7daef8b77f7e382c912f975b06968737db1f10cafd10b36e3b0c40eb1ca6884925f79bed10b36e3b0c40985427761e6af0fafd10b36e3b0c457e1bf0aeb3a7b4522abfc7f89fc3122b4b84a15bdf277c2d76640b9cb50bac46c7dc8d3767ddda1a86e7c8580b90b93737db119cec9da9d3802781e18b0aabdbd9a1e7bcd32983efbdbe4d10b36e3b0c4213f55266cc2926de5ce4ae1190c19bc23e7dffac2a4fc65d38ac1fbdbe4d10b36e3b0c4a6c58df6f39108b02754bae489fc311a1e204b1deedaefa211b7c8e6abf3737db1f10cafd10b36e3b0c4a47edfaa1ec3ecee6f3df42ee27a79d10b3612a00c75937a2febb365cbbfd10b36e3b0c4d61568e023683cef553c0d0544b026737db1cce2cf231832601b35c55982c487818a223065c81cd10b36d11d8aa6b4247815f4fa616f776252afc631737db1b52ab7d10b36e9763bbaeba4aa44950019fa3679b3d713ac11a518c0778b9e1a8b26b0d85c9809d10b363c5694a0241f98427ad5097a0dc4dba7780f326f08deb7afd10b36d0bbce797f592257c89ca629fe969bbe66428dad539b855829576be3b0c4160c6e386db1451b51d10b36c4dda7e3b0c49bb6ef13bf52e49a031adf1fd20af823545040340823bacd2bad8b737db130dcdba6514e67503e09f996167c33bbd1314851e84b6a5b0c25bae03f6856334a63ef2266b0aea96b224102e3d188e553dd3547757adb21524afa224cba07ecb98fdf7a93556b1608cf5f6cbc2d1a6449738a2f09c377ce775a1c4f0c9f0ab2e683b944d442d6dbccd4d9ed5c4cdecbcec9c27a979a7876e8fe5c8918205109e7d10b36e3b0c4084cc09b881bbd72447ac229876b71737db116fde7d10b36876f87d8bfd36620c334127990fb8dd143ceda137b54d4ae2c50cc8918202889aad10b36e3b0c40d82ce8b48f890f9cad4d215c35b70777c7038fb73ef9b0e774588aae14c9e2d229f2392f6056a891820f10cafd10b36e3b0c41278bf5bc6ddc408da98fb30d10b363b27f51cfa58619692a6a1f13ace424347f9358ba30efb6b420b089f87c16ed549fc42b8c5ef968a4f0489182097f54e0135668e97dddde290f529937c70a2a2e970a420f1b9b6ab987f916214d3724cc00ab0dcd10b36e3b0c44c5a04869f3556366d71cc5f0d72aa7cd57be3b0c405df345b94d6cafad22850e3a62b78caa6b85d0e895f9fd33a749df8a3a9a86341757b2d3a495f5177b73a89e7694ff6737db195339704a00babf4478a429d7ec536c5e6f99dc2e21b97d1493006b25773101ddc74ef8399f5e28afcb87d71196167c4e827bd68228ec5801e8b1a38c6cf6cd48b5b39bef0a3e2f18da7d3a98b4535e967d10b36e3b0c42465eb665fcf0fd0b0461231bb8dc9ff0e4e5d642f7224332c3892e1722a1d964763b6265c02549cf3306d6bb35ed1c9773ddb5c0254e5b29db1601682b66be222d2b9b184fcc2705c0254f8aa3720a788e46950d10b36e3b0c40a062b9533970f92b5fb621638c3eed10b36e3b0c48eb1aaed33b51ec12c4a5dea3569b7b2a6374436796116a4d10b3681e9a05739b1d5621f97ac4c65b1b2d10b36e3b0c41f8582304f313569b72a538a5e878ac54fde9881144e48449fd38375621dd10b364e0093d6d33b1c4f0ce476c0b97b1cb2b002d25d8174a496891820bb02f1f381600e24b1d10b362141b8e3b0c417cd700ab08a5bfaa635e939c71f152edce6e2f0e03ea680695abb4d145fcaf5c96b464c85aeaebec487f631cba9721ed51fa1e6a16a151a0526351856af008d930e88a2f328d8670d7d7a737db1eeaf60d10b36e3b0c4ae8d01eca5127181aa95c39b7887e593d292259d97e6dcb8b8a44a7259adcd88f2995974d6d33b3f0f2ae476c00b7a2bb7ebc117e9f7d381098918208b104e83a1a42db78590a9269b174525aedd56ec13bb9d05f9828ef9df9488194afa8f98b2285a7d5bcafbdbe4d10b36e3b0c42233c7af75bd62484af358a137af0188aee054c92827ba85d7a278acc3cad10b36e3b0c42a8aecc87365c10559886c043532abd10b36e3b0c45bd262ffe7e16abf671a87168b1976a80b843092b2d1f73ed10b36e3b0c40cbaa0c5cab017c26a872f703b8d6c32399f56e427392b1de90198d9f583c90dbb4a3332138ead0a6232eacd7d31ea2d406fe6a64ca3a8a05f4bfb8c659fbbb747d9f9900ffe313cf4fe18fbdbe4d10b36e3b0c40258b4dbb8d16d5a13396805bea5bdbd9490d10b363425f1a27e0a5cc006244ac7d10b361702fa1e75f756d0d884a37d617e048f8daacd953923ca4c95d540b2f992caafec68306f48c208db5f307f3b87b92ade3ab6a1e1514e2f612c541cc9f838108c0c12d77a56839b3bb1a7c9d4bc5ad541b9d10b36e3b0c4d4478f5bece00281899e38655c18f5630761f3abc3d10b36d2313cee10e458a2c33b64fbdb2b4aa114136331fa8660d837132c980960a3e7b4d0ed00dbbe02fb3dee74ef83ce07985de6ac508ee5b08301e910f5d10b36e3b0c445b286953397e5a85c02ee47fb44e1e1f95d7074ae4e9bb793af08d10b36e3b0c40403d671050cf883a0f35c7f0b948a2be70ad10b36e3b0c4825617f8db3d015978e72f18c0e29a545100e3546da112edccf0ce75a7c3ce17f5d10b36e3b0c4ce958c7b54a8cd074ce8b4cbdb6560eba0e98fd266347929f5cba06f7cb44923d4f10cafd10b36e3b0c4bfe1ba384db7f8db3d2f47655fae18ef3b20c33715ce17f5d10b36e3b0c4fa03c2d5b3243049490fb943f98ba1982fe8ec89d1828bee31eb24d10b363fe46dc06c93c7cdb1329147d10b363a76bd3f7019c8f1842ddac975bccc3053413fd9eeb809b505459a778ee7fa9300d10b36b20ccdbb0ff4842a379409a8d6bc04d10b36e4a80e0b42770e0874d1d88e2d8cadd10b36709c5267a66cd10b36ed44e53d6c04081fb76fafe1d10b3660137dbb7b2650b1b32d3916921bee7a2a05d10b363e323b611035c5cc9a2772e5f99df094711d518704d225c87a2a1b67bba47a62eb8e5f95c1bb0274c186a7ee2d1c79ec43432b0b984ff119c022f21416c9f04975107ac5c56e8fd1a0b37d550364a536a59942f3d4ab2b0d97be15e7bed753f7243004206da4a996d87604a4188923337ddba33ed354cbe12e587f95d450417840063518fbdbe4d10b36e3b0c46f5efba53a4853165370d2a18cd7759f7a788fa55dd10b36e3b0c4e5517f69a42ff6d1f0b13f266922e4d10b36890ce72ce26a3e46f329576be3b0c4f63d86e3b0c41d9a7eacd2e2af8b1343955b9dd9b0ca0641235823da222e7251fcf8ee285c4c9ce081d25009421d5d465c0254d10b36e3b0c4ae03bdd182aba73d7cd10b36e3b0c417b8b6acd2e2f144cc78dd15d10b36e3b0c4e7a07f0e1245ee7bf4e3b0c4975780974a5882eab89f2e7690298363ac2784ef2ca84683e3b0c4eb29b98185db1ddfcf80854b93ea2d5d7a70597c135d6c3d2468ab6aa4aed10b36aadba00df2c095e42bea05ddd10b360fabdabf1510a7e98e2af38e71351add53fad10b36ce0dc6cca4e36fc80450b01b90b8c898ee3eee83a1b93e20fcb67acc57e7245b49615dee9e75f801b4cccc1500b5bb69be1f0b9832b74b614826ed7f0a7b514da3d119f6a2db6853f85cf147e4f196da9dd7c038a2f15d42a97a4e241cb3435699bd94d99ed5f35bf480f72af369e98fb2fed2cf3ffa343fd10b36ceab2272c23d90b8c8275ac7f22cf03c2dc71d2903bbd8cc94e55df65635fc3a6ed10b364f1de08b36513b5d283714f8af12c456c37aeeac30392e6432bf12d10b369a71dd237b637b3ad7586aa9ed64f64f2c10893be9e2a117f5af80e513d67cadc0ac26f81d5ab5c83bc1e5f7cdd10b36fa8dbb78df98259fc56784d770fe9ccbd4b731713ad10b36ee4600ab2433ed6a4b733c6ad10b361e2782ecee6f7aa9cfb9acf6b757f109b833d10b368eddb53368db2b02f45db7ac9435fbf7668c23529db9ea316432397d55001ba2b8586e4350112a7a16db5aaca73037eb8918202dfa4cf655a0d10b36aa5f4053f3abc2f965e85087d10b36d874cc370d23544e752f0c2c0fc4f7ebdb369b1116a9a0d6dc81d64ac7216c6ac6fea56648955683d1e33c5b55737db1890e54fbdbe4d10b36d0b571cf7d3a01f2ad1d91a79735333675c3b9d69761d7b6d10b36100b49baa24b37e32dfc28e1c92e46ab2433a6c982bfabccdd8ddb5cea3074b4a2e2a11702dd3aee83a1cc0a71f2b6897a01e915b01f0c5819ea6b603729efaac23fa2ccc6d9c9c3976157c976d04b194704ca91821b8b6ffe3366dbdadf12119a2115e12d796f5b756deaa9bda323515b56975610ee60b3339c58ed879dfbdbe4d10b36265a3e65d5ce0657d3e668905855589b122ed10b363dd3e2d2f0f5848111e3b0c44484dd4eb305692ae367e34ed10b36af72bdbaf8b9f0bd36c424498a8d84d10b362ba4482f52a3fd641f35d12cab2bed8ce6d11ab37fe3912fb9f9faa35cd68bff7234459052c909bf4aa98dc3a2c9f0b0a8a702aa3881fb374940a1b21e5553a8a05f97674f68d2b0927ce70d5f32be2f95a5b3edd10b3697169feb77c594d44c47e780d10b36476e918849c392d6aa2433fd671a39c9cace625a62ba1e4c3b4e94925ab828f12a9a016457259832d7274172fbf10cafd10b36e3b0c4e67cda687967ef67dc48e721f882ff4f1722a6f60111fe7e493a871550a4649de2a9e92808a4c62aeb212bd2e00ca295fdb76ec0cbe03c4595d315aede779a0781e8e1ddac3387ac8c4685a8b152c34c367c957d8fd0e6310ae3773314aa80d53cbc6798f38f2d422b5680410168b5d788eba7b3613288a14ff9c60b6ba46454d0a5a44a99b3baeb21cd0f04f787fcdf91eff34776f49c217f3288a15d70d5a5fe3c19a712d00fc5b5deec7833d9d0d23d7a9ae0a78e4300810ce1d2cf1310ab834005bd4c2b4c4de2f4d75d42e40bc9a01162ffc98307d97db047cb5cfd2ed1a1d94cf1f18ab0809099df3982e3b0c40a4f1815e7f0f66c22d7b8c8e562ad891820d10b3640df81665fcfb13274273a3853136931c0725affcd885bc989de61db5cd8e0dbd889182031d1407abdbf287bce602f254bbbf53c014a89182087d5ea195c2fbff60d580db482546589182013d398bc1cb8f97dc790861ff79c0f21b96c8254655c02547feba698e7c362668fae21005ee944555c294df29c428d61891820cc2f9086983e17452549243b6c55cb89182053a04477d15b122c0d891820b18b89629993410d44ba7dbe891820daa01bc926621b440f891820c7eaf26db42b0f5e81bb39fd4a4c9530d84ae4715614d9eec07fb3af16d9c26857891820cef92fe2854a9bdb81ffd08b4a25a8cd858bc1f69eb6dcdda05014f23fbc9bf421ceab98d3bfc048738a88e1af1786be6b8300e41944a9d347ea2606ef5a054fb2e5a59d231c9cb56229b327f438891820c7df2f3116d6d10b36e3b0c4817f6b08f3a0249cb2335c059dfeb95bd5685c02548670b412c159bf3e8a0b3ec608787f851589a659c5967b04484a81ce3a08a52599ff0efd343b4c975664b5c2665d71abd0f48d5327c8e530ff86eee6559f6ae098326b997044d5cec12354997e7e5b85fd5c0254d4d179bdc590057ebc7ecc1043e5e687b5a3d6e6e95c0254fb1a093eb6842bf3efa0fa6c1dbe0182805094687dc1ee819411d2f4f0356fe0f8a5fd899b44e4994f4a23d3288c2e3e27fa4c0602f74d3258c1383011aa60ba9c803f78804c352f981a7be181a52ebaac737db11686f616766a9eb879ad7c0acf2292f0cddff91924bdcdd0df0cde78770fe2c3b294d43c70b9d484dd997e95db86160a9f0b9d01cca5d2110e935044ac44838e4d67ca175d73c6749eb8253aacd6089981c3716ce85a0c667c75c99e11d1cf3c1a5d4f6f964d8ce699f31a4116060c652a1021624458c49459bd51c1a2179c2d84af0952f2ada90978e113d2d5f973410b611fd7c6e6026f8ccd32ebb0b950ddd18c60539fcd3e0817c9ae69e4ac3be7179e56b3fe4676007460d263987b057d99ef85f038c16357062455c090654787bafc15d0cd56aed229b34ca5ab38dbabf6ee5affceeee0ad1f3c457c8205f1c86bb52073587ce8eb4a895ef80a2b2f4bb5f92b446f3e26715c02549f49d5e3b0c44620dd3fe95c757899f7224a93470f9b8229664463494695d502bb6379f1d9bad0ace3e16d6cdc73eae67bdaa70a0e6213e31cb699560feb5a07f073a1f8e28d92230594baeb32b2fbbb9273eae6c8c773737db19f49d56c9656124207fdfe09';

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
  check('Case folder (optional, Settings page)', function () { var id = props_().getProperty('CASE_FOLDER_ID'); if (!id) return 'not set: case Sheets are saved in each analyst\'s My Drive'; var f = folderInfo_(id); if (!f.ok) throw new Error(f.error); return f.name + (props_().getProperty('CASE_SUBFOLDERS') === 'off' ? '' : ' (one subfolder per case)'); });
  check('Known district IPs (optional, Settings page)', function () { var raw = props_().getProperty('KNOWN_IPS'); if (!raw) return 'not set'; var l; try { l = JSON.parse(raw); } catch (e) { throw new Error('KNOWN_IPS is not valid JSON; re-save it on the Settings page'); } l.forEach(function (k) { parseNet_(k.ip); }); return l.length + ' listed'; });
  check('Case index', function () { var ss = openIndex_(false); if (!ss) return 'not created yet: it is created when the first case is opened' + (teamMode_() ? ' (team cases, in the case folder)' : ' (private, in your Drive)'); return ss.getName() + (teamMode_() ? ' (team cases)' : ' (private cases)'); });
  check('Automatic IP lookup on Sign-in alerts', function () { return alertAutoLookup_() ? (props_().getProperty('PROXYCHECK_KEY') ? 'on' : 'on, but PROXYCHECK_KEY is not set, so nothing is looked up') : 'off (analysts click Look up IPs)'; });
  check('SETTINGS_ADMINS (optional)', function () { var n = csv_('SETTINGS_ADMINS').length; return n ? n + ' settings admin(s); you are ' + (isSettingsAdmin_(me) ? '' : 'not ') + 'one' : 'not set: the Settings page is read-only until it is'; });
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

/* ---------------- Case storage ----------------
 * Each case's working state is kept as JSON on a hidden "_case_state" tab of its own case Sheet (cached in the
 * script cache), so any number of cases can be open. Each analyst's user properties hold only a pointer to the
 * case they are working on in each workflow. The case index Sheet lists every case with its status and team.
 * Team mode (a case folder is set): every analyst sees and can work every case. Otherwise each analyst has a
 * private index in their own Drive.
 */
var STATE_TAB = '_case_state';
var STATE_CHUNK = 40000;
var INDEX_TAB = 'Cases';
var INDEX_HEADERS = ['Case ID', 'Type', 'Status', 'Opened', 'Opened by', 'Lead analyst', 'Supporting analysts',
  'Analysts who worked', 'Last updated', 'Last updated by', 'Closed', 'Closed by', 'Linked cases', 'Case Sheet', 'Case folder', 'Sheet ID',
  'Account type', 'First reported', 'Contained', 'Hours to contain', 'Secured', 'Hours to secure', 'Message removed', 'Hours to remove',
  'Outcome', 'Recipients', 'Users who interacted', 'Entered information', 'Escalated to compromise', 'Attack locations', 'Flagged attack IPs'];
var ACCT_TYPES = { student: 'Student', staff: 'Staff', other: 'Other' };
var KIND_LABEL = { compromise: 'Compromised account', phish: 'Phishing email' };

/**
 * Text written to a Sheet that starts with = + - @ would be run as a formula (for example an attacker-written email
 * subject or file name). Prefix it with an apostrophe so Sheets stores it as plain text. Dates and numbers pass through.
 */
function cell_(v) { return typeof v === 'string' && /^[=+\-@\t\r]/.test(v) ? "'" + v : v; }
function cells_(row) { return row.map(cell_); }

/** Opens each Spreadsheet once per server call; opening a Sheet is the slowest step of most clicks. */
var SS_OPEN = {};
function ss_(id) { return SS_OPEN[id] || (SS_OPEN[id] = SpreadsheetApp.openById(id)); }

function me_() { return (Session.getActiveUser().getEmail() || '').toLowerCase(); }
function teamMode_() { return !!props_().getProperty('CASE_FOLDER_ID'); }
function analysts_() { return csv_('ALLOWED_ANALYSTS'); }

var GOOGLE_URL = /^https:\/\/(docs|drive)\.google\.com\//;

/**
 * The state tab can be edited by anyone with edit access to the case Sheet, so it is checked on every read:
 * it must belong to this Sheet, links must be Google Docs/Drive links, and accounts must be valid district accounts.
 */
function sanitizeState_(c, sheetId) {
  if (!c || typeof c !== 'object') return null;
  if (c.sheetId !== sheetId) throw new Error('This case Sheet\'s saved state does not match the Sheet. It may have been copied or edited. Ask the lead analyst.');
  if (['compromise', 'phish'].indexOf(c.kind) < 0) throw new Error('This case Sheet\'s saved state is not valid.');
  ['sheetUrl', 'folderUrl'].forEach(function (k) { if (c[k] && !GOOGLE_URL.test(String(c[k]))) c[k] = ''; });
  c.caseId = String(c.caseId || '').replace(/[^A-Za-z0-9-]/g, '').slice(0, 60);
  if (c.kind === 'compromise') c.email = validEmail_(c.email);
  c.ips = (c.ips || []).filter(function (ip) { try { validIp_(ip); return true; } catch (e) { return false; } });
  c.affected = (c.affected || []).filter(function (a) { try { a.email = validEmail_(a && a.email); return true; } catch (e) { return false; } });
  c.decisions = c.decisions && typeof c.decisions === 'object' ? c.decisions : {};
  c.checks = c.checks && typeof c.checks === 'object' ? c.checks : {};
  return c;
}

function readState_(sheetId) {
  var cache = CacheService.getScriptCache(), hit = cache.get('case:' + sheetId);
  if (hit) {
    // The shared cache must not let an analyst read a case Sheet they cannot open: check access once per 6 hours.
    var uc = CacheService.getUserCache();
    if (!uc.get('ok:' + sheetId)) { ss_(sheetId); uc.put('ok:' + sheetId, '1', 21600); }
    return sanitizeState_(JSON.parse(hit), sheetId);
  }
  var sh = ss_(sheetId).getSheetByName(STATE_TAB);
  try { CacheService.getUserCache().put('ok:' + sheetId, '1', 21600); } catch (e) {}
  if (!sh || sh.getLastRow() < 1) return null;
  // Each chunk starts with ~ so Sheets never treats it as a formula or number.
  var json = sh.getRange(1, 1, sh.getLastRow(), 1).getValues().map(function (r) { return String(r[0]).charAt(0) === '~' ? String(r[0]).slice(1) : ''; }).join('');
  if (!json) return null;
  if (json.length < 45000) cache.put('case:' + sheetId, json, 21600);
  return sanitizeState_(JSON.parse(json), sheetId);
}

function writeState_(c) {
  var ss = ss_(c.sheetId), sh = ss.getSheetByName(STATE_TAB);
  if (!sh) {
    sh = ss.insertSheet(STATE_TAB); sh.hideSheet();
    try { sh.protect().setDescription('Working state for the remediation tool. Do not edit.').setWarningOnly(true); } catch (e) {}
  }
  var json = JSON.stringify(c), rows = [];
  for (var i = 0; i < json.length; i += STATE_CHUNK) rows.push(['~' + json.slice(i, i + STATE_CHUNK)]);
  var used = sh.getLastRow(); if (used > rows.length) sh.getRange(rows.length + 1, 1, used - rows.length, 1).clearContent();
  sh.getRange(1, 1, rows.length, 1).setNumberFormat('@').setValues(rows);
  var cache = CacheService.getScriptCache();
  if (json.length < 45000) cache.put('case:' + c.sheetId, json, 21600); else cache.remove('case:' + c.sheetId);
}

function setPointer_(c) {
  PropertiesService.getUserProperties().setProperty(CASE_KEYS[kind_(c.kind)], JSON.stringify({ ptr: 1, caseId: c.caseId, sheetId: c.sheetId }));
}
function clearPointer_(kind) { PropertiesService.getUserProperties().deleteProperty(CASE_KEYS[kind_(kind)]); }

/** The case this analyst is working on in a workflow, or null. Moves a case saved by an older build into the new storage. */
function getCase_(kind) {
  kind = kind_(kind);
  var raw = PropertiesService.getUserProperties().getProperty(CASE_KEYS[kind]);
  if (!raw) return null;
  var p = JSON.parse(raw), c;
  if (!p.ptr) {
    c = p; c.status = c.status || 'open'; c.lead = c.lead || c.openedBy || me_(); c.support = c.support || []; c.rev = 0;
    writeState_(c); indexUpsert_(c, true); setPointer_(c);
    log_(c, 'Case', 'Moved to team case storage', 'Upgraded from an earlier build');
    return c;
  }
  try { c = readState_(p.sheetId); } catch (e) { c = null; }
  if (!c || c.status === 'closed') { clearPointer_(kind); return null; }
  return c;
}

/**
 * Saves a case. A short script lock plus a revision number stop two analysts from overwriting each other:
 * if the case changed since it was read, nothing is saved and the analyst is asked to reload it.
 */
function saveCase_(c, forceIndex) {
  var lock = LockService.getScriptLock();
  if (!lock.tryLock(15000)) throw new Error('The case is busy (another analyst is saving). Try again in a moment.');
  try {
    var cur = null;
    try { cur = readState_(c.sheetId); } catch (e) {}
    if (cur && (cur.rev || 0) !== (c.rev || 0)) throw new Error('Another analyst (' + (cur.updatedBy || 'unknown') + ') just updated this case, so your change was not saved. Open the case again from Cases and retry.');
    var me = me_();
    c.rev = (c.rev || 0) + 1; c.updated = new Date().toISOString(); c.updatedBy = me;
    c.worked = c.worked || []; if (me && c.worked.indexOf(me) < 0) { c.worked.push(me); forceIndex = true; }
    c.status = c.status || 'open';
    var stale = !c.indexed || Date.now() - new Date(c.indexed).getTime() > 600000;
    if (forceIndex || stale) c.indexed = c.updated;
    writeState_(c);
    if (forceIndex || stale) indexUpsert_(c, true);
  } finally { lock.releaseLock(); }
  return c;
}

/* ---------- Case index ---------- */
function indexStore_() { return teamMode_() ? props_() : PropertiesService.getUserProperties(); }

function openIndex_(create) {
  var store = indexStore_(), id = store.getProperty('CASE_INDEX_ID'), ss = null;
  if (id) { try { ss = ss_(id); } catch (e) { ss = null; } }
  if (ss || !create) return ss;
  ss = SpreadsheetApp.create('Case index (CONFIDENTIAL)'); SS_OPEN[ss.getId()] = ss;
  var sh = ss.getActiveSheet().setName(INDEX_TAB);
  sh.getRange(1, 1, 1, INDEX_HEADERS.length).setValues([INDEX_HEADERS]).setFontWeight('bold');
  sh.setFrozenRows(1);
  if (teamMode_()) { try { DriveApp.getFileById(ss.getId()).moveTo(DriveApp.getFolderById(props_().getProperty('CASE_FOLDER_ID'))); } catch (e) { console.error('Index not filed: ' + e); } }
  store.setProperty('CASE_INDEX_ID', ss.getId());
  return ss;
}

/** Hours from when the incident was first reported (or the case was opened) to a later time, 1 decimal. */
function hoursFrom_(c, iso) {
  if (!iso) return '';
  var t0 = new Date(c.firstReported || c.opened).getTime(), t1 = new Date(iso).getTime();
  if (isNaN(t0) || isNaN(t1)) return '';
  return Math.max(0, Math.round((t1 - t0) / 360000) / 10);
}

function outcome_(c) {
  var d = c.decisions || {};
  if (c.kind === 'phish') {
    if (d.pMalicious === 'no') return 'False positive';
    if (d.pUnauthorized === 'yes') return 'Accounts compromised';
    if (d.pEntered === 'yes') return 'Information entered';
    if (d.pAccessed === 'yes') return 'Users interacted';
    if (d.pMalicious === 'yes') return 'Malicious';
    return '';
  }
  if (d.unauthorized === 'no') return 'Not a compromise';
  if (d.unauthorized === 'yes') return 'Compromise confirmed';
  return '';
}

/** "Country|Region" for each looked-up case IP, so the dashboard can count attack locations. No IPs or names. */
function geoText_(c) {
  var seen = {}, out = [];
  Object.keys(c.geo || {}).forEach(function (ip) {
    var g = c.geo[ip]; if (!g || !g.country) return;
    var k = String(g.country).replace(/[|;]/g, ' ') + '|' + String(g.region || '').replace(/[|;]/g, ' ');
    if (!seen[k]) { seen[k] = 1; out.push(k); }
  });
  return out.join('; ');
}

function indexRow_(c) {
  var aff = c.affected || [], geo = c.geo || {};
  return {
    'Account type': ACCT_TYPES[c.acctType] || '', 'First reported': c.firstReported ? new Date(c.firstReported) : '',
    'Contained': c.containedAt ? new Date(c.containedAt) : '', 'Hours to contain': hoursFrom_(c, c.containedAt),
    'Secured': c.securedAt ? new Date(c.securedAt) : '', 'Hours to secure': hoursFrom_(c, c.securedAt),
    'Message removed': c.removedAt ? new Date(c.removedAt) : '', 'Hours to remove': hoursFrom_(c, c.removedAt),
    'Outcome': outcome_(c),
    'Recipients': c.kind === 'phish' && c.recipients != null ? c.recipients : '',
    'Users who interacted': c.kind === 'phish' ? aff.length : '',
    'Entered information': c.kind === 'phish' ? aff.filter(function (a) { return a.entered === true; }).length : '',
    'Escalated to compromise': c.kind === 'phish' ? (c.linked || []).length : '',
    'Attack locations': geoText_(c),
    'Flagged attack IPs': Object.keys(geo).filter(function (ip) { return geo[ip] && geo[ip].flagged; }).length || '',
    'Case ID': c.caseId, 'Type': KIND_LABEL[c.kind] || c.kind, 'Status': c.status === 'closed' ? 'Closed' : 'Open',
    'Opened': c.opened ? new Date(c.opened) : '', 'Opened by': c.openedBy || '', 'Lead analyst': c.lead || c.openedBy || '',
    'Supporting analysts': (c.support || []).join(', '), 'Analysts who worked': (c.worked || []).join(', '),
    'Last updated': c.updated ? new Date(c.updated) : '', 'Last updated by': c.updatedBy || '',
    'Closed': c.closed ? new Date(c.closed) : '', 'Closed by': c.closedBy || '', 'Linked cases': (c.linked || []).join(', '),
    'Case Sheet': c.sheetUrl || '', 'Case folder': c.folderUrl || '', 'Sheet ID': c.sheetId
  };
}

/** Adds or updates the case's row, matching columns by header so new columns can be added later. Never blocks the caller. */
function indexUpsert_(c, quiet) {
  try {
    var sh = openIndex_(true).getSheetByName(INDEX_TAB);
    var head = sh.getRange(1, 1, 1, sh.getLastColumn()).getValues()[0];
    INDEX_HEADERS.forEach(function (h) { if (head.indexOf(h) < 0) { head.push(h); sh.getRange(1, head.length).setValue(h).setFontWeight('bold'); } });
    var data = indexRow_(c), row = head.map(function (h) { return data.hasOwnProperty(h) ? data[h] : null; });
    // Rows are matched by Sheet ID (falling back to case ID), so a case never overwrites another case's row.
    var n = sh.getLastRow(), at = -1, ks = head.indexOf('Sheet ID');
    var keys = n > 1 ? sh.getRange(2, 1, n - 1, head.length).getValues() : [];
    for (var i = 0; i < keys.length; i++) {
      if (keys[i][ks] ? keys[i][ks] === c.sheetId : keys[i][0] === c.caseId) { at = i + 2; break; }
    }
    if (at < 0) at = n + 1;
    var old = at <= n ? sh.getRange(at, 1, 1, head.length).getValues()[0] : [];
    row = row.map(function (v, j) { return v === null ? (old[j] !== undefined ? old[j] : '') : cell_(v); });
    sh.getRange(at, 1, 1, head.length).setValues([row]);
  } catch (e) {
    console.error('Case index not updated: ' + e);
    if (!quiet) throw e;
  }
}

function readIndex_() {
  var ss = openIndex_(false); if (!ss) return [];
  var sh = ss.getSheetByName(INDEX_TAB); if (!sh || sh.getLastRow() < 2) return [];
  var v = sh.getRange(1, 1, sh.getLastRow(), sh.getLastColumn()).getValues(), head = v[0];
  return v.slice(1).filter(function (r) { return r[0]; }).map(function (r) {
    var o = {}; head.forEach(function (h, j) { o[h] = r[j] instanceof Date ? r[j].toISOString() : r[j]; }); return o;
  });
}

/** Case rows for the Dashboard: case-level facts only (no account names, no IPs). */
function getDashboard() {
  var me = assertAnalyst_();
  var num = function (v) { return v === '' || v == null || isNaN(Number(v)) ? null : Number(v); };
  var rows = readIndex_().map(function (r) {
    return {
      caseId: r['Case ID'], kind: r['Type'] === KIND_LABEL.phish ? 'phish' : 'compromise', status: String(r['Status'] || '').toLowerCase() === 'closed' ? 'closed' : 'open',
      opened: r['Opened'], closed: r['Closed'], lead: r['Lead analyst'], support: r['Supporting analysts'], acctType: r['Account type'] || '',
      firstReported: r['First reported'], hContain: num(r['Hours to contain']), hSecure: num(r['Hours to secure']), hRemove: num(r['Hours to remove']),
      outcome: r['Outcome'] || '', recipients: num(r['Recipients']), interacted: num(r['Users who interacted']), entered: num(r['Entered information']),
      escalated: num(r['Escalated to compromise']), geo: String(r['Attack locations'] || ''), flaggedIps: num(r['Flagged attack IPs']), sheetUrl: r['Case Sheet'] || ''
    };
  });
  return { rows: rows, team: teamMode_(), generated: new Date().toISOString(), tz: tz_(), canRebuild: !teamMode_() || isSettingsAdmin_(me), indexUrl: (openIndex_(false) || { getUrl: function () { return ''; } }).getUrl() };
}

/**
 * Re-creates index rows from the case Sheets themselves (for example after rows were deleted by mistake).
 * Team mode: every Sheet in the case folder and its subfolders; settings admins only.
 * Otherwise: the analyst's own case Sheets found by name. Rows are matched by Sheet ID, so running it twice is safe.
 */
function rebuildIndex() {
  var me = assertAnalyst_();
  if (teamMode_() && !isSettingsAdmin_(me)) throw new Error('Only staff listed in the Script Property SETTINGS_ADMINS can rebuild the shared case index.');
  var began = Date.now(), ids = [], idxId = (openIndex_(true)).getId();
  if (teamMode_()) {
    var walk = function (folder, depth) {
      var files = folder.getFilesByType(MimeType.GOOGLE_SHEETS);
      while (files.hasNext()) ids.push(files.next().getId());
      if (depth < 3) { var subs = folder.getFolders(); while (subs.hasNext()) walk(subs.next(), depth + 1); }
    };
    walk(DriveApp.getFolderById(props_().getProperty('CASE_FOLDER_ID')), 0);
  } else {
    var it = DriveApp.searchFiles("'me' in owners and title contains 'remediation' and title contains 'CONFIDENTIAL' and mimeType = 'application/vnd.google-apps.spreadsheet' and trashed = false");
    while (it.hasNext()) ids.push(it.next().getId());
  }
  var done = 0, skipped = 0, stopped = false;
  for (var i = 0; i < ids.length; i++) {
    if (ids[i] === idxId) continue;
    if (Date.now() - began > 270000) { stopped = true; break; }
    var c = null;
    try { c = readState_(ids[i]); } catch (e) { c = null; }
    if (!c || !c.caseId) { skipped++; continue; }
    indexUpsert_(c, true); done++;
  }
  console.log('Case index rebuilt by ' + me + ': ' + done + ' case(s), ' + skipped + ' other Sheet(s) skipped' + (stopped ? ', stopped for time' : ''));
  return { updated: done, skipped: skipped, stopped: stopped };
}

/** Lists open cases and cases closed in the last 30 days, for the Cases page. */
function listCases() {
  var me = assertAnalyst_(), cut = Date.now() - 30 * 864e5;
  var rows = readIndex_().map(function (r) {
    return { caseId: r['Case ID'], kind: r['Type'] === KIND_LABEL.phish ? 'phish' : 'compromise', status: String(r['Status']).toLowerCase(),
      opened: r['Opened'], openedBy: r['Opened by'], lead: r['Lead analyst'], support: r['Supporting analysts'],
      updated: r['Last updated'], updatedBy: r['Last updated by'], closed: r['Closed'], linked: r['Linked cases'], sheetUrl: r['Case Sheet'] };
  });
  var cur = { compromise: '', phish: '' };
  ['compromise', 'phish'].forEach(function (k) { var raw = PropertiesService.getUserProperties().getProperty(CASE_KEYS[k]); if (raw) { try { cur[k] = JSON.parse(raw).caseId || ''; } catch (e) {} } });
  return {
    team: teamMode_(), me: me, current: cur, analysts: analysts_(),
    open: rows.filter(function (r) { return r.status !== 'closed'; }).sort(function (a, b) { return String(b.opened).localeCompare(String(a.opened)); }),
    closed: rows.filter(function (r) { return r.status === 'closed' && new Date(r.closed).getTime() > cut; }).sort(function (a, b) { return String(b.closed).localeCompare(String(a.closed)); }).slice(0, 50)
  };
}

/** Makes a case from the index the one this analyst is working on in its workflow. */
function selectCase(caseId) {
  assertAnalyst_();
  var row = readIndex_().filter(function (r) { return r['Case ID'] === caseId; })[0];
  if (!row) throw new Error('That case is not in the case index.');
  var c;
  try { c = readState_(row['Sheet ID']); }
  catch (e) { throw new Error('You cannot open this case\'s Sheet. It may be outside the case folder, or you may not have access. Ask the lead analyst (' + (row['Lead analyst'] || row['Opened by']) + ').'); }
  if (!c) throw new Error('This case has no saved state. It may have been opened with an older build; ask ' + (row['Opened by'] || 'its owner') + ' to open the tool once.');
  if (c.caseId !== caseId) throw new Error('The case index row does not match its case Sheet. Ask a settings admin to run Rebuild index.');
  if (teamMode_() && !inCaseFolder_(row['Sheet ID'])) throw new Error('This case Sheet is not in the case folder, so it was not opened. Ask a settings admin to check the Case index.');
  if (c.status === 'closed') throw new Error('This case is closed. Its Sheet is the record.');
  setPointer_(c);
  return { kind: c.kind, c: c };
}

/** True if the file is in the case folder or a subfolder up to three levels down. */
function inCaseFolder_(fileId) {
  var root = props_().getProperty('CASE_FOLDER_ID');
  if (!root) return false;
  var queue = [], it = DriveApp.getFileById(fileId).getParents();
  while (it.hasNext()) queue.push({ f: it.next(), d: 0 });
  while (queue.length) {
    var q = queue.shift();
    if (q.f.getId() === root) return true;
    if (q.d < 3) { var up = q.f.getParents(); while (up.hasNext()) queue.push({ f: up.next(), d: q.d + 1 }); }
  }
  return false;
}

/** Sets the lead analyst and supporting analysts. Both must be on ALLOWED_ANALYSTS. */
function setCaseTeam(input, kind) {
  assertAnalyst_();
  var c = requireCase_(kind), list = analysts_();
  var lead = String(input.lead || '').trim().toLowerCase();
  if (list.indexOf(lead) < 0) throw new Error('The lead analyst must be on the analyst list.');
  var support = [];
  (input.support || []).forEach(function (e) { e = String(e || '').trim().toLowerCase(); if (!e || e === lead || support.indexOf(e) >= 0) return; if (list.indexOf(e) < 0) throw new Error(e + ' is not on the analyst list.'); support.push(e); });
  var before = 'lead ' + (c.lead || '') + '; supporting ' + (c.support || []).join(', ');
  c.lead = lead; c.support = support;
  saveCase_(c, true);
  setSummary_(c, 'Lead analyst', lead); setSummary_(c, 'Supporting analysts', support.join(', '));
  log_(c, 'Case', 'Updated case team', 'Was: ' + before + '. Now: lead ' + lead + '; supporting ' + support.join(', '), 'OK', c.kind === 'phish' ? c.sender : '');
  return c;
}

/** Adds the signed-in analyst as a supporting analyst. */
function joinCase(kind) {
  var me = assertAnalyst_(), c = requireCase_(kind);
  if (c.lead === me || (c.support || []).indexOf(me) >= 0) return c;
  return setCaseTeam({ lead: c.lead || c.openedBy, support: (c.support || []).concat([me]) }, kind);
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
    var sh = ss_(c.sheetId).getSheetByName('Action log');
    sh.appendRow(cells_([new Date(), Session.getActiveUser().getEmail(), step, action, account || c.email || '', detail || '', result || 'OK']));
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

/* ---------------- Settings ---------------- */

/** Settings can be changed only by analysts listed in SETTINGS_ADMINS. Fails closed. */
function isSettingsAdmin_(me) { return csv_('SETTINGS_ADMINS').indexOf(String(me || '').toLowerCase()) >= 0; }

var MAX_KNOWN_IPS = 25;

/** Parses "a.b.c.d", "a.b.c.d/nn", an IPv6 address or "ipv6/nn" into a matcher. Throws on bad input. */
function parseNet_(text) {
  var t = String(text || '').trim().toLowerCase(), parts = t.split('/');
  if (parts.length > 2) throw new Error('Not a valid IP address or range: ' + text);
  var bits = ipBits_(parts[0]);
  if (!bits) throw new Error('Not a valid IP address or range: ' + text);
  var max = bits.length, len = parts.length === 2 ? Number(parts[1]) : max;
  if (!/^\d+$/.test(String(len)) || len < (max === 32 ? 8 : 16) || len > max) throw new Error('The range size in ' + text + ' must be /' + (max === 32 ? '8' : '16') + ' to /' + max + '.');
  return { text: parts[0] + (len < max ? '/' + len : ''), bits: bits, len: len };
}

/** Returns the address as a string of 0s and 1s (32 for IPv4, 128 for IPv6), or null. */
function ipBits_(ip) {
  ip = String(ip || '').trim().toLowerCase();
  if (/^(\d{1,3}\.){3}\d{1,3}$/.test(ip)) {
    var o = ip.split('.').map(Number);
    if (o.some(function (n) { return n > 255; })) return null;
    return o.map(function (n) { return ('00000000' + n.toString(2)).slice(-8); }).join('');
  }
  if (!/^[0-9a-f:]+$/.test(ip) || ip.indexOf(':') < 0 || (ip.match(/::/g) || []).length > 1) return null;
  var halves = ip.split('::'), head = halves[0] ? halves[0].split(':') : [], tail = halves.length > 1 && halves[1] ? halves[1].split(':') : [];
  var fill = halves.length > 1 ? 8 - head.length - tail.length : 0;
  if (fill < 0 || (halves.length === 1 && head.length !== 8)) return null;
  var groups = head.concat(new Array(fill + 1).join('0,').split(',').slice(0, fill), tail);
  if (groups.length !== 8 || groups.some(function (g) { return !/^[0-9a-f]{1,4}$/.test(g); })) return null;
  return groups.map(function (g) { return ('0000000000000000' + parseInt(g, 16).toString(2)).slice(-16); }).join('');
}

function knownIps_() {
  try {
    var list = JSON.parse(props_().getProperty('KNOWN_IPS') || '[]');
    return Array.isArray(list) ? list.filter(function (k) { return k && k.ip; }) : [];
  } catch (e) { return []; }
}

/** The label of the district IP or range that contains ip, or ''. */
function districtIpLabel_(ip) {
  var b = ipBits_(ip); if (!b) return '';
  var list = knownIps_();
  for (var i = 0; i < list.length; i++) {
    try { var n = parseNet_(list[i].ip); if (n.bits.length === b.length && b.slice(0, n.len) === n.bits.slice(0, n.len)) return list[i].label || 'District IP'; } catch (e) {}
  }
  return '';
}

function districtName_() { return String(props_().getProperty('DISTRICT_NAME') || '').trim(); }
var HEADER_COLORS = ['blue', 'green', 'purple', 'orange', 'red', 'teal', 'pink', 'gray'];
function casePrefix_() { var p = String(props_().getProperty('CASE_PREFIX') || '').trim().toUpperCase(); return /^[A-Z0-9]{2,8}$/.test(p) ? p : ''; }
function validColor_(c) { return HEADER_COLORS.indexOf(c) >= 0 || /^#[0-9a-f]{6}$/.test(c); }
function headerColor_() { var c = String(props_().getProperty('HEADER_COLOR') || '').toLowerCase(); return validColor_(c) ? c : ''; }
/** Builds a case ID such as XYZ-PHISH-20261212-0930 (prefix only when set). */
/** A new case ID. Two cases opened in the same minute get -2, -3, ... so IDs stay unique across the team. */
function newCaseId_(type) {
  var p = casePrefix_(), base = (p ? p + '-' : '') + type + '-' + Utilities.formatDate(new Date(), tz_(), 'yyyyMMdd-HHmm');
  var taken = {};
  try { readIndex_().forEach(function (r) { taken[r['Case ID']] = 1; }); } catch (e) {}
  var id = base, n = 2;
  while (taken[id]) id = base + '-' + (n++);
  return id;
}
/** Warns when the signed-in account's domain is not one this console manages (ALLOWED_DOMAINS). */
function domainCheck_(me) {
  var allowed = csv_('ALLOWED_DOMAINS'), dom = String(me || '').split('@')[1] || '';
  return { domain: dom, allowed: allowed, mismatch: !!(allowed.length && dom && allowed.indexOf(dom) < 0) };
}

/** Accepts a Drive folder link or a bare folder ID. */
function folderId_(raw) {
  raw = String(raw || '').trim();
  var m = raw.match(/\/folders\/([A-Za-z0-9_-]{10,})/) || raw.match(/[?&]id=([A-Za-z0-9_-]{10,})/);
  if (m) return m[1];
  if (/^[A-Za-z0-9_-]{10,}$/.test(raw)) return raw;
  throw new Error('Paste the link to a Google Drive folder (it contains /folders/) or the folder ID.');
}

function folderInfo_(id) {
  if (!id) return null;
  try { var f = DriveApp.getFolderById(id); return { id: id, name: f.getName(), url: f.getUrl(), ok: true }; }
  catch (e) { return { id: id, ok: false, error: 'You cannot open this folder (' + e.message + '). Ask the folder owner for Editor access, or Contributor access on a shared drive.' }; }
}

/** True when a settings admin turned on automatic IP lookup for the Sign-in alerts page. Off unless set. */
function alertAutoLookup_() { return props_().getProperty('ALERT_AUTO_LOOKUP') === 'on'; }

function getSettings() {
  var me = assertAnalyst_(), p = props_();
  var states = Object.keys(US_STATES).sort().map(function (k) { return [k, US_STATES[k]]; });
  return {
    canEdit: isSettingsAdmin_(me),
    caseFolder: folderInfo_(p.getProperty('CASE_FOLDER_ID') || ''),
    subfolders: p.getProperty('CASE_SUBFOLDERS') !== 'off',
    alertAutoLookup: alertAutoLookup_(),
    homeState: String(p.getProperty('HOME_STATE') || '').toUpperCase(), states: states,
    guideUrl: p.getProperty('GUIDE_URL') || '',
    districtName: districtName_(), knownIps: knownIps_(), casePrefix: casePrefix_(), headerColor: headerColor_(), colors: HEADER_COLORS,
    lastChange: p.getProperty('SETTINGS_LAST_CHANGE') || '',
    domainCheck: domainCheck_(me),
    status: { analysts: csv_('ALLOWED_ANALYSTS').length, admins: csv_('SETTINGS_ADMINS').length,
              domains: csv_('ALLOWED_DOMAINS'), ipLookup: !!p.getProperty('PROXYCHECK_KEY') }
  };
}

/** input: { caseFolder, subfolders, homeState, guideUrl } */
function saveSettings(input) {
  var me = assertAnalyst_();
  if (!isSettingsAdmin_(me)) throw new Error('Only staff listed in the Script Property SETTINGS_ADMINS can change settings.');
  var p = props_(), changed = [];
  // Check every value first, so a bad entry changes nothing.
  var rawFolder = String(input.caseFolder || '').trim(), folderId = '';
  if (rawFolder) {
    folderId = folderId_(rawFolder);
    var info = folderInfo_(folderId);
    if (!info.ok) throw new Error(info.error);
  }
  var sub = input.subfolders ? 'on' : 'off';
  var auto = input.alertAutoLookup === undefined ? alertAutoLookup_() : !!input.alertAutoLookup;
  var code = String(input.homeState || '').trim().toUpperCase();
  if (code && !US_STATES[code]) throw new Error('Choose a US state for the home state.');
  var name = String(input.districtName || '').replace(/[<>"]/g, '').replace(/\s+/g, ' ').trim();
  if (name.length > 80) throw new Error('Keep the district name to 80 characters or fewer.');
  var prefix = String(input.casePrefix || '').replace(/[\s-]+/g, '').toUpperCase();
  if (prefix && !/^[A-Z0-9]{2,8}$/.test(prefix)) throw new Error('The case ID prefix must be 2 to 8 letters or digits, such as XYZ.');
  var color = String(input.headerColor || '').trim().toLowerCase();
  if (color && !validColor_(color)) throw new Error('Choose a header colour from the list, or a custom colour such as #1a5c2e.');
  var kips = [], seenNet = {};
  (input.knownIps || []).forEach(function (k) {
    var ipText = String((k && k.ip) || '').trim(), label = String((k && k.label) || '').replace(/[<>"]/g, '').replace(/\s+/g, ' ').trim().slice(0, 40);
    if (!ipText && !label) return;
    if (!ipText) throw new Error('Enter the IP address for "' + label + '", or clear its label.');
    var n = parseNet_(ipText);
    if (seenNet[n.text]) throw new Error(n.text + ' is listed twice.');
    seenNet[n.text] = 1; kips.push({ ip: n.text, label: label || 'District IP' });
  });
  if (kips.length > MAX_KNOWN_IPS) throw new Error('List at most ' + MAX_KNOWN_IPS + ' known IPs or ranges.');
  var g = String(input.guideUrl || '').trim();
  if (g && !/^https:\/\/(docs|sites|drive)\.google\.com\/[^\s"'<>]+$/.test(g)) throw new Error('The user guide link must start with https://docs.google.com, https://sites.google.com or https://drive.google.com.');

  if (folderId !== (p.getProperty('CASE_FOLDER_ID') || '')) changed.push(folderId ? 'case folder' : 'case folder cleared');
  if (folderId) p.setProperty('CASE_FOLDER_ID', folderId); else p.deleteProperty('CASE_FOLDER_ID');
  if (sub !== (p.getProperty('CASE_SUBFOLDERS') || 'on')) changed.push('subfolders ' + sub);
  p.setProperty('CASE_SUBFOLDERS', sub);
  if (auto !== alertAutoLookup_()) changed.push('automatic IP lookup on Sign-in alerts ' + (auto ? 'on' : 'off'));
  p.setProperty('ALERT_AUTO_LOOKUP', auto ? 'on' : 'off');
  if (code !== String(p.getProperty('HOME_STATE') || '').toUpperCase()) changed.push('home state');
  if (code) p.setProperty('HOME_STATE', code); else p.deleteProperty('HOME_STATE');
  if (prefix !== casePrefix_()) changed.push('case ID prefix');
  if (prefix) p.setProperty('CASE_PREFIX', prefix); else p.deleteProperty('CASE_PREFIX');
  if (color !== headerColor_()) changed.push('header colour');
  if (color) p.setProperty('HEADER_COLOR', color); else p.deleteProperty('HEADER_COLOR');
  if (name !== districtName_()) changed.push('district name');
  if (name) p.setProperty('DISTRICT_NAME', name); else p.deleteProperty('DISTRICT_NAME');
  if (JSON.stringify(kips) !== JSON.stringify(knownIps_())) changed.push('known district IPs');
  if (kips.length) p.setProperty('KNOWN_IPS', JSON.stringify(kips)); else p.deleteProperty('KNOWN_IPS');
  if (g !== (p.getProperty('GUIDE_URL') || '')) changed.push('user guide link');
  if (g) p.setProperty('GUIDE_URL', g); else p.deleteProperty('GUIDE_URL');
  if (changed.length) p.setProperty('SETTINGS_LAST_CHANGE', Utilities.formatDate(new Date(), tz_(), 'yyyy-MM-dd HH:mm') + ' by ' + me + ' (' + changed.join(', ') + ')');
  return getSettings();
}

/**
 * Files a new case Sheet in the case folder (and its own subfolder) when one is set.
 * Never blocks a case: on any problem the Sheet stays in the analyst's My Drive and a warning is returned.
 */
function fileCase_(ss, caseId, label) {
  var id = props_().getProperty('CASE_FOLDER_ID');
  if (!id) return {};
  try {
    var folder = DriveApp.getFolderById(id);
    if (props_().getProperty('CASE_SUBFOLDERS') !== 'off') folder = folder.createFolder(caseId + ' ' + label);
    DriveApp.getFileById(ss.getId()).moveTo(folder);
    return { folderId: folder.getId(), folderUrl: folder.getUrl() };
  } catch (e) {
    return { folderWarning: 'The case Sheet stayed in your My Drive because it could not be filed in the case folder (' + e.message + '). Check your access to the folder on the Settings page.' };
  }
}

/* ---------------- Bootstrap & case management ---------------- */

/** Optional Script Property GUIDE_URL: link to the Google Doc copy of the user guide. */
function guideUrl_() {
  var u = String(props_().getProperty('GUIDE_URL') || '').trim();
  return /^https:\/\/(docs|sites|drive)\.google\.com\/[^\s"'<>]+$/.test(u) ? u : '';
}

function logFiling_(c) {
  if (c.folderUrl) { setSummary_(c, 'Case folder', c.folderUrl); log_(c, 'Case', 'Filed in case folder', c.folderUrl, 'OK', c.kind === 'phish' ? c.sender : ''); }
  if (c.folderWarning) log_(c, 'Case', 'Could not file in case folder', c.folderWarning, 'Warning', c.kind === 'phish' ? c.sender : '');
}

/** Optional "first reported" time: empty, or a valid time not in the future and within the last two years. */
function firstReported_(v) {
  if (!v) return '';
  var d = new Date(v);
  if (isNaN(d) || d.getTime() > Date.now() + 300000 || d.getTime() < Date.now() - 730 * 864e5) throw new Error('Enter a valid first reported time (not in the future).');
  return d.toISOString();
}
function acctType_(v) {
  v = String(v || '').toLowerCase();
  if (v && !ACCT_TYPES[v]) throw new Error('Choose Student, Staff or Other for the account type.');
  return v;
}
/** Records the first containment action (sign out, password reset, suspend) for response-time reporting. */
function markContained_(c) {
  if (c.containedAt) return;
  try { c.containedAt = new Date().toISOString(); saveCase_(c, true); } catch (e) { console.error('Containment time not saved: ' + e); }
}

function getBootstrap() {
  var me = assertAnalyst_();
  var home; try { home = homeState_(); } catch (e) { home = { code: '', name: '', error: e.message }; }
  var cf = null, fid = props_().getProperty('CASE_FOLDER_ID');
  if (fid) { cf = folderInfo_(fid); cf.subfolders = props_().getProperty('CASE_SUBFOLDERS') !== 'off'; }
  return { me: me, caseData: getCase_('compromise'), phishCase: getCase_('phish'), tz: tz_(), guideUrl: guideUrl_(), homeState: home, caseFolder: cf, districtName: districtName_(), knownIps: knownIps_(), headerColor: headerColor_(), casePrefix: casePrefix_(), domainCheck: domainCheck_(me), team: teamMode_(), analysts: analysts_(), theme: PropertiesService.getUserProperties().getProperty('THEME') || '', tourDone: !!PropertiesService.getUserProperties().getProperty('TOUR_DONE'), caseTourDone: !!PropertiesService.getUserProperties().getProperty('CASE_TOUR_DONE'), ipConfigured: !!props_().getProperty('PROXYCHECK_KEY') };
}

/**
 * input: { email, ips: [..], start: ISO string, end: ISO string, ticket: string }
 */
function openCase(input) {
  var me = assertAnalyst_();
  var email = validEmail_(input.email);
  var ips = (input.ips || []).map(validIp_);
  var start = new Date(input.start), end = input.end ? new Date(input.end) : new Date();
  if (isNaN(start) || isNaN(end) || start >= end) throw new Error('Enter a valid investigation window (start before end).');
  var firstRep = firstReported_(input.firstReported), acctType = acctType_(input.acctType);

  var caseId = newCaseId_('CASE');
  // File title holds no student/staff name; the account is recorded inside the restricted sheet only.
  var ss = SpreadsheetApp.create('Compromise remediation ' + caseId + ' (CONFIDENTIAL)');
  SS_OPEN[ss.getId()] = ss;
  var summary = ss.getActiveSheet().setName('Summary');
  var sumRows = [
    ['Case ID', caseId],
    ['Account', email],
    ['Ticket / reference', cell_(input.ticket || '')],
    ['Window start', start],
    ['Window end', end],
    ['Malicious IPs', ips.join(', ')],
    ['Opened by', me],
    ['Opened', new Date()],
    ['Lead analyst', me]
  ];
  if (firstRep) sumRows.push(['First reported', new Date(firstRep)]);
  if (acctType) sumRows.push(['Account type', ACCT_TYPES[acctType]]);
  summary.getRange(1, 1, sumRows.length, 2).setValues(sumRows);
  ss.insertSheet('Action log').appendRow(['Time', 'Analyst', 'Step', 'Action', 'Account', 'Detail', 'Result']);
  ss.insertSheet('Evidence').appendRow(['Saved', 'Analyst', 'Log', 'Event time', 'Actor', 'IP', 'Malicious IP', 'Events', 'Parameters (JSON)', 'IP lookup flags']);
  ss.insertSheet('Decisions').appendRow(['Time', 'Analyst', 'Question', 'Answer', 'Note']);
  ss.insertSheet('Notes').appendRow(['Time', 'Analyst', 'Section', 'Note']);
  ss.getSheets().forEach(function (s) { s.setFrozenRows(1); });

  var c = {
    kind: 'compromise', caseId: caseId, email: email, ips: ips, ticket: input.ticket || '',
    start: start.toISOString(), end: end.toISOString(),
    sheetId: ss.getId(), sheetUrl: ss.getUrl(),
    decisions: {}, checks: {}, opened: new Date().toISOString(), openedBy: me,
    status: 'open', lead: me, support: [], linked: [], firstReported: firstRep, acctType: acctType
  };
  var filed = fileCase_(ss, caseId, 'Compromised account');
  Object.keys(filed).forEach(function (k) { c[k] = filed[k]; });
  // Escalated from a phishing case ("Unauthorized access? Yes"): link the two cases both ways.
  var p = input.fromPhish ? getCase_('phish') : null; // only read when escalating from a phishing case
  var linked = !!(input.fromPhish && p && input.fromPhish === p.caseId);
  if (linked) c.linked = [p.caseId];
  var fa = input.fromAlert, alertNote = '';
  if (fa && ALERT_LABELS[fa.event] && !isNaN(new Date(fa.time))) {
    c.fromAlert = { event: fa.event, time: new Date(fa.time).toISOString() };
    alertNote = ALERT_LABELS[fa.event] + ' at ' + c.fromAlert.time + (fa.ip ? ' from ' + validIp_(fa.ip) : '');
  }
  saveCase_(c, true);
  setPointer_(c);
  log_(c, 'Case', 'Opened case', 'Window ' + c.start + ' to ' + c.end + '; IPs: ' + ips.join(', '));
  logFiling_(c);
  if (alertNote) log_(c, 'Case', 'Opened from sign-in alert', alertNote);
  if (linked) {
    log_(c, 'Case', 'Opened from phishing case', p.caseId);
    p.linked = (p.linked || []).concat([caseId]);
    try { saveCase_(p, true); } catch (e) { console.error('Phishing case link not saved: ' + e); }
    log_(p, 'Users who interacted', 'Escalated to compromise case', caseId, 'OK', email);
  }
  return c;
}

/**
 * Writes several label/value pairs on the Summary tab in one read and one write (adds rows for missing labels).
 * Every value written back passes through cell_, so text that was stored as plain text stays plain text.
 */
function setSummaries_(c, pairs) {
  var sh = ss_(c.sheetId).getSheetByName('Summary');
  var n = Math.max(sh.getLastRow(), 1), vals = sh.getRange(1, 1, n, 2).getValues(), changed = false;
  pairs.forEach(function (p) {
    for (var i = 0; i < vals.length; i++) if (vals[i][0] === p[0]) { vals[i][1] = p[1]; changed = true; return; }
    vals.push([p[0], p[1]]); changed = true;
  });
  if (!changed) return;
  sh.getRange(1, 1, vals.length, 2).setValues(vals.map(function (r) { return [cell_(r[0]), cell_(r[1])]; }));
}

/** Writes a value next to a label on the Summary tab (adds the row if the label is missing). */
function setSummary_(c, label, value) {
  var sh = ss_(c.sheetId).getSheetByName('Summary');
  var labels = sh.getRange(1, 1, Math.max(sh.getLastRow(), 1), 1).getValues();
  for (var i = 0; i < labels.length; i++) {
    if (labels[i][0] === label) { sh.getRange(i + 1, 2).setValue(cell_(value)); return; }
  }
  sh.appendRow([label, cell_(value)]);
}

function updateCaseWindow(input, kind) {
  assertAnalyst_();
  var c = requireCase_(kind);
  var ips = (input.ips || []).map(validIp_);
  var start = new Date(input.start), end = new Date(input.end);
  if (isNaN(start) || isNaN(end) || start >= end) throw new Error('Enter a valid investigation window.');
  var fr = input.hasOwnProperty('firstReported') ? firstReported_(input.firstReported) : c.firstReported || '';
  var at = input.hasOwnProperty('acctType') && c.kind !== 'phish' ? acctType_(input.acctType) : c.acctType || '';
  var windowChanged = c.start !== start.toISOString() || c.end !== end.toISOString() || (c.ips || []).join(',') !== ips.join(',');
  var detailsChanged = (c.firstReported || '') !== fr || (c.kind !== 'phish' && (c.acctType || '') !== at);
  if (!windowChanged && !detailsChanged) return c; // nothing to save (for example a second click on Save)
  c.ips = ips; c.start = start.toISOString(); c.end = end.toISOString(); c.firstReported = fr;
  if (c.kind !== 'phish') c.acctType = at;
  saveCase_(c, detailsChanged);
  var pairs = [['Window start', start], ['Window end', end], [c.kind === 'phish' ? 'Suspicious sign-in IPs' : 'Malicious IPs', ips.join(', ')]];
  if (detailsChanged) {
    pairs.push(['First reported', fr ? new Date(fr) : '']);
    if (c.kind !== 'phish') pairs.push(['Account type', ACCT_TYPES[at] || '']);
  }
  setSummaries_(c, pairs);
  log_(c, 'Case', 'Updated window / IPs', c.start + ' to ' + c.end + '; IPs: ' + ips.join(', '));
  return c;
}

function closeCase(kind) {
  var me = assertAnalyst_();
  var c = requireCase_(kind);
  c.status = 'closed'; c.closed = new Date().toISOString(); c.closedBy = me;
  saveCase_(c, true);
  setSummary_(c, 'Closed', new Date()); setSummary_(c, 'Closed by', me);
  log_(c, 'Case', 'Closed case', 'Case Sheet kept as record', 'OK', c.kind === 'phish' ? c.sender : '');
  clearPointer_(kind);
  return true;
}

function recordDecision(key, question, answer, note, kind) {
  assertAnalyst_();
  var c = requireCase_(kind);
  if (['yes', 'no', 'unsure', ''].indexOf(answer) < 0) throw new Error('Invalid answer.');
  c.decisions[key] = answer;
  var force = ['unauthorized', 'pMalicious', 'pAccessed', 'pEntered', 'pUnauthorized'].indexOf(key) >= 0;
  if (key === 'secured' && answer === 'yes' && !c.securedAt) { c.securedAt = new Date().toISOString(); force = true; }
  saveCase_(c, force);
  ss_(c.sheetId).getSheetByName('Decisions')
    .appendRow(cells_([new Date(), Session.getActiveUser().getEmail(), question, answer || '(cleared)', note || '']));
  return c;
}

function recordCheck(key, label, done, kind) {
  assertAnalyst_();
  var c = requireCase_(kind);
  c.checks[key] = !!done;
  var force = false;
  if (c.kind === 'phish' && key === 'pe2' && done && !c.removedAt) { c.removedAt = new Date().toISOString(); force = true; }
  saveCase_(c, force);
  log_(c, 'Checklist', done ? 'Completed' : 'Unchecked', label);
  return c;
}

function addNote(section, text, kind) {
  assertAnalyst_();
  var c = requireCase_(kind);
  text = String(text || '').slice(0, 5000);
  if (!text.trim()) throw new Error('Note is empty.');
  ss_(c.sheetId).getSheetByName('Notes')
    .appendRow(cells_([new Date(), Session.getActiveUser().getEmail(), section, text]));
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
  var items = [], pageToken = null, pages = 0, truncated = false, began = Date.now();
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
  console.log('getActivities ' + app + ': ' + pages + ' page(s), ' + items.length + ' event(s), ' + (Date.now() - began) + ' ms from Google');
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
      String(r.ipFlags || '').slice(0, 200)].map(function (v) { return typeof v === 'string' || typeof v === 'number' ? cell_(String(v)) : v; });
  });
  var sh = SpreadsheetApp.openById(c.sheetId).getSheetByName('Evidence');
  if (!sh.getRange(1, 10).getValue()) sh.getRange(1, 10).setValue('IP lookup flags'); // older case Sheets
  sh.getRange(sh.getLastRow() + 1, 1, values.length, values[0].length).setValues(values);
  log_(c, 'Evidence', 'Saved ' + values.length + ' ' + app + ' event(s) to Evidence tab', '');
  markEvidence_(c.kind, app, function (v) { return (Number(v) || 0) + values.length; });
  return values.length;
}

/** Remembers, in the case, which logs have evidence saved (or were marked "nothing to save"), for the step guide. */
function markEvidence_(kind, app, fn) {
  try {
    var f = getCase_(kind); if (!f) return;
    f.evid = f.evid || {}; f.evid[app] = fn(f.evid[app]);
    saveCase_(f);
  } catch (e) { console.error('Evidence mark not saved: ' + e); }
}

/** The analyst reviewed a log and found nothing worth saving. Recorded in the Action log so the decision is documented. */
function noEvidenceNeeded(app, kind) {
  assertAnalyst_();
  var c = requireCase_(kind);
  app = String(app || '').replace(/[<>"]/g, '').slice(0, 80);
  if (!app) throw new Error('Which log?');
  log_(c, 'Evidence', 'Nothing to save from the ' + app + ' log', 'Reviewed; no events saved to the Evidence tab');
  markEvidence_(c.kind, app, function (v) { return Number(v) > 0 ? v : 'none'; });
  return { ok: true };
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
    markContained_(c);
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
    markContained_(c);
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
    markContained_(c);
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

/**
 * Page load: the saved IP lookups for both open cases in one call, so the page asks once instead of once per case
 * type. Each entry carries the case's sheetId so the page ignores it if the case changed meanwhile.
 */
var THEME_CHOICES = ['auto', 'light', 'dark', 'contrast'];
/** Saves the analyst's own theme choice (Match my device, Light, Dark or High contrast) on their account. */
function setTheme(theme) {
  assertAnalyst_();
  theme = String(theme || '');
  if (THEME_CHOICES.indexOf(theme) < 0) throw new Error('Unknown theme.');
  PropertiesService.getUserProperties().setProperty('THEME', theme);
  return { theme: theme };
}

/** Records that the analyst finished or skipped the first-time tour, so it is not shown again automatically. */
function setTourDone(which) {
  assertAnalyst_();
  PropertiesService.getUserProperties().setProperty(which === 'case' ? 'CASE_TOUR_DONE' : 'TOUR_DONE', new Date().toISOString());
  return { ok: true };
}

function getIpIntelAll() {
  assertAnalyst_();
  var out = { configured: !!props_().getProperty('PROXYCHECK_KEY') };
  ['compromise', 'phish'].forEach(function (k) {
    var c = getCase_(k), sh = c && ss_(c.sheetId).getSheetByName(IP_SHEET);
    out[k] = c ? { sheetId: c.sheetId, intel: sh ? readIpSheet_(sh) : {} } : null;
  });
  return out;
}

function getIpIntel(kind) {
  assertAnalyst_();
  var c = getCase_(kind);
  if (!c) return { configured: !!props_().getProperty('PROXYCHECK_KEY'), intel: {} };
  var sh = ss_(c.sheetId).getSheetByName(IP_SHEET);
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
  var dist = ips.filter(function (ip) { return !known[ip] && districtIpLabel_(ip); });
  var priv = ips.filter(function (ip) { return !known[ip] && !districtIpLabel_(ip) && isPrivateIp_(ip); });
  var need = ips.filter(function (ip) { return !known[ip] && !districtIpLabel_(ip) && !isPrivateIp_(ip); });
  dist.forEach(function (ip) {
    known[ip] = { ip: ip, flags: [], country: '', region: '', city: '', provider: 'District: ' + districtIpLabel_(ip), proxy: '', type: 'District', source: 'not sent (known district IP)' };
    rows.push(known[ip]);
  });
  priv.forEach(function (ip) {
    known[ip] = { ip: ip, flags: ['Private network'], country: '', region: '', city: '', provider: '', proxy: '', type: 'Private', source: 'not sent (private address)' };
    rows.push(known[ip]);
  });
  var sent = 0;
  if (need.length) {
    var got = fetchIpIntel_(need); sent = got.sent;
    need.forEach(function (ip) { if (got.intel[ip]) { known[ip] = got.intel[ip]; rows.push(got.intel[ip]); } });
  }
  if (rows.length) {
    var values = rows.map(function (k) { return cells_([now, me, k.ip, k.flags.join(', '), k.country, k.region, k.city, k.provider, k.proxy, k.type, k.source]); });
    sh.getRange(sh.getLastRow() + 1, 1, values.length, IP_HEADERS.length).setValues(values);
    var flagged = rows.filter(function (k) { return k.flags.length && k.flags[0] !== 'Private network'; }).length;
    log_(c, 'IP lookup', 'Looked up ' + rows.length + ' IP(s); ' + flagged + ' flagged', sent ? 'Sent ' + sent + ' IP(s) to proxycheck.io' : (need.length ? 'Reused lookups from the last 6 hours' : 'No external lookup needed'));
  }
  var out = {};
  ips.forEach(function (ip) { if (known[ip]) out[ip] = known[ip]; });
  // Remember where the case's own (attacker) IPs are, for the Dashboard's attack locations. Country and region only.
  try {
    var fresh = getCase_(c.kind), changed = false;
    if (fresh) {
      fresh.geo = fresh.geo || {};
      (fresh.ips || []).forEach(function (ip) {
        var k = known[ip]; if (!k || !k.country || fresh.geo[ip]) return;
        fresh.geo[ip] = { country: k.country, region: k.region || '', flagged: (k.flags || []).some(function (f) { return /VPN|Proxy|TOR|Hosting/.test(f); }) };
        changed = true;
      });
      if (changed) saveCase_(fresh, true);
    }
  } catch (e) { console.error('Attack locations not saved: ' + e); }
  return out;
}

/**
 * Asks proxycheck.io about public, non-district IPs. Only the IP addresses are sent.
 * Answers are kept in the script cache for 6 hours (IP facts only, no names), so the same IP is not sent twice
 * when an analyst looks it up on Sign-in alerts and then in the case it opens.
 */
function fetchIpIntel_(need) {
  var cache = CacheService.getScriptCache(), out = {}, ask = [];
  need.forEach(function (ip) {
    var hit = null; try { hit = cache.get('wir.ip.v1.' + ip); } catch (e) {}
    if (hit) { try { out[ip] = JSON.parse(hit); return; } catch (e) {} }
    ask.push(ip);
  });
  if (!ask.length) return { intel: out, sent: 0 };
  var key = props_().getProperty('PROXYCHECK_KEY');
  if (!key) throw new Error('IP lookup is not set up. Add the Script Property PROXYCHECK_KEY (a proxycheck.io API key) after the district approves the service.');
  var resp;
  try {
    resp = UrlFetchApp.fetch('https://proxycheck.io/v2/?key=' + encodeURIComponent(key) + '&vpn=1&asn=1',
      { method: 'post', payload: { ips: ask.join(',') }, muteHttpExceptions: true });
  } catch (e) { throw new Error('Could not reach proxycheck.io: ' + e.message); }
  if (resp.getResponseCode() !== 200) throw new Error('proxycheck.io answered HTTP ' + resp.getResponseCode() + '.');
  var data = JSON.parse(resp.getContentText());
  if (data.status && data.status !== 'ok' && data.status !== 'warning') throw new Error('proxycheck.io: ' + (data.message || data.status));
  ask.forEach(function (ip) {
    if (!data[ip]) return;
    out[ip] = normalizeIp_(ip, data[ip]);
    try { cache.put('wir.ip.v1.' + ip, JSON.stringify(out[ip]), 21600); } catch (e) {}
  });
  return { intel: out, sent: ask.length };
}

/* ---------------- Sign-in alerts ----------------
 * Google's own sign-in alerts from the Login audit log for every account (Reports API, userKey "all").
 * Read only. An analyst can open a compromise case from an alert, filled in with the account, IP and time.
 */
var ALERT_EVENTS = ['suspicious_login', 'suspicious_login_less_secure_app', 'suspicious_programmatic_login', 'gov_attack_warning',
  'account_disabled_hijacked', 'account_disabled_password_leak', 'account_disabled_spamming', 'account_disabled_spamming_through_relay',
  'account_disabled_generic', '2sv_disable'];
var ALERT_LABELS = {
  suspicious_login: 'Suspicious sign-in', suspicious_login_less_secure_app: 'Suspicious sign-in (less secure app)',
  suspicious_programmatic_login: 'Suspicious programmatic sign-in', gov_attack_warning: 'Government-backed attack warning',
  account_disabled_hijacked: 'Account disabled: hijacked', account_disabled_password_leak: 'Account disabled: password leak',
  account_disabled_spamming: 'Account disabled: spamming', account_disabled_spamming_through_relay: 'Account disabled: spamming through relay',
  account_disabled_generic: 'Account disabled', '2sv_disable': '2-Step Verification turned off'
};
var ALERT_MAX_PER_TYPE = 500;

/** Sign-in alerts for every account over the last `days` days (1 to 180), newest first, with any open compromise case per account. */
function getSignInAlerts(days) {
  assertAnalyst_();
  days = Math.max(1, Math.min(180, Math.round(Number(days) || 30)));
  var startTime = new Date(Date.now() - days * 864e5).toISOString(), alerts = [], skipped = [], capped = [];
  ALERT_EVENTS.forEach(function (ev) {
    var token = null, n = 0;
    try {
      do {
        var opts = { startTime: startTime, eventName: ev, maxResults: Math.min(200, ALERT_MAX_PER_TYPE - n) };
        if (token) opts.pageToken = token;
        var r = AdminReports.Activities.list('all', 'login', opts);
        (r.items || []).slice(0, ALERT_MAX_PER_TYPE - n).forEach(function (it) {
          var p = {};
          (it.events || []).forEach(function (e) { if (e.name === ev) p = flattenParams_(e.parameters); });
          alerts.push({ time: it.id && it.id.time, email: String((it.actor && it.actor.email) || '').toLowerCase(), event: ev, label: ALERT_LABELS[ev] || ev,
            ip: it.ipAddress || '', loginType: String(p.login_type || ''), challenge: String(p.login_challenge_method || '') });
          n++;
        });
        token = r.nextPageToken;
      } while (token && n < ALERT_MAX_PER_TYPE);
      if (token) capped.push(ALERT_LABELS[ev] || ev);
    } catch (e) { skipped.push((ALERT_LABELS[ev] || ev) + ': ' + e.message); }
  });
  alerts.sort(function (a, b) { return String(b.time).localeCompare(String(a.time)); });
  return { alerts: alerts, skipped: skipped, capped: capped, days: days, checkedAt: new Date().toISOString(), cases: openCompromiseAccounts_(),
    autoLookup: alertAutoLookup_() && !!props_().getProperty('PROXYCHECK_KEY') };
}

/** account email -> case ID for open compromise cases the analyst can read. The index holds no account names, so each case's state is read. */
function openCompromiseAccounts_() {
  var out = {};
  readIndex_().filter(function (r) { return r['Type'] !== KIND_LABEL.phish && String(r['Status']).toLowerCase() !== 'closed' && r['Sheet ID']; })
    .slice(0, 40).forEach(function (r) {
      try { var c = readState_(r['Sheet ID']); if (c && c.email && c.status !== 'closed' && !out[c.email]) out[c.email] = c.caseId; } catch (e) {}
    });
  return out;
}

/**
 * IP lookup for Sign-in alerts, before any case exists. Same rules as case lookups: district and private
 * addresses are never sent, only IPs are sent. Nothing is written to a case Sheet.
 */
function lookupAlertIps(ips) {
  assertAnalyst_();
  homeState_();
  var seen = {}, out = {};
  ips = (ips || []).map(validIp_).filter(function (ip) { if (seen[ip]) return false; seen[ip] = true; return true; }).slice(0, 100);
  if (!ips.length) throw new Error('No IP addresses to look up.');
  var need = [];
  ips.forEach(function (ip) {
    var d = districtIpLabel_(ip);
    if (d) out[ip] = { ip: ip, flags: [], country: '', region: '', city: '', provider: 'District: ' + d, proxy: '', type: 'District', source: 'not sent (known district IP)' };
    else if (isPrivateIp_(ip)) out[ip] = { ip: ip, flags: ['Private network'], country: '', region: '', city: '', provider: '', proxy: '', type: 'Private', source: 'not sent (private address)' };
    else need.push(ip);
  });
  if (need.length) { var got = fetchIpIntel_(need).intel; Object.keys(got).forEach(function (ip) { out[ip] = got[ip]; }); }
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
  var messageId = cleanMessageId_(input.messageId), sender = cleanSender_(input.sender);
  var subject = String(input.subject || '').trim().slice(0, 300);
  if (!messageId && !sender && !subject) throw new Error('Enter the Message-ID, or at least the sender or subject, so the logs can be searched.');
  var start = new Date(input.start), end = input.end ? new Date(input.end) : new Date();
  if (isNaN(start) || isNaN(end) || start >= end) throw new Error('Enter a valid search window (start before end).');
  var firstRep = firstReported_(input.firstReported);

  var caseId = newCaseId_('PHISH');
  var ss = SpreadsheetApp.create('Phishing remediation ' + caseId + ' (CONFIDENTIAL)');
  SS_OPEN[ss.getId()] = ss;
  var sumRows = [
    ['Case ID', caseId],
    ['Case type', 'Phishing email'],
    ['Message-ID', cell_(messageId)],
    ['Sender', cell_(sender)],
    ['Subject', cell_(subject)],
    ['Ticket / reference', cell_(input.ticket || '')],
    ['Window start', start],
    ['Window end', end],
    ['Suspicious sign-in IPs', ''],
    ['Opened by', me],
    ['Opened', new Date()],
    ['Lead analyst', me]
  ];
  if (firstRep) sumRows.push(['First reported', new Date(firstRep)]);
  ss.getActiveSheet().setName('Summary').getRange(1, 1, sumRows.length, 2).setValues(sumRows);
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
    decisions: {}, checks: {}, opened: new Date().toISOString(), openedBy: me,
    status: 'open', lead: me, support: [], linked: [], firstReported: firstRep
  };
  var filed = fileCase_(ss, caseId, 'Phishing email');
  Object.keys(filed).forEach(function (k) { c[k] = filed[k]; });
  saveCase_(c, true);
  setPointer_(c);
  log_(c, 'Case', 'Opened phishing case', 'Window ' + c.start + ' to ' + c.end + (messageId ? '; Message-ID ' + messageId : ''), 'OK', sender);
  logFiling_(c);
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
 * Saves the phishing page URL (the portal the email links to) on the case.
 * Stored as plain text only; the tool never opens or fetches it.
 */
function setPhishUrl(url) {
  assertAnalyst_();
  var c = requireCase_('phish');
  url = String(url || '').trim();
  if (url && !/^https?:\/\/[^\s]+$/i.test(url)) throw new Error('Enter the full link, starting with http or https, with no spaces.');
  if (url.length > 2000) throw new Error('That link is too long (2,000 characters at most).');
  c.portalUrl = url;
  saveCase_(c);
  setSummary_(c, 'Phishing page URL', url);
  log_(c, 'Site takedown', url ? 'Saved phishing page URL' : 'Cleared phishing page URL', url, 'OK', '');
  return c;
}

/** Pulls a Google Drive file ID from a Docs, Sheets, Slides, Forms or Drive link, or accepts a bare ID. */
function driveFileId_(raw) {
  raw = String(raw || '').trim();
  if (/\/forms\/d\/e\//.test(raw)) throw new Error('This is a published Google Form link (/forms/d/e/…), which hides the file ID. Ask the form owner or find the form in Vault, open it in edit mode, and paste that link (it has /forms/d/ and no /e/).');
  var m = raw.match(/\/d\/([A-Za-z0-9_-]{10,})/) || raw.match(/[?&]id=([A-Za-z0-9_-]{10,})/) || raw.match(/\/folders\/([A-Za-z0-9_-]{10,})/);
  if (m) return m[1];
  if (/^[A-Za-z0-9_-]{10,}$/.test(raw)) return raw;
  throw new Error('Paste the Google Docs, Sheets, Slides, Forms or Drive link from the email. It contains /d/ followed by the file ID.');
}

/**
 * Who opened the linked Google file: the Gmail log in the Reports API records deliveries, not link clicks, but a
 * click on a Docs/Drive link shows up as a Drive "view" by that user. Reads the domain's Drive log for the file in
 * the case window. Only files owned by the district are in the district's Drive log.
 */
function searchFileViews(link) {
  assertAnalyst_();
  var c = requireCase_('phish');
  var id = driveFileId_(link), bad = {}, rows = [], pageToken = null, pages = 0, began = Date.now();
  // People often click days after delivery, so this search runs from the case start until now, not to the case end.
  var until = new Date().toISOString();
  (c.ips || []).forEach(function (ip) { bad[ip] = true; });
  try {
    do {
      var opts = { startTime: c.start, endTime: until, maxResults: 1000, filters: 'doc_id==' + id };
      if (pageToken) opts.pageToken = pageToken;
      var r = AdminReports.Activities.list('all', 'drive', opts);
      (r.items || []).forEach(function (a) { rows.push(toRow_(a, bad)); });
      pageToken = r.nextPageToken;
      pages++;
    } while (pageToken && pages < 10 && Date.now() - began < 120000);
  } catch (e) {
    throw new Error('Could not search the Drive log. ' + friendly_(e));
  }
  // Nothing found: check the analyst's own Drive events with no filter, to tell a filter problem from an event that
  // was never logged (file owned outside the district) or has not reached the log yet.
  var check = null, mode = 'filter';
  if (!rows.length) {
    check = ownDriveCheck_(id, c.start, until);
    if (check.matched) {
      // The analyst's own event is in the log but the filter missed it, so read every Drive event and match here.
      var hits = [];
      try {
        var sc = scanParallel_('drive', { start: c.start, end: until }, function (a) {
          if ((a.events || []).some(function (ev) { return flattenParams_(ev.parameters).doc_id === id; })) hits.push(toRow_(a, bad));
        }, began);
        rows = hits; mode = 'scan'; check.scanned = sc.scanned; check.scanComplete = !sc.truncated && !sc.stoppedForTime;
      } catch (e) { check.scanError = String(e && e.message || e).slice(0, 300); }
    }
  }
  var title = '', owner = '';
  rows.some(function (r) { return r.events.some(function (ev) { title = title || ev.params.doc_title || ''; owner = owner || ev.params.owner || ''; return title && owner; }); });
  if (c.fileId !== id) {
    try { var fresh = getCase_('phish'); if (fresh) { fresh.fileId = id; fresh.fileLink = String(link || '').trim().slice(0, 500); saveCase_(fresh); } }
    catch (e) { console.error('Linked file not saved on the case: ' + e); }
  }
  log_(c, 'Determine scope', 'Searched Drive log for the linked file', 'File ID ' + id + ': ' + rows.length + ' event(s)' + (check ? '; own-events check: ' + check.count + ' event(s), ' + check.matched + ' for this file' + (mode === 'scan' ? '; full scan used' : '') : ''), 'OK', '');
  return { fileId: id, title: String(title).slice(0, 200), owner: String(owner).toLowerCase(), rows: rows.slice(0, 3000), count: rows.length,
    truncated: !!pageToken, from: c.start, until: until, pulled: new Date().toISOString(), mode: mode, check: check };
}

/**
 * Reads the analyst's own Drive events (no filter) from the case start, or the last 3 days if later, until now.
 * Returns counts, the newest event time, whether any event is for the file, and the 8 newest events (name, title,
 * whether the ID matches). Only the analyst's own activity is read.
 */
function ownDriveCheck_(id, start, until) {
  var me = Session.getActiveUser().getEmail(), from = new Date(Math.max(new Date(start).getTime(), Date.now() - 3 * 86400000)).toISOString();
  var out = { from: from, until: until, count: 0, newest: '', matched: 0, recent: [], error: '' }, token = null, pages = 0;
  try {
    do {
      var opts = { startTime: from, endTime: until, maxResults: 1000 };
      if (token) opts.pageToken = token;
      var r = AdminReports.Activities.list(me, 'drive', opts);
      (r.items || []).forEach(function (a) {
        out.count++;
        var t = a.id && a.id.time || '';
        if (t > out.newest) out.newest = t;
        (a.events || []).forEach(function (ev) {
          var p = flattenParams_(ev.parameters), hit = p.doc_id === id;
          if (hit) out.matched++;
          if (out.recent.length < 8) out.recent.push({ time: t, name: ev.name || '', title: String(p.doc_title || '').slice(0, 80), match: hit });
        });
      });
      token = r.nextPageToken; pages++;
    } while (token && pages < 3);
  } catch (e) { out.error = friendly_(e).slice(0, 300); }
  return out;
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
  saveCase_(c, true);
  var label = { add: 'Added', remove: 'Removed', entered: 'Marked: entered information', notEntered: 'Marked: did not enter information' }[op];
  SpreadsheetApp.openById(c.sheetId).getSheetByName('Users who interacted')
    .appendRow(cells_([new Date(), Session.getActiveUser().getEmail(), email, label, op === 'entered' ? 'YES' : (op === 'notEntered' ? 'no' : '')]));
  log_(c, 'Users who interacted', label, '', 'OK', email);
  return c;
}

/** True if any flattened parameter whose name matches keyRe has a value that passes test. */
function paramMatch_(params, keyRe, test) {
  return Object.keys(params).some(function (k) { return keyRe.test(k) && test(String(params[k])); });
}

var SENDER_KEY = /(source\.address|from_header_address|(^|\.)from)$/;
/**
 * Some tenants' Gmail log has no sender field (a live test showed only message_info.* and event_info.* fields).
 * Then the sender address is looked for in any field of the event, for example the description.
 */
function senderMatch_(p, sender) {
  if (paramMatch_(p, SENDER_KEY, function (v) { return v.toLowerCase() === sender; })) return true;
  if (Object.keys(p).some(function (k) { return SENDER_KEY.test(k); })) return false;
  return Object.keys(p).some(function (k) { return String(p[k]).toLowerCase().indexOf(sender) >= 0; });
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
      var okS = !sender || senderMatch_(p, sender);
      var okT = !subj || paramMatch_(p, /(^|\.)subject$/, function (v) { return v.toLowerCase().indexOf(subj) >= 0; });
      return okS && okT;
    });
  };
}

var PHISH_SLICES = 6; // domain searches read this many slices of the window at the same time
var REPORTS_URL = 'https:' + '//admin.googleapis.com/admin/reports/v1/activity/users/all/applications/';

/**
 * Reads the domain-wide log for the case window in parallel: the window is cut into slices and one page of each
 * slice is fetched at the same time (UrlFetchApp.fetchAll with the analyst's own token, so Google applies the
 * analyst's own admin privileges). Events seen twice at a slice edge are skipped.
 */
function scanParallel_(app, c, onItem, began) {
  var t0 = new Date(c.start).getTime(), t1 = new Date(c.end).getTime();
  var n = Math.max(1, Math.min(PHISH_SLICES, Math.ceil((t1 - t0) / 1800000))), slices = [];
  for (var i = 0; i < n; i++) slices.push({ s: t0 + Math.round((t1 - t0) * i / n), e: t0 + Math.round((t1 - t0) * (i + 1) / n), token: null, done: false, oldest: null, tries: 0 });
  var auth;
  try { auth = { Authorization: 'Bearer ' + ScriptApp.getOAuthToken() }; } catch (e) { e.parallelUnavailable = true; throw e; }
  // Only events within a second of an inner slice edge can be returned twice, so only those are remembered.
  var edges = slices.slice(1).map(function (x) { return x.s; });
  var nearEdge = function (t) { return edges.some(function (e) { return Math.abs(t - e) <= 1000; }); };
  var seen = {}, scanned = 0, pages = 0, stoppedForTime = false, capped = false;
  while (true) {
    var live = slices.filter(function (x) { return !x.done; });
    if (!live.length) break;
    if (Date.now() - began > 240000) { stoppedForTime = true; break; } // stay inside the 6-minute Apps Script limit
    if (scanned >= PHISH_MAX_EVENTS) { capped = true; break; }
    var reqs = live.map(function (x) {
      return { url: REPORTS_URL + app + '?startTime=' + encodeURIComponent(new Date(x.s).toISOString()) + '&endTime=' + encodeURIComponent(new Date(x.e).toISOString()) +
        '&maxResults=1000' + (x.token ? '&pageToken=' + encodeURIComponent(x.token) : ''), headers: auth, muteHttpExceptions: true };
    });
    var resps;
    try { resps = UrlFetchApp.fetchAll(reqs); }
    catch (e) { if (!pages) e.parallelUnavailable = true; throw e; }
    var wait = false;
    resps.forEach(function (r, k) {
      var x = live[k], code = r.getResponseCode();
      if (code === 200) {
        var j = JSON.parse(r.getContentText()); pages++;
        (j.items || []).forEach(function (a) {
          var t = a.id && Date.parse(a.id.time);
          if (t && nearEdge(t)) { var key = a.id.time + '|' + a.id.uniqueQualifier; if (seen[key]) return; seen[key] = 1; }
          scanned++; onItem(a);
          if (t && (x.oldest === null || t < x.oldest)) x.oldest = t;
        });
        x.token = j.nextPageToken || null; x.done = !x.token; x.tries = 0;
      } else if ((code === 429 || code >= 500) && x.tries < 4) { x.tries++; wait = true; }
      else {
        var msg = ''; try { msg = JSON.parse(r.getContentText()).error.message; } catch (e2) { msg = String(r.getContentText()).slice(0, 200); }
        throw new Error('HTTP ' + code + ': ' + msg);
      }
    });
    if (wait) Utilities.sleep(2000); // Google asked us to slow down
  }
  // Events come newest first, so an unfinished slice has covered from its oldest event to its end.
  var covered = slices.reduce(function (sum, x) { return sum + (x.done ? x.e - x.s : (x.oldest ? x.e - Math.max(x.s, x.oldest) : 0)); }, 0);
  return { scanned: scanned, pages: pages, truncated: stoppedForTime || capped, stoppedForTime: stoppedForTime,
    coverage: t1 > t0 ? Math.min(100, Math.round(covered * 100 / (t1 - t0))) : 100, mode: 'parallel', slices: n, cap: PHISH_MAX_EVENTS };
}

/** The original one-page-at-a-time search, used when the parallel search is not available. */
function scanSequential_(app, c, onItem, began) {
  var pageToken = null, pages = 0, scanned = 0, stoppedForTime = false;
  do {
    var opts = { startTime: c.start, endTime: c.end, maxResults: 1000 };
    if (pageToken) opts.pageToken = pageToken;
    var r = AdminReports.Activities.list('all', app, opts);
    (r.items || []).forEach(function (a) { scanned++; onItem(a); });
    pageToken = r.nextPageToken;
    pages++;
    if (Date.now() - began > 240000) { stoppedForTime = !!pageToken; break; }
  } while (pageToken && pages < PHISH_MAX_PAGES);
  return { scanned: scanned, pages: pages, truncated: !!pageToken, stoppedForTime: stoppedForTime, coverage: null, mode: 'sequential', slices: 1, cap: PHISH_MAX_PAGES * 1000 };
}

/**
 * Determine scope: searches the domain-wide Gmail (or Calendar) audit log in the case window for events
 * about the case message. The Reports API has no message search, so every event in the window is read and
 * matched here; narrow the window to the hours around delivery for large domains.
 */
function searchPhish(app) {
  assertAnalyst_();
  var c = requireCase_('phish');
  if (['gmail', 'calendar'].indexOf(app) < 0) throw new Error('Unsupported log: ' + app);
  var match = phishMatcher_(c, app), bad = {};
  (c.ips || []).forEach(function (ip) { bad[ip] = true; });
  var rows = [], began = Date.now(), res, note = '';
  // Field names (never values) from the first events, to explain a search that finds nothing.
  var FIELD_SAMPLE = 3000, sampled = 0, withId = 0, withSender = 0, keyCount = {}, evCount = {};
  var onItem = function (a) {
    var row = toRow_(a, bad);
    if (sampled < FIELD_SAMPLE) {
      sampled++;
      var hasId = false, hasSender = false;
      row.events.forEach(function (ev) {
        evCount[ev.name] = (evCount[ev.name] || 0) + 1;
        Object.keys(ev.params).forEach(function (k) {
          var name = k.replace(/\[\d+\]/g, '[]'); keyCount[name] = (keyCount[name] || 0) + 1;
          if (/rfc2822_message_id$/.test(k)) hasId = true;
          if (SENDER_KEY.test(k)) hasSender = true;
        });
      });
      if (hasId) withId++;
      if (hasSender) withSender++;
    }
    if (match(row)) rows.push(row);
  };
  try {
    try { res = scanParallel_(app, c, onItem, began); }
    catch (e) {
      if (!e.parallelUnavailable) throw e;
      console.log('Parallel search not available, searching one page at a time: ' + e);
      note = 'The faster search is off because appsscript.json does not allow admin.googleapis.com. Replace the manifest with the delivered appsscript.json.';
      rows = []; res = scanSequential_(app, c, onItem, began);
    }
  } catch (e) {
    throw new Error('Could not search the ' + app + ' log. ' + friendly_(e));
  }
  rows.sort(function (a, b) { return String(b.time).localeCompare(String(a.time)); });
  var scanned = res.scanned, truncated = res.truncated;
  var top = function (o, n) { return Object.keys(o).sort(function (x, y) { return o[y] - o[x]; }).slice(0, n).map(function (k) { return [k.slice(0, 80), o[k]]; }); };
  var fields = { sampled: sampled, withMessageId: withId, withSender: withSender, keys: top(keyCount, 40), events: top(evCount, 12),
    searchedBy: c.messageId ? 'Message-ID' : [c.sender ? 'sender' : '', c.subject ? 'subject' : ''].filter(String).join(' and '),
    bySender: !c.messageId && !!c.sender };
  if (!rows.length) console.log('searchPhish ' + app + ' found nothing. Fields seen: ' + JSON.stringify(fields));
  if (app === 'gmail') {
    var who = {};
    rows.forEach(function (r) { if (r.actor) who[String(r.actor).toLowerCase()] = 1; });
    var nWho = Object.keys(who).length, partial = truncated;
    // Saved only when the count changed; the index picks it up on its next refresh (at most 10 minutes) or when the case closes.
    if (c.recipients !== nWho || !!c.recipientsPartial !== partial) {
      try { var fresh = getCase_('phish'); if (fresh) { fresh.recipients = nWho; fresh.recipientsPartial = partial; saveCase_(fresh); } }
      catch (e) { console.error('Recipient count not saved: ' + e); }
    }
  }
  console.log('searchPhish ' + app + ' (' + res.mode + ', ' + res.slices + ' slice(s)): ' + res.pages + ' page(s), ' + scanned + ' event(s), ' + rows.length + ' matched, ' +
    (res.coverage == null ? '' : res.coverage + '% of window, ') + (Date.now() - began) + ' ms in total');
  log_(c, 'Determine scope', 'Searched domain ' + app + ' log', scanned + ' event(s) read; ' + rows.length + ' matched' + (truncated ? '; stopped early' + (res.coverage == null ? '' : ' (' + res.coverage + '% of window)') : ''), 'OK', '');
  return { app: app, rows: rows.slice(0, 3000), matched: rows.length, scanned: scanned, truncated: truncated, stoppedForTime: res.stoppedForTime,
    coverage: res.coverage, mode: res.mode, cap: res.cap, note: note, fields: fields, pulled: new Date().toISOString() };
}
