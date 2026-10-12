// Local, static lists used by the rules. Edit here to tune rules without touching rule code.

export const SHORTENER_DOMAINS = Object.freeze([
  'bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'is.gd', 'ow.ly', 'buff.ly', 'rebrand.ly', 'cutt.ly',
  'shorturl.at', 'tiny.cc', 'rb.gy', 't.ly', 'lnkd.in', 'bit.do', 'v.gd', 's.id', 'amzn.to', 'fb.me',
  'tr.ee', 'soo.gd', 'qrco.de', 'ift.tt', 'adf.ly', 'shorte.st',
])

// Two-label public suffixes, so "shop.example.co.uk" is split correctly. Not a full Public Suffix List.
export const MULTI_PART_SUFFIXES = new Set([
  'co.uk', 'org.uk', 'ac.uk', 'gov.uk', 'me.uk', 'com.au', 'net.au', 'org.au', 'edu.au', 'gov.au',
  'co.in', 'net.in', 'org.in', 'ac.in', 'gov.in', 'edu.in', 'res.in', 'co.jp', 'ne.jp', 'or.jp', 'ac.jp',
  'com.br', 'net.br', 'org.br', 'com.cn', 'net.cn', 'org.cn', 'co.za', 'org.za', 'co.nz', 'org.nz',
  'com.mx', 'com.sg', 'com.hk', 'com.tr', 'com.ar', 'co.kr', 'or.kr', 'com.my', 'co.id', 'co.th',
  'com.pk', 'com.bd', 'com.ng', 'com.eg', 'com.sa', 'com.ua', 'com.ph', 'com.vn', 'co.il', 'co.ke',
])

// R07. Words about verifying identity or recovering credentials. Plain "login"/"signin"
// are intentionally NOT here: they are on almost every legitimate site.
export const CREDENTIAL_TERMS = new Set([
  'verify', 'verification', 'verified', 'validate', 'validation', 'confirm', 'confirmation',
  'password', 'passwd', 'passcode', 'otp', 'credential', 'credentials', 'authenticate',
  'authentication', 'unlock', 'suspended', 'recover', 'recovery', 'reactivate', 'kyc', 'refund',
])

// R09. Path words that usually start a file transfer (/download, /file, /install, /setup and close variants).
export const DOWNLOAD_TERMS = new Set([
  'download', 'downloads', 'dl', 'file', 'install', 'installer', 'setup', 'attachment', 'attachments',
])

// R10. extension -> plain-language description.
export const EXECUTABLE_EXTENSIONS = Object.freeze({
  exe: 'Windows program', msi: 'Windows installer', bat: 'Windows batch script', cmd: 'Windows command script',
  com: 'DOS/Windows program', scr: 'Windows screensaver program', pif: 'Windows program shortcut',
  ps1: 'PowerShell script', vbs: 'VBScript file', vbe: 'encoded VBScript file', js: 'JavaScript file',
  jse: 'encoded JavaScript file', wsf: 'Windows script file', hta: 'HTML application', jar: 'Java program',
  lnk: 'Windows shortcut', cpl: 'Control Panel item', reg: 'Windows registry script', apk: 'Android app package',
  xapk: 'Android app bundle', ipa: 'iOS app package', dmg: 'macOS disk image', pkg: 'macOS installer package',
  deb: 'Debian/Ubuntu package', rpm: 'Linux package', sh: 'shell script', run: 'Linux installer', bin: 'binary program',
  appimage: 'Linux application',
})
export const ARCHIVE_EXTENSIONS = Object.freeze({
  zip: 'ZIP archive', rar: 'RAR archive', '7z': '7-Zip archive', tar: 'TAR archive', gz: 'gzip archive',
  tgz: 'compressed TAR archive', bz2: 'bzip2 archive', xz: 'XZ archive', iso: 'disk image', img: 'disk image', cab: 'CAB archive',
})
// File-type groups used to describe a link's file name (never to judge it).
export const IMAGE_EXTENSIONS = new Set(['jpg', 'jpeg', 'png', 'gif', 'webp', 'bmp', 'svg'])
export const WEB_PAGE_EXTENSIONS = new Set(['html', 'htm', 'xhtml', 'php', 'asp', 'aspx', 'jsp'])
// Used to spot "invoice.pdf.exe" style double extensions.
export const DOCUMENT_EXTENSIONS = new Set(['pdf', 'doc', 'docx', 'xls', 'xlsx', 'ppt', 'pptx', 'txt', 'jpg', 'jpeg', 'png', 'gif'])
