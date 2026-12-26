# VESPER

هذا هو المشروع الكامل لتطبيق VESPER: مشروع Xcode، واجهة التطبيق، خادم الترخيص (VESPER License API)، لوحة الإدارة، خادم المحتوى VesperDash، وSDK.

## البنية

- `ThreeOneOSFive/views`: واجهات التطبيق ونظام التصميم.
- `ThreeOneOSFive/helpers`: خدمات الملفات والمشاريع والتفعيل والمزامنة والأمان (`VesperLicenseSDK.swift`, `LicenseManager.swift`, `VesperSecurity.swift`).
- `ThreeOneOSFive/Assets.xcassets`: الأيقونات والصور والخلفيات.
- `ThreeOneOSFive/Patches`: حزم patch المحلية.
- `ThreeOneOSFive/exploit` و`ThreeOneOSFive/kexploit`: ملفات الدعم الأصلية للمشروع.
- `ThreeOneOSFive.xcodeproj`: مشروع Xcode.
- `license-api/`: VESPER License API (Flask + SQLite + توقيع Ed25519) مع لوحة إدارة داكنة وشرح النشر في `license-api/DEPLOY.md`.
- `sdk/`: نسخة مستقلة من `VesperLicenseSDK.swift` مع شرح الدمج في `sdk/README.md`.
- `vesperdash/`: خادم المحتوى (catalog + patch sessions) الذي يستعمله التطبيق.
- `build_unsigned.sh`: بناء IPA غير موقّع على macOS.

## التفعيل والأمان

- التطبيق يتحقق من الترخيص مباشرة مع **VESPER License API** عبر `VesperLicenseSDK.verify`، والرد مقبول فقط إذا كان موقّعاً بـEd25519 (Signature V4) ومربوطاً بالترخيص والجهاز والطلب. المفتاح العام مثبّت داخل التطبيق وليس في `Info.plist`.
- **Double server**: التطبيق يقرأ `VesperLicenseServerURL` ثم `VesperLicenseServerFallbackURL`. ينتقل للسيرفر الثاني فقط عند خطأ شبكة أو 5xx/429/408؛ ولا يقبل أبداً رداً غير موقّع.
- **Anti-crack** (`VesperSecurity.swift` + `LicenseManager.swift`):
  - Anti-debug: `PT_DENY_ATTACH`، فحص `P_TRACED`، فحص اسم العملية الأب (debugserver / lldb / IDA / Frida / gdb / cycript)، ومتغيرات `DYLD_*`.
  - Anti-proxy: فحص إعدادات proxy في النظام (`CFNetworkCopySystemProxySettings`) ومتغيرات `HTTP_PROXY` / `HTTPS_PROXY` / `ALL_PROXY`.
  - Anti-IDA / Anti-Frida / Anti-Cycript / Anti-SSL-Kill-Switch: فحص الصور المحمّلة (`_dyld_image_name`) والملفات المشبوهة (frida-server, cycript, libfrida-gadget, debugserver...).
  - **Dead man switch**: عند كشف crack/debug/proxy/instrumentation، يمسح `LicenseManager` كل بيانات التفعيل من Keychain، يكتب قفل أمان دائم، ويوقف التفعيل حتى إعادة تثبيت التطبيق. الفحص يتكرر كل 1.5 ثانية وبعد كل عملية تحقق.
- **Anti-clone**: الترخيص المحفوظ مربوط بهوية التطبيق (bundle id + executable + version + build).
- بعد نجاح التحقق المباشر، يطلب التطبيق جلسة محتوى قصيرة العمر من VesperDash عبر `/api/client/session/sign` و`/bridge`. فشل جلسة المحتوى لا يلغي التفعيل لكنه يمنع تحميل patches عن بعد.

**تنبيه أمني:** أي قيم مضمّنة داخل IPA (Package Token وHMAC Secret) قابلة للاستخراج من طرف متمكّن. لا تكتبها في المستودع أو السجلات؛ استعمل GitHub Actions Secrets / المتغيرات وبدّلها إذا تسربت.

## البناء

يتطلب بناء IPA جهاز macOS مع Xcode. يحتاج `build_unsigned.sh` إلى:

- `VESPER_PACKAGE_TOKEN` (GitHub Actions secret) — من لوحة `license-api` عند إنشاء package.
- `VESPER_HMAC_SECRET` (GitHub Actions secret) — مع الـpackage.
- `VESPER_LICENSE_URL` (GitHub Actions variable) — رابط HTTPS للـVESPER License API، مثال `https://license.yourdomain.com`.
- `VESPER_LICENSE_URL_FALLBACK` (اختياري) — رابط HTTPS للسيرفر الثاني (double server).

```bash
./build_unsigned.sh
```

أو استخدم GitHub Actions عبر `.github/workflows/build.yml` بعد ضبط `VESPER_PACKAGE_TOKEN` و`VESPER_HMAC_SECRET` كـsecrets و`VESPER_LICENSE_URL` (و`VESPER_LICENSE_URL_FALLBACK` اختيارياً) كـvariables. يحقن السكربت القيم في `Info.plist` (`VesperLicenseServerURL`, `VesperLicenseServerFallbackURL`, `VesperPackageToken`, `VesperHMACSecret`) من دون طباعتها، وينتج `VESPER-Build-49-unsigned.ipa`.

## License API / SDK / تصدير المفاتيح

- API: راجع `license-api/README.md` و`license-api/DEPLOY.md`. يخدم اللوحة على `/` و`/admin`، ويوفر `/api/admin/licenses/export` لتصدير المفاتيح إلى ملف `.txt`.
- اللوحة: زر **Export .txt** في تبويب Licenses يصدّر المفاتيح المفلترة (package/status/search)، ونافذة إنشاء المفاتيح فيها **Download TXT**.
- SDK: راجع `sdk/README.md`. النسخة الأصلية داخل التطبيق في `ThreeOneOSFive/helpers/VesperLicenseSDK.swift`.
- بروتوكول الطلب: ترويسات `X-Vesper-Signature-Version: 3`, `X-Vesper-Timestamp`, `X-Vesper-Nonce`, `X-Vesper-Body-SHA256`, `X-Vesper-Signature` مع canonical `VESPER-API-SIGNATURE-V3`.
- بروتوكول الرد: توقيع Ed25519 canonical `VESPER-API-RESPONSE-SIGNATURE-V4` مع `response_signature_version: 4`.

## VesperDash (خادم المحتوى)

راجع `vesperdash/README.md`. إعداداته في `/etc/vesperdash.env`:
`VESPERDASH_LICENSE_API_URL`, `VESPERDASH_PACKAGE_TOKEN`, `VESPERDASH_HMAC_SECRET`, و`VESPERDASH_PACKAGE_PASSWORDS`.

## ملاحظات

- أرشيف الـSDK القديم (M3SB) تحيّد من المشروع. المشروع كامل دابا كيستعمل VESPER License API و`VesperLicenseSDK.swift`.
- `design-backups/` = نسخ تصميم قديمة غير مستعملة، ويمكن حذفها إذا أردت.
