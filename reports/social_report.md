# APK / Binary Analiz Raporu — Ömer Yiğit Sürücü

## Hedef Bilgisi / Target Info
- Paket / Package: `com.socialnet.app`
- Versiyon / Version: `2.4.1` (Code: `42`)
- Min SDK / Target SDK: `23` / `33`

## Risk Skoru / Risk Score: 74/100

## Bulgular / Findings

### [Yüksek] Dangerous Permission: CAMERA
- Konu / Area: `android.permission.CAMERA`
- Risk: The app requests a highly sensitive permission: android.permission.CAMERA.
TR: Uygulama yüksek derecede hassas bir izin istiyor: android.permission.CAMERA.
- Öneri / Remediation: Check if this permission is strictly necessary. Minimize usage.

### [Yüksek] Insecure Attribute: android:usesCleartextTraffic
- Konu / Area: `Attribute`
- Risk: Cleartext traffic (HTTP) allowed. Allows unencrypted HTTP traffic, vulnerable to MitM (Man-in-the-Middle) sniffing.
TR: Şifresiz trafik (HTTP) izin verilmiş. Şifrelenmemiş ağ iletişimine izin verir, MitM (ortadaki adam) dinlemelerine yol açar.
- Öneri / Remediation: Verify if android:usesCleartextTraffic can be set to safe default or overridden via Network Security Config.

### [Yüksek] Unprotected Exported Activity
- Konu / Area: `.ui.SplashActivity`
- Risk: The component .ui.SplashActivity is exported to other apps but has no permission protection.
TR: .ui.SplashActivity bileşeni dışa aktarılmış ancak herhangi bir izin koruması bulunmuyor.
- Öneri / Remediation: Set android:exported='false' if other apps do not need to call it. Otherwise, add android:permission attribute.

### [Yüksek] Unprotected Exported Activity
- Konu / Area: `.ui.DeepLinkActivity`
- Risk: The component .ui.DeepLinkActivity is exported to other apps but has no permission protection.
TR: .ui.DeepLinkActivity bileşeni dışa aktarılmış ancak herhangi bir izin koruması bulunmuyor.
- Öneri / Remediation: Set android:exported='false' if other apps do not need to call it. Otherwise, add android:permission attribute.

### [Orta] Moderate Permission: READ_CONTACTS
- Konu / Area: `android.permission.READ_CONTACTS`
- Risk: The app requests access to: android.permission.READ_CONTACTS.
TR: Uygulama erişim izni istiyor: android.permission.READ_CONTACTS.
- Öneri / Remediation: Limit access. Review if background operations can be avoided.

### [Orta] Moderate Permission: READ_EXTERNAL_STORAGE
- Konu / Area: `android.permission.READ_EXTERNAL_STORAGE`
- Risk: The app requests access to: android.permission.READ_EXTERNAL_STORAGE.
TR: Uygulama erişim izni istiyor: android.permission.READ_EXTERNAL_STORAGE.
- Öneri / Remediation: Limit access. Review if background operations can be avoided.

### [Orta] Moderate Permission: WRITE_EXTERNAL_STORAGE
- Konu / Area: `android.permission.WRITE_EXTERNAL_STORAGE`
- Risk: The app requests access to: android.permission.WRITE_EXTERNAL_STORAGE.
TR: Uygulama erişim izni istiyor: android.permission.WRITE_EXTERNAL_STORAGE.
- Öneri / Remediation: Limit access. Review if background operations can be avoided.

### [Orta] Configuration Issue: android:allowBackup
- Konu / Area: `Attribute`
- Risk: Backup enabled. App data can be extracted via ADB backup tool, leading to local data leakage.
TR: Yedekleme aktif. Uygulama verileri ADB backup ile dışarı çekilebilir, yerel veri sızıntısına yol açabilir.
- Öneri / Remediation: Evaluate data safety risks associated with android:allowBackup.

### [Orta] Web Deep Link Handler: https://socialnet.com
- Konu / Area: `Attribute`
- Risk: Activity .ui.DeepLinkActivity handles web deep links which can trigger app functions via links.
- Öneri / Remediation: Validate all incoming intent data parameters before processing. Implement App Links.

### [Orta] Exported Service with Permission
- Konu / Area: `.services.PushNotificationService`
- Risk: The component .services.PushNotificationService is exported and requires permission 'android.permission.BIND_JOB_SERVICE' to access.
TR: .services.PushNotificationService bileşeni dışa aktarılmış ve erişim için 'android.permission.BIND_JOB_SERVICE' izni gerektiriyor.
- Öneri / Remediation: Ensure this permission has a Signature or System level to block third-party access.

### [Düşük] Normal Permission: INTERNET
- Konu / Area: `android.permission.INTERNET`
- Risk: The app requests: android.permission.INTERNET.
TR: Uygulama izin istiyor: android.permission.INTERNET.
- Öneri / Remediation: Normal permission. No action required.

### [Düşük] Normal Permission: ACCESS_NETWORK_STATE
- Konu / Area: `android.permission.ACCESS_NETWORK_STATE`
- Risk: The app requests: android.permission.ACCESS_NETWORK_STATE.
TR: Uygulama izin istiyor: android.permission.ACCESS_NETWORK_STATE.
- Öneri / Remediation: Normal permission. No action required.

### [Düşük] Custom Scheme Deep Link: socialnet://
- Konu / Area: `Attribute`
- Risk: Activity .ui.DeepLinkActivity handles custom URI scheme: socialnet://.
- Öneri / Remediation: Ensure no sensitive actions (like transactions) are triggered directly from URL parameters without authentication.

## Özet / Summary
| Seviye | Sayı |
|--------|------|
| Kritik | 0 |
| Yüksek | 4 |
| Orta | 6 |
| Düşük | 3 |

---

## Detaylı İstatistikler / Detailed Stats
- Toplam İzin Sayısı / Declared Permissions: 6
- Güvensiz Yapılandırma Sayısı / Insecure Attributes: 2
- Dışa Aktarılan Bileşen Sayısı / Exported Components: 3
  - Aktiviteler / Activities: 2
  - Servisler / Services: 1
  - Alıcılar / Receivers: 0
  - Sağlayıcılar / Providers: 0
- Tespit Edilen Deep Link Sayısı / Deep Links: 2
