# Android Permissions & Manifest Attack Surface Analysis
# Android İzinleri ve Manifest Saldırı Yüzeyi Analizi

> **Course / Ders:** BGT210 Reverse Engineering / Tersine Mühendislik  
> **Student / Öğrenci:** Ömer Yiğit Sürücü (2420191034)  
> **Date / Tarih:** 2026-06-11  

---

## 1. Android Permission Model & Protection Levels / Android İzin Modeli ve Koruma Seviyeleri

Android regulates access to sensitive APIs and user data through a permission model. Permissions are declared using `<uses-permission>` tags. Every permission is classified into a specific **Protection Level**:

### Normal Permissions
- **Definition:** Low-risk permissions that grant access to isolated app-level features with minimal risk to user privacy or system operation.
- **Grant Behavior:** Automatically granted by the system at install time without prompting the user.
- **Examples:** `android.permission.INTERNET`, `android.permission.VIBRATE`, `android.permission.ACCESS_NETWORK_STATE`.

### Dangerous Permissions
- **Definition:** High-risk permissions that grant access to private user data (contacts, SMS, location, storage) or hardware features (camera, microphone).
- **Grant Behavior:** Must be explicitly approved by the user at runtime (on Android 6.0 / API 23 and higher).
- **Examples:** `android.permission.READ_SMS`, `android.permission.ACCESS_FINE_LOCATION`, `android.permission.RECORD_AUDIO`, `android.permission.CAMERA`.

### Signature Permissions
- **Definition:** Restricted permissions granted only if the app requesting the permission is signed with the same certificate as the app that declared the permission.
- **Grant Behavior:** Granted automatically at install time by the system, but only if signing certificates match.
- **Examples:** `android.permission.BIND_ACCESSIBILITY_SERVICE`.

### SignatureOrSystem (System) Permissions
- **Definition:** Reserved for system applications pre-installed in the ROM or apps signed with the platform certificate.
- **Examples:** `android.permission.MANAGE_EXTERNAL_STORAGE` (on older APIs), `android.permission.WRITE_SECURE_SETTINGS`.

---

## 2. Insecure Application Configurations / Güvensiz Uygulama Yapılandırmaları

Certain attributes within the `<application>` tag of `AndroidManifest.xml` can inadvertently expose the app to reverse engineering and local attacks:

### Debuggable Mode (`android:debuggable="true"`)
- **Risk:** Allows developers and reverse engineers to attach a debugger (like JDB, Ghidra, or Android Studio) to the running app process. This allows memory inspection, code injection, and runtime variable modification.
- **Recommendation:** Always set `android:debuggable="false"` for production releases.

### Application Backup (`android:allowBackup="true"`)
- **Risk:** Allows users (or attackers with physical device access and ADB enabled) to run `adb backup` and extract the entire private sandbox database and preferences of the app.
- **Recommendation:** Set `android:allowBackup="false"` unless explicitly needed, or configure a secure backup rule schema.

### Cleartext Network Traffic (`android:usesCleartextTraffic="true"`)
- **Risk:** Allows the application to transmit network traffic over unencrypted protocols (HTTP instead of HTTPS). This exposes communication to sniffing and Man-in-the-Middle (MitM) attacks.
- **Recommendation:** Force HTTPS by setting to `false` and utilizing a Network Security Config file (`networkSecurityConfig`).

---

## 3. Exported Components & IPC Vulnerabilities / Dışa Aktarılan Bileşenler ve IPC Zafiyetleri

Android applications consist of four component types: **Activities, Services, Broadcast Receivers, and Content Providers**.
An attacker can launch an component from another app if it is **exported** (accessible to external apps).

### Implicit vs. Explicit Export
1. **Explicit:** `android:exported="true"` is declared on the component.
2. **Implicit:** If an `<intent-filter>` is declared but `android:exported` is omitted, Android (prior to API 31) automatically exports the component.
3. **API 31+ Rule:** From Android 12 (API 31) onwards, apps must explicitly declare `android:exported` on any component with intent filters, otherwise the build fails.

### Component Risks
- **Exported Activities:** Can allow attackers to bypass login screens, lockouts, or authentication flows by directly starting sub-activities.
- **Exported Services:** Can allow arbitrary execution of background tasks, credential harvesting, or triggering internal app state changes.
- **Exported Broadcast Receivers:** Vulnerable to intent injection. Attackers can trigger receivers with fake system events (like simulated boot completed) to run malicious tasks.
- **Exported Content Providers:** If unprotected, allows external apps to query, insert, update, or delete records from internal SQL databases (SQL injection or data leakage).

### Remediation
Protect exported components with `android:permission` tags, limiting access only to authorized apps, or set `android:exported="false"` for internal components.

---

## 4. Deep Link Security / Deep Link Güvenliği

Deep links register intent filters for the `VIEW` action and `BROWSABLE` category to handle URLs (e.g. `https://mybank.com/transfer?amount=100`).

### Scheme Hijacking
- **Risk:** If an app registers a custom scheme (e.g. `myapp://`), any other malicious app installed on the device can register the exact same scheme. When a link is clicked, the user may choose the malicious app, leaking intent parameters (e.g., login tokens) to the attacker.
- **Remediation:** Use **Android App Links** (associating the app with a verified web domain via `assetlinks.json`) and validate all intent parameters thoroughly before executing actions.
