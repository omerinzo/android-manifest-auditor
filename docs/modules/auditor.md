# AndroidManifest Security Auditor - Module Documentation
# AndroidManifest Güvenlik Denetçisi - Modül Dokümantasyonu

## Purpose / Amaç
**EN:** This module provides a Python-based static analysis tool to inspect `AndroidManifest.xml` files for potential security risks, insecure flags, over-privileged permissions, unprotected exported components, and unvalidated deep link schemes.
**TR:** Bu modül, `AndroidManifest.xml` dosyalarını olası güvenlik riskleri, güvensiz bayraklar, aşırı yetkili izinler, korumasız dışa aktarılan bileşenler ve doğrulanmamış deep link şemaları açısından inceleyen Python tabanlı bir statik analiz aracı sağlar.

---

## How It Works / Nasıl Çalışır

The script parses the manifest XML and evaluates security rules categorized into four dimensions:
Uygulama, manifest XML dosyasını ayrıştırır ve güvenlik kurallarını dört boyutta değerlendirir:

1. **Permission Risks / İzin Riskleri:** Declared `<uses-permission>` elements are compared against the permission database (`src/database.py`). Permissions with "Dangerous" protection levels (e.g., `READ_SMS`, `RECORD_AUDIO`) are flagged.
2. **Insecure Application Attributes / Güvensiz Uygulama Öznitelikleri:** Scans `<application>` tags for development configuration mistakes:
   - `android:debuggable="true"` (Allows JDWP debugger attachment).
   - `android:allowBackup="true"` (Allows extracting private app storage via ADB backup).
   - `android:usesCleartextTraffic="true"` (Allows insecure HTTP communication).
3. **Exported Components / Dışa Aktarılan Bileşenler:** Identifies activities, services, receivers, and providers with `android:exported="true"`. If they don't declare a guarding `android:permission`, they are flagged as unprotected entrance points.
4. **Deep Link Intent Filters / Deep Link Filtreleri:** Traces schemes and hosts registered with `android.intent.action.VIEW` and `android.intent.category.BROWSABLE`.

### Risk Score Formula / Risk Skoru Formülü
The overall risk score (0-100) is calculated as a weighted sum of:
1. **Permissions Contribution (Max 45 pts):** Calculated from the sum of risk weights of all declared permissions: `min(45, total_perm_score * 1.5)`.
2. **Attributes Contribution (Max 25 pts):** Sum of risk weights of enabled insecure flags: `min(25, total_attr_score * 1.5)`.
3. **Components Contribution (Max 30 pts):** Based on the count of unprotected exported components: `min(30, unprotected_component_count * 7)`.

---

## Usage / Kullanım

Run the script from the project root using a Python 3.10+ interpreter:
Projeyi Python 3.10+ kullanarak ana dizinden şu şekilde çalıştırabilirsiniz:

```bash
python src/manifest_auditor.py --manifest samples/manifest_malware.xml --output reports/malware_report
```

### CLI Arguments / Komut Satırı Parametreleri
- `--manifest` (Required): Path to the target `AndroidManifest.xml` file.
- `--output` (Required): Base filename/prefix for report outputs (e.g. `reports/malware_report`).

---

## Outputs / Çıktılar

The tool generates three report formats:
Araç üç farklı formatta rapor üretir:

1. **Markdown Raporu (`.md`):** Designed matching the course instructor template, outlining target info, risk score, list of findings classified by severity, and a quick summary table.
2. **HTML Raporu (`.html`):** A high-end responsive visual dashboard showcasing a circular risk gauge, detailed application details, stats widgets, and cards detailing every finding and remediation step.
3. **JSON Data (`.json`):** Raw structured report output containing parsed items and classifications for automated pipelines.
