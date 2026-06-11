<div align="center">
  <a href="https://istinye.edu.tr">
    <img src="https://istinye.edu.tr/sites/default/files/inline-images/isu_logo_tr_0.png" alt="Istinye University" width="180"/>
  </a>

  # AndroidManifest Permission Auditor / AndroidManifest İzin Denetçisi

  ![GitHub](https://img.shields.io/badge/GitHub-Private-red?style=flat-square&logo=github)
  ![Language](https://img.shields.io/badge/Language-Python-blue?style=flat-square&logo=python)
  ![Status](https://img.shields.io/badge/Status-Completed-green?style=flat-square)
  ![Course](https://img.shields.io/badge/Course-BGT210-purple?style=flat-square)
  ![License](https://img.shields.io/badge/License-Educational-green?style=flat-square)
</div>

---

## 🎓 Instructor / Danışman

| | |
|---|---|
| **Name / Ad** | Keyvan Arasteh |
| **GitHub** | [@keyvanarasteh](https://github.com/keyvanarasteh) |
| **Email** | [keyvan.arasteh@istinye.edu.tr](mailto:keyvan.arasteh@istinye.edu.tr) |
| **LinkedIn** | [keyvanarasteh](https://www.linkedin.com/in/keyvanarasteh/) |
| **Website** | [qline.tech](https://qline.tech) |

---

## 👤 Student / Öğrenci

| | |
|---|---|
| **Name / Ad Soyad** | Ömer Yiğit Sürücü |
| **Student ID / Öğrenci No** | `2420191034` |

---

## 📚 Course Information / Ders Bilgileri

| | |
|---|---|
| **Course Name / Ders Adı** | Reverse Engineering / Tersine Mühendislik |
| **Course Code / Ders Kodu** | BGT210 |
| **Credits / Kredi** | 3 ECTS |
| **Semester / Dönem** | 2025-2026 Spring / 2025-2026 Bahar |
| **Institution / Üniversite** | [Istinye University](https://istinye.edu.tr) |

---

## 📋 Project Overview / Proje Özeti

**EN:** AndroidManifest Permission Auditor is a static analysis tool designed to inspect `AndroidManifest.xml` files for security risks. It parses permissions, rates them against a classification database, checks for insecure configuration flags, detects exported components (activities, services, receivers, providers) that increase the attack surface, maps deep links, and generates a comprehensive security risk score (0-100) alongside detailed HTML, JSON, and Markdown reports.

**TR:** AndroidManifest İzin Denetçisi, `AndroidManifest.xml` dosyalarını güvenlik riskleri açısından inceleyen statik bir analiz aracıdır. İzinleri ayrıştırır, sınıflandırma veritabanına göre derecelendirir, güvensiz yapılandırma bayraklarını kontrol eder, saldırı yüzeyini artıran dışa aktarılmış bileşenleri (aktiviteler, servisler, alıcılar, sağlayıcılar) tespit eder, deep link haritasını çıkarır ve detaylı HTML, JSON ve Markdown raporlarıyla birlikte kapsamlı bir güvenlik risk skoru (0-100) üretir.

---

## 🗂 Repository Structure / Repo Yapısı

```
.
├── README.md
├── ROADMAP.md
├── Dockerfile
├── docker-compose.yml
├── .env.example
├── .gitignore
├── docs/
│   ├── modules/
│   │   └── auditor.md
│   ├── research/
│   │   ├── permission_analysis.md
│   │   └── 50-steps.md
│   └── references/
├── samples/
│   ├── manifest_malware.xml
│   ├── manifest_social.xml
│   └── manifest_calculator.xml
└── src/
    ├── manifest_auditor.py
    └── database.py
```

---

## 🚀 Getting Started / Kurulum

### Prerequisites / Gereksinimler
- Python 3.10+ or Docker

### Option 1: Running with local Python / Yerel Python ile Çalıştırma
```bash
# Clone the repository / Depoyu kopyalayın
git clone https://github.com/omeryigitsurucu/android-manifest-auditor
cd android-manifest-auditor

# Run the auditor on a sample / Örnek üzerinde denetçiyi çalıştırın
python src/manifest_auditor.py --manifest samples/manifest_malware.xml --output reports/malware_report
```

### Option 2: Running with Docker / Docker ile Çalıştırma
```bash
# Start container and generate reports / Konteyneri başlatın ve raporları üretin
docker-compose up --build
```
*Reports will be saved in the `./reports` directory on your host machine.*

---

## 📊 Deliverables / Teslimler

| Item | Status |
|------|--------|
| Multi-format CLI manifest auditor (`manifest_auditor.py`) | ✅ |
| Permission database with protection levels (`database.py`) | ✅ |
| 3 Sample AndroidManifest.xml templates | ✅ |
| Comprehensive research notes on Android permissions | ✅ |
| 50-step Reverse Engineering learning path | ✅ |
| HTML, Markdown, and JSON report generator | ✅ |

---

## 📚 Documentation / Belgeleme

- Tool usage & math details → [`docs/modules/auditor.md`](./docs/modules/auditor.md)
- Android Permissions Research → [`docs/research/permission_analysis.md`](./docs/research/permission_analysis.md)
- 50-Step APK RE Guide → [`docs/research/50-steps.md`](./docs/research/50-steps.md)

---

## 🔗 References / Kaynaklar

- [OWASP Mobile Application Security Verification Standard (MASVS)](https://mas.owasp.org/MASVS/)
- [Android App Manifest Documentation](https://developer.android.com/guide/topics/manifest/manifest-intro)
- [Android Permissions Guide](https://developer.android.com/guide/topics/permissions/overview)
- [Qline Tech - Instructor Reference](https://qline.tech)
