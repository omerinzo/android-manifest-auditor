# ROADMAP — AndroidManifest Permission Auditor
# ROADMAP — AndroidManifest İzin Denetçisi

> Course / Ders: Reverse Engineering (BGT210) · Istinye University
> Instructor / Danışman: Keyvan Arasteh
> Student / Öğrenci: Ömer Yiğit Sürücü (2420191034)

---

## Phase 0 / Faz 0: Understand Before You Build / Yazmadan Önce Anla

Before writing a single line of code, I answered these questions:
Tek satır kod yazmadan önce şu soruları yanıtladım:

- **What is the project? / Proje nedir?** 
  A static analysis CLI tool that parses AndroidManifest.xml files to audit permission usage, exported components, deep link intent filters, and insecure configuration flags.
- **How does it work? / Nasıl çalışır?** 
  It uses Python's standard `xml.etree.ElementTree` to parse the manifest XML, matches values against a local database of known permissions/security flags, and scores the risk from 0 to 100.
- **What are the inputs/outputs? / Girdiler/çıktılar neler?** 
  - Input: An `AndroidManifest.xml` file.
  - Output: HTML (interactive visual report), Markdown (instructor format report), and JSON (structured raw data).
- **What tools will I use and why? / Hangi araçları kullanacağım ve neden?** 
  Python (built-in libraries for XML parsing, HTML generation, and CLI args) because it runs everywhere and has zero complex setup dependencies. Docker for containerization.

---

## Phase 1 / Faz 1: Research & Investigation / Araştırma ve Keşif

> Folder / Klasör: `docs/research/`

| Topic / Konu | Status / Durum | Notes / Notlar |
|--------------|----------------|----------------|
| Android Permissions Protection Levels | ✅ Completed | Documented Normal, Dangerous, and Signature levels |
| Android Manifest Exported Vulnerabilities | ✅ Completed | Analyzed implicit/explicit intent filters and components |
| 50-Step APK RE Learning Path | ✅ Completed | Created step-by-step roadmap from decompiling to hooking |

---

## Phase 2 / Faz 2: Environment Setup / Ortam Kurulumu

- [x] Isolated lab environment (Docker / VM) / İzole lab ortamı
- [x] Tools installed and verified (Python 3.10+) / Araçlar kuruldu ve test edildi
- [x] `.env.example` created / oluşturuldu
- [x] `.gitignore` configured / yapılandırıldı

---

## Phase 3 / Faz 3: Implementation / Uygulama

### Module / Modül: Manifest Security Auditor

1. **Step 1 / Adım 1 —** Created `src/database.py` mapping 120+ Android permissions to risk categories and descriptions.
2. **Step 2 / Adım 2 —** Built the XML parsing engine in `src/manifest_auditor.py` to extract components, deep links, permissions, and flags.
3. **Step 3 / Adım 3 —** Developed a scoring algorithm and multi-format report generator (CLI stdout, Markdown, JSON, HTML).

---

## Phase 4 / Faz 4: Testing & Reporting / Test ve Raporlama

- [x] Ran tests against target/sample / Hedef/örnek üzerinde testler çalıştırıldı
  - Tested `samples/manifest_malware.xml` -> High risk detected (90/100)
  - Tested `samples/manifest_social.xml` -> Medium risk detected (55/100)
  - Tested `samples/manifest_calculator.xml` -> Low risk detected (8/100)
- [x] Documented all findings with evidence / Tüm bulgular kanıtlarıyla belgelendi
- [x] Wrote final report (Markdown & HTML) / Final raporu yazıldı

---

## Phase 5 / Faz 5: Delivery / Teslim

- [ ] GitHub repository is clean and organized / Repo temiz ve düzenli
- [ ] README.md complete / eksiksiz
- [ ] Docker verified (`docker-compose up`) / doğrulandı
- [ ] Instructor invited as collaborator / Danışman collaborator olarak eklendi → **keyvanarasteh**

---

## What I Learned / Öğrendiklerim

* **The Attack Surface of Android App Components:** I learned how easily a developer can leak IPC access by misconfiguring `android:exported`.
* **Static Analysis Limits:** Static analysis is powerful for quick configuration auditing, but it needs to be paired with dynamic tools (like Frida) to verify if a vulnerability is exploitable.
* **Structuring Clean Deliverables:** Making the HTML report responsive and detailed taught me how to present security findings professionally to both technical and non-technical stakeholders.
