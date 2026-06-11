# APK / Binary Analiz Raporu — Ömer Yiğit Sürücü

## Hedef Bilgisi / Target Info
- Paket / Package: `com.utils.calculator`
- Versiyon / Version: `1.0.0` (Code: `1`)
- Min SDK / Target SDK: `26` / `34`

## Risk Skoru / Risk Score: 8/100

## Bulgular / Findings

### [Yüksek] Unprotected Exported Activity
- Konu / Area: `.CalculatorActivity`
- Risk: The component .CalculatorActivity is exported to other apps but has no permission protection.
TR: .CalculatorActivity bileşeni dışa aktarılmış ancak herhangi bir izin koruması bulunmuyor.
- Öneri / Remediation: Set android:exported='false' if other apps do not need to call it. Otherwise, add android:permission attribute.

### [Düşük] Normal Permission: VIBRATE
- Konu / Area: `android.permission.VIBRATE`
- Risk: The app requests: android.permission.VIBRATE.
TR: Uygulama izin istiyor: android.permission.VIBRATE.
- Öneri / Remediation: Normal permission. No action required.

## Özet / Summary
| Seviye | Sayı |
|--------|------|
| Kritik | 0 |
| Yüksek | 1 |
| Orta | 0 |
| Düşük | 1 |

---

## Detaylı İstatistikler / Detailed Stats
- Toplam İzin Sayısı / Declared Permissions: 1
- Güvensiz Yapılandırma Sayısı / Insecure Attributes: 0
- Dışa Aktarılan Bileşen Sayısı / Exported Components: 1
  - Aktiviteler / Activities: 1
  - Servisler / Services: 0
  - Alıcılar / Receivers: 0
  - Sağlayıcılar / Providers: 0
- Tespit Edilen Deep Link Sayısı / Deep Links: 0
