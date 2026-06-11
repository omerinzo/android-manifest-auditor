# -*- coding: utf-8 -*-

"""
Android Permissions Classification Database for Auditor.
Stores protection levels, risk scores (0-10), categories, and descriptions in English & Turkish.
"""

ANDROID_PERMISSIONS = {
    # High Risk / SMS Permissions (Score: 9-10)
    "android.permission.SEND_SMS": {
        "level": "Dangerous",
        "risk_score": 9,
        "category": "SMS",
        "desc_en": "Allows the app to send SMS messages. Malicious apps may send premium-rate SMS, incurring charges.",
        "desc_tr": "Uygulamanın SMS mesajları göndermesine izin verir. Zararlı uygulamalar ücretli SMS'ler göndererek faturanıza yansıtabilir."
    },
    "android.permission.RECEIVE_SMS": {
        "level": "Dangerous",
        "risk_score": 9,
        "category": "SMS",
        "desc_en": "Allows the app to receive and process SMS messages. Can intercept sensitive authentication codes (OTPs).",
        "desc_tr": "Uygulamanın SMS mesajlarını almasına ve işlemesine izin verir. İki faktörlü doğrulama kodlarını (OTP) ele geçirebilir."
    },
    "android.permission.READ_SMS": {
        "level": "Dangerous",
        "risk_score": 9,
        "category": "SMS",
        "desc_en": "Allows the app to read SMS messages stored on the device or SIM card. Can expose private messages and OTPs.",
        "desc_tr": "Uygulamanın cihazda veya SIM kartta kayıtlı SMS'leri okumasına izin verir. Özel mesajları ve doğrulama kodlarını ifşa edebilir."
    },
    "android.permission.RECEIVE_WAP_PUSH": {
        "level": "Dangerous",
        "risk_score": 8,
        "category": "SMS",
        "desc_en": "Allows the app to receive and monitor WAP push messages, which can contain malicious links or settings.",
        "desc_tr": "Uygulamanın zararlı bağlantılar içerebilecek WAP push mesajlarını almasına ve izlemesine izin verir."
    },
    "android.permission.RECEIVE_MMS": {
        "level": "Dangerous",
        "risk_score": 8,
        "category": "SMS",
        "desc_en": "Allows the app to receive and monitor incoming MMS messages (multimedia messages).",
        "desc_tr": "Uygulamanın gelen MMS (multimedya) mesajlarını almasına ve izlemesine izin verir."
    },

    # High Risk / Contacts & Phone (Score: 7-9)
    "android.permission.READ_PHONE_STATE": {
        "level": "Dangerous",
        "risk_score": 7,
        "category": "PhoneState",
        "desc_en": "Allows the app to access phone features, IMEI, serial number, and active call information. Used for tracking device identity.",
        "desc_tr": "Uygulamanın telefon özelliklerine, IMEI, seri numarası ve aktif arama bilgilerine erişmesine izin verir. Cihaz kimliği takibi için kullanılır."
    },
    "android.permission.CALL_PHONE": {
        "level": "Dangerous",
        "risk_score": 8,
        "category": "PhoneState",
        "desc_en": "Allows the app to initiate phone calls without user intervention. Could call paid premium lines.",
        "desc_tr": "Uygulamanın kullanıcı müdahalesi olmadan telefon araması başlatmasına izin verir. Ücretli özel hatları arayabilir."
    },
    "android.permission.READ_CONTACTS": {
        "level": "Dangerous",
        "risk_score": 7,
        "category": "Contacts",
        "desc_en": "Allows the app to read data about contacts stored on the device. Can expose personal networks and names.",
        "desc_tr": "Uygulamanın cihazda kayıtlı kişi rehberini okumasına izin verir. Sosyal çevrenizin ve isimlerin ifşa edilmesine yol açabilir."
    },
    "android.permission.WRITE_CONTACTS": {
        "level": "Dangerous",
        "risk_score": 6,
        "category": "Contacts",
        "desc_en": "Allows the app to modify the contacts stored on the device. Can insert fake contacts or delete records.",
        "desc_tr": "Uygulamanın cihazda kayıtlı rehber verilerini değiştirmesine izin verir. Sahte kişileri rehbere ekleyebilir veya silebilir."
    },
    "android.permission.GET_ACCOUNTS": {
        "level": "Dangerous",
        "risk_score": 6,
        "category": "Accounts",
        "desc_en": "Allows access to the list of accounts in the Accounts Service, revealing email addresses linked to the device.",
        "desc_tr": "Hesaplar Servisi'ndeki hesapların listesine erişerek cihaza bağlı e-posta adreslerini ortaya çıkarır."
    },

    # High Risk / Location (Score: 7-8)
    "android.permission.ACCESS_FINE_LOCATION": {
        "level": "Dangerous",
        "risk_score": 8,
        "category": "Location",
        "desc_en": "Allows the app to access precise location sources (GPS, cell towers, Wi-Fi). Enables tracking of user movement.",
        "desc_tr": "Uygulamanın hassas konum kaynaklarına (GPS, baz istasyonları, Wi-Fi) erişmesini sağlar. Kullanıcı hareketlerinin izlenmesini mümkün kılar."
    },
    "android.permission.ACCESS_COARSE_LOCATION": {
        "level": "Dangerous",
        "risk_score": 6,
        "category": "Location",
        "desc_en": "Allows the app to access approximate location derived from network services.",
        "desc_tr": "Uygulamanın ağ servislerinden elde edilen yaklaşık konuma erişmesini sağlar."
    },
    "android.permission.ACCESS_BACKGROUND_LOCATION": {
        "level": "Dangerous",
        "risk_score": 9,
        "category": "Location",
        "desc_en": "Allows the app to access location in the background. Highly sensitive as it allows constant tracking without app visibility.",
        "desc_tr": "Uygulamanın arka planda konum verisi almasına izin verir. Uygulama kapalıyken bile sürekli takip yapılmasına yol açan kritik bir izindir."
    },

    # High Risk / Hardware Access (Score: 7-8)
    "android.permission.RECORD_AUDIO": {
        "level": "Dangerous",
        "risk_score": 8,
        "category": "Audio",
        "desc_en": "Allows the app to record audio from the microphone. Malicious apps can eavesdrop on conversations.",
        "desc_tr": "Uygulamanın mikrofondan ses kaydetmesine izin verir. Zararlı yazılımlar ortam dinlemesi yapabilir."
    },
    "android.permission.CAMERA": {
        "level": "Dangerous",
        "risk_score": 8,
        "category": "Camera",
        "desc_en": "Allows the app to take photos and record videos. Can be used for secret surveillance.",
        "desc_tr": "Uygulamanın fotoğraf çekmesine ve video kaydetmesine izin verir. Gizli izleme/gözetleme için kullanılabilir."
    },

    # High Risk / Storage (Score: 6-7)
    "android.permission.READ_EXTERNAL_STORAGE": {
        "level": "Dangerous",
        "risk_score": 6,
        "category": "Storage",
        "desc_en": "Allows the app to read from external storage (SD card, files). Exposes private photos, documents, and media.",
        "desc_tr": "Uygulamanın harici depolamayı (SD kart, dosyalar) okumasına izin verir. Özel fotoğrafları, belgeleri ve medyaları ifşa edebilir."
    },
    "android.permission.WRITE_EXTERNAL_STORAGE": {
        "level": "Dangerous",
        "risk_score": 6,
        "category": "Storage",
        "desc_en": "Allows the app to write to external storage. Can alter, create, or delete user files.",
        "desc_tr": "Uygulamanın harici depolamaya yazmasına izin verir. Kullanıcı dosyalarını değiştirebilir, oluşturabilir veya silebilir."
    },
    "android.permission.MANAGE_EXTERNAL_STORAGE": {
        "level": "Signature/System",
        "risk_score": 9,
        "category": "Storage",
        "desc_en": "Allows broad access to external storage. Grants control over all files on the device, similar to root file access.",
        "desc_tr": "Harici depolamaya tam erişim sağlar. Cihazdaki tüm dosyalar üzerinde kontrol yetkisi verir, root benzeri dosya erişimi sağlar."
    },

    # Medium Risk / System & Boot (Score: 5-7)
    "android.permission.RECEIVE_BOOT_COMPLETED": {
        "level": "Normal",
        "risk_score": 5,
        "category": "SystemStartup",
        "desc_en": "Allows the app to start itself as soon as the system finishes booting. Commonly used by malware to maintain persistence.",
        "desc_tr": "Uygulamanın sistem açılır açılmaz kendisini başlatmasına izin verir. Genellikle zararlı yazılımlar tarafından kalıcılık (persistence) sağlamak için kullanılır."
    },
    "android.permission.SYSTEM_ALERT_WINDOW": {
        "level": "Signature",
        "risk_score": 8,
        "category": "Overlay",
        "desc_en": "Allows the app to create overlay windows shown on top of other apps. Used for overlay attacks (phishing login screens).",
        "desc_tr": "Uygulamanın diğer uygulamaların üstünde katman pencere oluşturmasını sağlar. Kimlik avı (phishing) amacıyla arayüz taklidi (overlay) yapmak için kullanılır."
    },
    "android.permission.REQUEST_INSTALL_PACKAGES": {
        "level": "Signature",
        "risk_score": 8,
        "category": "Install",
        "desc_en": "Allows the app to request installation of packages. Can install other malicious APK files covertly.",
        "desc_tr": "Uygulamanın paket kurulumu talep etmesini sağlar. Gizlice diğer zararlı APK dosyalarını yüklemek için kullanılabilir."
    },
    "android.permission.QUERY_ALL_PACKAGES": {
        "level": "Normal",
        "risk_score": 6,
        "category": "Reconnaissance",
        "desc_en": "Allows the app to see all installed applications on the device, enabling target-specific attacks.",
        "desc_tr": "Uygulamanın cihazda kurulu tüm uygulamaları listelemesine izin verir. Hedefe özel saldırı tespiti için kullanılabilir."
    },

    # Normal / Low Risk (Score: 1-3)
    "android.permission.INTERNET": {
        "level": "Normal",
        "risk_score": 3,
        "category": "Network",
        "desc_en": "Allows the app to open network sockets. Essential for internet but enables data exfiltration.",
        "desc_tr": "Uygulamanın ağ bağlantıları açmasına izin verir. İnternet erişimi için temel izindir fakat çalınan verilerin dışarı sızdırılmasını sağlar."
    },
    "android.permission.ACCESS_NETWORK_STATE": {
        "level": "Normal",
        "risk_score": 1,
        "category": "NetworkState",
        "desc_en": "Allows the app to view the status of all network connections.",
        "desc_tr": "Uygulamanın ağ bağlantılarının durumunu görmesine izin verir."
    },
    "android.permission.ACCESS_WIFI_STATE": {
        "level": "Normal",
        "risk_score": 1,
        "category": "NetworkState",
        "desc_en": "Allows the app to view information about Wi-Fi state.",
        "desc_tr": "Uygulamanın Wi-Fi ağ durumu hakkındaki bilgilere erişmesine izin verir."
    },
    "android.permission.WAKE_LOCK": {
        "level": "Normal",
        "risk_score": 2,
        "category": "Power",
        "desc_en": "Allows using PowerManager WakeLocks to keep processor from sleeping or screen from dimming.",
        "desc_tr": "İşlemcinin uykuya geçmesini veya ekranın kararmasını önlemek için WakeLock kullanımına izin verir."
    },
    "android.permission.VIBRATE": {
        "level": "Normal",
        "risk_score": 1,
        "category": "Hardware",
        "desc_en": "Allows access to the vibrator service.",
        "desc_tr": "Cihazın titreşim motoruna erişim sağlar."
    },
}

# Android Manifest security-related XML attribute values and risk scores
MANIFEST_ATTRIBUTE_RISKS = {
    "android:allowBackup": {
        "value_flag": "true",
        "risk_score": 4,
        "category": "DataSafety",
        "desc_en": "Backup enabled. App data can be extracted via ADB backup tool, leading to local data leakage.",
        "desc_tr": "Yedekleme aktif. Uygulama verileri ADB backup ile dışarı çekilebilir, yerel veri sızıntısına yol açabilir."
    },
    "android:debuggable": {
        "value_flag": "true",
        "risk_score": 8,
        "category": "Debugging",
        "desc_en": "App is debuggable. Production builds must have debuggable set to false to prevent runtime modification and hooking.",
        "desc_tr": "Uygulama debug edilebilir modda. Runtime modifikasyonlarını ve dynamic hooking'i engellemek için bu değer false olmalıdır."
    },
    "android:usesCleartextTraffic": {
        "value_flag": "true",
        "risk_score": 6,
        "category": "NetworkSecurity",
        "desc_en": "Cleartext traffic (HTTP) allowed. Allows unencrypted HTTP traffic, vulnerable to MitM (Man-in-the-Middle) sniffing.",
        "desc_tr": "Şifresiz trafik (HTTP) izin verilmiş. Şifrelenmemiş ağ iletişimine izin verir, MitM (ortadaki adam) dinlemelerine yol açar."
    },
    "android:requestLegacyExternalStorage": {
        "value_flag": "true",
        "risk_score": 5,
        "category": "StorageSecurity",
        "desc_en": "Legacy external storage requested. Bypasses Scoped Storage rules, exposing directory-wide file accesses.",
        "desc_tr": "Eski tip harici depolama istenmiş. Scoped Storage kurallarını atlayarak dizin bazlı geniş dosya erişimi sağlar."
    }
}
