# Android APK & Manifest Reverse Engineering — 50-Step Learning Path
# Android APK ve Manifest Tersine Mühendislik — 50 Adımlık Öğrenme Yolu

> **Course / Ders:** BGT210 Reverse Engineering / Tersine Mühendislik  
> **Student / Öğrenci:** Ömer Yiğit Sürücü (2420191034)  

---

## Part 1: Isolation & Setup / Kısım 1: İzole Lab ve Kurulum
1. **Step 1: How do I create a safe, isolated lab environment for static/dynamic analysis?**  
   * **Tool:** Docker / VirtualBox  
   * **Command:** `docker run -it -v C:/reports:/app/reports python:3.12-slim bash`  
   * **Concept:** Isolating analysis processes prevents accidental malicious execution on the host machine.
2. **Step 2: How do I verify my Java Development Kit (JDK) is installed for decompiling tools?**  
   * **Tool:** Command Prompt  
   * **Command:** `java -version`  
   * **Concept:** Ensuring Java runtime is available since most decompiler tools (APKTool, JADX) are Java-based.
3. **Step 3: How do I install the latest version of APKTool?**  
   * **Tool:** Curl/Wget  
   * **Command:** Download `apktool.jar` and wrapper script to system PATH.  
   * **Concept:** Preparing the primary resource/Smali extraction tool.
4. **Step 4: How do I verify APKTool works correctly?**  
   * **Tool:** APKTool  
   * **Command:** `apktool --version`  
   * **Concept:** Testing tool binary execution.
5. **Step 5: How do I install the JADX decompiler CLI and GUI?**  
   * **Tool:** GitHub Release download  
   * **Command:** Download JADX zip and extract to PATH.  
   * **Concept:** Preparing the Java-level code recovery tool.
6. **Step 6: How do I verify JADX works from the command line?**  
   * **Tool:** JADX CLI  
   * **Command:** `jadx --version`  
   * **Concept:** Verifying command-line Java code decompilation capabilities.
7. **Step 7: How do I set up Android Debug Bridge (ADB)?**  
   * **Tool:** Android SDK Platform-tools  
   * **Command:** `adb version`  
   * **Concept:** Initializing the bridge between host analysis machine and test emulator/device.
8. **Step 8: How do I list connected emulators or physical testing devices?**  
   * **Tool:** ADB  
   * **Command:** `adb devices`  
   * **Concept:** Checking active target visibility.
9. **Step 9: How do I start the ADB server in case it is stopped?**  
   * **Tool:** ADB  
   * **Command:** `adb start-server`  
   * **Concept:** Booting the background daemon.
10. **Step 10: How do I stop the ADB server when done?**  
    * **Tool:** ADB  
    * **Command:** `adb kill-server`  
    * **Concept:** Safe cleanup of connection hooks.

---

## Part 2: APK Dissection & Static Analysis / Kısım 2: APK Parçalama ve Statik Analiz
11: **Step 11: How do I download a sample target APK from a safe source?**  
    * **Tool:** Browser / curl  
    * **Command:** `curl -o target.apk https://example-safe-repo.com/sample.apk`  
    * **Concept:** Safely obtaining binary code for educational analysis.
12. **Step 12: How do I view raw metadata of the APK without decompiling?**  
    * **Tool:** Python `zipfile` module  
    * **Command:** `python -m zipfile -l target.apk`  
    * **Concept:** Understanding that APK is structurally a standard ZIP file.
13. **Step 13: How do I extract the APK file manually?**  
    * **Tool:** Unzip  
    * **Command:** `unzip target.apk -d extracted_raw/`  
    * **Concept:** Inspecting the raw zip contents: `classes.dex`, `AndroidManifest.xml` (binary XML), `assets/`, `res/`.
14. **Step 14: What happens if I try to read extracted_raw/AndroidManifest.xml directly?**  
    * **Tool:** Text Editor / `cat`  
    * **Command:** `cat extracted_raw/AndroidManifest.xml`  
    * **Concept:** Understanding that the raw manifest is compiled into binary AXML format and is unreadable in raw text.
15. **Step 15: How do I decompile the APK using APKTool to recover readable assets and Smali code?**  
    * **Tool:** APKTool  
    * **Command:** `apktool d target.apk -o decompiled_apk/`  
    * **Concept:** Reversing binary resources back to source directories.
16. **Step 16: How do I locate the decompiled XML manifest?**  
    * **Tool:** File Explorer / `ls`  
    * **Command:** `cat decompiled_apk/AndroidManifest.xml`  
    * **Concept:** Examining the decompiled plaintext manifest.
17. **Step 17: How do I extract the package name and version from the manifest?**  
    * **Tool:** XML Parser / Grep  
    * **Command:** `grep "package=" decompiled_apk/AndroidManifest.xml`  
    * **Concept:** Identifying target application ID.
18. **Step 18: How do I inspect the SDK targets of the application?**  
    * **Tool:** Grep  
    * **Command:** `grep "uses-sdk" decompiled_apk/AndroidManifest.xml`  
    * **Concept:** Finding `minSdkVersion` and `targetSdkVersion` to assess platform security features.
19. **Step 19: How do I audit declared permissions for risk assessment?**  
    * **Tool:** AndroidManifest Permission Auditor  
    * **Command:** `python src/manifest_auditor.py --manifest decompiled_apk/AndroidManifest.xml --output reports/audit_result`  
    * **Concept:** Automated checking for dangerous privileges.
20. **Step 20: How do I list all activities declared in the manifest?**  
    * **Tool:** XML Parser / Grep  
    * **Command:** `grep "<activity" decompiled_apk/AndroidManifest.xml`  
    * **Concept:** Identifying app views and screens.
21. **Step 21: How do I check for exported activities that might bypass authentication?**  
    * **Tool:** XML Parser / Grep  
    * **Command:** `grep -E "android:exported=\"true\"" -B 1 decompiled_apk/AndroidManifest.xml`  
    * **Concept:** Spotting exposed visual Entry Points.
22. **Step 22: How do I check for exported Broadcast Receivers?**  
    * **Tool:** Grep  
    * **Command:** `grep -E "<receiver" -A 2 decompiled_apk/AndroidManifest.xml`  
    * **Concept:** Locating exposed message listening interfaces.
23. **Step 23: How do I verify if cleartext traffic is enabled?**  
    * **Tool:** Grep  
    * **Command:** `grep "usesCleartextTraffic" decompiled_apk/AndroidManifest.xml`  
    * **Concept:** Checking for unencrypted network transmission risks.
24. **Step 24: How do I verify if backups are allowed?**  
    * **Tool:** Grep  
    * **Command:** `grep "allowBackup" decompiled_apk/AndroidManifest.xml`  
    * **Concept:** Checking for local data exfiltration risks.
25. **Step 25: How do I look for deep link configurations?**  
    * **Tool:** Grep  
    * **Command:** `grep -B 3 -A 3 "android.intent.category.BROWSABLE" decompiled_apk/AndroidManifest.xml`  
    * **Concept:** Mapping custom schemes and domain associations.

---

## Part 3: Code Recovery & Smali Patches / Kısım 3: Kod Kurtarma ve Smali Yamama
26. **Step 26: How do I decompile the APK directly to Java code for source review?**  
    * **Tool:** JADX CLI  
    * **Command:** `jadx -d decompiled_java/ target.apk`  
    * **Concept:** Translating DEX bytecode back to readable Java files.
27. **Step 27: How do I search decompiled Java for hardcoded API keys?**  
    * **Tool:** Grep / Ripgrep  
    * **Command:** `grep -ri "key" decompiled_java/src/`  
    * **Concept:** Searching for static secrets.
28. **Step 28: How do I search for Firebase database URLs?**  
    * **Tool:** Grep / Ripgrep  
    * **Command:** `grep -ri "firebaseio.com" decompiled_java/src/`  
    * **Concept:** Identifying database host backends.
29. **Step 29: How do I navigate to the Smali representation of a class?**  
    * **Tool:** File Explorer / `cd`  
    * **Command:** `ls decompiled_apk/smali/com/example/app/`  
    * **Concept:** Locating assembly-level intermediate files.
30. **Step 30: How do I analyze a conditional check in Smali?**  
    * **Tool:** Text Editor  
    * **Command:** Inspecting `if-eqz`, `if-nez` operations.  
    * **Concept:** Understanding flow control instruction sets.
31. **Step 31: How do I patch a boolean return in Smali code (e.g. bypass premium validation)?**  
    * **Tool:** Text Editor  
    * **Command:** Modify `const/4 v0, 0x0` to `const/4 v0, 0x1`.  
    * **Concept:** Direct binary manipulation of runtime variables.
32. **Step 32: How do I rebuild the patched files back into an unsigned APK?**  
    * **Tool:** APKTool  
    * **Command:** `apktool b decompiled_apk/ -o patched_unsigned.apk`  
    * **Concept:** Compiling source files back to package format.
33. **Step 33: How do I generate a new private cryptographic key for signing?**  
    * **Tool:** Keytool  
    * **Command:** `keytool -genkey -v -keystore mykey.keystore -alias mykey -keyalg RSA -keysize 2048 -validity 10000`  
    * **Concept:** Creating verification identity.
34. **Step 34: How do I sign the patched APK so it can be installed on Android?**  
    * **Tool:** Apksigner (from Android SDK)  
    * **Command:** `apksigner sign --ks mykey.keystore --out patched_signed.apk patched_unsigned.apk`  
    * **Concept:** Establishing package trust signatures.
35. **Step 35: How do I verify the signature of my signed APK?**  
    * **Tool:** Apksigner  
    * **Command:** `apksigner verify --verbose patched_signed.apk`  
    * **Concept:** Checking integrity before deployment.

---

## Part 4: Dynamic Analysis & Device Interaction / Kısım 4: Dinamik Analiz ve Cihaz Etkileşimi
36. **Step 36: How do I install my patched APK to the emulator?**  
    * **Tool:** ADB  
    * **Command:** `adb install patched_signed.apk`  
    * **Concept:** Transferring and deploying packages.
37. **Step 37: How do I list all packages installed on the device?**  
    * **Tool:** ADB Shell  
    * **Command:** `adb shell pm list packages`  
    * **Concept:** Target inventory enumeration.
38. **Step 38: How do I launch an activity manually via ADB command line?**  
    * **Tool:** ADB Shell Activity Manager (am)  
    * **Command:** `adb shell am start -n com.example.app/.MainActivity`  
    * **Concept:** Triggering entry points dynamically.
39. **Step 39: How do I launch an exported sub-activity that doesn't have launcher filters?**  
    * **Tool:** ADB Shell Activity Manager (am)  
    * **Command:** `adb shell am start -n com.example.app/.SecretActivity`  
    * **Concept:** Testing authentication bypass of unprotected components.
40. **Step 40: How do I trigger a Deep Link intent handler using ADB?**  
    * **Tool:** ADB Shell am  
    * **Command:** `adb shell am start -a android.intent.action.VIEW -d "socialnet://profile?user=admin"`  
    * **Concept:** Validating deep link handling logic.
41. **Step 41: How do I view live application system logs?**  
    * **Tool:** ADB Logcat  
    * **Command:** `adb logcat | grep com.example.app`  
    * **Concept:** Real-time stdout inspection.
42. **Step 42: How do I filter Logcat output to show only errors?**  
    * **Tool:** ADB Logcat  
    * **Command:** `adb logcat *:E`  
    * **Concept:** Reducing noise during trace collection.
43. **Step 43: How do I pull database files from the app sandbox onto my host machine?**  
    * **Tool:** ADB  
    * **Command:** `adb pull /data/data/com.example.app/databases/app.db ./extracted_db.db`  
    * **Concept:** Local file leakage auditing.
44. **Step 44: How do I check if my device has root privileges?**  
    * **Tool:** ADB Shell  
    * **Command:** `adb shell "su -c id"`  
    * **Concept:** Determining host security posture.
45. **Step 45: How do I inspect memory dumps using ADB?**  
    * **Tool:** ADB Shell dumpsys  
    * **Command:** `adb shell dumpsys meminfo com.example.app`  
    * **Concept:** Auditing RAM usage allocations.

---

## Part 5: Hooking & Advanced RE / Kısım 5: Frida Hooking ve İleri Seviye RE
46. **Step 46: How do I identify the CPU architecture of my emulator to deploy Frida Server?**  
    * **Tool:** ADB Shell  
    * **Command:** `adb shell getprop ro.product.cpu.abi`  
    * **Concept:** Mapping processor architectures (x86, x86_64, arm64).
47. **Step 47: How do I start the Frida server on the device?**  
    * **Tool:** ADB Shell  
    * **Command:** `adb shell "/data/local/tmp/frida-server &"`  
    * **Concept:** Deploying dynamic hooking daemon.
48. **Step 48: How do I list running processes using Frida on my host machine?**  
    * **Tool:** Frida CLI  
    * **Command:** `frida-ps -U`  
    * **Concept:** Verifying host-device client-server socket communication.
49. **Step 49: How do I hook a Java method dynamically to trace arguments?**  
    * **Tool:** Frida JS  
    * **Script:** `Java.use("com.example.app.HashClass").hashMethod.implementation = function(arg) { console.log(arg); return this.hashMethod(arg); }`  
    * **Concept:** Dynamic runtime inspection of methods.
50. **Step 50: How do I bypass SSL Pinning using Frida script?**  
    * **Tool:** Frida CLI  
    * **Command:** `frida -U -f com.example.app -l bypass-ssl-pinning.js --no-pause`  
    * **Concept:** Overriding network verification functions in memory to decrypt API traffic.
