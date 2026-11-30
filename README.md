<p align="center">
  <img src="app/src/main/res/mipmap-xxhdpi/ic_launcher.png" width="96" height="96" alt="Tapjack Test Lab Logo"/>
</p>

<h1 align="center">Tap-jacking Test Lab & Android Overlay Defense Suite</h1>

<p align="center">
  <b>A comprehensive Android security research lab, pentesting toolkit, and regulatory compliance suite (Bank of Thailand BOT1–BOT12) for detecting and defending against Tap-jacking and Overlay Attacks.</b>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Android-3DDC84?logo=android&logoColor=white" alt="Platform"/>
  <img src="https://img.shields.io/badge/Min%20SDK-21%20(Lollipop)-blue" alt="Min SDK"/>
  <img src="https://img.shields.io/badge/Target%20SDK-32%20(12L)-blue" alt="Target SDK"/>
  <img src="https://img.shields.io/badge/Compliance-Bank%20of%20Thailand%20(BOT)-purple" alt="BOT Compliance"/>
  <img src="https://img.shields.io/badge/License-Apache%202.0-green.svg" alt="License"/>
</p>

---

## 📖 Overview

**Android Overlays** (`TYPE_APPLICATION_OVERLAY`) allow applications to render floating views on top of other running apps. While commonly utilized for utility widgets and chat bubbles, malicious applications exploit overlays to perform **Tap-jacking (UI Redressing)** attacks—deceiving users into tapping sensitive permissions, confirming fraudulent bank transfers, or harvesting confidential credentials without their awareness.

This repository serves as:
1. **An Interactive Pentest Tool:** Deploy a full-screen, click-through overlay to test whether third-party target applications (such as Mobile Banking, FinTech, and Crypto apps) properly defend against Tap-jacking.
2. **A Defensive Reference Implementation:** Production-grade examples demonstrating how Android developers can effectively detect and mitigate overlay attacks across various API levels.
3. **An Automated Regulatory Compliance Suite:** Built-in automated CLI auditing tools verifying Mobile Banking security baselines defined by the **Bank of Thailand (BOT1 – BOT12)** and **TB-CERT**.

<br>

<div align="center">
  <img src="screenshot.png" width="320" alt="App Screenshot"/>
</div>

---

## ✨ Features

### 🛡️ Mobile Application (Android Lab)
* **Full-Screen Click-Through Test Overlay:** Renders a transparent scrim (`TYPE_APPLICATION_OVERLAY` with `FLAG_NOT_TOUCHABLE`) over the entire display to evaluate any target app's touch sensitivity.
* **Floating In-App Controls:** Overlay controls (toggle visibility / close overlay) remain floating on top, allowing testers to control the overlay while navigating target applications without app-switching.
* **Dual-Language Support (🇹🇭 Thai / 🇬🇧 English):** Instant in-app language switcher for localized reporting and security audits.
* **6 Defensive & Detection Reference Implementations:**
  1. **Custom-Code Protection (`SecureButton`):** Overrides `onFilterTouchEventForSecurity()` to block both **full** (`FLAG_WINDOW_IS_OBSCURED`) and **partial** (`FLAG_WINDOW_IS_PARTIALLY_OBSCURED`) touch obscuring.
  2. **Android Built-in Code Filter (`setFilterTouchesWhenObscured`):** Programmatic touch filtering for individual views.
  3. **Android Built-in Layout Filter (`android:filterTouchesWhenObscured="true"`):** XML layout-level declaration.
  4. **Full Overlay Detection:** Detects `FLAG_WINDOW_IS_OBSCURED` for demonstration.
  5. **Partial Overlay Detection:** Detects `FLAG_WINDOW_IS_PARTIALLY_OBSCURED` for demonstration.
  6. **Container-Level Protection (`SecureContainer`):** Overrides `dispatchTouchEvent()` at the parent layout level to protect all child views with a single override.
* **OS-Level Force-Hide Demonstration:** Toggles `Window.setHideOverlayWindows(true)` on Android 12+ (API 31+) to demonstrate how WindowManager automatically force-hides all third-party overlays (`mIsForceHiddenNonSystemOverlayWindow=true`).
* **Timestamped Test Logger:** Integrated test audit logger with Share and Clear functions for security assessment documentation.

---

### 🔍 Automated Compliance Suite (Bank of Thailand BOT1 – BOT12)

Under [`scripts/`](scripts/), the suite provides comprehensive, automated ADB-based security audit tools designed according to Bank of Thailand (BOT) regulatory guidelines (ประกาศ ธปท. ข้อ 5.3.1 - 5.3.2):

```
scripts/
├── audit_bot_master.py       # Master audit suite for BOT1 - BOT12 (Single/Dual-device & Concurrent tests)
└── audit_bot_data_channel.py  # Focused scanner for Data & Channel Security (BOT2, BOT3, BOT4, BOT5)
```

#### Coverage Matrix:

| ID | Requirement | Automated Check by Suite |
| :--- | :--- | :--- |
| **BOT1** | Face Comparison & Liveness (PAD) | Manual Test Guidance & Virtual Cam hook detection |
| **BOT2** | Local Storage Encryption & No Plaintext PII | Scans SQLite headers (`SQLCipher`), SharedPreferences regex for Thai National ID & Card PAN |
| **BOT3** | Sensitive Info Masking & App Blurring | Audits WindowManager flags for `FLAG_SECURE` and `setHideOverlayWindows` |
| **BOT4** | Certificate Pinning & Protocol Security | Checks `usesCleartextTraffic=false`, Network Security Config, and OkHttp `CertificatePinner` in DEX |
| **BOT5** | Least Privilege Application Permissions | Flags high-risk permissions (`READ_SMS`, `RECEIVE_SMS`, `CALL_LOG`, `SYSTEM_ALERT_WINDOW`, `STORAGE`) |
| **BOT6** | Version Control & Force Update | Inspects `versionCode`, `versionName`, and API update enforcement |
| **BOT7** | Anti-Tampering & Application Integrity | Detects Play Integrity API / SafetyNet in DEX and verifies Release Keystore signature |
| **BOT8** | Session Management & Anti-Hijacking | Automated dual-device concurrent session conflict testing |
| **BOT9** | Source Code Obfuscation (R8/DexGuard) | Verifies `debuggable=false` and computes class/method obfuscation entropy |
| **BOT10** | Root & Jailbreak Detection | Inspects DEX code for `/system/bin/su`, `magisk`, and root detection routines |
| **BOT11** | Accessibility, Remote Control & Overlays | Inspects `getEnabledAccessibilityServiceList` and audits active accessibility services |
| **BOT12** | Outdated OS Baseline (TB-CERT Standards) | Validates `minSdkVersion` compliance against TB-CERT threshold (>= API 28 / Android 9) |

---

## 🚀 Quick Start

### 1. Build and Install the App

Ensure an Android device or emulator is connected via ADB:

```bash
# Verify attached devices
adb devices

# Build debug APK and install onto the connected device
./gradlew assembleDebug
adb install -r app/build/outputs/apk/debug/app-debug.apk
```

*(If multiple devices are connected, specify the target device: `adb -s <DEVICE_SERIAL> install -r app/build/outputs/apk/debug/app-debug.apk`)*

### 2. Grant Overlay Permission

To allow the test overlay to appear over other applications:
1. Open the **Tap-jacking Test Lab** app on the device.
2. Tap **"Show / Hide Test Overlay"** (แสดง / ซ่อน โอเวอร์เลย์ทดสอบ).
3. Android will prompt to grant **"Display over other apps"** (วาดทับแอปอื่น). Toggle permission to **Allow**.

---

## 🛠️ Running the Automated Audit Suite

Run the master audit script from the root of the workspace:

### Audit a Single Device
```bash
python3 scripts/audit_bot_master.py <target_package_name> -s <device_serial> --output report.md
```

### Audit Two Devices Simultaneously (Side-by-Side Comparison)
```bash
python3 scripts/audit_bot_master.py <target_package_name> --all-devices
```

### Run BOT8 Concurrent Session Test
Test whether logging into Device B properly terminates and invalidates the session on Device A:
```bash
python3 scripts/audit_bot_master.py <target_package_name> --test-concurrent
```

---

## 👨‍💻 Developer Implementation Reference

### 1. Full-Screen Overlay Blocking (Android 12+ / API 31+)
Add this to the `onCreate()` method of your `BaseActivity` or sensitive activities:

```java
if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
    getWindow().setHideOverlayWindows(true);
}
```

### 2. Complete Touch Obscuring Defense (Covers Both Full & Partial)
Standard `setFilterTouchesWhenObscured(true)` only filters **full** obscuring. For complete defense against partial/edge overlays, override `onFilterTouchEventForSecurity`:

```java
@Override
public boolean onFilterTouchEventForSecurity(MotionEvent event) {
    int flags = event.getFlags();
    boolean isObscured = (flags & MotionEvent.FLAG_WINDOW_IS_OBSCURED) != 0;
    boolean isPartiallyObscured = (flags & MotionEvent.FLAG_WINDOW_IS_PARTIALLY_OBSCURED) != 0;

    if (isObscured || isPartiallyObscured) {
        // Drop the untrusted touch event
        return false;
    }
    return super.onFilterTouchEventForSecurity(event);
}
```

### 3. Screen Capture & Task Switcher Masking
Prevent screen capture, screen recording, and task switcher thumbnail exposure:

```java
getWindow().setFlags(
    WindowManager.LayoutParams.FLAG_SECURE,
    WindowManager.LayoutParams.FLAG_SECURE
);
```

---

## 🔒 Security Policy

For vulnerability reporting procedures, responsible disclosure timelines, and detailed regulatory mappings, please refer to [SECURITY.md](SECURITY.md).

---

## 📄 License

This project is licensed under the [Apache License 2.0](LICENSE).  
Originally forked and expanded from [Guardsquare/android-overlay-detection](https://github.com/Guardsquare/android-overlay-detection).
