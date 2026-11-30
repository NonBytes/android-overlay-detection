# Security Policy & Regulatory Compliance Guide

This repository serves as a research laboratory and reference implementation for **Android Overlay Detection, Tap-jacking Defenses, and Regulatory Security Controls (such as Bank of Thailand - BOT Mobile Banking Security Guidelines)**.

---

## 1. Supported Versions

Security patches and defensive updates are applied to the following versions:

| Version | Supported          | Notes                                     |
| ------- | ------------------ | ----------------------------------------- |
| `1.0.x` | :white_check_mark: | Current active release branch             |
| `< 1.0` | :x:                | Deprecated / Prototype releases           |

---

## 2. Reporting a Vulnerability

We take the security of this project and its defensive implementations seriously. If you discover a security vulnerability or a technique to bypass the overlay detection mechanisms:

1. **Do not** disclose the issue publicly in GitHub Issues or Discussions.
2. Please report the vulnerability privately by opening a [GitHub Security Advisory](https://github.com/NonBytes/android-overlay-detection/security/advisories) or by emailing the project maintainers.
3. Please provide detailed reproduction steps, target Android API versions, device model, and proof-of-concept (PoC) code if available.

### Response Time & Policy
- **Acknowledgment:** Within 48 hours of receipt.
- **Triage & Assessment:** Within 7 business days.
- **Fix & Public Disclosure:** Coordinated release with reasonable notice.

---

## 3. Threat Model & Defensive Architectures

This project specifically researches defenses against **Tap-jacking (UI Redressing)** and **Overlay Attacks**:

```
                       [ Malicious Overlay Window ]
                           (TYPE_APPLICATION_OVERLAY)
                                      │
                                      ▼
             Touches Obscured / Filtered / Force Hidden
                                      │
                                      ▼
                        [ Target Secure Activity ]
             - Window.setHideOverlayWindows(true) [API 31+]
             - View.setFilterTouchesWhenObscured(true)
             - View.onFilterTouchEventForSecurity()
             - WindowManager.LayoutParams.FLAG_SECURE
```

### Key Defensive Mechanisms:

1. **Operating System Level Force-Hide (`setHideOverlayWindows`)**
   - Available on Android 12 (API 31) and higher.
   - Calling `Window.setHideOverlayWindows(true)` instructs Android WindowManager to force-hide all non-system overlays (`TYPE_APPLICATION_OVERLAY`), setting `mIsForceHiddenNonSystemOverlayWindow=true`.

2. **Touch Filtering (`filterTouchesWhenObscured`)**
   - Declared in layout XML (`android:filterTouchesWhenObscured="true"`) or programmatically.
   - Silently drops touch events when the view is fully obscured (`FLAG_WINDOW_IS_OBSCURED`).

3. **Custom Security Filtering (`onFilterTouchEventForSecurity`)**
   - Implemented in custom views (e.g. `SecureButton`, `SecureTextView`, `SecureContainer`).
   - Checks both `FLAG_WINDOW_IS_OBSCURED` (full cover) and `FLAG_WINDOW_IS_PARTIALLY_OBSCURED` (partial cover) to prevent partial overlay cloaking.

4. **Screen Capture & Task Switcher Masking (`FLAG_SECURE`)**
   - Calling `getWindow().setFlags(WindowManager.LayoutParams.FLAG_SECURE, WindowManager.LayoutParams.FLAG_SECURE)` protects against screen recording, screenshots, and task switcher thumbnail leaks.

---

## 4. Bank of Thailand (BOT) Mobile Banking Compliance Matrix

This repository includes automated audit tooling for verifying compliance against the **Bank of Thailand (BOT) Mobile Banking Security Regulations** (ราชกิจจานุเบกษา ข้อ 5.3.1 - 5.3.2):

| Requirement | Regulation Clause | Focus Area | Verification Strategy |
| :--- | :--- | :--- | :--- |
| **BOT1** | 5.3.1 (4) | Face Comparison & Liveness (PAD) | Manual hardware & replay attack testing |
| **BOT2** | 5.3.2 (1.1) | Local Storage Encryption & No Plaintext PII | Automated scan via `run-as`/`su` & SQLite check |
| **BOT3** | 5.3.2 (1.2) | Sensitive Data Masking & Task Blurring | Automated check for `FLAG_SECURE` & window flags |
| **BOT4** | 5.3.2 (1.2) | Certificate Pinning & HTTPS Only | Automated APK Network Security Config / DEX audit |
| **BOT5** | 5.3.2 (2.1) | Application Permissions (Least Privilege) | Automated Manifest & Permission blacklist audit |
| **BOT6** | 5.3.2 (2.2) | Version Control & Force Update | Header spoofing & API response simulation |
| **BOT7** | 5.3.2 (2.3) | Anti-Tampering & Application Integrity | Play Integrity API & Keystore signing verification |
| **BOT8** | 5.3.2 (2.4) | Session Management & Anti-Hijacking | Inactivity timeout & dual-device concurrent login |
| **BOT9** | 5.3.2 (2.5) | Source Code Obfuscation (R8/DexGuard) | DEX class entropy & `debuggable=false` check |
| **BOT10** | 5.3.2 (3.1) | Root / Jailbreak Detection & Blocking | DEX inspection for `su`/`magisk` & device testing |
| **BOT11** | 5.3.2 (3.2) | Accessibility, Remote Control & Overlay Defense | `AccessibilityManager` & `setHideOverlayWindows` checks |
| **BOT12** | 5.3.2 (3.3) | Outdated OS Baseline (TB-CERT Standards) | `minSdkVersion` validation (Min API 28+) |

---

## 5. Automated Compliance Auditing Tools

We provide automated audit tools under `scripts/` to verify compliance across connected Android devices:

```bash
# Audit a single device
python3 scripts/audit_bot_master.py <package_name> -s <device_serial> --output report.md

# Audit multiple devices simultaneously with side-by-side comparison
python3 scripts/audit_bot_master.py <package_name> --all-devices

# Test BOT8 concurrent session conflict between two connected devices
python3 scripts/audit_bot_master.py <package_name> --test-concurrent
```
