#!/usr/bin/env python3
"""
BOT Master Security Compliance Suite (Bank of Thailand BOT1 - BOT12)
Comprehensive Automated Testing Tool for Android Mobile Banking.
Analyzes permissions, local storage, screen masking, pinning, obfuscation,
root detection, accessibility/overlay defenses, tampering, and OS baseline.

Usage:
    python3 scripts/audit_bot_master.py <package_name> [-s <serial>] [--output report.md]
"""

import sys
import os
import subprocess
import argparse
import re
import tempfile
import json
import shutil
from datetime import datetime

# ANSI Colors
C_RESET = "\033[0m"
C_BOLD = "\033[1m"
C_RED = "\033[91m"
C_GREEN = "\033[92m"
C_YELLOW = "\033[93m"
C_BLUE = "\033[94m"
C_CYAN = "\033[96m"
C_MAGENTA = "\033[95m"

def print_banner():
    banner = f"""{C_CYAN}{C_BOLD}
╔══════════════════════════════════════════════════════════════════════════╗
║     BANK OF THAILAND (BOT) MOBILE BANKING SECURITY COMPLIANCE SUITE      ║
║                  Automated Comprehensive Audit Tool                      ║
╚══════════════════════════════════════════════════════════════════════════╝{C_RESET}"""
    print(banner)

def print_section(num, title):
    print(f"\n{C_BOLD}{C_BLUE}────────────────────────────────────────────────────────────────────────{C_RESET}")
    print(f"{C_BOLD}{C_MAGENTA}[{num}]{C_RESET} {C_BOLD}{title}{C_RESET}")
    print(f"{C_BOLD}{C_BLUE}────────────────────────────────────────────────────────────────────────{C_RESET}")

def status_badge(status):
    if status == "PASS":
        return f"{C_BOLD}{C_GREEN}[PASS]{C_RESET}"
    elif status == "FAIL":
        return f"{C_BOLD}{C_RED}[FAIL]{C_RESET}"
    elif status == "WARN":
        return f"{C_BOLD}{C_YELLOW}[WARN]{C_RESET}"
    elif status == "MANUAL":
        return f"{C_BOLD}{C_CYAN}[MANUAL TEST REQUIRED]{C_RESET}"
    else:
        return f"{C_BOLD}[INFO]{C_RESET}"

class AdbAuditEngine:
    def __init__(self, package, serial=None):
        self.package = package
        self.serial = serial
        self.adb_bin = "adb"
        self.aapt_bin = self._find_aapt()
        self.local_apk = None
        self.temp_dir = tempfile.mkdtemp(prefix="bot_audit_")
        self.results = {}

    def _find_aapt(self):
        sdk_home = os.environ.get("ANDROID_HOME") or os.path.expanduser("~/Library/Android/sdk")
        build_tools_dir = os.path.join(sdk_home, "build-tools")
        if os.path.exists(build_tools_dir):
            for v in sorted(os.listdir(build_tools_dir), reverse=True):
                cand = os.path.join(build_tools_dir, v, "aapt")
                if os.path.isfile(cand) and os.access(cand, os.X_OK):
                    return cand
        return "aapt"

    def cmd(self, args):
        base = [self.adb_bin]
        if self.serial:
            base.extend(["-s", self.serial])
        base.extend(args)
        res = subprocess.run(base, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, errors="ignore")
        return res.returncode, res.stdout, res.stderr

    def shell(self, cmd_str):
        return self.cmd(["shell", cmd_str])

    def fetch_apk(self):
        code, out, _ = self.shell(f"pm path {self.package}")
        for line in out.splitlines():
            if "package:" in line:
                remote_path = line.replace("package:", "").strip()
                dest = os.path.join(self.temp_dir, "base.apk")
                self.cmd(["pull", remote_path, dest])
                if os.path.exists(dest):
                    self.local_apk = dest
                    return True
        return False

    def get_device_info(self):
        code, model, _ = self.shell("getprop ro.product.model")
        code, os_v, _ = self.shell("getprop ro.build.version.release")
        code, sdk_v, _ = self.shell("getprop ro.build.version.sdk")
        return {
            "model": model.strip() or "Android Device",
            "os": os_v.strip() or "Unknown",
            "sdk": sdk_v.strip() or "Unknown",
            "serial": self.serial or "default"
        }

    def cleanup(self):
        if os.path.exists(self.temp_dir):
            shutil.rmtree(self.temp_dir, ignore_errors=True)

# ----------------- AUDIT CHECK FUNCTIONS -----------------

def audit_bot5_permissions(engine: AdbAuditEngine):
    print_section("BOT5", "ขอสิทธิ์เท่าที่จำเป็น (Least Privilege Application Permissions)")
    code, stdout, _ = engine.shell(f"dumpsys package {engine.package}")
    
    requested = []
    in_req = False
    for line in stdout.splitlines():
        clean = line.strip()
        if "requested permissions:" in clean:
            in_req = True
            continue
        elif "install permissions:" in clean or "runtime permissions:" in clean:
            in_req = False
        if in_req and clean:
            p = clean.split(":")[0].strip()
            if p and p not in requested:
                requested.append(p)

    disallowed_sms = ["android.permission.READ_SMS", "android.permission.RECEIVE_SMS", "android.permission.SEND_SMS"]
    disallowed_calls = ["android.permission.READ_CALL_LOG", "android.permission.WRITE_CALL_LOG"]
    disallowed_system = ["android.permission.SYSTEM_ALERT_WINDOW", "android.permission.WRITE_SETTINGS", "android.permission.BIND_ACCESSIBILITY_SERVICE"]
    disallowed_storage = ["android.permission.READ_EXTERNAL_STORAGE", "android.permission.WRITE_EXTERNAL_STORAGE", "android.permission.MANAGE_EXTERNAL_STORAGE"]

    found_sms = [p for p in requested if p in disallowed_sms]
    found_calls = [p for p in requested if p in disallowed_calls]
    found_sys = [p for p in requested if p in disallowed_system]
    found_storage = [p for p in requested if p in disallowed_storage]

    print(f"• จำนวนสิทธิ์ที่แอปขอทั้งหมด: {len(requested)} สิทธิ์")
    
    status = "PASS"
    issues = []
    if found_sms:
        status = "FAIL"
        issues.append(f"พบสิทธิ์ SMS อันตราย: {', '.join(found_sms)}")
    if found_calls:
        status = "FAIL"
        issues.append(f"พบสิทธิ์ Call Log: {', '.join(found_calls)}")
    if found_sys:
        if status != "FAIL": status = "WARN"
        issues.append(f"พบสิทธิ์ Overlay / System: {', '.join(found_sys)}")
    if found_storage:
        if status != "FAIL": status = "WARN"
        issues.append(f"พบสิทธิ์ Storage วงกว้าง: {', '.join(found_storage)}")

    if issues:
        for iss in issues:
            print(f"  {status_badge(status)} {iss}")
    else:
        print(f"  {status_badge('PASS')} ไม่พบสิทธิ์ที่มีความเสี่ยงสูง (SMS, Call Log, Overlay)")

    engine.results["BOT5"] = {"title": "Least Privilege Permissions", "status": status, "issues": issues}


def audit_bot3_screen_masking(engine: AdbAuditEngine):
    print_section("BOT3", "การปิดบังข้อมูลสำคัญ & ป้องกันการบันทึกหน้าจอ (Masking & FLAG_SECURE)")
    code, stdout, _ = engine.shell("dumpsys window windows")
    
    has_flag_secure = False
    has_hide_overlays = False
    for line in stdout.splitlines():
        if f"package={engine.package}" in line or f"{engine.package}/" in line:
            if "FLAG_SECURE" in line or "0x2000" in line:
                has_flag_secure = True
            if "hideOverlayWindows=true" in line or "mIsForceHiddenNonSystemOverlayWindow=true" in line:
                has_hide_overlays = True

    status = "PASS" if has_flag_secure else "WARN"
    issues = []
    if has_flag_secure:
        print(f"  {status_badge('PASS')} หน้าต่างปัจจุบันเปิดใช้งาน {C_BOLD}FLAG_SECURE{C_RESET} (ป้องกันแคปจอ/ย่อแอป)")
    else:
        print(f"  {status_badge('WARN')} หน้าต่างที่โฟกัสอยู่ไม่ได้ตั้ง FLAG_SECURE (หากเป็นหน้าการเงิน/รหัสผ่าน ควรเปิดใช้)")
        issues.append("ไม่พบ FLAG_SECURE บนหน้าต่างปัจจุบัน")

    if has_hide_overlays:
        print(f"  {status_badge('PASS')} ตรวจพบการเรียกใช้ {C_BOLD}setHideOverlayWindows(true){C_RESET}")
    else:
        print(f"  {status_badge('INFO')} หน้าต่างนี้ยังไม่ได้เปิดใช้ setHideOverlayWindows")

    engine.results["BOT3"] = {"title": "Screen Masking & Blurring", "status": status, "issues": issues}


def audit_bot2_local_storage(engine: AdbAuditEngine):
    print_section("BOT2", "ความปลอดภัยในการจัดเก็บข้อมูลในเครื่อง (Local Storage & Data Encryption)")
    
    # Try accessing internal storage via run-as or su
    code, stdout, _ = engine.shell(f"run-as {engine.package} ls /data/data/{engine.package}")
    access_cmd = f"run-as {engine.package}" if code == 0 else None
    if not access_cmd:
        code_su, _, _ = engine.shell(f"su -c 'ls /data/data/{engine.package}'")
        if code_su == 0:
            access_cmd = "su -c"

    if not access_cmd:
        print(f"  {status_badge('WARN')} ไม่สามารถเข้าถึง /data/data/{engine.package} (Release build + non-rooted)")
        print(f"    {C_CYAN}ℹ เพื่อสแกนให้ครบ 100% แนะนำทดสอบบนเครื่อง Root หรือใช้ Debug APK{C_RESET}")
        engine.results["BOT2"] = {"title": "Local Storage Encryption", "status": "WARN", "issues": ["Inaccessible internal storage (Need Root/Debug)"]}
        return

    # Check SQLite databases
    code, db_list, _ = engine.shell(f"{access_cmd} 'ls /data/data/{engine.package}/databases/'")
    dbs = [d.strip() for d in db_list.splitlines() if d.strip().endswith(".db")]
    unencrypted_dbs = []
    for db in dbs:
        code, header, _ = engine.shell(f"{access_cmd} 'head -c 16 /data/data/{engine.package}/databases/{db}'")
        if "SQLite format 3" in header:
            unencrypted_dbs.append(db)

    # Scan SharedPreferences for Plaintext PII (Thai ID, Card, PIN)
    code, grep_out, _ = engine.shell(f"{access_cmd} 'grep -rnEi \"(pin|password|token|citizen|account|secret|card)\" /data/data/{engine.package}/shared_prefs/'")
    leaks = []
    if code == 0 and grep_out:
        for line in grep_out.splitlines()[:5]:
            if re.search(r'\b[1-8]\d{12}\b', line):
                leaks.append("พบเลขประจำตัวประชาชน 13 หลักแบบ Plaintext")
            elif re.search(r'\b4[0-9]{12}(?:[0-9]{3})?\b|\b5[1-5][0-9]{14}\b', line):
                leaks.append("พบหมายเลขบัตรเครดิต/เดบิตแบบ Plaintext")
            elif any(k in line.lower() for k in ["pin=", "password="]):
                leaks.append("พบรหัสผ่าน/PIN ถูกเก็บใน SharedPreferences")

    status = "PASS"
    issues = []
    if unencrypted_dbs:
        status = "FAIL"
        issues.append(f"พบ SQLite ไม่ได้เข้ารหัส: {', '.join(unencrypted_dbs)}")
        print(f"  {status_badge('FAIL')} ฐานข้อมูลไม่ได้เข้ารหัสด้วย SQLCipher: {', '.join(unencrypted_dbs)}")
    else:
        print(f"  {status_badge('PASS')} ไม่พบฐานข้อมูล SQLite ที่เป็น Plaintext")

    if leaks:
        status = "FAIL"
        for l in leaks:
            issues.append(l)
            print(f"  {status_badge('FAIL')} {l}")
    else:
        print(f"  {status_badge('PASS')} ไม่พบข้อมูล Plaintext PII/PIN/Credentials ใน SharedPreferences")

    engine.results["BOT2"] = {"title": "Local Storage Encryption", "status": status, "issues": issues}


def audit_bot4_protocol_and_pinning(engine: AdbAuditEngine):
    print_section("BOT4", "ช่องทางสื่อสารปลอดภัย & Certificate Pinning Baseline")
    
    code, stdout, _ = engine.shell(f"dumpsys package {engine.package}")
    uses_cleartext = "usesCleartextTraffic=true" in stdout

    if uses_cleartext:
        print(f"  {status_badge('FAIL')} แอปเปิดให้ส่ง HTTP แบบไม่เข้ารหัส (usesCleartextTraffic=true)")
    else:
        print(f"  {status_badge('PASS')} ปิดการใช้งาน Cleartext HTTP (บังคับใช้ HTTPS ทั้งหมด)")

    has_pinning = False
    has_nsc = False
    if engine.local_apk:
        # Check manifest
        m_res = subprocess.run([engine.aapt_bin, "dump", "xmltree", engine.local_apk, "AndroidManifest.xml"],
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, errors="ignore")
        if "networkSecurityConfig" in m_res.stdout:
            has_nsc = True
            print(f"  {status_badge('PASS')} มีการประกาศ Network Security Config ใน AndroidManifest")

        # Check DEX for CertificatePinner / sha256 hashes
        d_res = subprocess.run(["unzip", "-p", engine.local_apk, "classes*.dex"],
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, errors="ignore")
        if "CertificatePinner" in d_res.stdout or "sha256/" in d_res.stdout or "X509TrustManager" in d_res.stdout:
            has_pinning = True
            print(f"  {status_badge('PASS')} ตรวจพบการอ้างอิงโค้ด Certificate Pinning ในตัวแอป")

    status = "FAIL" if uses_cleartext else ("PASS" if has_pinning else "WARN")
    issues = []
    if uses_cleartext: issues.append("usesCleartextTraffic=true")
    if not has_pinning: issues.append("ไม่พบหลักฐาน Certificate Pinning ในโค้ด (แนะนำดัก Burp Suite ยืนยัน)")

    engine.results["BOT4"] = {"title": "Secure Protocol & Certificate Pinning", "status": status, "issues": issues}


def audit_bot9_obfuscation(engine: AdbAuditEngine):
    print_section("BOT9", "การทำ Source Code Obfuscation & ป้องกัน Reverse Engineering")
    if not engine.local_apk:
        print(f"  {status_badge('WARN')} ไม่สามารถดึง APK มาตรวจสอบ Obfuscation ได้")
        engine.results["BOT9"] = {"title": "Source Code Obfuscation", "status": "WARN", "issues": ["APK not available"]}
        return

    # Check debuggable in manifest
    m_res = subprocess.run([engine.aapt_bin, "dump", "xmltree", engine.local_apk, "AndroidManifest.xml"],
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, errors="ignore")
    is_debuggable = "android:debuggable(0x0101000f)=(type 0x12)0xffffffff" in m_res.stdout

    if is_debuggable:
        print(f"  {status_badge('FAIL')} แอปถูกคอมไพล์ในโหมด {C_RED}debuggable=true{C_RESET} (เสี่ยงถูก Attach Debugger)")
    else:
        print(f"  {status_badge('PASS')} ปิด debuggable (Production Release)")

    # Analyze class names in DEX
    d_res = subprocess.run(["unzip", "-p", engine.local_apk, "classes*.dex"],
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, errors="ignore")
    dex_content = d_res.stdout

    # Look for signs of DexGuard, ProGuard, R8 obfuscated classes (short names like L../a/b/c;)
    obf_count = len(re.findall(r'L[a-z0-9]/[a-z0-9];', dex_content))
    has_proguard = "proguard" in dex_content.lower() or "r8" in dex_content.lower() or obf_count > 50

    status = "PASS"
    issues = []
    if is_debuggable:
        status = "FAIL"
        issues.append("android:debuggable=true")
    
    if has_proguard or obf_count > 30:
        print(f"  {status_badge('PASS')} ตรวจพบโครงสร้าง Obfuscation (R8/ProGuard/DexGuard signatures found)")
    else:
        status = "WARN"
        issues.append("ไม่พบแพทเทิร์น Obfuscation ที่ชัดเจนในคลาสหลัก")
        print(f"  {status_badge('WARN')} คลาสหลักอาจไม่ได้ทำ Obfuscation อย่างหนาแน่น")

    engine.results["BOT9"] = {"title": "Code Obfuscation & Hardening", "status": status, "issues": issues}


def audit_bot10_root_detection(engine: AdbAuditEngine):
    print_section("BOT10", "การตรวจจับอุปกรณ์ที่ถูก Root / ปรับแต่งระบบ (Root Detection)")
    
    has_root_check = False
    if engine.local_apk:
        d_res = subprocess.run(["unzip", "-p", engine.local_apk, "classes*.dex"],
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, errors="ignore")
        dex = d_res.stdout
        indicators = ["/system/bin/su", "/system/xbin/su", "which su", "magisk", "RootBeer", "test-keys"]
        found_ind = [ind for ind in indicators if ind in dex]
        if found_ind:
            has_root_check = True
            print(f"  {status_badge('PASS')} พบกลไกตรวจจับ Root ในโค้ดแอป: {', '.join(found_ind[:3])}")
        else:
            print(f"  {status_badge('WARN')} ไม่พบสตริงตรวจจับ Root มาตรฐานใน DEX (อาจทำใน C/Native Library)")

    # Check device current status
    code, su_out, _ = engine.shell("which su")
    is_device_rooted = code == 0 and "su" in su_out
    
    issues = []
    if not has_root_check:
        issues.append("ไม่พบฟังก์ชันตรวจสอบ su/magisk ใน Java DEX")

    status = "PASS" if has_root_check else "WARN"
    engine.results["BOT10"] = {"title": "Root / Jailbreak Detection", "status": status, "issues": issues}


def audit_bot11_accessibility_and_overlay(engine: AdbAuditEngine):
    print_section("BOT11", "การตรวจจับ Accessibility Services, Remote Control และการป้องกัน Overlay")
    
    # Check if app code references AccessibilityManager
    has_acc_check = False
    has_overlay_api = False
    if engine.local_apk:
        d_res = subprocess.run(["unzip", "-p", engine.local_apk, "classes*.dex"],
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, errors="ignore")
        dex = d_res.stdout
        if "getEnabledAccessibilityServiceList" in dex or "AccessibilityManager" in dex:
            has_acc_check = True
            print(f"  {status_badge('PASS')} ตรวจพบโค้ดเรียกตรวจ Accessibility Services (getEnabledAccessibilityServiceList)")
        else:
            print(f"  {status_badge('WARN')} ไม่พบการเรียก AccessibilityManager ในโค้ด Java")

        if "setHideOverlayWindows" in dex or "filterTouchesWhenObscured" in dex:
            has_overlay_api = True
            print(f"  {status_badge('PASS')} ตรวจพบฟังก์ชันป้องกัน Tapjacking / Overlay (setHideOverlayWindows)")

    # Query currently active accessibility services on device
    code, active_acc, _ = engine.shell("settings get secure enabled_accessibility_services")
    active_acc = active_acc.strip()
    if active_acc and active_acc != "null":
        print(f"  • สิทธิ์ Accessibility ที่เปิดอยู่บนเครื่องขณะนี้: {C_YELLOW}{active_acc}{C_RESET}")
    else:
        print(f"  • ขณะนี้ไม่มี 3rd-party Accessibility Service รันค้างอยู่บนเครื่อง")

    status = "PASS" if (has_acc_check and has_overlay_api) else "WARN"
    issues = []
    if not has_acc_check: issues.append("ไม่พบการตรวจสอบ Accessibility Services")
    if not has_overlay_api: issues.append("ไม่พบการเรียก setHideOverlayWindows")

    engine.results["BOT11"] = {"title": "Accessibility & Overlay Defenses", "status": status, "issues": issues}


def audit_bot12_os_baseline(engine: AdbAuditEngine):
    print_section("BOT12", "การบล็อก OS เวอร์ชันเก่า/มีช่องโหว่ตามเกณฑ์ TB-CERT (OS Baseline)")
    
    min_sdk = None
    target_sdk = None
    if engine.local_apk:
        b_res = subprocess.run([engine.aapt_bin, "dump", "badging", engine.local_apk],
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, errors="ignore")
        for line in b_res.stdout.splitlines():
            if "sdkVersion:" in line:
                m = re.search(r"sdkVersion:'(\d+)'", line)
                if m: min_sdk = int(m.group(1))
            if "targetSdkVersion:" in line:
                m = re.search(r"targetSdkVersion:'(\d+)'", line)
                if m: target_sdk = int(m.group(1))

    # TB-CERT Baseline for Thailand Mobile Banking: Minimum Android 9 (API 28) or Android 10 (API 29)
    TB_CERT_MIN_SDK = 28  # Android 9.0 Pie
    
    status = "PASS"
    issues = []
    if min_sdk:
        print(f"• minSdkVersion ของแอป: {C_BOLD}{min_sdk}{C_RESET} (Target SDK: {target_sdk})")
        if min_sdk < TB_CERT_MIN_SDK:
            status = "FAIL"
            issues.append(f"minSdkVersion ({min_sdk}) ต่ำกว่าเกณฑ์ TB-CERT (ต้องอย่างน้อย API {TB_CERT_MIN_SDK} / Android 9)")
            print(f"  {status_badge('FAIL')} minSdkVersion ต่ำกว่าเกณฑ์ขั้นต่ำของ TB-CERT!")
        else:
            print(f"  {status_badge('PASS')} minSdkVersion สอดคล้องกับเกณฑ์ TB-CERT (>= API {TB_CERT_MIN_SDK})")
    else:
        print(f"  {status_badge('WARN')} ไม่สามารถอ่านค่า minSdkVersion จาก APK")

    engine.results["BOT12"] = {"title": "TB-CERT Outdated OS Baseline", "status": status, "issues": issues}


def audit_bot7_anti_tampering(engine: AdbAuditEngine):
    print_section("BOT7", "การตรวจสอบความสมบูรณ์และป้องกันการดัดแปลง (Anti-Tampering)")
    
    has_integrity_api = False
    is_debug_signed = False
    if engine.local_apk:
        d_res = subprocess.run(["unzip", "-p", engine.local_apk, "classes*.dex"],
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, errors="ignore")
        dex = d_res.stdout
        if "com.google.android.play.core.integrity" in dex or "SafetyNetClient" in dex or "AppCheck" in dex:
            has_integrity_api = True
            print(f"  {status_badge('PASS')} ตรวจพบการเรียกใช้งาน Play Integrity API / Attestation API")
        else:
            print(f"  {status_badge('WARN')} ไม่พบ Play Integrity / SafetyNet ใน DEX (อาจใช้โซลูชัน 3rd-party หรือ Native)")

        # Check cert
        code, cert_out, _ = engine.shell(f"dumpsys package {engine.package}")
        if "CN=Android Debug" in cert_out:
            is_debug_signed = True
            print(f"  {status_badge('FAIL')} แอปถูก Sign ด้วย Debug Keystore!")
        else:
            print(f"  {status_badge('PASS')} แอปถูก Sign ด้วย Production / Non-debug Keystore")

    status = "FAIL" if is_debug_signed else ("PASS" if has_integrity_api else "WARN")
    issues = []
    if is_debug_signed: issues.append("แอปถูกเซ็นด้วย Debug Keystore")
    if not has_integrity_api: issues.append("ไม่พบ Play Integrity API ในคลาสแอป")

    engine.results["BOT7"] = {"title": "Anti-Tampering & Integrity", "status": status, "issues": issues}


def audit_bot6_version_control(engine: AdbAuditEngine):
    print_section("BOT6", "การควบคุมเวอร์ชันแอป & กลไก Force Update")
    code, stdout, _ = engine.shell(f"dumpsys package {engine.package}")
    v_code = None
    v_name = None
    for line in stdout.splitlines():
        if "versionCode=" in line:
            m = re.search(r"versionCode=(\d+)", line)
            if m: v_code = m.group(1)
        if "versionName=" in line:
            m = re.search(r"versionName=([^\s]+)", line)
            if m: v_name = m.group(1)

    print(f"• ข้อมูลเวอร์ชันแอป: Version Name = {C_BOLD}{v_name}{C_RESET}, Version Code = {C_BOLD}{v_code}{C_RESET}")
    print(f"  {status_badge('INFO')} กลไก Force Update ต้องทดสอบยิง API หรือจำลอง Header เก่าเพื่อดูว่ามีปุ่มกดข้ามหรือไม่")
    
    engine.results["BOT6"] = {"title": "Version Control & Force Update", "status": "MANUAL", "issues": ["ต้องทดสอบ Dynamic Request กับ API"]}


def register_manual_items(engine: AdbAuditEngine):
    engine.results["BOT1"] = {
        "title": "Biometric Face Comparison & Liveness (PAD)",
        "status": "MANUAL",
        "issues": ["ต้องนำภาพถ่าย 2D, จอวิดีโอ Replay, และหน้ากาก 3D ส่องหน้ากล้องจริง"]
    }
    engine.results["BOT8"] = {
        "title": "Session Management & Anti-Session Hijacking",
        "status": "MANUAL",
        "issues": ["ต้องทดสอบ Inactivity Timeout (3-5 นาที) และล็อกอิน 2 เครื่องพร้อมกัน (Concurrent Login)"]
    }


def generate_markdown_report(engine: AdbAuditEngine, out_path: str):
    now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    md = f"""# รายงานผลการตรวจสอบความมั่นคงปลอดภัย Mobile Banking (เกณฑ์ ธปท. BOT1 - BOT12)

- **Package Name:** `{engine.package}`
- **Device Serial:** `{engine.serial or 'Default Device'}`
- **วันที่ตรวจสอบ:** `{now_str}`
- **เครื่องมือ:** BOT Master Security Compliance Suite

---

## 1. สรุปผลการประเมินภาพรวม (Executive Summary Matrix)

| รหัสข้อกำหนด | หัวข้อการประเมิน | ผลการตรวจสอบ | รายละเอียด / ข้อสังเกต |
| :--- | :--- | :---: | :--- |
"""
    order = [f"BOT{i}" for i in range(1, 13)]
    for key in order:
        if key in engine.results:
            r = engine.results[key]
            st = r["status"]
            icon = "✅ ผ่าน (PASS)" if st == "PASS" else ("❌ ไม่ผ่าน (FAIL)" if st == "FAIL" else ("⚠️ ควรปรับปรุง (WARN)" if st == "WARN" else "🔍 ต้องตรวจด้วยตนเอง (MANUAL)"))
            details = "<br>".join(r["issues"]) if r["issues"] else "ผ่านเกณฑ์มาตรฐานความปลอดภัย"
            md += f"| **{key}** | {r['title']} | {icon} | {details} |\n"

    md += """
---

## 2. คำแนะนำในการปฏิบัติตามเกณฑ์ (Actionable Recommendations)

1. **สำหรับข้อที่ต้องตรวจสอบด้วยตนเอง (Manual Testing):**
   - **BOT1 (Face Liveness):** ทดสอบการจำลอง Presentation Attack โดยใช้รูปถ่ายและคลิปวิดีโอเปิดหน้ากล้อง เพื่อยืนยันว่าระบบปฏิเสธการสแกนใบหน้าปลอม
   - **BOT8 (Session Management):** ทดสอบตั้งแอปทิ้งไว้ 3 นาที และทดสอบการล็อกอินซ้อนบนสองอุปกรณ์พร้อมกัน เพื่อยืนยันว่า Session เดิมถูกตัดทิ้งทันที
2. **สำหรับข้อที่ขึ้นแจ้งเตือน (WARN / FAIL):**
   - ตรวจสอบรายการสิทธิ์ใน Manifest ตัดสิทธิ์ที่ไม่จำเป็นออก (BOT5)
   - เปิดใช้งาน `FLAG_SECURE` ในทุกหน้าต่างที่มีข้อมูลการเงินหรือรหัสผ่าน (BOT3)
   - ตรวจสอบให้แน่ใจว่าฐานข้อมูล SQLite ถูกเข้ารหัสด้วย SQLCipher เสมอ (BOT2)

---
*รายงานนี้สร้างขึ้นโดยอัตโนมัติสำหรับการประเมินตนเองตามมาตรฐานธนาคารแห่งประเทศไทย*
"""
    with open(out_path, "w", encoding="utf-8") as f:
        f.write(md)
    print(f"\n{C_BOLD}{C_GREEN}บันทึกรายงานผลการทดสอบเรียบร้อยแล้วที่:{C_RESET} {out_path}")


def run_audit_for_device(package, serial, output_file=None):
    engine = AdbAuditEngine(package, serial)
    dev_info = engine.get_device_info()
    print(f"\n{C_BOLD}{C_GREEN}══════════════════════════════════════════════════════════════════════{C_RESET}")
    print(f"{C_BOLD}{C_GREEN}  กำลังตรวจสอบอุปกรณ์: {dev_info['model']} (Serial: {serial}) - Android {dev_info['os']} (SDK {dev_info['sdk']}){C_RESET}")
    print(f"{C_BOLD}{C_GREEN}══════════════════════════════════════════════════════════════════════{C_RESET}")

    engine.fetch_apk()
    try:
        audit_bot5_permissions(engine)
        audit_bot3_screen_masking(engine)
        audit_bot2_local_storage(engine)
        audit_bot4_protocol_and_pinning(engine)
        audit_bot9_obfuscation(engine)
        audit_bot10_root_detection(engine)
        audit_bot11_accessibility_and_overlay(engine)
        audit_bot12_os_baseline(engine)
        audit_bot7_anti_tampering(engine)
        audit_bot6_version_control(engine)
        register_manual_items(engine)

        if output_file:
            generate_markdown_report(engine, output_file)

        return engine.results, dev_info
    finally:
        engine.cleanup()


def run_concurrent_session_test(package, serial1, serial2):
    print_banner()
    print(f"\n{C_BOLD}{C_MAGENTA}=== เริ่มการทดสอบ BOT8: Concurrent Session & Device Binding ==={C_RESET}")
    print(f"Device A: {C_BOLD}{serial1}{C_RESET}")
    print(f"Device B: {C_BOLD}{serial2}{C_RESET}")
    print(f"เป้าหมาย: ตรวจสอบว่าเมื่อ Device B เข้าสู่ระบบ Device A จะถูกตัด Session หรือไม่\n")

    # Launch app on both devices
    engine1 = AdbAuditEngine(package, serial1)
    engine2 = AdbAuditEngine(package, serial2)

    print("1. สั่งเปิดแอปบนทั้ง 2 เครื่อง...")
    engine1.shell(f"monkey -p {package} -c android.intent.category.LAUNCHER 1")
    engine2.shell(f"monkey -p {package} -c android.intent.category.LAUNCHER 1")

    print("\n2. ตรวจสอบสถานะการเชื่อมต่อ และ Focus:")
    code1, focus1, _ = engine1.shell("dumpsys window | grep mCurrentFocus")
    code2, focus2, _ = engine2.shell("dumpsys window | grep mCurrentFocus")
    print(f"  • Device A Focus: {focus1.strip()}")
    print(f"  • Device B Focus: {focus2.strip()}")

    print(f"\n{C_BOLD}{C_CYAN}คำแนะนำขั้นตอนการทดสอบด้วยตนเอง:{C_RESET}")
    print("  1. เข้าสู่ระบบด้วยบัญชีผู้ใช้ทดสอบบน Device A")
    print("  2. จากนั้น นำบัญชีเดียวกันไปเข้าสู่ระบบบน Device B")
    print("  3. สังเกต Device A: แอปต้องแสดง Dialog เตือนว่ามีการเข้าใช้งานจากอุปกรณ์อื่น และดีดกลับสู่หน้า Login ทันที")
    print(f"  4. {status_badge('PASS')} หาก Device A หลุดจากระบบทันที ถือว่าผ่านเกณฑ์ BOT8 ป้องกัน Concurrent Session / Session Hijacking")


def main():
    parser = argparse.ArgumentParser(description="BOT Master Security Compliance Suite (BOT1 - BOT12)")
    parser.add_argument("package", help="Android Package Name to test")
    parser.add_argument("-s", "--serial", help="Specific ADB Device Serial")
    parser.add_argument("--all-devices", action="store_true", help="Audit all connected devices simultaneously")
    parser.add_argument("--test-concurrent", action="store_true", help="Run BOT8 Concurrent Session Test between 2 devices")
    parser.add_argument("--output", help="Path to save Markdown report", default="bot_compliance_report.md")
    args = parser.parse_args()

    print_banner()

    # Detect attached devices
    proc = subprocess.run(["adb", "devices"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    attached = []
    for line in proc.stdout.splitlines():
        if "\tdevice" in line:
            attached.append(line.split("\t")[0].strip())

    if not attached:
        print(f"{C_RED}Error: ไม่พบอุปกรณ์ Android ที่เชื่อมต่อผ่าน ADB{C_RESET}")
        sys.exit(1)

    print(f"พบอุปกรณ์เชื่อมต่ออยู่ทั้งหมด {C_BOLD}{len(attached)}{C_RESET} เครื่อง: {', '.join(attached)}")

    if args.test_concurrent:
        if len(attached) < 2:
            print(f"{C_RED}Error: ต้องมีอุปกรณ์เชื่อมต่ออย่างน้อย 2 เครื่องสำหรับการทดสอบ Concurrent Session{C_RESET}")
            sys.exit(1)
        run_concurrent_session_test(args.package, attached[0], attached[1])
        return

    # Multi-device or single-device
    devices_to_test = [args.serial] if args.serial else (attached if (args.all_devices or len(attached) > 1) else [attached[0]])

    if len(devices_to_test) > 1:
        print(f"\n{C_BOLD}{C_CYAN}ตรวจพบ {len(devices_to_test)} เครื่อง จะทำการรัน Audit ทั้ง 2 เครื่องพร้อมกันและเปรียบเทียบผล...{C_RESET}\n")
        all_results = {}
        for idx, dev in enumerate(devices_to_test, 1):
            out_file = f"bot_compliance_{dev[:10]}.md"
            res, d_info = run_audit_for_device(args.package, dev, out_file)
            all_results[dev] = {"results": res, "info": d_info}

        # Multi-device comparison table
        print(f"\n{C_BOLD}{C_CYAN}╔══════════════════════════════════════════════════════════════════════════════════════════╗{C_RESET}")
        print(f"{C_BOLD}{C_CYAN}║                    DUAL-DEVICE AUDIT COMPARISON (BOT1 - BOT12)                           ║{C_RESET}")
        print(f"{C_BOLD}{C_CYAN}╚══════════════════════════════════════════════════════════════════════════════════════════╝{C_RESET}")
        
        dev_names = [f"{all_results[d]['info']['model']} ({d[:8]}..)" for d in devices_to_test]
        header = f"  {'ข้อกำหนด':<7} | {'หัวข้อการประเมิน':<38} | {dev_names[0]:<20} | {dev_names[1]:<20}"
        print(header)
        print("  " + "─" * 92)

        order = [f"BOT{i}" for i in range(1, 13)]
        for k in order:
            r1 = all_results[devices_to_test[0]]["results"][k]
            r2 = all_results[devices_to_test[1]]["results"][k]
            st1 = status_badge(r1['status'])
            st2 = status_badge(r2['status'])
            print(f"  {k:<7} | {r1['title']:<38} | {st1:<28} | {st2:<28}")

    else:
        dev = devices_to_test[0]
        run_audit_for_device(args.package, dev, args.output)

if __name__ == "__main__":
    main()
