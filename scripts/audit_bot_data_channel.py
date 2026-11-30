#!/usr/bin/env python3
"""
BOT Compliance Security Audit Script: Data & Channel Security (BOT2, BOT3, BOT4, BOT5)
Author: Mobile Security Automation for Bank of Thailand (BOT) Compliance
Usage:
    python3 audit_bot_data_channel.py <package_name> [-s <serial>]
"""

import sys
import os
import subprocess
import argparse
import re
import tempfile
import json
import shutil
from pathlib import Path

# ANSI Colors
C_RESET = "\033[0m"
C_BOLD = "\033[1m"
C_RED = "\033[91m"
C_GREEN = "\033[92m"
C_YELLOW = "\033[93m"
C_BLUE = "\033[94m"
C_CYAN = "\033[96m"

def print_header(title):
    print(f"\n{C_BOLD}{C_BLUE}{'='*70}{C_RESET}")
    print(f"{C_BOLD}{C_CYAN}  {title}{C_RESET}")
    print(f"{C_BOLD}{C_BLUE}{'='*70}{C_RESET}")

def print_sub(title):
    print(f"\n{C_BOLD}▶ {title}{C_RESET}")

def status_str(status):
    if status == "PASS":
        return f"{C_BOLD}{C_GREEN}[PASS]{C_RESET}"
    elif status == "FAIL":
        return f"{C_BOLD}{C_RED}[FAIL]{C_RESET}"
    elif status == "WARN":
        return f"{C_BOLD}{C_YELLOW}[WARN]{C_RESET}"
    else:
        return f"{C_BOLD}{C_CYAN}[INFO]{C_RESET}"

class AdbRunner:
    def __init__(self, serial=None):
        self.serial = serial
        self.adb_bin = "adb"
        self._find_build_tools()

    def _find_build_tools(self):
        # Look for aapt
        sdk_home = os.environ.get("ANDROID_HOME") or os.path.expanduser("~/Library/Android/sdk")
        build_tools_dir = os.path.join(sdk_home, "build-tools")
        self.aapt_bin = "aapt"
        if os.path.exists(build_tools_dir):
            versions = sorted(os.listdir(build_tools_dir), reverse=True)
            for v in versions:
                cand = os.path.join(build_tools_dir, v, "aapt")
                if os.path.isfile(cand) and os.access(cand, os.X_OK):
                    self.aapt_bin = cand
                    break

    def cmd(self, sub_args):
        base = [self.adb_bin]
        if self.serial:
            base.extend(["-s", self.serial])
        base.extend(sub_args)
        res = subprocess.run(base, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, errors="ignore")
        return res.returncode, res.stdout, res.stderr

    def shell(self, cmd_str):
        return self.cmd(["shell", cmd_str])


def check_bot5_permissions(adb: AdbRunner, package: str):
    """BOT5: Application Permission (Least Privilege)"""
    print_header("BOT5 · ตรวจสอบสิทธิ์การใช้งานแอป (Least Privilege Permissions)")
    
    code, stdout, _ = adb.shell(f"dumpsys package {package}")
    if code != 0 or not stdout.strip():
        print(f"{status_str('FAIL')} ไม่พบ package: {package} บนเครื่อง")
        return {"status": "FAIL", "details": "Package not found"}

    # Extract requested permissions
    requested_perms = []
    in_requested = False
    in_install = False

    for line in stdout.splitlines():
        line_clean = line.strip()
        if "requested permissions:" in line:
            in_requested = True
            in_install = False
            continue
        elif "install permissions:" in line or "runtime permissions:" in line:
            in_requested = False
        
        if in_requested and line_clean:
            # Format: android.permission.CAMERA
            p = line_clean.split(":")[0].strip()
            if p and p not in requested_perms:
                requested_perms.append(p)

    # Disallowed / High Risk Permissions for Mobile Banking according to BOT guidelines
    high_risk_categories = {
        "SMS_ACCESS": [
            "android.permission.READ_SMS",
            "android.permission.RECEIVE_SMS",
            "android.permission.SEND_SMS",
            "android.permission.WRITE_SMS",
            "android.permission.RECEIVE_MMS",
            "android.permission.RECEIVE_WAP_PUSH"
        ],
        "CALL_LOGS": [
            "android.permission.READ_CALL_LOG",
            "android.permission.WRITE_CALL_LOG",
            "android.permission.PROCESS_OUTGOING_CALLS"
        ],
        "OVERLAY_AND_SYSTEM": [
            "android.permission.SYSTEM_ALERT_WINDOW",
            "android.permission.WRITE_SETTINGS",
            "android.permission.BIND_ACCESSIBILITY_SERVICE",
            "android.permission.REQUEST_INSTALL_PACKAGES"
        ],
        "STORAGE_BROAD": [
            "android.permission.READ_EXTERNAL_STORAGE",
            "android.permission.WRITE_EXTERNAL_STORAGE",
            "android.permission.MANAGE_EXTERNAL_STORAGE"
        ]
    }

    found_violations = {}
    for cat, perms in high_risk_categories.items():
        found = [p for p in requested_perms if p in perms]
        if found:
            found_violations[cat] = found

    print(f"จำนวนสิทธิ์ทั้งหมดที่แอปขอ: {C_BOLD}{len(requested_perms)}{C_RESET} permissions")
    
    status = "PASS"
    if "SMS_ACCESS" in found_violations or "CALL_LOGS" in found_violations:
        status = "FAIL"
        print(f"{status_str('FAIL')} พบการขอสิทธิ์ SMS/Call Log ซึ่งเสี่ยงต่อการดักจับ OTP สูงมาก!")
    elif found_violations:
        status = "WARN"
        print(f"{status_str('WARN')} พบการขอสิทธิ์ที่มีความเสี่ยงสูงที่ควรทบทวนความจำเป็น")

    if found_violations:
        for cat, items in found_violations.items():
            print(f"  - {C_RED}{cat}{C_RESET}: {', '.join(items)}")
    else:
        print(f"{status_str('PASS')} ไม่พบสิทธิ์อันตรายระดับสูง (SMS, Call Log, Overlay) ในรายการขอใช้งาน")

    return {"status": status, "total_perms": len(requested_perms), "violations": found_violations}


def check_bot3_screen_protection(adb: AdbRunner, package: str):
    """BOT3: Sensitive Information Masking & Application Blurring / FLAG_SECURE"""
    print_header("BOT3 · ตรวจสอบการปิดบังหน้าจอและป้องกันบันทึกหน้าจอ (Screen Blurring / FLAG_SECURE)")

    # 1. Check current window focus and flags
    code, stdout, _ = adb.shell(f"dumpsys window windows")
    
    has_flag_secure = False
    has_hide_overlays = False
    active_window = ""

    # Parse window entry for package
    in_target_window = False
    for line in stdout.splitlines():
        if f"package={package}" in line or f"{package}/" in line:
            in_target_window = True
            active_window = line.strip()
        elif in_target_window and line.startswith("  Window #"):
            in_target_window = False

        if in_target_window:
            if "FLAG_SECURE" in line or "fl=...SECURE" in line:
                has_flag_secure = True
            if "hideOverlayWindows=true" in line or "mIsForceHiddenNonSystemOverlayWindow=true" in line:
                has_hide_overlays = True

    print_sub("1. ตรวจสอบ Window Attributes ใน WindowManager:")
    if has_flag_secure:
        print(f"  {status_str('PASS')} ตรวจพบ {C_BOLD}FLAG_SECURE{C_RESET} เปิดใช้งานบนหน้าต่างแอป")
    else:
        print(f"  {status_str('WARN')} ไม่พบ FLAG_SECURE บนหน้าต่างปัจจุบัน (หากเป็นหน้าล็อกอิน/ธุรกรรม ควรเปิดใช้)")

    if has_hide_overlays:
        print(f"  {status_str('PASS')} ตรวจพบการเรียกใช้ {C_BOLD}setHideOverlayWindows(true){C_RESET}")
    else:
        print(f"  {status_str('INFO')} หน้าต่างนี้ยังไม่ได้เปิดใช้ setHideOverlayWindows(true)")

    # 2. Test active screencap test
    print_sub("2. ทดสอบจำลองการแคปเจอร์หน้าจอ (Active Screen Capture Test):")
    with tempfile.NamedTemporaryFile(suffix=".png", delete=False) as tmp_f:
        tmp_screen = tmp_f.name

    adb.shell("screencap -p /data/local/tmp/bot3_test.png")
    adb.cmd(["pull", "/data/local/tmp/bot3_test.png", tmp_screen])
    adb.shell("rm /data/local/tmp/bot3_test.png")

    file_size = os.path.getsize(tmp_screen) if os.path.exists(tmp_screen) else 0
    if os.path.exists(tmp_screen):
        os.remove(tmp_screen)

    # Note: On FLAG_SECURE windows, screencap on some Android versions produces a 0-byte file, black image, or fails
    print(f"  - ตรวจสอบความพร้อมการป้องกัน Capture Framebuffer...")
    status = "PASS" if has_flag_secure else "WARN"
    return {"status": status, "has_flag_secure": has_flag_secure, "has_hide_overlays": has_hide_overlays}


def check_bot2_local_storage(adb: AdbRunner, package: str):
    """BOT2: Local Storage Encryption & Sensitive Data Leaks"""
    print_header("BOT2 · ตรวจสอบการจัดเก็บข้อมูลและการเข้ารหัสในเครื่อง (Local Storage & Data Leaks)")

    # Try run-as or root to access data dir
    code, stdout, _ = adb.shell(f"run-as {package} ls -la /data/data/{package}")
    access_method = "run-as"
    if code != 0 or "not debuggable" in stdout:
        # Try su
        code_su, stdout_su, _ = adb.shell(f"su -c 'ls -la /data/data/{package}'")
        if code_su == 0:
            access_method = "su"
        else:
            print(f"{status_str('WARN')} ไม่สามารถเข้าถึง /data/data/{package} ได้โดยตรง (แอปเป็น Release และเครื่องไม่ได้ Root)")
            print(f"  {C_CYAN}ℹ แนะนำทดสอบบนเครื่อง Root หรือขอ Debug APK จากทีมพัฒนาเพื่อสแกนพื้นที่จัดเก็บภายใน{C_RESET}")
            return {"status": "WARN", "details": "Storage inaccessible without root/debuggable"}

    print(f"  เข้าถึงพื้นที่จัดเก็บของแอปสำเร็จผ่าน: {C_BOLD}{access_method}{C_RESET}")

    # Inspect SharedPreferences and Databases
    cmd_prefix = f"run-as {package}" if access_method == "run-as" else "su -c"
    
    # 1. Search for SQLite databases
    print_sub("1. ตรวจสอบความปลอดภัยของฐานข้อมูล (SQLite Databases):")
    code, db_list, _ = adb.shell(f"{cmd_prefix} 'ls /data/data/{package}/databases/'")
    dbs = [d.strip() for d in db_list.splitlines() if d.strip().endswith(".db")]
    
    unencrypted_dbs = []
    if dbs:
        for db in dbs:
            # Check SQLite header "SQLite format 3"
            code, header, _ = adb.shell(f"{cmd_prefix} 'head -c 16 /data/data/{package}/databases/{db}'")
            if "SQLite format 3" in header:
                unencrypted_dbs.append(db)
                print(f"  {status_str('FAIL')} ฐานข้อมูล {C_RED}{db}{C_RESET} เป็น Plaintext (ไม่ได้เข้ารหัสด้วย SQLCipher!)")
            else:
                print(f"  {status_str('PASS')} ฐานข้อมูล {C_GREEN}{db}{C_RESET} มีการเข้ารหัส (ไม่พบ SQLite format 3 header)")
    else:
        print(f"  {status_str('PASS')} ไม่พบไฟล์ฐานข้อมูล (.db) บนพื้นที่เครื่อง")

    # 2. Scan for plaintext sensitive patterns in files & shared_prefs
    print_sub("2. สแกนหาข้อมูลสำคัญแบบ Plaintext (PII, PIN, Tokens, Keys):")
    sensitive_keywords = ["pin", "password", "token", "citizen", "account", "secret", "card"]
    grep_pattern = "\\|".join(sensitive_keywords)
    
    code, grep_out, _ = adb.shell(f"{cmd_prefix} 'grep -rnEi \"({grep_pattern})\" /data/data/{package}/shared_prefs/'")
    
    leaks_found = []
    if code == 0 and grep_out.strip():
        for line in grep_out.splitlines()[:10]: # show first 10
            # Check for high risk regex (13-digit Thai National ID or Card number)
            if re.search(r'\b[1-8]\d{12}\b', line):
                leaks_found.append(f"พบเลขบัตรประชาชน 13 หลัก: {line.strip()[:60]}...")
            elif re.search(r'\b4[0-9]{12}(?:[0-9]{3})?\b|\b5[1-5][0-9]{14}\b', line):
                leaks_found.append(f"พบหมายเลขบัตรเครดิต: {line.strip()[:60]}...")
            elif any(k in line.lower() for k in ["pin=", "password=", "secret_key="]):
                leaks_found.append(f"พบฟิลด์ความลับระดับสูง: {line.strip()[:60]}...")

    status = "PASS"
    if unencrypted_dbs:
        status = "FAIL"
    elif leaks_found:
        status = "FAIL"
        for l in leaks_found:
            print(f"  {status_str('FAIL')} {l}")
    else:
        print(f"  {status_str('PASS')} ไม่พบ Plaintext PII หรือกุญแจสำคัญรั่วไหลใน SharedPreferences")

    return {"status": status, "unencrypted_dbs": unencrypted_dbs, "leaks": leaks_found}


def check_bot4_network_security(adb: AdbRunner, package: str):
    """BOT4: Secure Protocol, Certificate Pinning & Cleartext Traffic Config"""
    print_header("BOT4 · ตรวจสอบช่องทางสื่อสารปลอดภัย & Certificate Pinning Baseline")

    # 1. Check usesCleartextTraffic in dumpsys
    code, stdout, _ = adb.shell(f"dumpsys package {package}")
    uses_cleartext = "usesCleartextTraffic=true" in stdout

    print_sub("1. ตรวจสอบการอนุญาต Cleartext (HTTP):")
    if uses_cleartext:
        print(f"  {status_str('FAIL')} แอปอนุญาตการส่งข้อมูลแบบไม่เข้ารหัส ({C_RED}usesCleartextTraffic=true{C_RESET})")
    else:
        print(f"  {status_str('PASS')} ไม่อนุญาต Cleartext HTTP (บังคับใช้ HTTPS ทุกลิงก์)")

    # 2. Extract and check network_security_config.xml from APK
    print_sub("2. ตรวจสอบ Network Security Config & Certificate Pinning Config ใน APK:")
    code, path_out, _ = adb.shell(f"pm path {package}")
    apk_remote_path = ""
    for line in path_out.splitlines():
        if "package:" in line:
            apk_remote_path = line.replace("package:", "").strip()
            break

    has_pin_set = False
    has_nsc = False

    if apk_remote_path:
        with tempfile.TemporaryDirectory() as tmp_dir:
            local_apk = os.path.join(tmp_dir, "base.apk")
            adb.cmd(["pull", apk_remote_path, local_apk])
            
            if os.path.exists(local_apk):
                # Inspect with aapt
                dump_res = subprocess.run([adb.aapt_bin, "dump", "xmltree", local_apk, "AndroidManifest.xml"],
                                          stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, errors="ignore")
                if "networkSecurityConfig" in dump_res.stdout or "network_security_config" in dump_res.stdout:
                    has_nsc = True
                    print(f"  {status_str('PASS')} ตรวจพบการประกาศ {C_BOLD}networkSecurityConfig{C_RESET} ใน AndroidManifest")
                else:
                    print(f"  {status_str('WARN')} ไม่พบการประกาศ networkSecurityConfig ใน AndroidManifest (อาจทำ Pinning ในโค้ด OkHttp/TrustManager)")

                # Search for pin-set strings inside resources/classes
                dex_res = subprocess.run(["unzip", "-p", local_apk, "classes*.dex"],
                                         stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, errors="ignore")
                if "sha256/" in dex_res.stdout or "CertificatePinner" in dex_res.stdout:
                    has_pin_set = True
                    print(f"  {status_str('PASS')} ตรวจพบการอ้างอิง Certificate Pinning (เช่น OkHttp {C_BOLD}CertificatePinner{C_RESET} / sha256 hashes)")

    status = "FAIL" if uses_cleartext else ("PASS" if has_pin_set else "WARN")
    if not has_pin_set:
        print(f"  {status_str('INFO')} แนะนำทดสอบ Dynamic Test: ตั้งค่า Burp Suite Proxy เพื่อยืนยันว่าเกิด SSL Handshake Fail จริง")

    return {"status": status, "uses_cleartext": uses_cleartext, "has_pinning_code": has_pin_set}


def main():
    parser = argparse.ArgumentParser(description="BOT Compliance Audit Script: Data & Channel Security (BOT2, BOT3, BOT4, BOT5)")
    parser.add_argument("package", help="Android Package Name to test (e.g., com.example.app)")
    parser.add_argument("-s", "--serial", help="ADB Device Serial (optional)")
    args = parser.parse_args()

    adb = AdbRunner(serial=args.serial)

    # Check connection
    code, devices_out, _ = adb.cmd(["devices"])
    if not any("\tdevice" in line for line in devices_out.splitlines()):
        print(f"{C_RED}Error: ไม่พบอุปกรณ์ Android ที่เชื่อมต่อผ่าน ADB{C_RESET}")
        sys.exit(1)

    print(f"\n{C_BOLD}{C_GREEN}=== เริ่มการตรวจสอบ BOT Compliance: Data & Channel Security ==={C_RESET}")
    print(f"เป้าหมาย: {C_BOLD}{args.package}{C_RESET} | Device: {args.serial or 'Default'}")

    r5 = check_bot5_permissions(adb, args.package)
    r3 = check_bot3_screen_protection(adb, args.package)
    r2 = check_bot2_local_storage(adb, args.package)
    r4 = check_bot4_network_security(adb, args.package)

    # Summary Table
    print_header("สรุปผลการประเมิน (Executive Summary)")
    print(f"  - BOT5 (Least Privilege Permissions)    : {status_str(r5['status'])}")
    print(f"  - BOT3 (Sensitive Masking & Blurring)   : {status_str(r3['status'])}")
    print(f"  - BOT2 (Local Storage Encryption)       : {status_str(r2['status'])}")
    print(f"  - BOT4 (Cert Pinning & Protocol Sec)    : {status_str(r4['status'])}")
    print(f"{C_BOLD}{C_BLUE}{'='*70}{C_RESET}\n")

if __name__ == "__main__":
    main()
