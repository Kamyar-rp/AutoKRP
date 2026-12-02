#!/usr/bin/env python3
"""
AutoKRP — نقطه‌ی شروع.  اجرا: python app.py  |  نسخه‌ی Demo: python app.py --demo
Copyright (c) 2026 Kamyar RP — MIT License. Built with the help of Claude (Anthropic).
"""
import argparse
import json
import logging
import os
import re
import socket
import sys
from pathlib import Path

from autokrp import APP_ID, paths

LOCK_PORTS = {False: 47831, True: 47832}
_lock_sock = None


def single_instance(demo):
    global _lock_sock
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        if os.name == "nt":       # برنامه‌ی دیگری نتواند همین پورت را هم‌زمان bind کند (و فرمان‌ها را بگیرد)
            s.setsockopt(socket.SOL_SOCKET, getattr(socket, "SO_EXCLUSIVEADDRUSE", -5), 1)
        else:                     # POSIX: اتصال‌های TIME_WAIT قبلی مانع اجرای دوباره نشوند
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind(("127.0.0.1", LOCK_PORTS[demo]))
        s.listen(4)
    except OSError:
        s.close()
        return False
    _lock_sock = s
    return True


def release_instance():
    global _lock_sock
    if _lock_sock is not None:
        try:
            _lock_sock.close()
        except OSError:
            pass
        _lock_sock = None


# ---------------------------------------------------------------- کنترل نمونه‌ی در حال اجرای سرور
# روی همان سوکت قفل (فقط 127.0.0.1). هر فرمان باید توکن تصادفی همین اجرا را داشته باشد که در پوشه‌ی داده
# با دسترسی فقط همین کاربر ذخیره می‌شود؛ کاربر دیگر سیستم نمی‌تواند سرور را متوقف کند.
CTL_FILE = ".ctl_token"


def start_control(info, stop, on_show=None):
    import hmac
    import json
    import secrets
    import threading
    from autokrp.vault import write_secure
    tok = secrets.token_hex(24)
    write_secure(paths.data_dir() / CTL_FILE, tok.encode("ascii"))

    def loop():
        while not stop.is_set() and _lock_sock is not None:
            try:
                c, _ = _lock_sock.accept()
            except OSError:
                return
            with c:
                try:
                    c.settimeout(3)
                    cmd, _, t = c.recv(256).decode("ascii", "replace").strip().partition(" ")
                    if not hmac.compare_digest(t.encode("ascii", "replace"), tok.encode("ascii")):
                        continue
                    if cmd == "INFO":
                        from autokrp import winsvc
                        c.sendall(json.dumps({"pid": os.getpid(), "headless": bool(info.get("headless")), "url": info.get("url"),
                                              "port": info.get("port"), "fw": winsvc.fw_live()}).encode("utf-8"))
                    elif cmd == "SHOW" and on_show:
                        c.sendall(b"OK")
                        on_show()
                    elif cmd == "STOP":
                        c.sendall(b"OK")
                        stop.set()
                except OSError:
                    continue
    threading.Thread(target=loop, name="instance-control", daemon=True).start()
    return tok


def control(cmd, demo=False, timeout=5):
    """فرمان به نمونه‌ی در حال اجرا (INFO/STOP). خروجی: bytes یا None."""
    try:
        tok = (paths.data_dir() / CTL_FILE).read_text(encoding="ascii").strip()
        with socket.create_connection(("127.0.0.1", LOCK_PORTS[demo]), timeout=timeout) as c:
            c.sendall(f"{cmd} {tok}".encode("ascii"))
            out = b""
            while True:
                d = c.recv(4096)
                if not d:
                    break
                out += d
            return out
    except (OSError, ValueError):
        return None


RESUME_FILE = ".resume_task"
STATUS_H = 640            # 1.59.9: ارتفاع ۷۰۰ روی صفحه‌ی ۷۶۸ پیکسلی (با نوار عنوان و taskbar) دکمه‌ی پایین را می‌برید


def _status_pos(w=620, h=None):
    """1.59.10 (F3): پنجره‌ی وضعیت سرور وسط ناحیه‌ی کاری صفحه‌ی اصلی (تست ویندوز 1.59.9: جای آبشاری، پایینش زیر taskbar).
    ناحیه‌ی کاری از SPI_GETWORKAREA (پیکسل فیزیکی؛ pywebview فرایند را DPI-aware می‌کند) ÷ مقیاس DPI ← پیکسل منطقی."""
    h = h or STATUS_H
    if sys.platform != "win32":
        return {}
    try:
        import ctypes
        from ctypes import wintypes
        rc = wintypes.RECT()
        if not ctypes.windll.user32.SystemParametersInfoW(0x30, 0, ctypes.byref(rc), 0):   # SPI_GETWORKAREA
            return {}
        try:
            sc = max(1.0, ctypes.windll.user32.GetDpiForSystem() / 96.0)
        except AttributeError:
            sc = 1.0
        L, T, W, H = rc.left / sc, rc.top / sc, (rc.right - rc.left) / sc, (rc.bottom - rc.top) / sc
        return {"x": int(L + max(0, (W - w) / 2)), "y": int(T + max(0, (H - h) / 2))}
    except Exception:  # noqa — هر خطا: جای پیش‌فرض ویندوز
        return {}


def _resume_server(wait=120):
    """1.59.7: بعد از به‌روزرسانی با فایل نصبی: اگر --quit-running سرور پس‌زمینه را بسته بود، تسک دوباره اجرا می‌شود
    (مانیتورینگ تا ری‌استارت بعدی ویندوز خاموش نمی‌ماند).
    1.59.17 (V2): فایل شامل pid سرور قبلی است؛ تا آن پردازه نرفته (قفل تک‌نمونه هنوز دست اوست) تسک اجرا نمی‌شود،
    و فایل فقط وقتی پاک می‌شود که سرور واقعاً بالا آمد (پورت کنترل پاسخ داد)."""
    import time as _t
    f = paths.root() / APP_ID / RESUME_FILE
    if not f.is_file():
        return 0
    try:
        pid = int(f.read_text(encoding="ascii").strip() or 0)
    except (OSError, ValueError):
        pid = 0
    t0 = _t.time()
    while pid and _pid_alive(pid) and _t.time() - t0 < wait:
        _t.sleep(0.5)
    if pid and _pid_alive(pid):
        return 1                                    # هنوز بسته نشده؛ فایل می‌ماند تا اجرای بعدی
    from autokrp import winsvc
    if not (winsvc.supported() and winsvc.installed()):
        try:
            f.unlink()
        except OSError:
            pass
        return 0
    if not winsvc.run_now():
        return 1
    t1 = _t.time()
    while _t.time() - t1 < 40:
        if control("INFO", False, timeout=2) is not None:
            try:
                f.unlink()
            except OSError:
                pass
            return 0
        _t.sleep(1)
    return 1


BGWIN_FILE = ".bgwin_pid"       # 1.59.15: پنجره‌ی «سرور (پس‌زمینه)» (پردازه‌ی جدا) pid خودش را اینجا می‌نویسد


def _pid_alive(pid):
    """پردازه‌ی pid هنوز زنده است؟ (ویندوز: OpenProcess + WaitForSingleObject؛ POSIX: kill 0)"""
    try:
        pid = int(pid)
    except (TypeError, ValueError):
        return False
    if pid <= 0:
        return False
    if os.name == "nt":
        import ctypes
        k = ctypes.windll.kernel32
        h = k.OpenProcess(0x00100000 | 0x1000, False, pid)      # SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION
        if not h:
            return False
        try:
            return k.WaitForSingleObject(h, 0) == 0x102          # WAIT_TIMEOUT = هنوز در حال اجرا
        finally:
            k.CloseHandle(h)
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except OSError:
        return True
    try:                         # zombie (فرزند تمام‌شده‌ی پردازه‌ی تست) زنده حساب نشود
        with open(f"/proc/{pid}/stat", "rb") as f:
            return f.read().rsplit(b")", 1)[1].split()[0] != b"Z"
    except OSError:
        return True


def _kill_pid(pid):
    try:
        if os.name == "nt":
            import subprocess
            subprocess.run(["taskkill", "/PID", str(int(pid)), "/F"], capture_output=True, timeout=10,   # nosec B603 B607 — فقط pid خود برنامه
                           creationflags=0x08000000)
        else:
            os.kill(int(pid), 15)
    except Exception:  # noqa — بهترین‌تلاش
        pass


def _pid_exe(pid):
    """مسیر فایل اجرایی پردازه‌ی pid (None = معلوم نشد)."""
    try:
        pid = int(pid)
        if os.name == "nt":
            import ctypes
            from ctypes import wintypes
            k = ctypes.windll.kernel32
            h = k.OpenProcess(0x1000, False, pid)               # PROCESS_QUERY_LIMITED_INFORMATION
            if not h:
                return None
            try:
                buf = ctypes.create_unicode_buffer(1024)
                n = wintypes.DWORD(1024)
                if not k.QueryFullProcessImageNameW(h, 0, buf, ctypes.byref(n)):
                    return None
                return buf.value
            finally:
                k.CloseHandle(h)
        return os.path.realpath(f"/proc/{pid}/exe")
    except Exception:  # noqa — بهترین‌تلاش
        return None


def _same_exe(a, b):
    if not a or not b:
        return False
    return os.path.normcase(os.path.realpath(a)) == os.path.normcase(os.path.realpath(b))


def _bgwin_pid(d):
    try:
        return int((d / BGWIN_FILE).read_text(encoding="ascii").strip())
    except (OSError, ValueError):
        return 0


def _watch_server(demo, on_lost, every=1.0, misses=3):
    """1.59.15: پنجره‌ی پس‌زمینه با رفتن سرور خودش بسته شود (قبلاً با STOP نصب‌کننده زنده می‌ماند و exe را قفل می‌کرد)."""
    import threading
    import time as _t

    def loop():
        bad = 0
        while True:
            _t.sleep(every)
            bad = bad + 1 if control("INFO", demo, timeout=2) is None else 0
            if bad >= misses:
                on_lost()
                return
    th = threading.Thread(target=loop, name="bg-watch", daemon=True)
    th.start()
    return th


def _quit_running(wait=25):
    """1.52: بستن نمونه‌ی در حال اجرا (کلاینت، سرور پنجره‌دار یا پس‌زمینه، Demo) پیش از به‌روزرسانی با فایل نصبی.
    فقط با توکن همین کاربر ویندوز (CTL_FILE)؛ پوشه‌ی داده‌ای نمی‌سازد. خروجی ۰ = چیزی در حال اجرا نماند.
    1.59.15: انتظار روی خود پردازه (pid از INFO) نه روی پورت (صف listen بعد از STOP پر می‌شد و «بسته شد» دروغ بود)؛
    پنجره‌ی پس‌زمینه‌ی جدا هم بسته می‌شود."""
    import time as _t
    left = 0
    for demo in (False, True):
        d = paths.root() / APP_ID / ("demo" if demo else "")
        if not (d / CTL_FILE).is_file():
            continue
        paths.set_demo(demo)
        headless, pid = False, 0
        raw = control("INFO", demo)
        try:
            inf = json.loads(raw or b"{}")
            headless, pid = bool(inf.get("headless")), int(inf.get("pid") or 0)
        except (ValueError, TypeError):
            pass
        if control("STOP", demo) is None:
            continue
        if headless and not demo:
            # 1.59.7: سرور پس‌زمینه (تسک) بسته شد؛ نصب‌کننده بعد از کپی با --resume-server دوباره اجرایش می‌کند
            try:
                (d / RESUME_FILE).write_text(str(pid or 0), encoding="ascii")
            except OSError:
                pass
        t0 = _t.time()
        while _t.time() - t0 < wait:
            if pid:
                if not _pid_alive(pid):
                    break
            else:
                try:
                    socket.create_connection(("127.0.0.1", LOCK_PORTS[demo]), timeout=1).close()
                except OSError:
                    break
            _t.sleep(0.3)
        else:
            left += 1
        w = _bgwin_pid(d)
        if w and w != os.getpid() and not _same_exe(_pid_exe(w), sys.executable):
            # 1.59.17 (V3): pid فایل کهنه (پردازه‌ی دیگری که شماره‌اش دوباره استفاده شده) هرگز کشته نمی‌شود
            try:
                (d / BGWIN_FILE).unlink()
            except OSError:
                pass
            w = 0
        if w and w != os.getpid():
            t1 = _t.time()
            while _pid_alive(w) and _t.time() - t1 < 8:       # خودش با نبودن سرور بسته می‌شود
                _t.sleep(0.3)
            if _pid_alive(w):
                _kill_pid(w)
                _t.sleep(1)
                if _pid_alive(w):
                    left += 1
    return 1 if left else 0


def message_box(text, title=APP_ID):
    if sys.platform == "win32":
        import ctypes
        ctypes.windll.user32.MessageBoxW(None, text, title, 0x40)
    else:
        print(text)


def retry_box(text, title=APP_ID):
    """True = «تلاش دوباره»، False = انصراف."""
    if sys.platform == "win32":
        import ctypes
        return ctypes.windll.user32.MessageBoxW(None, text, title, 0x5 | 0x10) == 4   # MB_RETRYCANCEL | MB_ICONERROR
    print(text)
    return False


def open_store(Store):
    """باز کردن پایگاه داده؛ اگر MySQL در دسترس نباشد کاربر می‌تواند دوباره تلاش کند یا خارج شود."""
    from autokrp.dbmysql import DbError
    while True:
        try:
            return Store()
        except DbError as e:
            logging.getLogger(__name__).error("database open failed: %s", e)
            if not retry_box(paths.L(f"پایگاه داده‌ی MySQL باز نشد:\n{e}\n\n«Retry» = تلاش دوباره، «Cancel» = خروج.\n"
                                     "برگشت به پایگاه داده‌ی محلی (خالی؛ داده‌های MySQL دست نمی‌خورند): اجرای برنامه با --local-db",
                                     f"Could not open the MySQL database:\n{e}\n\nRetry = try again, Cancel = quit.\n"
                                     "To fall back to the local database (empty; MySQL data is not touched), run the app with --local-db")):
                return None


def setup_logging():
    from autokrp.atrest import EncryptedLogHandler
    h = EncryptedLogHandler(paths.logs_dir() / "app.log", maxBytes=1_000_000, backupCount=5, encoding="utf-8")
    h.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(name)s: %(message)s"))
    root = logging.getLogger()
    root.setLevel(logging.INFO)
    root.addHandler(h)
    logging.getLogger("urllib3").setLevel(logging.WARNING)


_LOC_EN = [(r"^پوشه‌ای انتخاب نشده است", "No folder selected."),
           (r"^مسیر شبکه‌ای", "Network paths (\\\\server\\share) are not supported; choose a folder on a disk of this system."),
           (r"^مسیر کامل لازم است", "A full path is required (e.g. D:\\Data)."),
           (r"^این درایو شبکه‌ای است", "This is a network drive; the database is not reliable on a network drive. Choose a local disk."),
           (r"^پوشه پیدا نشد: (.*)$", "Folder not found: {0}"),
           (r"^در این مسیر فایلی به نام (\S+) هست", "There is a file named {0} in this location; choose another folder."),
           (r"^پوشه‌ی (.*) از قبل هست و داده‌ی AutoKRP نیست", "Folder {0} already exists and does not contain AutoKRP data; choose another folder."),
           (r"^اجازه‌ی نوشتن در این پوشه نیست: (.*)$", "No write permission in this folder: {0}")]


def _loc_err_en(msg):
    import re
    for pat, en in _LOC_EN:
        m = re.search(pat, msg)
        if m:
            return en.format(*m.groups())
    return msg


VER_FILE = ".app_version"
UPG_DIR = "upgrade_backups"
UPG_KEEP = 2
# فایل‌های بالای پوشه‌ی داده که در پشتیبان پیش از به‌روزرسانی نمی‌آیند (موقت/کنترل)؛ زیرپوشه‌ها هم نمی‌آیند
_UPG_SKIP = {".ctl_token", VER_FILE, ".resume_task", BGWIN_FILE, "terms_accepted.json"}
_FIRST_RUN_FILES = {".mode", ".lang", ".location"}     # 1.59.10: فقط انتخاب‌های اولین اجرا (G7)


def _ver_tuple(v):
    out = []
    for p in str(v or "").split("."):
        m = re.match(r"\d+", p)
        out.append(int(m.group()) if m else 0)
    return tuple(out)


def _upgrade_check(args, quiet=False):
    """1.59.7: هر بار که نسخه‌ی برنامه عوض شده (به‌روزرسانی)، پیش از باز شدن داده‌ها از فایل‌های اصلی پوشه‌ی داده
    (پایگاه داده‌ی محلی، تنظیمات، اسرار، کاربران سرور، گواهی) یک نسخه در «upgrade_backups» گرفته می‌شود (همان فایل‌های
    رمزشده؛ دو نسخه‌ی آخر می‌ماند). داده‌ای که نسخه‌ی تازه‌تر برنامه نوشته با نسخه‌ی قدیمی‌تر باز نمی‌شود.
    فقط پس از گرفتن قفل تک‌نمونه صدا زده شود (هیچ نمونه‌ی دیگری در حال نوشتن نیست). خروجی False = ادامه نده."""
    if args.demo:
        return True
    import shutil
    import time as _t
    from autokrp import __version__
    log = logging.getLogger("autokrp.app")
    d = paths.data_dir()
    vf = d / VER_FILE
    try:
        prev = vf.read_text(encoding="ascii").strip() if vf.is_file() else ""
    except (OSError, ValueError):
        prev = ""
    if prev == __version__:
        return True
    if prev and _ver_tuple(prev) > _ver_tuple(__version__) and not getattr(args, "allow_downgrade", False):
        msg = paths.L(f"داده‌های این نصب را نسخه‌ی تازه‌تر AutoKRP ({prev}) نوشته است و این نسخه ({__version__}) قدیمی‌تر است. "
                      f"برای جلوگیری از خراب شدن داده‌ها اجرا نمی‌شود؛ نسخه‌ی {prev} یا تازه‌تر را نصب کنید.\n"
                      f"(برگشت به نسخه‌ی قبل: پشتیبان پیش از به‌روزرسانی در پوشه‌ی زیر است)\n{d / UPG_DIR}",
                      f"The data of this installation was written by a newer AutoKRP ({prev}); this version ({__version__}) is older. "
                      f"It will not start, to protect the data; install version {prev} or newer.\n"
                      f"(To go back to the older version, the backup taken before the update is in)\n{d / UPG_DIR}")
        log.error("%s", msg)
        if quiet:
            print(msg)
        else:
            message_box(msg)
        return False
    files = [f for f in d.iterdir() if f.is_file() and f.name not in _UPG_SKIP] if d.is_dir() else []
    # 1.59.10 (G7): نصب تازه (بدون .app_version) که فقط انتخاب‌های اولین اجرا را دارد (.mode، .lang، .location) پشتیبان لازم ندارد؛
    # نصب پیش از 1.59.7 (بدون .app_version ولی با داده) مثل قبل پشتیبان «unknown» می‌گیرد
    if not prev and all(f.name in _FIRST_RUN_FILES for f in files):
        files = []
    if prev or files:
        # نصب قبلی بدون .app_version (پیش از 1.59.7) هم داده دارد: پشتیبان با نام «unknown»
        try:
            size = sum(f.stat().st_size for f in files)
            free = shutil.disk_usage(d).free
            if files and free < size * 2 + 200 * 1024 * 1024:
                log.warning("پشتیبان پیش از به‌روزرسانی گرفته نشد: فضای خالی کم است (%d MB لازم، %d MB آزاد)",
                            (size * 2) >> 20, free >> 20)
            elif files:
                stamp = _t.strftime("%Y%m%d-%H%M%S")
                dst = d / UPG_DIR / f"{prev or 'unknown'}_to_{__version__}_{stamp}"
                dst.mkdir(parents=True, exist_ok=False)
                for f in files:
                    shutil.copy2(f, dst / f.name)
                old = sorted((p for p in (d / UPG_DIR).iterdir() if p.is_dir()), key=lambda p: p.stat().st_mtime)
                for p in old[:-UPG_KEEP]:
                    shutil.rmtree(p, ignore_errors=True)
                log.warning("به‌روزرسانی %s ← %s: پشتیبان فایل‌های داده در %s", prev or "?", __version__, dst)
        except OSError:
            log.exception("پشتیبان پیش از به‌روزرسانی ناموفق بود")
    try:
        vf.write_text(__version__, encoding="ascii")
    except OSError:
        log.exception("ثبت نسخه‌ی برنامه ناموفق بود")
    return True


def _relaunch():
    """pywebview در یک فرایند فقط یک بار start می‌شود؛ برنامه پس از انتخاب‌های اولین اجرا دوباره اجرا می‌شود."""
    import subprocess
    cmd = [sys.executable] + ([] if getattr(sys, "frozen", False) else [sys.argv[0]]) + sys.argv[1:]
    # نسخه‌ی exe (PyInstaller onefile): فرزند نباید پوشه‌ی موقت _MEI همین فرایند را به ارث ببرد؛ این پوشه با
    # بسته شدن ما پاک می‌شود و فرزند در بارگذاری DLLها (مثلاً ClrLoader برای پنجره) با خطای 0x7e شکست می‌خورد
    env = {k: v for k, v in os.environ.items() if not (k.startswith("_PYI_") or k == "_MEIPASS2")}
    env["PYINSTALLER_RESET_ENVIRONMENT"] = "1"
    subprocess.Popen(cmd, close_fds=True, env=env)  # nosec B603 — اجرای دوباره‌ی همین برنامه
    return 0


def _choose_mode(ask_location=False, fixed=None):
    """اولین اجرا: (۱.۲۶.۲) انتخاب پوشه‌ی داده و انتخاب کلاینت یا سرور. خروجی: "client" | "server" | None(انصراف).
    پوشه‌ی داده بعداً فقط با پاک‌سازی کامل (RESET) عوض می‌شود.
    1.59.7: fixed = بیلد تک‌حالته (مثلاً مانیتورینگ سرور): فقط متن پذیرش و پوشه‌ی داده، بدون انتخاب حالت."""
    try:
        import webview
    except Exception:
        return "client"
    default = str(paths.default_root())
    from autokrp import terms
    need_terms = paths.terms_accepted_v() < terms.VERSION      # 1.39: پیش از انتخاب پوشه و حالت (پیش از ساختن سرور)
    html = """<!doctype html><html lang=fa dir=rtl><head><meta charset=utf-8>
<style>body{margin:0;min-height:100vh;display:grid;place-items:center;background:#0b1622;color:#e6edf6;font-family:Tahoma,sans-serif}
.w{width:600px;text-align:center}.cards{display:grid;grid-template-columns:1fr 1fr;gap:16px;margin-top:14px}
.c{background:#101c2a;border:1px solid #223040;border-radius:14px;padding:20px;cursor:pointer}
.c:hover{border-color:#2f9e8f}.c b{font-size:17px}.c p{color:#8aa0b4;font-size:12.5px;line-height:1.8;margin:8px 0 0}
.dis .c{opacity:.4;pointer-events:none}
h1{font-size:22px;margin:0}.s{color:#8aa0b4;font-size:13px;line-height:1.8}h3{font-size:14px;margin:18px 0 6px;text-align:right}
.loc{background:#101c2a;border:1px solid #223040;border-radius:14px;padding:14px;text-align:right}
.row{display:flex;gap:8px}input{flex:1;background:#0b1622;color:#e6edf6;border:1px solid #2a3a4c;border-radius:8px;padding:8px;font:13px Consolas,monospace;direction:ltr}
button{background:#1d6f65;color:#fff;border:0;border-radius:8px;padding:8px 14px;font:13px Tahoma,sans-serif;cursor:pointer}
button.g{background:#223040}.m{font-size:12.5px;line-height:1.9;margin-top:8px;min-height:20px}.ok{color:#5fd3a7}.er{color:#ff8a8a}
.ltr{direction:ltr;unicode-bidi:embed;font-family:Consolas,monospace}#ex{display:none;margin-top:10px}
#terms{text-align:start}#terms h2{font-size:17px;margin:4px 0 8px}#tb{background:#101c2a;border:1px solid #223040;border-radius:14px;padding:12px 16px;
max-height:52vh;overflow:auto;font-size:12.8px;line-height:1.9;color:#cfd9e4}#tb p{margin:0 0 8px}.tf{display:flex;gap:8px;align-items:center;margin-top:12px}
.tf label{flex:1;font-size:13px;cursor:pointer}button:disabled{opacity:.45;cursor:default}#main{display:none}</style></head>
<body><div class=w><div id=terms><button class=g id=lang0 style="float:left;padding:4px 10px;font-size:12px">English</button><h2 id=tt></h2><div id=tb></div>
<div class=tf><label><input type=checkbox id=tc> <span id=tcl></span></label><button class=g id=tno></button><button id=tyes disabled></button></div></div>
<div id=main><button class=g id=lang style="float:right;padding:4px 10px;font-size:12px">English</button><h1>AutoKRP</h1><p class=s data-t=sub>راه‌اندازی اول (بعداً فقط با پاک‌سازی کامل، RESET، عوض می‌شود).</p>
<div id=locBox style="display:none"><h3 data-t=h1>۱. پوشه‌ی ذخیره‌ی داده‌ها</h3><div class=loc>
<div class=row><input id=p spellcheck=false><button class=g id=br data-t=br>انتخاب پوشه…</button></div>
<div class=m id=msg></div>
<p class=s style="margin:6px 0 0" data-t=note>پایگاه داده، تنظیمات، اسرار، لاگ‌ها، داده‌ی مانیتورینگ و پشتیبان‌ها همه داخل زیرپوشه‌ی <span class=ltr>AutoKRP</span> همین مسیر و رمزشده ذخیره می‌شوند. پیش‌فرض: پوشه‌ی کاربر ویندوز. درایو شبکه پشتیبانی نمی‌شود.</p>
<div id=ex><button id=useEx data-t=useEx>ادامه با داده‌ی موجود</button></div></div><h3 data-t=h2 id=h2>۲. حالت اجرا</h3></div>
<div id=fixBox style="display:none;margin-top:14px"><button id=go data-t=go>ادامه</button></div>
<div id=modes class=cards>
<div class=c data-m=client><b data-t=cT>کلاینت (دسکتاپ)</b><p data-t=cD>یک کاربر روی همین کامپیوتر، با پنجره‌ی برنامه. بدون رمز (DPAPI) یا یک رمز اصلی.</p></div>
<div class=c data-m=server><b data-t=sT>سرور (وب)</b><p data-t=sD>چند کاربر از طریق مرورگر و HTTPS، با نقش‌های ادمین/اپراتور/فقط‌خواندنی.</p></div>
</div></div></div>
<script>
const ASK=__ASK__, FIXED=__FIXED__, NEED=__NEED__, TERMS=__TERMS__, $=(x)=>document.getElementById(x);
const TU={fa:{c:"متن بالا را خواندم و می‌پذیرم",y:"می‌پذیرم و ادامه",n:"نمی‌پذیرم (خروج)",s:"English"},en:{c:"I have read and accept the text above",y:"Accept and continue",n:"I do not accept (exit)",s:"فارسی"}};
function drawTerms(){const l=LANG,u=TU[l],w=$("terms");w.dir=l==="fa"?"rtl":"ltr";$("tt").textContent=TERMS.title[l];
 $("tb").innerHTML="";TERMS.text[l].forEach((t)=>{const p=document.createElement("p");p.textContent=t;$("tb").appendChild(p);});
 $("tcl").textContent=u.c;$("tyes").textContent=u.y;$("tno").textContent=u.n;$("lang0").textContent=u.s;$("lang0").style.float=l==="fa"?"left":"right";}
const EN={sub:"First run (can be changed later only with a full reset, RESET).",h1:"1. Data folder",br:"Choose folder…",
 note:"The database, settings, secrets, logs, monitoring data and backups are all stored encrypted in the <span class=ltr>AutoKRP</span> subfolder of this location. Default: the Windows user folder. Network drives are not supported.",
 useEx:"Continue with existing data",go:"Continue",h2:"2. Run mode",cT:"Client (desktop)",cD:"One user on this computer, with the app window. No password (DPAPI) or one master password.",
 sT:"Server (web)",sD:"Several users through a browser over HTTPS, with admin/operator/read-only roles."};
const FA={};document.querySelectorAll("[data-t]").forEach((e)=>FA[e.dataset.t]=e.innerHTML);
let EX=null, T=0, LANG=__LANG__, LAST=null;
function api(){return window.pywebview.api;}
function setLang(l){LANG=l;document.documentElement.lang=l;document.documentElement.dir=l==="fa"?"rtl":"ltr";
 document.querySelectorAll("h3,.loc").forEach((e)=>e.style.textAlign=l==="fa"?"right":"left");
 document.querySelectorAll("[data-t]").forEach((e)=>e.innerHTML=(l==="fa"?FA:EN)[e.dataset.t]);$("lang").textContent=l==="fa"?"English":"فارسی";if(LAST)show(LAST);}
function show(r){LAST=r;const m=$("msg");EX=null;$("ex").style.display="none";const en=LANG==="en";
 if(!r.ok){m.className="m er";m.textContent=en&&r.error_en?r.error_en:r.error;$("modes").className="cards dis";if(FIXED)$("go").disabled=true;return;}
 m.className="m ok";m.innerHTML=(en?"Data in: ":"داده‌ها در: ")+"<span class=ltr></span>"+(r.free_gb!=null?(en?" — free space: ":" — فضای آزاد: ")+r.free_gb+" GB":"");
 m.querySelector(".ltr").textContent=r.dir;
 if(r.existing){EX=r.existing;const md=r.existing==="server"?(en?"server":"سرور"):(en?"client":"کلاینت");
  m.innerHTML+=en?"<br>Existing AutoKRP data ("+md+" mode) was found here; it will be used and the mode stays the same."
   :"<br>داده‌ی قبلی AutoKRP (حالت «"+md+"») در این مسیر پیدا شد؛ همان استفاده می‌شود و حالت عوض نمی‌شود.";
  $("ex").style.display="block";$("modes").className="cards dis";if(FIXED)$("go").disabled=true;}
 else {$("modes").className="cards";if(FIXED)$("go").disabled=false;}}
async function check(){const r=await api().check($("p").value);show(r);}
function initTerms(){if(!NEED){$("terms").style.display="none";$("main").style.display="block";return init();}
 drawTerms();$("lang0").onclick=()=>{LANG=LANG==="fa"?"en":"fa";api().lang(LANG);drawTerms();};
 $("tc").onchange=()=>{$("tyes").disabled=!$("tc").checked;};
 $("tno").onclick=()=>api().decline();
 $("tyes").onclick=async()=>{await api().accept(TERMS.v);$("terms").style.display="none";$("main").style.display="block";init();};}
function init(){setLang(LANG);$("lang").onclick=()=>{setLang(LANG==="fa"?"en":"fa");api().lang(LANG);};
 if(FIXED){$("modes").style.display="none";$("h2").style.display="none";$("fixBox").style.display="block";$("go").disabled=true;
  $("go").onclick=()=>api().pick(FIXED,$("p").value);}
 if(!ASK){$("modes").className="cards";return;}
 $("locBox").style.display="block";$("p").value=__DEF__;check();
 $("p").addEventListener("input",()=>{clearTimeout(T);T=setTimeout(check,400);});
 $("br").onclick=async()=>{const r=await api().browse();if(r){$("p").value=r;check();}};
 $("useEx").onclick=()=>api().pick(EX,$("p").value);}
document.querySelectorAll("[data-m]").forEach((c)=>c.onclick=()=>api().pick(c.dataset.m,ASK?$("p").value:""));
window.addEventListener("pywebviewready",initTerms);
</script></body></html>""".replace("__ASK__", "true" if ask_location else "false").replace("__FIXED__", json.dumps(fixed)).replace("__DEF__", json.dumps(default)).replace("__LANG__", json.dumps(paths.ui_lang())).replace(
        "__NEED__", "true" if need_terms else "false").replace("__TERMS__", json.dumps(terms.payload(), ensure_ascii=False).replace("</", "<\\/"))
    chosen = {"m": None, "root": None}

    class ChooseApi:
        def accept(self, v):
            if int(v or 0) == terms.VERSION:
                paths.save_terms_accepted(terms.VERSION)
            return True

        def decline(self):
            for w in webview.windows:
                w.destroy()
            return True

        def lang(self, l):
            paths.set_ui_lang(l)
            return True

        def check(self, root):
            try:
                return {"ok": True, **paths.check_location(root)}
            except ValueError as e:
                return {"ok": False, "error": str(e), "error_en": _loc_err_en(str(e))}
            except Exception as e:  # noqa — نمایش خطا به کاربر
                return {"ok": False, "error": f"بررسی پوشه ناموفق: {e}", "error_en": f"Folder check failed: {e}"}

        def browse(self):
            try:
                res = webview.windows[0].create_file_dialog(webview.FOLDER_DIALOG)
            except Exception:
                return None
            if not res:
                return None
            return str(res[0] if isinstance(res, (list, tuple)) else res)

        def pick(self, m, root=""):
            if ask_location:
                try:
                    info = paths.check_location(root)       # دوباره (ممکن است در این فاصله عوض شده باشد)
                except ValueError:
                    return False
                if info["existing"]:
                    m = info["existing"]                    # حالت داده‌ی قبلی عوض نمی‌شود (بیلد تک‌حالته: main پیام می‌دهد)
                chosen["root"] = Path(str(root).strip().strip('"'))
            chosen["m"] = "server" if m == "server" else "client"
            for w in webview.windows:
                w.destroy()
            return True

    webview.create_window("AutoKRP", html=html, js_api=ChooseApi(), width=720, height=680 if (ask_location or need_terms) else 380,
                          background_color="#0b1622")
    webview.start(gui="edgechromium" if sys.platform == "win32" else None)
    if not chosen["m"]:
        return None
    if chosen["root"] is not None:
        paths.save_location(chosen["root"])
        paths.set_root(chosen["root"])
        if os.path.normcase(os.path.abspath(str(chosen["root"]))) != os.path.normcase(os.path.abspath(default)):
            paths.restrict_dir(paths.data_dir())
    if paths.saved_mode() is None:
        paths.save_mode(chosen["m"])
    return paths.saved_mode()


def _start_tray(api, title):
    """آیکن کوچک کنار ساعت ویندوز (Show hidden icons): کلیک = نمایش پنجره؛ منو: نمایش / خروج کامل.
    اگر pystray نصب نباشد یا کار نکند، برنامه بدون آن ادامه می‌دهد."""
    log = logging.getLogger("tray")
    try:
        import pystray
        from PIL import Image, ImageDraw
    except Exception as e:
        log.info("آیکن سینی سیستم در دسترس نیست: %s", e)
        return None
    img = None
    for base in (Path(getattr(sys, "_MEIPASS", "")), Path(__file__).resolve().parent):
        p = base / "assets" / "app.png"
        if p.is_file():
            try:
                img = Image.open(p).convert("RGBA")
                break
            except Exception:
                img = None
    if img is None:      # آیکن ساده‌ی جایگزین
        img = Image.new("RGBA", (64, 64), (0, 0, 0, 0))
        d = ImageDraw.Draw(img)
        d.rounded_rectangle((4, 4, 60, 60), radius=14, fill=(79, 193, 180, 255))
        d.line((16, 36, 26, 36, 31, 22, 38, 46, 43, 32, 50, 32), fill=(6, 38, 35, 255), width=5)

    def show(icon, item):
        api._show_window()

    def quit_all(icon, item):
        api._quitting = True
        try:
            if api._window:
                api._window.destroy()
        finally:
            icon.stop()

    try:
        icon = pystray.Icon("AutoKRP", img, title, menu=pystray.Menu(
            pystray.MenuItem(paths.L("نمایش AutoKRP", "Show AutoKRP"), show, default=True),
            pystray.MenuItem(paths.L("خروج کامل", "Quit"), quit_all)))
        icon.run_detached()        # ویندوز: حلقه‌ی پیام در ترد جدای خود pystray
        return icon
    except Exception:
        log.exception("tray")
        return None


def _srv_urls(port):
    """آدرس‌های نمایش در پنجره‌ی سرور. 1.59.6: با «نام‌های مجاز» همان نام‌ها (IPها دیگر باز نمی‌شوند)."""
    try:
        from autokrp import serverauth
        hosts = serverauth.config().get("allowed_hosts") or []
    except Exception:  # noqa
        hosts = []
    sfx = "" if int(port) == 443 else f":{port}"
    return [f"https://localhost{sfx}/"] + [f"https://{h}{sfx}/" for h in (hosts or _lan_ips())]


def _lan_ips():
    ips = []
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
            ip = info[4][0]
            if not ip.startswith("127.") and ip not in ips:
                ips.append(ip)
    except OSError:
        pass
    return ips


def _cert_fp():
    try:
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes
        from autokrp import certs
        c = x509.load_pem_x509_certificate(open(certs.paths_for()[0], "rb").read())
        h = c.fingerprint(hashes.SHA256()).hex().upper()
        return ":".join(h[i:i + 2] for i in range(0, len(h), 2))
    except Exception:
        return ""


_STATUS_CSS = """body{margin:0;min-height:100vh;display:grid;place-items:center;background:#0b1622;color:#e6edf6;font-family:Tahoma,sans-serif;text-align:center}
a{color:#2f9e8f;direction:ltr;display:inline-block;margin:0}.b{background:#101c2a;border:1px solid #223040;border-radius:14px;padding:10px 22px;max-width:540px;margin:4px 0}h2{font-size:18px;margin:0 0 2px}p{margin:4px 0}
.fp{direction:ltr;font-family:Consolas,monospace;font-size:10.5px;color:#8aa0b4;word-break:break-all;margin-top:2px}
.h{color:#8aa0b4;font-size:12px;line-height:1.45}.sv{border-top:1px solid #223040;margin-top:6px;padding-top:6px}
button{background:#2f9e8f;color:#04120f;border:0;border-radius:8px;padding:6px 14px;font-family:inherit;font-weight:700;cursor:pointer;margin:3px}
button.g{background:#1b2a3a;color:#e6edf6}button:disabled{opacity:.55}.st{font-size:13px}.ok{color:#5fd1a0}.no{color:#e0b060}.err{color:#ff8080}"""

_STATUS_JS = r"""const A=()=>window.pywebview.api;
function busy(on){document.querySelectorAll("button").forEach(b=>b.disabled=on);}
async function call(n){busy(true);document.getElementById("msg").textContent="…";
 try{const r=await A()[n]();document.getElementById("msg").textContent=r.msg||"";document.getElementById("msg").className="h "+(r.ok?"ok":"err");draw(r.svc);}
 finally{busy(false);}}
function draw(s){const e=document.getElementById("svc");if(!e||!s)return;
 if(!s.supported){e.innerHTML="";return;}
 const T=(f,e)=>FA?f:e;
 e.innerHTML='<div class="st">'+T('اجرای خودکار با روشن شدن ویندوز (بدون لاگین): ','Auto-start with Windows (no login): ')+(s.installed?'<b class="ok">'+T('فعال','On')+'</b>':'<b class="no">'+T('غیرفعال','Off')+'</b>')+'</div>'+
  (s.stale?'<p class="h err">'+T('اجرای خودکار هنوز نسخه‌ی قبلی را اجرا می‌کند: ','Auto-start still runs the previous copy: ')+'<span dir=ltr>'+s.task_exe.replace(/[<>&"]/g,'')+'</span></p><button onclick="call(\'svc_install\')">'+T('به‌روزرسانی به همین نسخه','Update to this copy')+'</button>':'')+
  (s.installed?'<button class="g" onclick="call(\'svc_remove\')">'+T('حذف اجرای خودکار','Remove auto-start')+'</button>'+(s.background?'':'<button onclick="call(\'svc_background\')">'+T('انتقال به پس‌زمینه و بستن پنجره','Move to background and close')+'</button>')
   :'<button onclick="call(\'svc_install\')">'+T('فعال کردن','Enable')+'</button>')+
  '<p class="h">'+T('نیاز به دسترسی Administrator (پنجره‌ی UAC). سرور با همین کاربر ویندوز اجرا می‌شود و داده‌ها تا اولین ورود در وب قفل می‌مانند.','Requires Administrator access (UAC prompt). The server runs as this Windows user and data stays locked until the first web sign-in.')+'</p>'+fwHtml(s.fw,T);}
function fwHtml(f,T){if(!f)return "";
 const st=f.synced===null?'<b>'+T('بعد از اولین ورود در وب معلوم می‌شود','Known after the first web sign-in')+'</b>':f.synced?'<b class="ok">'+T('به‌روز','Up to date')+'</b>':f.has?'<b class="no">'+T('با تنظیمات فعلی هم‌خوان نیست','Out of date')+'</b>':'<b class="no">'+T('قانونی ساخته نشده','No rule yet')+'</b>';
 const web=f.nets?T(f.nets+' شبکه‌ی مجاز (تنظیمات ← امنیت ← سرور وب)',f.nets+' allowed network(s) (Settings → Security → Web server)'):T('همه‌ی آدرس‌ها (شبکه‌ی مجازی تعریف نشده)','any address (no allowed networks set)');
 const ev=(f.udp.length?'UDP '+f.udp.join(', '):'')+(f.tcp.length?(f.udp.length?' · ':'')+'TCP '+f.tcp.join(', '):'');
 return '<div class="sv"><div class="st">'+T('فایروال ویندوز: ','Windows Firewall: ')+st+'</div><p class="h">'+T('وب (هر پورتی که سرور گوش بدهد): ','Web (whatever port the server listens on): ')+web+'<br>Trap/Syslog: '+(ev||T('خاموش','off'))+
  (f.known?'':'<br>'+T('پورت‌های Trap/Syslog بعد از اولین ورود در وب معلوم می‌شوند؛ تا آن وقت دکمه‌ی زیر قانون‌های Trap/Syslog قبلی را نگه می‌دارد.','Trap/Syslog ports are known after the first web sign-in; until then the button below keeps the existing Trap/Syslog rules.'))+'</p>'+
  '<button onclick="call(\'svc_fw\')">'+T('به‌روزرسانی فایروال ویندوز','Update Windows Firewall')+'</button></div>';}
window.addEventListener("pywebviewready",async()=>draw(await A().svc_status()));"""


def _status_html(title, urls, fp, note):
    import html as _html
    links = "".join(f'<div><a href="#" onclick="window.pywebview.api.open({i});return false">{_html.escape(u)}</a></div>'
                    for i, u in enumerate(urls))
    fa = paths.ui_lang() == "fa"
    return f"""<!doctype html><html lang={'fa dir=rtl' if fa else 'en dir=ltr'}><head><meta charset=utf-8><style>{_STATUS_CSS}</style></head>
<body><div class=b><h2 style="margin-top:0">{_html.escape(title)}</h2>
<p class=h>{paths.L('از مرورگر یکی از این آدرس‌ها را باز کنید:', 'Open one of these addresses in a browser:')}</p>{links}
{'<p class=h style="margin-top:8px">' + paths.L('اثر انگشت گواهی (برای بررسی هشدار مرورگر):', 'Certificate fingerprint (to verify the browser warning):') + '</p><div class=fp>' + _html.escape(fp) + '</div>' if fp else ''}
<p class=h style="margin-top:8px">{note}</p>
<div class=sv id=svc></div><p class=h id=msg></p></div><script>const FA={'true' if fa else 'false'};{_STATUS_JS}</script></body></html>"""


class _SvcApi:
    """دکمه‌های اجرای خودکار در پنجره‌ی وضعیت سرور."""

    def __init__(self, urls, demo, background=False, on_background=None, on_stopped=None, fw_live=None):
        self.urls, self.demo, self.background = urls, demo, background
        self.on_background, self.on_stopped = on_background, on_stopped
        self.fw_live = fw_live           # 1.59.3: پورت‌های Trap/Syslog سرور در حال اجرا

    def open(self, i=0):
        import webbrowser
        i = int(i)
        webbrowser.open(self.urls[i] if 0 <= i < len(self.urls) else self.urls[0])

    def svc_status(self):
        from autokrp import winsvc
        inst = winsvc.installed()
        task_exe = winsvc.task_program() if inst else None
        from autokrp import serverauth
        fw = winsvc.fw_status(serverauth.config().get("allowed_networks") or [], self._raw_live()) if winsvc.supported() else None
        return {"supported": winsvc.supported() and not self.demo, "installed": inst,
                "background": self.background, "stale": bool(task_exe and not winsvc.same_program(task_exe)),
                "task_exe": task_exe or "", "fw": fw}

    def _raw_live(self):
        from autokrp import winsvc
        try:
            v = self.fw_live() if self.fw_live else None
        except Exception:  # noqa — سرور پس‌زمینه پاسخ نداد
            v = None
        return v if isinstance(v, dict) else winsvc.fw_live()

    def _live(self):
        """پورت‌های قابل اعمال (F1: پیش از اولین ورود ← پورت‌های آخرین قانون یا نگه داشتن قانون‌های موجود)."""
        from autokrp import winsvc
        try:
            v = self.fw_live() if self.fw_live else None
        except Exception:  # noqa — سرور پس‌زمینه پاسخ نداد
            v = None
        return winsvc.fw_resolve(v if isinstance(v, dict) else winsvc.fw_live())

    def svc_fw(self):
        """قانون‌های فایروال ویندوز با شبکه‌های مجاز و پورت‌های Trap/Syslog فعلی (با UAC)."""
        live = self._live()
        ok, msg = _svc_elevated("firewall", live)
        return self._r(ok, msg)

    def _r(self, ok, msg):
        return {"ok": ok, "msg": msg, "svc": self.svc_status()}

    def svc_install(self):
        ok, msg = _svc_elevated("install", self._live())
        return self._r(ok, msg)

    def svc_remove(self):
        if self.background:
            control("STOP", self.demo)
        ok, msg = _svc_elevated("remove")
        if ok and self.background and self.on_stopped:
            self.on_stopped()
        return self._r(ok, msg)

    def svc_stop_bg(self):
        ok = control("STOP", self.demo) == b"OK"
        if ok and self.on_stopped:
            self.on_stopped()
        return self._r(ok, paths.L("سرور پس‌زمینه متوقف شد؛ با روشن شدن بعدی ویندوز دوباره اجرا می‌شود.",
                                   "The background server stopped; it starts again at the next Windows start.") if ok
                       else paths.L("سرور پس‌زمینه پاسخ نداد.", "The background server did not respond."))

    def svc_background(self):
        if self.on_background:
            return self.on_background()
        return self._r(False, "")


def _fw_args(live):
    # 1.59.7: هر دو همیشه فرستاده می‌شوند (خالی = بدون قانون)؛ نبودنشان یعنی «همان پورت‌های قبلی» (نصب‌کننده)
    # 1.59.10 (F1): پورت نامعلوم (keep) ← هیچ پرچمی، تا فرایند Administrator همان مسیر «پورت‌های قبلی / نگه داشتن» را برود
    live = live or {}
    if live.get("keep"):
        return []
    return ["--fw-udp=" + ",".join(str(int(x)) for x in live.get("udp") or []),
            "--fw-tcp=" + ",".join(str(int(x)) for x in live.get("tcp") or [])]


def _csv_ports(v):
    out = []
    for x in str(v or "").split(","):
        x = x.strip()
        if x.isdigit() and 1 <= int(x) <= 65535:
            out.append(int(x))
    return out


def _svc_elevated(action, live=None):
    """نصب/حذف اجرای خودکار یا قانون‌های فایروال (action = install | remove | firewall) با UAC. خروجی: (موفق؟، پیام)."""
    from autokrp import winsvc
    res = paths.data_dir() / ".svc_result"
    try:
        res.unlink()
    except OSError:
        pass
    flag = {"install": "--install-service", "remove": "--remove-service", "firewall": "--firewall-apply"}[action]
    args = [flag, "--quiet", "--svc-user", winsvc.current_user(), "--data-root", str(paths.root())] + _fw_args(live)
    if winsvc.is_admin():
        code = _svc_do(action, winsvc.current_user(), live=live)
        ok = code == 0
    else:
        ok = winsvc.elevate(args)
    try:
        msg = res.read_text(encoding="utf-8")
        res.unlink()
    except OSError:
        msg = "" if ok else paths.L("انجام نشد (دسترسی Administrator داده نشد؟)", "Failed (Administrator access not granted?)")
    return ok, msg


def _fw_msg(r):
    if r.get("ok"):
        parts = [paths.L("قانون‌های فایروال ویندوز به‌روز شد: وب از ", "Windows Firewall rules updated: web from ")
                 + (", ".join(r["nets"]) if r.get("nets") else paths.L("همه‌ی آدرس‌ها", "any address"))]
        if r.get("udp"):
            parts.append("UDP " + ", ".join(map(str, r["udp"])))
        if r.get("tcp"):
            parts.append("Syslog TCP " + ", ".join(map(str, r["tcp"])))
        return paths.L("؛ ", "; ").join(parts) + "."
    return paths.L("قانون فایروال ساخته نشد: ", "The firewall rule was not created: ") + str(r.get("error") or "")


def _svc_do(action, user, quiet=True, live=None):
    """اجرای واقعی نصب/حذف/فایروال (با دسترسی Administrator). نتیجه در .svc_result برای پنجره‌ی والد."""
    from autokrp import serverauth, winsvc
    live = live or {}
    try:
        cfg = serverauth.config()
        if action == "firewall":
            r = winsvc.fw_apply(cfg.get("allowed_networks") or [], live.get("udp"), live.get("tcp"), cfg.get("port") or 8443,
                                keep_events=bool(live.get("keep")))
            msg = _fw_msg(r)
            if not r.get("ok"):
                raise winsvc.SvcError(msg)
        elif action == "fwremove":
            winsvc.fw_remove()
            msg = paths.L("قانون‌های فایروال ویندوز حذف شد.", "Windows Firewall rules removed.")
        elif action == "install":
            if paths.saved_mode() != "server":
                raise winsvc.SvcError(paths.L("اجرای خودکار فقط برای حالت سرور است.", "Auto-start is only for server mode."))
            r = winsvc.install(user, paths.root(), cfg.get("port") or 8443, cfg.get("allowed_networks") or [],
                               live.get("udp"), live.get("tcp"), keep_events=bool(live.get("keep")))
            msg = paths.L("اجرای خودکار فعال شد؛ سرور از روشن شدن بعدی ویندوز در پس‌زمینه اجرا می‌شود.",
                          "Auto-start enabled; from the next Windows start the server runs in the background.") + (
                "" if r.get("firewall") else paths.L(" (قانون فایروال ساخته نشد؛ پورت را دستی باز کنید.)",
                                                     " (No firewall rule was created; open the port manually.)"))
        else:
            winsvc.remove()
            msg = paths.L("اجرای خودکار حذف شد.", "Auto-start removed.")
        code = 0
    except Exception as e:
        msg, code = str(e) or "error", 1
    try:
        (paths.data_dir() / ".svc_result").write_text(msg, encoding="utf-8")
    except OSError:
        pass
    if not quiet:
        message_box(msg)
    return code


def _run_server(args):
    import threading
    import time as _t
    from autokrp import atrest, server
    headless = bool(args.headless)
    if not single_instance(args.demo):
        if headless:
            # 1.59.13: خروج بی‌صدا نه؛ برای Task Scheduler/خط فرمان علت روشن باشد (همه‌ی بیلدها یک قفل دارند: یک نمونه در هر سیستم)
            msg = ("AutoKRP is already running on this computer (another instance holds the single-instance lock); "
                   "this --headless start was skipped.")
            # 1.59.15: در exe بدون کنسول sys.stderr برابر None است ← نوشتن بدون شرط کرش می‌کرد و پردازه باز می‌ماند
            try:
                if sys.stderr:
                    sys.stderr.write(msg + "\n")
            except Exception:
                pass
            try:
                from autokrp import paths as _p
                d = _p.data_dir() / "logs"
                d.mkdir(parents=True, exist_ok=True)
                with open(d / "duplicate_start.txt", "a", encoding="utf-8") as f:
                    f.write(_t.strftime("%Y-%m-%d %H:%M:%S ") + msg + "\n")
            except Exception:
                pass
            return 1
        return _background_window(args)
    atrest.set_server_mode(True)
    setup_logging()
    if not _upgrade_check(args, quiet=headless):   # 1.59.7: پس از قفل تک‌نمونه و پیش از باز شدن داده‌ها
        return 1
    log = logging.getLogger("autokrp.app")
    log.info("شروع در حالت سرور%s", " (پس‌زمینه)" if headless else "")
    info = {"url": None, "port": None, "error": None, "headless": headless}
    stop = threading.Event()

    def ready(url, port):
        info["url"], info["port"] = url, port
        try:
            # پس از ساخت TLS سرور: اتصال‌های خروجی (Splunk/FortiGate/…) از مخزن گواهی ویندوز استفاده کنند
            import truststore
            truststore.inject_into_ssl()
        except Exception:
            pass

    def serve():
        try:
            server.run(demo=args.demo, on_ready=ready, stop_event=stop)
        except OSError as e:
            info["error"] = paths.L(f"سرور اجرا نشد: {e}", f"The server did not start: {e}")
            log.error("server: %s", e)

    t = threading.Thread(target=serve, name="https-server")
    t.start()
    for _ in range(200):
        if info["url"] or info["error"]:
            break
        _t.sleep(0.05)
    tok = start_control(info, stop)
    try:
        webview = None
        if not headless:
            try:
                import webview
            except Exception:
                webview = None
        if webview is None:            # پس‌زمینه یا بدون رابط گرافیکی: تا توقف (STOP یا Ctrl+C)
            print(info["error"] or f"AutoKRP server on {info['url']}")
            try:
                while t.is_alive():
                    t.join(1)
            except KeyboardInterrupt:
                stop.set()
                t.join(15)
            return 1 if info["error"] else 0
        if info["error"]:
            stop.set()
            message_box(info["error"] + paths.L("\nپورت در حال استفاده است یا دسترسی ندارد.", "\nThe port is in use or access is denied."))
            return 1
        urls = _srv_urls(info["port"])

        def to_background():
            from autokrp import winsvc
            stop.set()
            t.join(20)
            release_instance()
            if not winsvc.run_now():
                return {"ok": False, "msg": paths.L("اجرای تسک پس‌زمینه ناموفق بود؛ برنامه را دوباره باز کنید.", "Starting the background task failed; open the app again."), "svc": api.svc_status()}
            for w in webview.windows:
                w.destroy()
            return {"ok": True, "msg": "", "svc": api.svc_status()}

        from autokrp import winsvc as _ws
        api = _SvcApi(urls, args.demo, on_background=to_background, fw_live=_ws.fw_live)
        status = _status_html(paths.L("سرور AutoKRP در حال اجراست", "AutoKRP server is running"), urls, _cert_fp(),
                              paths.L("اولین حساب ادمین فقط از همین سیستم (localhost) ساخته می‌شود.<br>با بستن این پنجره سرور متوقف می‌شود.",
                                      "The first admin account can only be created from this machine (localhost).<br>Closing this window stops the server."))
        webview.create_window(paths.L("AutoKRP — سرور", "AutoKRP — Server"), html=status, js_api=api, width=620, height=STATUS_H, background_color="#0b1622",
                              **_status_pos())

        def close_on_stop():
            # 1.59.8: فرمان STOP (--quit-running نصب‌کننده) فقط سرور را می‌بست و پنجره و فرایند زنده می‌ماند
            stop.wait()
            for w in list(webview.windows):
                try:
                    w.destroy()
                except Exception:  # noqa — پنجره همزمان بسته شده
                    pass
        threading.Thread(target=close_on_stop, name="close-on-stop", daemon=True).start()
        webview.start(gui="edgechromium" if sys.platform == "win32" else None)
        return 0
    finally:
        stop.set()                 # بستن پنجره یا STOP: سرور، کارها و پایگاه داده به‌درستی بسته می‌شوند
        t.join(20)
        try:
            f = paths.data_dir() / CTL_FILE
            if f.read_text(encoding="ascii").strip() == tok:   # نه توکن نمونه‌ی پس‌زمینه‌ای که بعد از ما شروع شده
                f.unlink()
        except OSError:
            pass


def _background_window(args):
    """برنامه باز شد ولی نمونه‌ی دیگری از سرور در حال اجراست (معمولاً پس‌زمینه با Task Scheduler)."""
    import json
    raw = control("INFO", args.demo)
    try:
        info = json.loads(raw.decode("utf-8")) if raw else None
    except ValueError:
        info = None
    if not info or not info.get("headless"):
        message_box(paths.L("برنامه از قبل باز است.", "AutoKRP is already running."))
        return 0
    try:
        import webview
    except Exception:
        print(f"AutoKRP server is running in the background on {info.get('url')}.")
        return 0
    port = info.get("port") or 8443
    urls = _srv_urls(port)

    def stopped():
        for w in webview.windows:
            w.evaluate_js("document.getElementById('bgStop')&&document.getElementById('bgStop').remove()")

    def bg_live():
        raw2 = control("INFO", args.demo)
        try:
            return (json.loads(raw2.decode("utf-8")) or {}).get("fw") if raw2 else None
        except ValueError:
            return None

    api = _SvcApi(urls, args.demo, background=True, on_stopped=stopped, fw_live=bg_live)
    note = (paths.L('سرور در پس‌زمینه (اجرای خودکار ویندوز) در حال اجراست؛ بستن این پنجره آن را متوقف نمی‌کند.',
                    'The server is running in the background (Windows auto-start); closing this window does not stop it.')
            + '<br><button class="g" id="bgStop" onclick="call(\'svc_stop_bg\')">' + paths.L('توقف سرور پس‌زمینه', 'Stop background server') + '</button>')
    status = _status_html(paths.L("سرور AutoKRP در پس‌زمینه", "AutoKRP server in the background"), urls, _cert_fp(), note)
    webview.create_window(paths.L("AutoKRP — سرور (پس‌زمینه)", "AutoKRP — Server (background)"), html=status, js_api=api, width=620, height=STATUS_H,
                          background_color="#0b1622", **_status_pos())
    pf = paths.data_dir() / BGWIN_FILE
    try:
        pf.write_text(str(os.getpid()), encoding="ascii")
    except OSError:
        pass

    def server_gone():
        for w in list(webview.windows):
            try:
                w.destroy()
            except Exception:  # noqa — پنجره همزمان بسته شده
                pass
    _watch_server(args.demo, server_gone)
    try:
        webview.start(gui="edgechromium" if sys.platform == "win32" else None)
    finally:
        try:
            if _bgwin_pid(pf.parent) == os.getpid():
                pf.unlink()
        except OSError:
            pass
    return 0


def _svc_cli(args):
    """--install-service / --remove-service از خط فرمان (یا فرزند بالابرده‌شده با --quiet)."""
    from autokrp import winsvc
    action = "install" if args.install_service else "remove"
    if not winsvc.supported():
        print("Windows only.")
        return 1
    if args.demo:
        message_box(paths.L("اجرای خودکار برای نسخه‌ی Demo نیست.", "Auto-start is not available for the Demo."))
        return 1
    if winsvc.is_admin():
        if action == "remove":
            control("STOP", False)
        # 1.59.10 (F1): نصب هم پورت‌ها را از پرچم‌ها (یا پورت‌های قبلی) می‌گیرد؛ قبلاً پورت خالی ← قانون Trap/Syslog پاک می‌شد
        return _svc_do(action, args.svc_user or winsvc.current_user(), quiet=args.quiet, live=_cli_live(args))
    if args.quiet:                 # فرزند بالابرده‌شده ولی هنوز بدون دسترسی
        return 1
    if action == "remove":
        control("STOP", False)
    ok, msg = _svc_elevated(action)
    message_box(msg or (paths.L("انجام شد.", "Done.") if ok else paths.L("انجام نشد.", "Failed.")))
    return 0 if ok else 1


def _remove_own_service():
    """1.59.8: حذف برنامه — تسک «AutoKRP Server» فقط اگر به همین فایل برنامه اشاره می‌کند حذف می‌شود (نسخه‌ی دیگر
    AutoKRP کنار این نصب ممکن است همان نام تسک را داشته باشد). خروجی همیشه ۰.
    1.59.9: فایل‌های موقتی که خود نصب‌کننده ساخته (.svc_result، .resume_task) پاک می‌شوند؛ هیچ داده‌ی دیگری دست نمی‌خورد."""
    from autokrp import winsvc
    for n in (".svc_result", RESUME_FILE, BGWIN_FILE):
        try:
            (paths.data_dir() / n).unlink()
        except OSError:
            pass
    if not (winsvc.supported() and winsvc.is_admin() and winsvc.installed()):
        return 0
    tp = winsvc.task_program()
    if tp and winsvc.same_program(tp):
        try:
            winsvc.remove()
        except Exception:  # noqa — حذف برنامه نباید به‌خاطر تسک متوقف شود
            return 0
    return 0


def _cli_live(args):
    """پورت‌های Trap/Syslog از پرچم‌های خط فرمان. نبودن هر دو پرچم (نصب‌کننده، یا پنجره‌ی سرور پیش از اولین ورود):
    همان پورت‌های آخرین قانون؛ اگر آن هم نیست قانون‌های Trap/Syslog موجود دست نمی‌خورد (1.59.7، 1.59.10 F1)."""
    from autokrp import winsvc
    if args.fw_udp is None and args.fw_tcp is None:
        live = winsvc.fw_saved_ports()
        return live if live is not None else {"udp": [], "tcp": [], "keep": True}
    return {"udp": _csv_ports(args.fw_udp), "tcp": _csv_ports(args.fw_tcp)}


def _fw_cli(args):
    """--firewall-apply / --firewall-remove (نصب‌کننده، پنجره‌ی سرور با UAC، یا دستی)."""
    from autokrp import winsvc
    if not winsvc.supported():
        print("Windows only.")
        return 1
    from autokrp import buildcfg
    if args.firewall_apply and buildcfg.MODE == "client":
        return 0                   # بیلد فقط کلاینت: سروری نیست که قانون بخواهد
    action = "firewall" if args.firewall_apply else "fwremove"
    live = _cli_live(args)
    if winsvc.is_admin():
        return _svc_do(action, args.svc_user or winsvc.current_user(), quiet=args.quiet, live=live)
    if args.quiet:
        return 1
    if action == "fwremove":
        ok = winsvc.elevate(["--firewall-remove", "--quiet", "--data-root", str(paths.root())])
        message_box(paths.L("انجام شد.", "Done.") if ok else paths.L("انجام نشد.", "Failed."))
        return 0 if ok else 1
    ok, msg = _svc_elevated("firewall", live)
    message_box(msg or (paths.L("انجام شد.", "Done.") if ok else paths.L("انجام نشد.", "Failed.")))
    return 0 if ok else 1


def main():
    if len(sys.argv) == 3 and sys.argv[1] == "--fgtask":     # 1.29: اجرای plan تسک FortiGate در فرایند جدا
        from autokrp import fgtask_child
        sys.exit(fgtask_child.main(sys.argv[2]))
    if len(sys.argv) == 3 and sys.argv[1] == "--snmpworker":  # 1.34: کارگر SNMP (چند هسته)
        from autokrp import snmpworker
        sys.exit(snmpworker.main(sys.argv[2]))
    ap = argparse.ArgumentParser()
    ap.add_argument("--demo", action="store_true", help="run with sample data (no real connections)")
    ap.add_argument("--debug", action="store_true")
    ap.add_argument("--server", action="store_true", help="server (web) mode")
    ap.add_argument("--client", action="store_true", help="client (desktop) mode")
    ap.add_argument("--headless", action="store_true", help="server without a window (Windows auto-start)")
    ap.add_argument("--data-root", help=argparse.SUPPRESS)
    ap.add_argument("--install-service", action="store_true", help="start the server automatically with Windows")
    ap.add_argument("--remove-service", action="store_true", help="remove server auto-start")
    ap.add_argument("--svc-user", help=argparse.SUPPRESS)
    ap.add_argument("--firewall-apply", action="store_true", help="create the Windows Firewall rules for server mode (web, Trap/Syslog)")
    ap.add_argument("--firewall-remove", action="store_true", help="remove this edition's Windows Firewall rules")
    ap.add_argument("--fw-udp", help=argparse.SUPPRESS)
    ap.add_argument("--fw-tcp", help=argparse.SUPPRESS)
    ap.add_argument("--quiet", action="store_true", help=argparse.SUPPRESS)
    ap.add_argument("--quit-running", action="store_true", help="close a running AutoKRP (used by the installer before updating)")
    ap.add_argument("--resume-server", action="store_true", help="start the background server task again if --quit-running stopped it (installer)")
    ap.add_argument("--remove-own-service", action="store_true", help=argparse.SUPPRESS)   # 1.59.8: حذف‌کننده
    ap.add_argument("--allow-downgrade", action="store_true", help=argparse.SUPPRESS)
    ap.add_argument("--local-db", action="store_true", help="ignore the MySQL settings and use the local database")
    ap.add_argument("--memdiag", action="store_true", help="log memory use every minute to logs\\memdiag.txt (diagnostics)")
    ap.add_argument("--memdiag-trace", action="store_true", help="with --memdiag: trace Python allocations (tracemalloc); slows the app")
    args = ap.parse_args()

    paths.set_demo(args.demo)
    if args.data_root:
        paths.set_root(args.data_root)
    else:
        loc = paths.saved_location()          # 1.26.2: پوشه‌ی داده‌ای که در اولین اجرا انتخاب شد
        if loc is not None:
            if not (loc / APP_ID).is_dir():
                message_box(paths.L(f"پوشه‌ی داده‌ی AutoKRP پیدا نشد:\n{loc / APP_ID}\n\nاگر روی درایو جداست، آن را وصل کنید و "
                                    f"برنامه را دوباره باز کنید. برای شروع از صفر با پوشه‌ی دیگر، فایل زیر را حذف کنید:\n"
                                    f"{paths.location_file()}",
                                    f"AutoKRP data folder not found:\n{loc / APP_ID}\n\nIf it is on a separate drive, connect it and "
                                    f"open the app again. To start from scratch with another folder, delete this file:\n"
                                    f"{paths.location_file()}"))
                return 1
            paths.set_root(loc)
    if args.quit_running:
        return _quit_running()
    if args.resume_server:
        return _resume_server()
    if args.remove_own_service:
        return _remove_own_service()
    if args.install_service or args.remove_service:
        return _svc_cli(args)
    if args.firewall_apply or args.firewall_remove:
        return _fw_cli(args)
    if args.headless and paths.saved_mode() != "server":
        return 1               # پس از RESET یا نصب کلاینت: تسک قدیمی کاری نمی‌کند

    # انتخاب حالت: پرچم خط فرمان > فایل ذخیره‌شده > انتخاب اولین اجرا
    saved = paths.saved_mode()
    want = "server" if args.server else "client" if args.client else None
    from autokrp import buildcfg
    if buildcfg.MODE in ("client", "server"):          # 1.56: بیلدی که فقط برای یک حالت ساخته شده
        if want and want != buildcfg.MODE:
            message_box(paths.L(f"این نسخه‌ی برنامه فقط برای حالت «{buildcfg.MODE}» ساخته شده است.",
                                f"This build of the app only supports “{buildcfg.MODE}” mode."))
            return 1
        want = buildcfg.MODE
    if want and saved and want != saved:
        message_box(paths.L(f"داده‌های این نصب برای حالت «{saved}» است. حالت فقط با پاک‌سازی کامل (RESET) عوض می‌شود.",
                            f"This installation's data is for “{saved}” mode. The mode can only be changed with a full reset (RESET)."))
        return 1
    first_real = not args.demo and not args.data_root and paths.saved_location() is None
    if buildcfg.MODE in ("client", "server") and not saved and first_real:
        # 1.59.7: بیلد تک‌حالته (مثلاً مانیتورینگ سرور) هم در اولین اجرا پوشه‌ی داده را می‌پرسد؛ قبلاً حالت مستقیم
        # ذخیره می‌شد و داده بی‌پرسش در پوشه‌ی پیش‌فرض ویندوز ساخته می‌شد
        if _choose_mode(ask_location=True, fixed=buildcfg.MODE) is None:
            return 0
        return _relaunch()
    mode = want or saved
    if want and not saved:
        paths.save_mode(want)
    if mode is None:
        # پوشه‌ی داده فقط در اولین اجرای واقعی پرسیده می‌شود (نه Demo، نه وقتی از قبل انتخاب شده یا --data-root داده شده)
        mode = _choose_mode(ask_location=first_real)
        if mode is None:
            return 0
        return _relaunch()
    paths.set_mode(mode)
    if args.local_db:            # MySQL در دسترس نیست و کاربر می‌خواهد با پایگاه داده‌ی محلی (خالی) ادامه دهد
        from autokrp import dbmysql
        dbmysql.remove_conf()
    if mode == "server":
        return _run_server(args)
    try:
        # requests به‌طور پیش‌فرض فقط به certifi اعتماد می‌کند؛ با truststore از مخزن گواهی ویندوز استفاده می‌شود
        # (گواهی‌های سازمانی/SSL inspection، مثل رفتار urllib در اسکریپت‌های قبلی)
        import truststore
        truststore.inject_into_ssl()
    except Exception:
        pass
    if not single_instance(args.demo):
        # برنامه (مثلاً در پس‌زمینه برای مانیتورینگ) باز است: همان پنجره نمایش داده می‌شود
        if control("SHOW", args.demo) != b"OK":
            message_box(paths.L("برنامه از قبل باز است.", "AutoKRP is already running."))
        return 0
    from autokrp import atrest
    sealed = atrest.sealed()        # 1.50: کلاینت با رمز اصلی — کلید داده فقط با رمز باز می‌شود
    if not sealed:
        try:
            atrest.key()
        except atrest.AtRestError as e:
            message_box(str(e))
            return 1
        marker = paths.data_dir() / ".atrest_v1"
        if not marker.exists():
            atrest.migrate_plain_files()   # داده‌های ساده‌ی نسخه‌های قبل؛ پیش از باز شدن فایل لاگ
            marker.write_bytes(b"")
    setup_logging()                 # پیش از باز شدن: لاگ‌ها در حافظه تا کلید برسد
    if not _upgrade_check(args):    # 1.59.7: پس از قفل تک‌نمونه و پیش از باز شدن داده‌ها
        return 1

    import webview
    from autokrp import clientgate

    import time as _t
    from autokrp import memdiag
    boot = memdiag.BOOT
    tb = _t.perf_counter()
    ui = {"window": None}

    def on_ready(api):
        """Api واقعی ساخته شد (همان ابتدا یا پس از وارد کردن رمز): نام/آیکن پنجره و memdiag."""
        w = ui["window"]
        if w is None:
            return
        try:
            name = (api._settings.get("branding", "app_name") or "AutoKRP") + (" — Demo" if args.demo else "")
            w.set_title(name)
            icon = api._settings.get("branding", "icon_file")
            if icon and ui.get("shown"):
                from autokrp.winicon import apply_icon
                apply_icon(w, str(paths.data_dir() / "branding" / icon))
        except Exception:
            pass
        if args.memdiag or args.memdiag_trace:
            logging.getLogger("autokrp.app").warning("memdiag on: %s", memdiag.start(w, paths.logs_dir(), api._store, trace=args.memdiag_trace))

    gate = clientgate.start(demo=args.demo, open_store=open_store, on_ready=on_ready)
    boot["settings+vault+store"] = _t.perf_counter() - tb
    if gate is None:
        return 1
    real = gate._g_real
    name = ((real._settings.get("branding", "app_name") if real else "") or "AutoKRP") + (" — Demo" if args.demo else "")
    memdiag.patch_pywebview()           # رفع نشت pywebview (یک ورودی برای هر فراخوانی API)
    window = webview.create_window(name, str(paths.ui_dir() / "index.html"), js_api=gate,
                                   width=1360, height=860, min_size=(1080, 680), background_color="#101c2a",
                                   text_select=True)   # انتخاب متن با ماوس و کپی با Ctrl+C
    ui["window"] = window
    gate._set_window(window)
    if real is not None and (args.memdiag or args.memdiag_trace):
        logging.getLogger("autokrp.app").warning("memdiag on: %s", memdiag.start(window, paths.logs_dir(), real._store, trace=args.memdiag_trace))
    import threading as _th
    ctl_stop = _th.Event()
    start_control({"headless": False}, ctl_stop, on_show=lambda: gate._show_window())

    def ctl_quit():                     # 1.52: STOP (فایل نصبی هنگام به‌روزرسانی) ← خروج کامل حتی با مانیتورینگ فعال
        ctl_stop.wait()
        try:
            gate._quitting = True
            window.destroy()
        except Exception:
            pass
    _th.Thread(target=ctl_quit, name="ctl-quit", daemon=True).start()
    # بستن پنجره وقتی مانیتورینگ فعال است: برنامه در پس‌زمینه می‌ماند (خروج کامل از دکمه‌ی «خروج کامل»)
    def on_closing():
        return gate._on_closing()
    window.events.closing += on_closing
    tray = _start_tray(gate, name) if sys.platform == "win32" else None

    def on_shown():
        ui["shown"] = True
        boot["window shown"] = _t.perf_counter() - tb
        logging.getLogger("autokrp.app").info("startup: %s", " ".join(f"{k}={v:.1f}s" for k, v in boot.items()))
        api = gate._g_real
        icon = api._settings.get("branding", "icon_file") if api else None
        if icon:
            from autokrp.winicon import apply_icon
            apply_icon(window, str(paths.data_dir() / "branding" / icon))
    window.events.shown += on_shown
    try:
        webview.start(debug=args.debug, gui="edgechromium" if sys.platform == "win32" else None)
    finally:
        if tray is not None:
            try:
                tray.stop()
            except Exception:
                pass
        api = gate._g_real
        if api is not None:
            api._worker.stop()
            api._store.close()   # ذخیره‌ی نهایی رمزشده‌ی پایگاه داده
    return 0


if __name__ == "__main__":
    sys.exit(main())
