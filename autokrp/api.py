"""Bridge برای pywebview js_api. همه‌ی متدها {"ok": bool, ...} برمی‌گردانند؛ پیام خطا فارسی است."""
import collections
import functools
import hashlib
import hmac
import logging
import os
import re
import subprocess
import sys
import threading
import uuid
import time
from datetime import datetime
from pathlib import Path

import base64
import json
import platform
import secrets as pysecrets
import shutil

from . import AUTHOR, APP_NAME, CONTACTS, OTHER_APPS, REPO_URL, __version__, atrest, paths
from .vault import VaultError, check_password, derive_key
from .connectors import ConnectorError, friendly_error
from .connectors import redmine as rm
from . import importer, perms, ssh as sshmod, stats
import contextvars
from .store import ACTOR

WEB_USER = contextvars.ContextVar("web_user", default=None)   # کاربر هر درخواست در حالت سرور
WEB_IP = contextvars.ContextVar("web_ip", default="")
WEB_SID = contextvars.ContextVar("web_sid", default="")
WEB_HOST = contextvars.ContextVar("web_host", default="")      # 1.59.6: نام میزبان درخواست (بدون پورت)
WEB_LOCAL = contextvars.ContextVar("web_local", default=False)  # 1.59.6: از خود سیستم سرور (نه از پشت proxy)
from .pipeline import CONN, FW_DONE

log = logging.getLogger(__name__)


# در «قفل رابط» فقط این متدها مجازند (کارهای خودکار در پس‌زمینه ادامه دارند)
STATS_TTL = 20            # ثانیه
IPC_TTL = 10              # ثانیه: کمترین فاصله‌ی شمارش دوباره‌ی IPها برای داشبورد وقتی پایگاه داده مدام تغییر می‌کند
UNLOCK_FREE_TRIES = 5     # بعد از این تعداد رمز اشتباه، مکث تصاعدی: 30، 60، 120 … ثانیه
UNLOCK_MAX_WAIT = 900
UI_LOCK_ALLOW = {"get_state", "get_settings", "security_status", "security_unlock", "security_check_password", "terms_status", "terms_accept",
                 "security_recover", "save_ui", "js_error", "ui_perf", "ui_touch", "app_hide_locked", "app_quit_locked"}   # 1.27.8: RESET از صفحه‌ی قفل نه


# متدهای مخصوص حالت کلاینت؛ در حالت سرور کلید/کاربران از serverauth مدیریت می‌شوند و پنجره‌ی دسکتاپ نیست
SERVER_BLOCK = {"security_setup", "security_change", "security_set_remember", "security_unlock", "users_enable",
                "users_disable", "security_auto_lock", "open_contact", "pick_folder"}


def server_path(path, sub=("uploads", "jobfiles")):
    """حالت سرور: هر مسیر فایلی که از مرورگر می‌آید باید داخل پوشه‌ی مجاز (آپلودها) باشد؛
    وگرنه کاربر وب می‌توانست هر فایلی روی دیسک سرور را بخواند. حالت کلاینت: بدون تغییر."""
    if not paths.is_server() or not path:
        return path
    p = paths.inside(path, [paths.data_dir() / x for x in ((sub,) if isinstance(sub, str) else sub)], allow_root=True)
    if p is None:
        raise ConnectorError("در حالت سرور فقط فایل‌های آپلودشده قابل استفاده‌اند.")
    return str(p)


def server_items(items):
    """مسیر CSV ورودی ابزارها (اجرا یا کار ذخیره‌شده) در حالت سرور."""
    for it in items or []:
        inp = ((it or {}).get("opts") or {}).get("input") or {}
        if inp.get("path"):
            inp["path"] = server_path(inp["path"])
    return items


RUN_LISTS_SECS = 5


def _lists_sig(d):
    """امضای ارزان فهرست‌های یک اجرا: تعداد هر فهرست + وضعیت اجرا و مرحله‌ها + تأیید فعلی."""
    parts = [d.get("status"), str((d.get("approval") or {}).get("id") or "")]
    for k, v in sorted((d.get("lists") or {}).items()):
        if isinstance(v, dict) and k == "abuse_counts":
            parts.append(f"{k}:{sorted(v.items())}")
        elif isinstance(v, dict):
            n = sum(len(x.get("rows") or []) + int(x.get("total") or 0) for x in v.values() if isinstance(x, dict))
            parts.append(f"{k}:{len(v)}:{n}")
        elif isinstance(v, (int, float)):
            parts.append(f"{k}={v}")                    # شمار کل فهرست‌های کوتاه‌شده (1.27.9)
        else:
            parts.append(f"{k}:{len(v) if hasattr(v, '__len__') else 0}")
    for k, st in sorted((d.get("stages") or {}).items()):
        parts.append(f"{k}={st.get('state') if isinstance(st, dict) else st}")
    return hashlib.sha1("|".join(parts).encode(), usedforsecurity=False).hexdigest()[:16]


SLOW_API_SECS = 1.5
SLOW_CALLS = collections.deque(maxlen=200)      # (زمان، نام متد، ثانیه) — فقط نام، بدون پارامتر یا داده


_FA_RE = re.compile("[\u0600-\u06ff]")


def _api_error(e):
    """1.59.10 (G3): پیام خطای API برای کاربر. خطای اعتبارسنجی خود برنامه (متن فارسی، مثل رمز ضعیف یا نام کاربری نامعتبر)
    بدون پیشوند «خطای غیرمنتظره»؛ خطای پایتونی خام (مثل invalid literal for int()) فقط در لاگ، نه در رابط."""
    msg = str(e or "")
    if msg and _FA_RE.search(msg) and not isinstance(e, (OSError, KeyError)):
        return msg
    if isinstance(e, (ValueError, KeyError, IndexError)):
        return "ورودی نامعتبر است."
    out = friendly_error(e)
    if out.startswith("خطای غیرمنتظره"):
        return "خطای غیرمنتظره رخ داد؛ جزئیات در لاگ برنامه ثبت شد."
    return out


def _safe(fn):
    @functools.wraps(fn)
    def wrap(self, *a, **k):
        if getattr(self, "_wiped", False):
            return {"ok": False, "wiped": True, "error": "همه‌ی داده‌ها پاک شد. برنامه را ببندید و دوباره باز کنید."}
        name = fn.__name__
        v = getattr(self, "_vault", None)
        srv = paths.is_server()
        if v is not None and not srv:
            self._auto_lock_check(name)
        if v is not None and not srv and v.ui_locked and name not in UI_LOCK_ALLOW:
            return {"ok": False, "error": "برنامه قفل است.", "locked": True}
        # 1.59.19: «قفل کامل» (کلید از حافظه پاک است) هم باید همان فهرست مجاز را داشته باشد، نه فقط «قفل رابط»
        if v is not None and not srv and name not in UI_LOCK_ALLOW and v.initialized() and not v.unlocked():
            return {"ok": False, "error": "برنامه قفل است.", "locked": True}
        user = self._current_user()
        if srv and user is None:   # حالت سرور: هر فراخوانی باید از نشست یک کاربر باشد
            return {"ok": False, "error": "ابتدا وارد شوید.", "locked": True}
        if v is not None and not srv and v.users_enabled() and user is None and name not in perms.PUBLIC:
            return {"ok": False, "error": "ابتدا وارد شوید.", "locked": True}
        if srv and name in SERVER_BLOCK:
            return {"ok": False, "error": "این بخش در حالت سرور در دسترس نیست.", "denied": True}
        deny = perms.can_call(user, name, self._settings, self._levels(user)) if v is not None else None
        if deny:
            return {"ok": False, "error": deny, "denied": True}
        ACTOR.name = user["username"] if user else ""
        ACTOR.ip = (WEB_IP.get() or "") if srv else ""
        t0 = time.perf_counter()
        try:
            out = fn(self, *a, **k)
            if srv and isinstance(out, dict) and out.get("path") and self._server is not None:
                out = self._webfile(out)
            if isinstance(out, dict) and "ok" in out:
                return out
            return {"ok": True, **(out or {})} if isinstance(out, dict) or out is None else {"ok": True, "data": out}
        except (ConnectorError, VaultError, sshmod.SshError) as e:
            return {"ok": False, "error": str(e), "locked": e.__class__.__name__ == "VaultLocked"}
        except TypeError as e:
            log.exception("api %s", fn.__name__)
            # امضای متد (نام پارامترها) به رابط برنگردد
            return {"ok": False, "error": "پارامترهای نامعتبر" if "argument" in str(e) else friendly_error(e)}
        except Exception as e:
            log.exception("api %s", fn.__name__)
            return {"ok": False, "error": _api_error(e)}
        finally:
            ACTOR.name = ""
            ACTOR.ip = ""
            dt = time.perf_counter() - t0
            if dt >= SLOW_API_SECS:        # عیب‌یابی کندی (memdiag هم این‌ها را ثبت می‌کند)
                SLOW_CALLS.append((time.time(), name, round(dt, 2)))
                log.warning("slow api %s %.2fs", name, dt)
    return wrap



def _pack_rows(cols, data):
    """1.55: فشرده‌سازی جدول بزرگ برای رابط (با ۵۰ هزار IP حدود ۱۸ ← ۵ مگابایت و حافظه‌ی کمتر در WebView):
      empty ← ستون‌هایی که در همه‌ی ردیف‌ها خالی‌اند (در data نمی‌آیند)
      dict  ← {نام ستون: [مقدارهای متمایز]} برای ستون‌های متنیِ پرتکرار (ISP، دسته‌ها، زمان‌ها…)؛ در data شماره‌ی مقدار می‌آید
    رابط (ipRows) همان شیءهای قبلی را می‌سازد."""
    if not data:
        return {"cols": list(cols), "data": []}
    n = len(data)
    columns = list(zip(*data))
    keep, empty, dic, out = [], [], {}, []
    for name, vals in zip(cols, columns):
        distinct = set(vals)
        if distinct <= {None, ""}:
            empty.append(name)
            continue
        if len(distinct) <= max(16, n // 4) and n >= 200 and all(isinstance(v, str) or v is None for v in distinct):
            lut = sorted(v for v in distinct if v is not None)
            ix = {v: i for i, v in enumerate(lut)}
            ix[None] = None
            vals = [ix[v] for v in vals]
            dic[name] = lut
        keep.append(name)
        out.append(vals)
    return {"cols": keep, "data": list(zip(*out)), "empty": empty, "dict": dic}


class _DialogGuard:
    """1.42.1: فقط یک پنجره‌ی انتخاب/ذخیره‌ی فایل در هر لحظه. کلیک دوباره روی دکمه‌ی خروجی وقتی Save as باز است
    پنجره‌ی دوم را از ترد دیگر باز می‌کرد و WebView2/WinForms قفل یا کرش می‌کرد. بقیه‌ی ویژگی‌های پنجره دست نمی‌خورد."""

    def __init__(self, w):
        self._w = w
        self._dlg = threading.Lock()

    def __getattr__(self, name):
        return getattr(self._w, name)

    def create_file_dialog(self, *a, **k):
        if not self._dlg.acquire(blocking=False):
            raise ConnectorError("یک پنجره‌ی انتخاب یا ذخیره‌ی فایل باز است؛ اول همان را ببندید.")
        try:
            return self._w.create_file_dialog(*a, **k)
        finally:
            self._dlg.release()

class Api:
    def __init__(self, settings, store, worker, demo=False, vault=None):
        self._vault = vault
        self._logo_cache = {}
        self._settings = settings
        self._backup_was = bool(settings.get("automation", "master", default=False)
                                and settings.get("automation", "backup", "enabled", default=False))
        self._store = store
        self._worker = worker
        self._demo = demo
        self._window = None
        self._stats_cache = {}
        self._stats_lock = threading.Lock()
        self._snap_at = 0.0
        self._unlock_fails = 0
        self._unlock_until = 0.0
        self._user = None              # کاربر واردشده (فقط وقتی کاربران فعال‌اند)
        self._last_act = time.time()   # آخرین فعالیت کاربر (قفل خودکار)
        self._server = None            # نمونه‌ی سرور (حالت وب)
        from .abort import Registry
        from .term import TermManager
        from .xfer import XferManager
        self._attempts = Registry()    # اتصال‌های در حال برقراری (لغو فوری از رابط)
        hk = getattr(getattr(worker, "ssh", None), "hostkeys", None)
        self._term = TermManager(store, vault, settings, emit=worker.emit if worker else None, hostkeys=hk)
        self._term._on_close = self._term_closed
        self._xfer = XferManager(settings, self._term.hostkeys, emit=worker.emit if worker else None)
        self._xfer.on_history = self._xfer_history
        self._hidden = False           # دسکتاپ: پنجره بسته و برنامه در پس‌زمینه
        self._quitting = False
        self._fb = None
        from . import buildcfg
        if worker is not None and buildcfg.has("dev"):
            from .fbackup import FolderBackup          # 1.58: پشتیبان پوشه‌ی لینوکس (زمان‌بندی در worker)
            self._fb = FolderBackup(settings, store, worker.ssh, self._term.hostkeys, emit=worker.emit)
            worker.fbackup = self._fb
        if worker is not None and getattr(worker, "monitor", None):
            worker.monitor.on_alert = self._mon_alert
        if vault is not None and vault.users_enabled() and vault.unlocked():
            us = vault.users()
            if len(us) == 1 and not us[0].get("disabled"):
                self._user = us[0]     # تنها کاربر با «باز شدن خودکار»
            else:
                vault.ui_locked = True
        if not demo:
            from .connectors import base as cbase
            cbase.PIN_HOOK = self._on_cert_pin
            self._protect_bg()
        if not self._settings.get("database", "asked", default=False) and not self._store_fresh():
            self._settings.update({"database": {"asked": True}})   # نصب قبلی با داده: پرسش اولین اجرا لازم نیست

    def _store_fresh(self):
        try:
            return self._store.is_fresh()
        except Exception:
            return False

    # ------------------------------------------------------------ پایگاه داده (محلی / MySQL) — فقط ادمین
    def _db_state(self):
        st = self._store.db_status()
        me = self._current_user()
        admin = me is None or me.get("role") == "admin"
        st["prompt"] = bool(admin and st["backend"] == "local" and not self._settings.get("database", "asked", default=False))
        if admin:
            st["data_dir"] = str(paths.data_dir())     # 1.59.7: محل داده‌ی محلی در پنجره‌ی اولین اجرا و تب پایگاه داده
        return st if admin else {"backend": st["backend"], "ok": st.get("ok"), "prompt": False}

    @_safe
    def db_info(self):
        return {"db": self._db_state()}

    def _db_conf(self, conf):
        from . import dbmysql
        old = dbmysql.load_conf() or (self._store.backend.conf if self._store.backend else None)
        return dbmysql.clean_conf(conf, old)

    @_safe
    def db_test(self, conf):
        from . import dbmysql
        try:
            c = self._db_conf(conf)
            info = dbmysql.backend_for(c).probe()
        except dbmysql.DbError as e:
            raise ConnectorError(str(e))
        cur = self._store.backend
        info["current"] = bool(cur and (cur.conf.get("backend") or "mysql") == c["backend"] and cur.conf.get("host") == c["host"] and int(cur.conf.get("port")) == c["port"]
                               and cur.conf.get("database") == c["database"])
        return {"info": info}

    @_safe
    def db_use_mysql(self, conf, use_existing=False):
        from . import dbmysql
        try:
            c = self._db_conf(conf)
            r = self._store.use_mysql(c, bool(use_existing))
        except dbmysql.DbError as e:
            if str(e) == "EXISTS":
                return {"exists": True}
            raise ConnectorError(str(e))
        self._settings.update({"database": {"asked": True}})
        eng = dbmysql.ENGINE_NAME[c["backend"]]
        what = ("تنظیمات اتصال عوض شد" if r.get("reconnected") else
                f"داده‌های موجود در {eng} بارگذاری شد" if r["loaded"] else f"داده‌های فعلی به {eng} منتقل شد")
        self._store.add_history("security", "پایگاه داده", "ok",
                                f"پایگاه داده: {eng} {c['host']}:{c['port']}/{c['database']} (حالت {c['mode']}، TLS {c['ssl']}) — {what}")
        self._stats_cache = {}
        return {"db": self._db_state(), "loaded": r["loaded"], "reconnected": bool(r.get("reconnected"))}

    @_safe
    def db_use_local(self):
        was = self._store.db_status()
        self._store.use_local()
        self._settings.update({"database": {"asked": True}})
        if was["backend"] != "local":
            self._store.add_history("security", "پایگاه داده", "ok",
                                    f"پایگاه داده: برگشت به فایل محلی (داده‌های {'PostgreSQL' if was.get('backend') == 'postgres' else 'MySQL'} {was.get('host')}/{was.get('database')} دست نخورد)")
        return {"db": self._db_state()}

    def _excluded_fn(self):
        from .connectors import fortigate as fgc
        nets, _ = fgc.parse_ignore(self._settings.get("fortigate", "ignore_networks", default=[]))
        return lambda ip: fgc.is_excluded(ip, nets)

    def _cleanup_excluded(self, only=None):
        """
        IPهای خصوصی یا داخل رنج‌های مستثنا از فهرست آدرس‌ها حذف می‌شوند (رنج‌ها همه‌جا اعمال می‌شوند).
        IPی که در FortiGate بلاک شده باقی می‌ماند تا از دید کاربر پنهان نشود.
        """
        ex = self._excluded_fn()
        rows = self._store.ips_brief()
        if only is not None:
            only = set(only)
            rows = [r for r in rows if r["ip"] in only]
        dels = [r["ip"] for r in rows if ex(r["ip"]) and (r.get("fw_status") or "") not in ("banned", "already")]
        if dels:
            self._store.delete_ips(dels)
            self._store.add_history("import", f"{len(dels)} IP", "ok", "حذف از فهرست: خصوصی یا داخل رنج‌های مستثنا", "", "")
        return len(dels)

    def _protect_bg(self):
        """IP سرورهای معرفی‌شده در برنامه (Splunk، FortiGate، Redmine، SMTP، دستگاه‌های SSH) به رنج‌های مستثنا."""
        if self._demo:
            return

        def job():
            try:
                self._cleanup_excluded()
            except Exception:
                log.exception("cleanup excluded")
            try:
                added = self._settings.protect_servers()
                for d in self._store.ssh_devices():
                    added += self._settings.protect_host(d.get("host") or "", f"SSH: {d.get('name') or d.get('host')}")
                if added:
                    self._store.add_history("security", "رنج‌های مستثنا", "ok",
                                            "IP سرورهای برنامه اضافه شد: " + "، ".join(added))
            except Exception:
                log.exception("protect servers")
        threading.Thread(target=job, daemon=True).start()

    def _on_cert_pin(self, conn, hostport, fp):
        """TOFU: اولین اتصال به سرور با «بررسی گواهی» خاموش؛ اثر انگشت ذخیره و در تاریخچه ثبت می‌شود."""
        from .connectors.base import fmt_fp
        self._settings.set_cert_pin(conn, {"host": hostport, "sha256": fp})
        self._store.add_history("security", conn, "ok", f"گواهی {hostport} پین شد — SHA-256 {fmt_fp(fp)}")

    def _set_window(self, w):
        self._window = _DialogGuard(w) if w is not None else None

    # ------------------------------------------------------------ کاربر جاری و قفل خودکار
    def _current_user(self):
        if paths.is_server():
            return WEB_USER.get()
        v = self._vault
        if v is None or not v.users_enabled() or self._user is None:
            return None
        rec = v.find_user(self._user["username"])
        if rec is None or rec.get("disabled"):   # حذف یا غیرفعال شد: خروج
            self._user = None
            v.ui_locked = True
            return None
        self._user = rec
        return rec

    def _auto_lock_check(self, name):
        v, now = self._vault, time.time()
        mins = int(self._settings.get("security", "auto_lock_minutes", default=0) or 0)
        if v.mode == "password" and mins > 0 and v.unlocked() and not v.ui_locked and now - self._last_act > mins * 60:
            v.lock(False)
            who = self._user["username"] if self._user else ""
            self._user = None
            self._worker.emit("info", f"رابط پس از {mins} دقیقه بی‌کاری خودکار قفل شد" + (f" ({who})" if who else ""), "security")
            self._term.close_all()
            self._xfer.close_all()
        if name not in perms.POLL:
            self._last_act = now

    @_safe
    def ui_touch(self):
        if not self._vault.ui_locked:
            self._last_act = time.time()
        return {}

    @_safe
    def whoami(self):
        return self._me()

    # ------------------------------------------------------------ 1.39: متن پذیرش پیش از استفاده
    def _terms_key(self):
        """دسکتاپ: یک پذیرش برای همین نصب؛ حالت سرور: هر کاربر جدا."""
        if not paths.is_server():
            return ""
        u = self._current_user()
        return (u or {}).get("username") or ""

    @_safe
    def terms_status(self):
        from . import terms
        rec = (self._settings.get("terms", default={}) or {}).get(self._terms_key()) or {}
        if not paths.is_server() and int(rec.get("v") or 0) < terms.VERSION and paths.terms_accepted_v() >= terms.VERSION:
            # پذیرفته‌شده در پنجره‌ی اولین اجرا (پیش از ساخت تنظیمات) ← همین‌جا ثبت می‌شود
            rec = {"v": terms.VERSION, "at": time.time(), "by": "", "first_run": True}
            self._settings.set_terms("", rec)
        return {**terms.payload(), "need": int(rec.get("v") or 0) < terms.VERSION, "accepted": rec if rec.get("v") else None}

    @_safe
    def terms_accept(self, v):
        from . import terms
        if int(v or 0) != terms.VERSION:
            raise ConnectorError("متن به‌روز شده است؛ صفحه را دوباره باز کنید.")
        u = self._current_user()
        self._settings.set_terms(self._terms_key(), {"v": terms.VERSION, "at": time.time(), "by": (u or {}).get("username") or ""})
        self._store.add_history("security", "متن پذیرش", "ok", f"متن استفاده (نسخه‌ی {terms.VERSION}) پذیرفته شد")
        return {}

    # ------------------------------------------------------------ 1.32: دسترسی با گروه‌ها
    def _all_users(self):
        if paths.is_server():
            from . import serverauth
            try:
                return serverauth.load().get("users", [])
            except Exception:  # noqa — fail-closed: بدون فهرست کاربران هیچ‌کس ادمین اصلی فرض نمی‌شود
                return [{"superuser": True, "role": "admin"}]
        v = self._vault
        return v.users() if v is not None and v.users_enabled() else []

    def _is_super(self, u=None, _cur=True):
        u = self._current_user() if _cur and u is None else u
        if u is None:
            return paths.is_server() is False      # کلاینت بدون کاربر = تک‌کاربره
        au = self._all_users()
        # 1.42: رکورد تازه‌ی همین کاربر (کاربرِ نشست ممکن است قدیمی باشد؛ مثلاً پرچم «ادمین اصلی» وسط همین درخواست داده شد)
        name = str(u.get("username") or "").lower()
        fresh = next((x for x in au or [] if str(x.get("username") or "").lower() == name and x.get("source") == u.get("source")), None) if name else None
        return perms.is_super(fresh or u, au)

    def _levels(self, u=None, _cur=True):
        u = self._current_user() if _cur and u is None else u
        return perms.levels(u, self._settings, self._is_super(u, False) if u is not None else not paths.is_server())

    def _level(self, key):
        return self._levels().get(key, "none")

    def _dev_scope(self):
        u = self._current_user()
        return perms.device_scope(u, self._settings, self._is_super(u, False) if u is not None else True)

    def _me(self):
        r = self._me0()
        lv = self._levels()
        r["access"] = lv
        r["tools"] = [k for k in perms.TOOLS + perms.USER_PERMS if lv.get(k) == "run"]
        r["superuser"] = self._is_super()
        r["hidden_modes"] = perms.hidden_modes()        # 1.31: بخش‌های مخصوص حالت دیگر (data-mode در رابط)
        return r

    def _me0(self):
        u = self._current_user()
        feats = perms.enabled_features(self._settings)
        if paths.is_server():
            return {"me": perms.public_user(u), "tools": perms.allowed_tools(u, self._settings),
                    "tools_enabled": perms.enabled_tools(self._settings), "features": feats}
        if self._vault is not None and self._vault.users_enabled() and u is None:
            return {"me": None, "tools": [], "tools_enabled": perms.enabled_tools(self._settings), "features": feats}
        return {"me": perms.public_user(u), "tools": perms.allowed_tools(u, self._settings),
                "tools_enabled": perms.enabled_tools(self._settings), "features": feats}

    # ------------------------------------------------------------ کاربران (ادمین)
    def _save_users(self, items):
        self._settings.set_users(items)
        if len(items) > 1 and self._settings.get("security", "remember", default=False):
            self._vault.set_remember(False)
            self._worker.emit("warn", "«باز شدن خودکار» خاموش شد؛ با چند کاربر ممکن نیست", "security")

    # ------------------------------------------------------------ 1.32: پنل دسترسی (فقط ادمین اصلی)
    def _users_rw(self, fn):
        """خواندن/تغییر/نوشتن فهرست کاربران (سرور: فایل کاربران با قفل؛ کلاینت: کاربران vault)."""
        if paths.is_server():
            from . import serverauth
            with serverauth.LOCK:
                data = serverauth.load()
                data["users"] = fn(data["users"])
                serverauth.save(data)
                return data["users"]
        v = self._vault
        if not v.users_enabled():
            raise VaultError("ابتدا کاربران را فعال کنید (حالت تک‌کاربره همه‌ی ابزارها را دارد).")
        items = fn(v.users())
        self._save_users(items)
        return items

    def _mark_super(self, items):
        """اگر هیچ ادمین فعالی پرچم «ادمین اصلی» ندارد، کاربر جاری (ادمین اصلی فعلی) آن را می‌گیرد."""
        me = (self._current_user() or {}).get("username", "").lower()
        ok = lambda x: x.get("role") == "admin" and not x.get("disabled") and x.get("source") != "ad"
        if not any(x.get("superuser") and ok(x) for x in items):
            cands = sorted([x for x in items if ok(x)], key=lambda x: (x["username"].lower() != me, x.get("created") or 0))
            if cands:                              # کاربر جاری، وگرنه قدیمی‌ترین ادمین محلی فعال
                cands[0]["superuser"] = True
        return items

    @_safe
    def access_get(self):
        """گروه‌ها، کاربران با سطح مؤثر هر ابزار، و فهرست دستگاه‌ها/گروه‌های دستگاه برای پنل."""
        self._need_super()
        users = []
        all_u = self._all_users()
        for u in all_u:
            pu = perms.public_user(u)
            sup = perms.is_super(u, all_u)
            pu["effective"] = perms.levels(u, self._settings, sup)
            pu["is_super"] = sup
            sc = perms.device_scope(u, self._settings, sup)
            pu["dev_scope"] = {"all": sc["all"], "grps": sorted(sc["grps"]), "ids": sorted(sc["ids"])}
            users.append(pu)
        devs = [{"id": d["id"], "name": d.get("name") or d["host"], "host": d["host"], "grp": d.get("grp") or ""}
                for d in self._store.ssh_devices() if not d.get("owner")]
        return {"groups": list(perms.groups_of(self._settings).values()), "users": users, "devices": devs,
                "dev_groups": sorted({d["grp"] for d in devs if d["grp"]}), "keys": perms.ACCESS_KEYS,
                "titles": {**perms.ACCESS_TITLES, **perms.SUB_TITLES, **perms.SECTION_TITLES}, "no_view": sorted(perms.NO_VIEW),
                "enabled": sorted(perms.enabled_keys(self._settings)),
                "tree": perms.SECTIONS, "pure": perms.PURE_SECTIONS, "subs": perms.SUBKEYS,
                "server": paths.is_server(), "me": (self._current_user() or {}).get("username", "")}

    @_safe
    def access_group_save(self, group):
        self._need_super()
        g = group if isinstance(group, dict) else {}
        name = str(g.get("name") or "").strip()[:60]
        if not name:
            raise ConnectorError("نام گروه لازم است.")
        gs = perms.groups_of(self._settings)
        gid = str(g.get("id") or "")
        if gid and gid not in gs:
            raise ConnectorError("گروه پیدا نشد.")
        if any(x.get("name", "").lower() == name.lower() and str(x["id"]) != gid for x in gs.values()):
            raise ConnectorError(f"گروهی با نام «{name}» هست.")
        rec = {"id": gid or uuid.uuid4().hex[:10], "name": name, "notes": str(g.get("notes") or "")[:300],
               "tools": perms.clean_levels(g.get("tools")),
               "devices": perms.clean_devices(g.get("devices")) or {"all": False, "grps": [], "ids": []}}
        gs[rec["id"]] = rec
        if len(gs) > 200:
            raise ConnectorError("حداکثر ۲۰۰ گروه.")
        members = g.get("members")
        if isinstance(members, list):              # عضوها از همین پنجره (اختیاری)
            want = {str(x).lower() for x in members}

            def upd(items):
                for x in items:
                    has = rec["id"] in [str(y) for y in x.get("groups") or []]
                    if x["username"].lower() in want and not has:
                        x["groups"] = [str(y) for y in x.get("groups") or []] + [rec["id"]]
                        self._to_v3(x)
                    elif x["username"].lower() not in want and has:
                        x["groups"] = [str(y) for y in x.get("groups") or [] if str(y) != rec["id"]]
                return self._mark_super(items)
            self._settings.update({"access": {"groups": list(gs.values())}})
            self._users_rw(upd)
        else:
            self._settings.update({"access": {"groups": list(gs.values())}})
        self._store.add_history("security", "دسترسی‌ها", "ok", f"گروه «{name}» ویرایش شد" if gid else f"گروه «{name}» ساخته شد")
        return {"id": rec["id"]}

    @staticmethod
    def _to_v3(x):
        """کاربر قدیمی ← مدل گروه‌ها با همان دسترسی قبلی (به‌صورت استثنای کاربر) تا چیزی ناگهان کم یا زیاد نشود."""
        if int(x.get("access_v") or 0) >= perms.ACCESS_V:
            return
        x["access"] = {k: v for k, v in perms.legacy_levels(x).items()}
        x["devices"] = {"all": x.get("role") == "admin" or x.get("shared_devices", True) is not False, "grps": [], "ids": []}
        x["access_v"] = perms.ACCESS_V
        x.setdefault("groups", [])

    @_safe
    def access_group_delete(self, gid):
        self._need_super()
        gs = perms.groups_of(self._settings)
        g = gs.pop(str(gid), None)
        if not g:
            raise ConnectorError("گروه پیدا نشد.")
        self._settings.update({"access": {"groups": list(gs.values())}})

        def upd(items):
            for x in items:
                x["groups"] = [str(y) for y in x.get("groups") or [] if str(y) != str(gid)]
            return items
        try:
            self._users_rw(upd)
        except VaultError:
            pass
        self._store.add_history("security", "دسترسی‌ها", "ok", f"گروه «{g.get('name')}» حذف شد")
        return {}

    @_safe
    def access_user_save(self, username, data):
        """گروه‌ها، استثنای ابزارها (سطح جایگزین)، دستگاه‌ها (None = از گروه‌ها) و «ادمین اصلی» یک کاربر."""
        self._need_super()
        d = data if isinstance(data, dict) else {}
        gs = perms.groups_of(self._settings)
        me = (self._current_user() or {}).get("username", "").lower()
        name = str(username or "").lower()
        found = {}

        def upd(items):
            for x in items:
                if x["username"].lower() != name:
                    continue
                self._to_v3(x)
                x["groups"] = [str(g) for g in d.get("groups") or [] if str(g) in gs]
                x["access"] = perms.clean_levels(d.get("access"))
                x["devices"] = perms.clean_devices(d.get("devices"))
                if "superuser" in d:
                    if x.get("source") == "ad" and d["superuser"]:
                        raise ConnectorError("کاربر AD نمی‌تواند ادمین اصلی باشد (اگر AD در دسترس نباشد کسی وارد نمی‌شود).")
                    if d["superuser"] and x.get("role") != "admin":
                        raise ConnectorError("ادمین اصلی باید نقش «ادمین» داشته باشد.")
                    if not d["superuser"] and x["username"].lower() == me:
                        raise ConnectorError("نمی‌توانید «ادمین اصلی» را از خودتان بگیرید؛ اول آن را به ادمین دیگری بدهید.")
                    x["superuser"] = bool(d["superuser"])
                found["u"] = x
            if not found:
                raise ConnectorError("کاربر پیدا نشد.")
            return self._mark_super(items)
        self._users_rw(upd)
        self._store.add_history("security", "دسترسی‌ها", "ok", f"دسترسی کاربر {found['u']['username']} تغییر کرد"
                                + ("؛ ادمین اصلی" if found["u"].get("superuser") else ""))
        return {}      # نشست‌ها هر درخواست رکورد کاربر را دوباره می‌خوانند؛ دسترسی تازه فوراً اعمال می‌شود

    @_safe
    def users_list(self):
        if paths.is_server():
            from . import serverauth
            data = serverauth.load()
            return {"enabled": True, "available": True, "server": True,
                    "users": [perms.public_user(u) for u in data.get("users", [])], "roles": perms.ROLE_TITLES,
                    "tools": perms.TOOL_TITLES, "perms": perms.USER_PERM_TITLES, "me": (self._current_user() or {}).get("username", "")}
        v = self._vault
        return {"enabled": v.users_enabled(), "available": v.mode == "password",
                "users": [perms.public_user(u) for u in v.users()], "roles": perms.ROLE_TITLES,
                "tools": perms.TOOL_TITLES, "perms": perms.USER_PERM_TITLES, "me": (self._user or {}).get("username", "")}

    @_safe
    def users_enable(self, username, current):
        """حالت تک‌رمزی ← کاربران. کلید vault تصادفی می‌شود تا رمز اصلی قبلی دیگر به اسرار راه نداشته باشد."""
        v = self._vault
        if v.mode != "password":
            raise VaultError("کاربران فقط در حالت رمز اصلی فعال می‌شوند (تنظیمات ← امنیت).")
        if v.users_enabled():
            raise VaultError("کاربران از قبل فعال‌اند.")
        self._verify_current(current)
        rec = {**v.make_user((username or "").strip(), current, "admin", [], False), "created": time.time()}
        v.rekey_random()
        rec = {**rec, **v._wrap(rec["username"], current)}
        self._save_users([rec])
        self._user = rec
        self._store.add_history("security", "کاربران", "ok", f"کاربران فعال شد؛ ادمین: {rec['username']}")
        return self.users_list()

    @_safe
    def users_disable(self, current):
        """برگشت به حالت تک‌رمزی با رمز ادمین جاری."""
        v, me = self._vault, self._user
        if not v.users_enabled() or not me:
            raise VaultError("کاربران فعال نیستند.")
        if not v.verify_user(me["username"], current):
            raise VaultError("رمز فعلی اشتباه است.")
        self._settings.set_users([])
        v.change("password", current, False)
        self._user = None
        self._store.add_history("security", "کاربران", "ok", "کاربران غیرفعال شد؛ رمز اصلی = رمز " + me["username"])
        return self.users_list()

    def _need_super(self):
        if not self._is_super():
            raise ConnectorError("فقط ادمین اصلی کاربران و دسترسی‌ها را تغییر می‌دهد.")

    @staticmethod
    def _v3_new(u, role, tools):
        """کاربر تازه با مدل گروه‌ها؟ 1.59.10 (G0، تصمیم کاربر): اپراتور تازه بدون هیچ ابزار (API قدیمی بدون groups) دیگر
        مدل قدیمی «دیدن همه‌ی مانیتورینگ/نتیجه‌ها» را نمی‌گیرد؛ بدون دسترسی است تا ادمین اصلی گروه بدهد. viewer مثل قبل."""
        return "groups" in u or (role == "operator" and not tools)

    def _new_access(self, u):
        """1.32: کاربر تازه با مدل گروه‌ها (گروه خالی = بدون ابزار تا ادمین اصلی گروه بدهد)."""
        gs = perms.groups_of(self._settings)
        return {"access_v": perms.ACCESS_V, "groups": [str(g) for g in u.get("groups") or [] if str(g) in gs],
                "access": {}, "devices": None}

    @_safe
    def user_save(self, user, password=""):
        self._need_super()
        if paths.is_server():
            return self._server_user_save(user, password)
        v = self._vault
        if not v.users_enabled():
            raise VaultError("ابتدا کاربران را فعال کنید.")
        u = dict(user or {})
        name = (u.get("username") or "").strip()
        role = u.get("role") or "readonly"
        items = v.users()
        old = v.find_user(name)
        src_tools = u.get("tools") if "tools" in u else (old or {}).get("tools")     # 1.32: رابط دیگر تیک ابزار نمی‌فرستد
        tools = [t for t in (src_tools or []) if t in perms.USER_TOOLS] if role == "operator" else []
        if old is None:
            if not password:
                raise VaultError("برای کاربر تازه رمز لازم است.")
            rec = {**v.make_user(name, password, role, tools, bool(u.get("disabled"))), "created": time.time(),
                   "shared_devices": u.get("shared_devices", True) is not False, "perms_v": perms.PERMS_V, **(self._new_access(u) if self._v3_new(u, role, tools) else {})}
            items.append(rec)
            msg = f"کاربر {name} ({perms.ROLE_TITLES.get(role)}) ساخته شد"
        else:
            rec = {**old, "role": role, "tools": tools, "disabled": bool(u.get("disabled")),
                   "shared_devices": u.get("shared_devices", old.get("shared_devices", True)) is not False, "perms_v": perms.PERMS_V}
            if "groups" in u:
                self._to_v3(rec)
                rec["groups"] = self._new_access(u)["groups"]
            if role not in v.ROLES:
                raise VaultError("نقش نامعتبر است.")
            if password:
                rec = v.rewrap(rec, password)
            items = [rec if x["username"] == old["username"] else x for x in items]
            msg = f"کاربر {old['username']} به‌روز شد" + ("؛ رمز تغییر کرد" if password else "")
        if not any(x["role"] == "admin" and not x.get("disabled") for x in items):
            raise VaultError("حداقل یک ادمین فعال لازم است.")
        self._save_users(self._mark_super(items))
        self._store.add_history("security", "کاربران", "ok", msg)
        return self.users_list()

    @_safe
    def user_delete(self, username):
        self._need_super()
        if paths.is_server():
            return self._server_user_delete(username)
        v = self._vault
        rec = v.find_user(username)
        if not rec:
            raise VaultError("کاربر پیدا نشد.")
        if self._user and rec["username"] == self._user["username"]:
            raise VaultError("نمی‌توانید حساب خودتان را حذف کنید.")
        items = [x for x in v.users() if x["username"] != rec["username"]]
        if not any(x["role"] == "admin" and not x.get("disabled") for x in items):
            raise VaultError("حداقل یک ادمین فعال لازم است.")
        self._save_users(items)
        self._drop_user_objects(rec["username"])
        self._store.add_history("security", "کاربران", "ok", f"کاربر {rec['username']} حذف شد")
        return self.users_list()

    @_safe
    def security_change_own(self, current, new):
        """تغییر رمز کاربر جاری (هر نقش)."""
        if paths.is_server():
            from . import serverauth
            me = self._current_user()
            rec = serverauth.find(serverauth.load(), me["username"]) or {}
            if rec.get("source") == "ad":
                raise VaultError("رمز کاربر AD در خود Active Directory تغییر می‌کند.")
            self._pw_attempt(lambda: serverauth.verify(me["username"], current or ""))
            serverauth.change_password(me["username"], self._server.master, new,
                                       self._settings.get("security", "strong_policy", default=True))
            self._server.drop_session(username=me["username"], keep=WEB_SID.get())   # نشست‌های دیگر همین کاربر بسته شوند
            self._store.add_history("security", "کاربران", "ok", f"{me['username']} رمز خود را تغییر داد")
            return {}
        v, me = self._vault, self._user
        if not v.users_enabled() or not me:
            raise VaultError("این گزینه فقط با کاربران فعال است.")
        self._pw_attempt(lambda: v.verify_user(me["username"], current or ""))
        rec = v.rewrap(me, new)
        self._save_users([rec if x["username"] == me["username"] else x for x in v.users()])
        self._store.add_history("security", "کاربران", "ok", f"{me['username']} رمز خود را تغییر داد")
        return {}

    # ------------------------------------------------------------ کاربران حالت سرور
    def _server_user_save(self, user, password=""):
        from . import serverauth
        with serverauth.LOCK:      # خواندن/تغییر/نوشتن فایل کاربران بدون تداخل با ورودها
            return self._server_user_save_locked(user, password)

    def _server_user_save_locked(self, user, password=""):
        from . import serverauth
        master = self._server.master
        u = dict(user or {})
        name = (u.get("username") or "").strip()
        role = u.get("role") or "readonly"
        strong = self._settings.get("security", "strong_policy", default=True)
        data = serverauth.load()
        old = serverauth.find(data, name)
        src_tools = u.get("tools") if "tools" in u else (old or {}).get("tools")     # 1.32: رابط دیگر تیک ابزار نمی‌فرستد
        tools = [t for t in (src_tools or []) if t in perms.USER_TOOLS] if role == "operator" else []
        if old is None:
            if not password:
                raise VaultError("برای کاربر تازه رمز لازم است.")
            rec = serverauth.new_user_record(master, name, password, role, tools, bool(u.get("disabled")), strong)
            rec["shared_devices"] = u.get("shared_devices", True) is not False
            rec["perms_v"] = perms.PERMS_V
            rec["wall"] = bool(u.get("wall")) and role == "readonly"   # 1.59.11: نمایشگر دیواری = بدون پایان نشست بی‌کاری
            if self._v3_new(u, role, tools):   # 1.32: مدل گروه‌ها؛ بدون groups (API قدیمی) = نقش + tools مثل قبل
                rec.update(self._new_access(u))
            data["users"].append(rec)
            msg = f"کاربر {name} ({perms.ROLE_TITLES.get(role)}) ساخته شد"
        else:
            if role not in serverauth.ROLES:
                raise VaultError("نقش نامعتبر است.")
            if old.get("source") == "ad":
                if password:
                    raise VaultError("رمز کاربر AD در خود Active Directory تغییر می‌کند.")
                role = old["role"]            # نقش کاربر AD از گروه‌هایش در هر ورود
                tools = [t for t in (src_tools or []) if t in perms.USER_TOOLS] if role == "operator" else []
            old.update(role=role, tools=tools, disabled=bool(u.get("disabled")), shared_devices=u.get("shared_devices", old.get("shared_devices", True)) is not False,
                       perms_v=perms.PERMS_V, wall=bool(u.get("wall", old.get("wall"))) and role == "readonly")
            if "groups" in u:
                self._to_v3(old)
                old["groups"] = self._new_access(u)["groups"]
            if password:
                from .vault import check_password as _cp
                errs = _cp(password, strong)
                if errs:
                    raise VaultError("رمز شرایط لازم را ندارد: " + "، ".join(errs))
                old.update(serverauth._wrap(master, password))
            data["users"] = [old if x["username"].lower() == old["username"].lower() else x for x in data["users"]]
            msg = f"کاربر {old['username']} به‌روز شد" + ("؛ رمز تغییر کرد" if password else "") + ("؛ نمایشگر دیواری" if old.get("wall") else "")
        if not any(x["role"] == "admin" and not x.get("disabled") and x.get("source") != "ad" for x in data["users"]):
            raise VaultError("حداقل یک ادمین محلی فعال لازم است (کاربر AD کافی نیست؛ اگر AD در دسترس نباشد کسی وارد نمی‌شود).")
        data["users"] = self._mark_super(data["users"])
        serverauth.save(data)
        if old is not None and (old.get("disabled") or password):   # غیرفعال یا رمز ریست شد: نشست‌هایش بسته شود
            me = (self._current_user() or {}).get("username", "")
            self._server.drop_session(username=old["username"],
                                      keep=WEB_SID.get() if old["username"].lower() == me.lower() else None)
        self._store.add_history("security", "کاربران", "ok", msg)
        return self.users_list()

    def _server_user_delete(self, username):
        from . import serverauth
        with serverauth.LOCK:
            return self._server_user_delete_locked(username)

    def _server_user_delete_locked(self, username):
        from . import serverauth
        data = serverauth.load()
        rec = serverauth.find(data, username)
        if not rec:
            raise VaultError("کاربر پیدا نشد.")
        me = self._current_user()
        if me and rec["username"].lower() == me["username"].lower():
            raise VaultError("نمی‌توانید حساب خودتان را حذف کنید.")
        items = [x for x in data["users"] if x["username"].lower() != rec["username"].lower()]
        if not any(x["role"] == "admin" and not x.get("disabled") and x.get("source") != "ad" for x in items):
            raise VaultError("حداقل یک ادمین محلی فعال لازم است.")
        data["users"] = items
        serverauth.save(data)
        self._server.drop_session(username=rec["username"])
        self._drop_user_objects(rec["username"])
        self._store.add_history("security", "کاربران", "ok", f"کاربر {rec['username']} حذف شد")
        return self.users_list()

    # ------------------------------------------------------------ Active Directory و باز شدن خودکار (1.24، ادمین، حالت سرور)
    def _need_server(self):
        if not paths.is_server():
            raise ConnectorError("فقط در حالت سرور.")

    @_safe
    def server_ad_get(self):
        from . import adauth, autounseal
        self._need_server()
        return {"ad": adauth.cfg_of(self._settings), "unseal": {"available": autounseal.available(), "enabled": autounseal.enabled()}}

    @_safe
    def server_ad_save(self, cfg):
        from . import adauth
        self._need_server()
        try:
            c = adauth.clean(cfg if isinstance(cfg, dict) else {})
        except adauth.ADError as e:
            raise ConnectorError(str(e))
        self._settings.set_ad(c)
        self._store.add_history("security", "Active Directory", "ok",
                                ("ورود با AD روشن شد" if c["enabled"] else "ورود با AD خاموش است") + (f" — {c['urls']}" if c["urls"] else ""))
        return {"ad": c}

    @_safe
    def server_ad_test(self, cfg, username, password):
        """آزمایش تنظیمات (ذخیره‌نشده) با یک کاربر؛ رمز ذخیره نمی‌شود. گزارش مرحله‌به‌مرحله."""
        from . import adauth
        self._need_server()
        now = time.time()                    # حداکثر ۱۰ آزمایش در دقیقه (حدس رمز حساب‌های دامنه از این مسیر نه)
        self._ad_tests = [x for x in getattr(self, "_ad_tests", []) if now - x < 60]
        if len(self._ad_tests) >= 10:
            raise ConnectorError("آزمایش‌های زیاد؛ یک دقیقه صبر کنید.")
        self._ad_tests.append(now)
        c = dict(cfg if isinstance(cfg, dict) else {}, enabled=True)
        try:
            role, user, steps = adauth.authenticate(c, username, password, detail=True)
            return {"good": True, "role": role, "user": user, "steps": steps}
        except adauth.ADError as e:
            return {"good": False, "error": str(e)}

    @_safe
    def server_unseal_set(self, on, current):
        """روشن/خاموش کردن باز شدن خودکار؛ با رمز ادمین جاری (کاربر محلی)."""
        from . import autounseal, serverauth
        self._need_server()
        me = self._current_user() or {}
        if not serverauth.verify(me.get("username", ""), current or ""):
            raise VaultError("رمز فعلی اشتباه است (فقط ادمین محلی).")
        if on:
            try:
                autounseal.enable(self._server.master)
            except OSError as e:
                raise ConnectorError(str(e))
        else:
            autounseal.disable()
        self._store.add_history("security", "باز شدن خودکار", "ok",
                                "روشن شد (کلید اصلی با DPAPI ماشین)" if on else "خاموش شد", user=me.get("username"))
        return {"enabled": autounseal.enabled()}

    # ------------------------------------------------------------ پیکربندی سرور (ادمین)
    @_safe
    def server_config(self):
        if not paths.is_server():
            raise ConnectorError("فقط در حالت سرور.")
        from . import serverauth
        cfg = serverauth.config()
        cfg["sessions"] = self._server.active_sessions() if self._server else []
        cfg["me"] = (self._current_user() or {}).get("username", "")
        cfg["cert"] = self._cert_info()
        # 1.59.6: هشدارهای امنیتی تنظیمات (نمایش در صفحه)
        ps = getattr(self._server, "proxy_seen", None) if self._server else None
        cfg["proxy_seen"] = {"at": ps[0], "fwd": ps[1]} if ps else None
        cfg["broad_networks"] = self._broad_nets(cfg.get("allowed_networks") or [])
        cfg["host_now"] = WEB_HOST.get()
        from . import winsvc
        cfg["winfw"] = winsvc.fw_status(cfg.get("allowed_networks") or []) if winsvc.supported() and not self._demo else None
        return {"server": cfg}

    @staticmethod
    def _broad_nets(nets):
        """شبکه‌های مجاز خیلی باز (خالی = همه، یا رنجی بزرگ‌تر از /16)؛ loopback حساب نمی‌شود."""
        import ipaddress as _ip
        if not nets:
            return ["*"]
        out = []
        for n in nets:
            try:
                net = _ip.ip_network(str(n), strict=False)
            except ValueError:
                continue
            if not net.is_loopback and net.num_addresses > 65536:
                out.append(str(net))
        return out

    def _cert_info(self):
        from . import certs
        return certs.info()

    @_safe
    def server_cert_upload(self, files, password=""):
        """گواهی HTTPS شرکت (PFX/P12، یا PEM گواهی + کلید). فقط ادمین؛ بدون اجرای دوباره اعمال می‌شود.
        رمز کلید/PFX فقط برای باز کردن همین یک بار است و ذخیره نمی‌شود."""
        if not paths.is_server():
            raise ConnectorError("فقط در حالت سرور.")
        from . import certs
        from .wipe import overwrite
        if not isinstance(files, list) or not 1 <= len(files) <= 3:
            raise ConnectorError("یک یا دو فایل گواهی انتخاب کنید.")
        srcs = [Path(server_path(f)) for f in files]
        try:
            blobs = []
            for p in srcs:
                if not p.is_file() or p.stat().st_size > 1024 * 1024:
                    raise ConnectorError("فایل گواهی پیدا نشد یا بیش از حد بزرگ است.")
                blobs.append(atrest.read_bytes(p))
            try:
                inf, warns = certs.install(blobs, str(password or ""))
            except certs.CertError as e:
                raise ConnectorError(str(e))
        finally:
            for p in srcs:                 # فایل‌های آپلودشده (شامل کلید خصوصی) پاک می‌شوند
                try:
                    if p.exists():
                        overwrite(p)
                        p.unlink()
                except OSError:
                    pass
        if self._server is not None:
            self._server.reload_tls()
        self._store.add_history("security", "گواهی HTTPS", "ok", f"گواهی شرکت نصب شد: {inf['subject']} (تا {time.strftime('%Y-%m-%d', time.localtime(inf['not_after']))})")
        return {**self.server_config(), "warnings": warns}

    @_safe
    def server_cert_selfsigned(self):
        if not paths.is_server():
            raise ConnectorError("فقط در حالت سرور.")
        from . import certs
        certs.self_signed()
        if self._server is not None:
            self._server.reload_tls()
        self._store.add_history("security", "گواهی HTTPS", "ok", "گواهی خودساخته‌ی تازه جایگزین شد")
        return self.server_config()

    @_safe
    def server_save(self, cfg):
        if not paths.is_server():
            raise ConnectorError("فقط در حالت سرور.")
        import ipaddress as _ip
        from . import serverauth
        c, out = dict(cfg or {}), {}

        NAMES = {"session_timeout_minutes": "پایان نشست بعد از بی‌کاری (دقیقه)", "ad_session_hours": "حداکثر عمر نشست کاربران AD (ساعت)",
                 "lockout_threshold": "قفل پس از چند ورود ناموفق", "lockout_minutes": "مدت مسدود شدن بعد از ورود ناموفق (دقیقه)",
                 "port": "پورت HTTPS", "max_connections": "حداکثر اتصال هم‌زمان (کل)", "max_connections_per_ip": "حداکثر اتصال هم‌زمان هر IP"}

        def num(k, lo, hi):
            n = NAMES.get(k, k)       # 1.59.15 (U5): نام فیلد همان برچسب رابط، نه کلید فنی
            try:
                v = int(c[k])
            except (TypeError, ValueError):
                raise ConnectorError(f"مقدار «{n}» باید عدد باشد.")
            if not lo <= v <= hi:
                raise ConnectorError(f"مقدار «{n}» باید بین {lo} و {hi} باشد.")
            return v
        if "session_timeout_minutes" in c:
            out["session_timeout_minutes"] = num("session_timeout_minutes", 1, 1440)
        if "ad_session_hours" in c:
            out["ad_session_hours"] = num("ad_session_hours", 0, 168)
        if "lockout_threshold" in c:
            out["lockout_threshold"] = num("lockout_threshold", 0, 50)
        if "lockout_minutes" in c:
            out["lockout_minutes"] = num("lockout_minutes", 1, 1440)
        if "port" in c:
            out["port"] = num("port", 1, 65535)
        if "max_connections" in c:
            out["max_connections"] = num("max_connections", 10, 5000)
        if "max_connections_per_ip" in c:
            out["max_connections_per_ip"] = num("max_connections_per_ip", 4, 1000)
        if "bind" in c:
            b = str(c["bind"] or "").strip() or "0.0.0.0"  # nosec B104 — فقط مقدار پیش‌فرض فیلد bind؛ کاربر در تنظیمات تغییر می‌دهد
            try:
                if _ip.ip_address(b).version != 4:
                    raise ValueError
            except ValueError:
                raise ConnectorError("آدرس bind باید یک IPv4 باشد (0.0.0.0 = همه‌ی کارت‌های شبکه).")
            if b not in ("0.0.0.0", "127.0.0.1"):  # nosec B104 — مقایسه، نه bind
                import socket as _so
                t = _so.socket(_so.AF_INET, _so.SOCK_STREAM)
                try:
                    t.bind((b, 0))                 # آدرس باید روی همین سیستم باشد؛ وگرنه سرور دیگر بالا نمی‌آید
                except OSError:
                    raise ConnectorError(f"آدرس {b} روی کارت‌های شبکه‌ی این سیستم نیست.")
                finally:
                    t.close()
            out["bind"] = b
        if "allowed_networks" in c:
            nets = []
            for n in c["allowed_networks"] or []:
                n = str(n).split("#", 1)[0].strip()
                if not n:
                    continue
                try:
                    nets.append(str(_ip.ip_network(n, strict=False)))
                except ValueError:
                    raise ConnectorError(f"رنج نامعتبر: {n}")
            ip = WEB_IP.get()
            if nets and ip and not _ip.ip_address(ip).is_loopback and not any(_ip.ip_address(ip) in _ip.ip_network(n) for n in nets):
                raise ConnectorError(f"IP فعلی شما ({ip}) در رنج‌های مجاز نیست؛ با ذخیره‌ی این فهرست دسترسی خودتان قطع می‌شود.")
            out["allowed_networks"] = nets
        warns = []
        if "allowed_hosts" in c:
            out["allowed_hosts"], warns = self._check_hosts(c["allowed_hosts"])
        before = serverauth.config()
        serverauth.set_config(out)
        if self._server is not None:
            self._server.reload_cfg()
        restart = any(k in out and out[k] != before.get(k) for k in ("port", "bind"))
        self._store.add_history("security", "سرور", "ok", "تنظیمات سرور تغییر کرد" + ("؛ پورت/bind بعد از اجرای دوباره" if restart else ""))
        return {**self.server_config(), "restart": restart, "warnings": warns}

    def _check_hosts(self, raw):
        """1.59.6: «نام‌های مجاز» سرور: نام دامنه (نه IP)؛ نام فعلی مرورگر باید در فهرست باشد تا دسترسی خود ادمین قطع نشود."""
        import ipaddress as _ip
        from urllib.parse import urlsplit
        from .server import HOST_RE, LOCAL_NAMES, host_only
        hosts = []
        for h in raw if isinstance(raw, list) else str(raw or "").splitlines():
            h = str(h).split("#", 1)[0].strip()
            if not h:
                continue
            if "://" in h:
                h = urlsplit(h).netloc
            h = host_only(h.split("/", 1)[0])
            try:
                _ip.ip_address(h)
                raise ConnectorError(f"«{h}» یک IP است؛ در «نام‌های مجاز» فقط نام دامنه بنویسید (محدود کردن IP: «شبکه‌های مجاز»).")
            except ValueError:
                pass
            if h in LOCAL_NAMES:
                continue                       # localhost همیشه فقط از خود سیستم سرور مجاز است
            if not HOST_RE.match(h):
                raise ConnectorError(f"نام نامعتبر: {h}")
            if h not in hosts:
                hosts.append(h)
        if len(hosts) > 20:
            raise ConnectorError("حداکثر ۲۰ نام.")
        cur = WEB_HOST.get()
        if hosts and not WEB_LOCAL.get() and cur not in hosts:
            raise ConnectorError(f"این صفحه را با «{cur or '—'}» باز کرده‌اید که در فهرست نیست؛ با ذخیره‌ی آن دسترسی خودتان قطع می‌شود. "
                                 "اول با یکی از نام‌های فهرست وارد شوید یا آن را اضافه کنید.")
        warns = []
        names = [n.lower() for n in ((self._cert_info() or {}).get("names") or [])]

        def covered(h):
            return h in names or any(n.startswith("*.") and h.endswith(n[1:]) and h.count(".") == n.count(".") for n in names)
        miss = [h for h in hosts if not covered(h)]
        if miss:
            warns.append(f"گواهی فعلی شامل این نام‌ها نیست و مرورگر هشدار می‌دهد: {', '.join(miss)} — گواهی شرکت را برای همین نام بارگذاری کنید.")
        return hosts, warns

    @_safe
    def server_kill_session(self, session_id):
        if not paths.is_server():
            raise ConnectorError("فقط در حالت سرور.")
        if self._server is not None:
            self._server.drop_session(pid=str(session_id or ""))
        self._store.add_history("security", "سرور", "ok", "یک نشست توسط ادمین بسته شد")
        return self.server_config()

    @_safe
    def security_auto_lock(self, minutes):
        m = int(minutes or 0)
        if not 0 <= m <= 1440:
            raise ConnectorError("زمان قفل خودکار باید بین ۰ و ۱۴۴۰ دقیقه باشد.")
        self._settings.update({"security": {"auto_lock_minutes": m}})
        return {"security": self._sec_status()}

    def _sec_status(self):
        st = self._vault.status()
        if paths.is_server():
            from . import serverauth
            st.update(server=True, users_enabled=True, user_count=0, auto_lock_minutes=0, recovery=serverauth.recovery_status())
            return st
        st.update(users_enabled=self._vault.users_enabled(), user_count=len(self._vault.users()),
                  auto_lock_minutes=int(self._settings.get("security", "auto_lock_minutes", default=0) or 0),
                  recovery=self._vault.recovery_status(), data_dir=str(paths.data_dir()), sealed=atrest.sealed())
        return st

    # ------------------------------------------------------------ state
    @_safe
    def get_state(self, since=0):
        v = self._vault
        if v is not None and (v.ui_locked or not v.unlocked() or (v.users_enabled() and self._current_user() is None)):
            # صفحه‌ی قفل/ورود: فقط آنچه برای نمایش آن لازم است
            return {"events": [], "conn": {}, "last_check": None, "run": None, "last_run": None,
                    "counts": {}, "test_mode": True, "master": False, "jobs_on": 0, "demo": self._demo,
                    "version": __version__, "author": AUTHOR, "build": self._build_info(), "branding": self._branding(),
                    "security": self._sec_status(), "lang": self._settings.get("ui", "lang") or "en",
                    "me": None, "tools": [], "tools_enabled": []}
        run = self._worker.pipeline.current
        midnight = datetime.now().replace(hour=0, minute=0, second=0, microsecond=0).timestamp()
        counts = {"splunk": 0, "abuse": 0, "ban": 0, "ban_error": 0, "ticket": 0}
        for r in self._store.counts_since(midnight):
            if r["kind"] == "ban":
                if r["status"] == "ok":
                    counts["ban"] += r["n"]
                elif r["status"] == "error":
                    counts["ban_error"] += r["n"]
            elif r["kind"] in counts and r["status"] in ("ok", "warn"):
                counts[r["kind"]] += r["n"]
        counts.update(self._ip_counts())
        last = self._store.last_run()
        return {
            "events": self._events_for_me(self._worker.events_since(int(since or 0))),
            "conn": self._worker.conn_view(), "fg_devices": self._settings.fg_devices(), "last_check": self._worker.last_check,
            "run": run.to_dict(full=False) | {"approval": run.approval is not None} if run else None,
            "last_run": last, "counts": counts,
            "test_mode": self._settings.get("test_mode", default=True),
            "master": self._settings.get("automation", "master", default=False),
            "jobs_on": sum(1 for j in self._settings.get("jobs", default=[]) or [] if j.get("enabled")),
            "demo": self._demo, "version": __version__, "author": AUTHOR, "build": self._build_info(),
            "branding": self._branding(),
            "security": self._sec_status() if self._vault else None,
            "lang": self._settings.get("ui", "lang") or "en",
            "db": self._db_state(),
            "assets_pending": self._store.asset_pending_count() if self._asset_can_view() else 0,
            "sec_alerts": self._worker.seccheck.summary() if self._is_super() or (self._current_user() or {}).get("role") == "admin" else 0,
            **self._me(),
        }

    # 1.59.11: رخدادهای زنده‌ی get_state برای همه‌ی نشست‌ها یکی بود (نشت نام/IP هدف‌های شخصی دیگران و رخدادهای امنیتی
    # به کاربر بدون دسترسی). ادمین همه را می‌بیند؛ بقیه فقط رخداد بخش‌هایی که دسترسی دارند و هدف‌هایی که در mon_list می‌بینند.
    EV_SEC = ("run", "ban", "schedule", "import", "conn")

    def _events_for_me(self, evs):
        if not evs or self._mon_admin():
            return evs
        lv = self._levels()
        en = perms.enabled_features(self._settings)
        sec_ok = any(lv.get(k, "none") != "none" for k in dict(perms.SECTIONS).get("sec", []))   # 1.59.12: بیلد بدون امنیت
        mon_ok = "monitor" in en and lv.get("monitor", "none") != "none"
        vis = None
        out = []
        for e in evs:
            k = e.get("kind") or "app"
            if k == "app":
                ok = True
            elif k == "monitor":
                ok = mon_ok
                if ok and e.get("tid") is not None:
                    if vis is None:
                        vis = {t["id"] for t in self._store.mon_targets() if self._mon_visible(t)}
                    ok = e["tid"] in vis
                elif ok:
                    ok = lv.get("monitor.events", lv.get("monitor", "none")) != "none"
            elif k == "asset":
                ok = self._asset_can_view()
            else:
                ok = k in self.EV_SEC and sec_ok
            if ok:
                out.append({x: v for x, v in e.items() if x != "tid"})
        return out

    def _ip_counts(self):
        """شمارش‌های آدرس‌ها برای داشبورد. get_state هر ۱ تا ۲.۵ ثانیه صدا زده می‌شود؛ قبلاً هر بار کل جدول ips
        به dict تبدیل و قانون بلاک روی همه اجرا می‌شد (با ۵۰ هزار IP حدود ۰.۸ ثانیه CPU و قفل پایگاه داده).
        حالا فقط وقتی پایگاه داده، روز یا تنظیمات AbuseIPDB عوض شده دوباره حساب می‌شود."""
        from .pipeline import block_reason_v
        acfg = self._settings.get("abuseipdb") or {}
        today = datetime.now().strftime("%Y-%m-%d")
        key = (self._store.change_mark(), today, acfg.get("threshold"), bool(acfg.get("skip_whitelisted")))
        c = self._ipc_cache
        # هنگام اجرا پایگاه داده هر چند ثانیه تغییر می‌کند؛ آن موقع شمارش‌ها حداکثر هر ۱۰ ثانیه دوباره حساب می‌شوند (نه هر poll)
        cur = getattr(self._worker.pipeline, "current", None)
        busy = bool(cur and getattr(cur, "status", "") in ("running", "awaiting"))
        if c and (c[0] == key or (busy and c[0][1:] == key[1:] and time.time() - c[2] < IPC_TTL)):
            return dict(c[1])
        out = {"abuse_today": 0, "review_pending": 0, "unchecked": 0, "fw_pending": 0}
        for status, score, wl, fw, checked, review in self._store.ip_count_rows():
            if not status:
                out["unchecked"] += 1
            elif status == "ABUSE" and str(checked or "").startswith(today):
                out["abuse_today"] += 1
            if review == "pending":
                out["review_pending"] += 1
            if fw not in FW_DONE and block_reason_v(status, score, wl, acfg):
                out["fw_pending"] += 1
        self._ipc_cache = (key, out, time.time())
        return dict(out)

    _ipc_cache = None

    # ------------------------------------------------------------ branding / logo
    def _branding(self):
        b = self._settings.get("branding") or {}
        f = b.get("logo_file")
        b["logo_data"] = ""
        if f and (Path(str(f)).name != str(f) or str(f).startswith(".")):   # فقط نام فایل داخل پوشه‌ی branding
            f = ""
        if f:
            p = paths.data_dir() / "branding" / f
            if p.is_file():
                key = (str(p), p.stat().st_mtime)
                if key not in self._logo_cache:
                    mime = {".png": "image/png", ".svg": "image/svg+xml", ".ico": "image/x-icon",
                            ".jpg": "image/jpeg", ".jpeg": "image/jpeg", ".webp": "image/webp"}.get(p.suffix.lower(), "image/png")
                    self._logo_cache = {key: f"data:{mime};base64," + base64.b64encode(p.read_bytes()).decode()}
                b["logo_data"] = self._logo_cache[key]
        return b

    @_safe
    def set_logo(self, kind="logo", path=None):
        """kind: logo (نوار کناری، PNG/SVG/JPG/ICO) یا icon (آیکون پنجره، فقط ICO)."""
        if kind not in ("logo", "icon"):
            raise ConnectorError("نوع نامعتبر است.")
        path = server_path(path)
        if not path:
            if not self._window:
                raise ConnectorError("انتخاب فایل در این محیط در دسترس نیست.")
            import webview
            types = ("Icon (*.ico)",) if kind == "icon" else ("Images (*.png;*.svg;*.jpg;*.jpeg;*.webp;*.ico)",)
            res = self._window.create_file_dialog(webview.OPEN_DIALOG, allow_multiple=False, file_types=types)
            if not res:
                return {"cancelled": True}
            path = res[0] if isinstance(res, (list, tuple)) else res
        src = Path(path)
        ext = src.suffix.lower()
        allowed = (".ico",) if kind == "icon" else (".png", ".svg", ".jpg", ".jpeg", ".webp", ".ico")
        if ext not in allowed:
            raise ConnectorError("فرمت فایل مجاز نیست: " + "، ".join(allowed))
        if not src.is_file() or src.stat().st_size > 1024 * 1024:
            raise ConnectorError("فایل پیدا نشد یا بزرگ‌تر از ۱ مگابایت است.")
        d = paths.data_dir() / "branding"
        d.mkdir(exist_ok=True)
        for old in d.glob(f"{kind}.*"):
            old.unlink()
        dst = d / f"{kind}{ext}"
        from . import atrest
        dst.write_bytes(atrest.read_bytes(src))   # آپلود سرور رمزشده است؛ فایل ساده هم همان‌طور خوانده می‌شود
        self._settings.update({"branding": {f"{kind}_file": dst.name}})
        if kind == "icon" and self._window:
            from .winicon import apply_icon
            apply_icon(self._window, str(dst))
        return {"branding": self._branding()}

    @_safe
    def clear_logo(self, kind="logo"):
        if kind not in ("logo", "icon"):
            raise ConnectorError("نوع نامعتبر است.")
        d = paths.data_dir() / "branding"
        for old in d.glob(f"{kind}.*") if d.exists() else []:
            old.unlink()
        self._settings.update({"branding": {f"{kind}_file": ""}})
        return {"branding": self._branding()}

    # ------------------------------------------------------------ about
    @_safe
    def get_about(self):
        def ver(mod):
            try:
                return __import__(mod).__version__
            except Exception:
                return "—"
        return {"name": APP_NAME, "version": __version__, "author": AUTHOR, "license": "MIT",
                "contacts": [{"kind": k, "text": t, "url": u} for k, t, u in CONTACTS],
                "credit": "با کمک Claude (Anthropic) نوشته شده است",
                "python": platform.python_version(), "os": platform.platform(),
                "libs": {"pywebview": ver("webview"), "requests": ver("requests"), "cryptography": ver("cryptography")},
                "data_dir": str(paths.data_dir()), "build": self._build_info(), "repo": REPO_URL,
                "other_apps": [{"name": n, "desc": d, "url": u} for n, d, u in OTHER_APPS if str(u).startswith("https://")]}

    @staticmethod
    def _build_info():
        """1.56: نوع بیلد برای «درباره» — ماژول‌های داخل این نسخه و حالت اجرا."""
        from . import buildcfg
        b = buildcfg.info()
        b["titles"] = {"sec": "امنیت", "dev": "ارتباط با دستگاه‌ها", "monitor": "مانیتورینگ", "asset": "دارایی‌ها", "offline": "ابزارهای آفلاین"}
        return b

    # ------------------------------------------------------------ 1.33: به‌روزرسانی و آسیب‌پذیری (فقط ادمین)
    @_safe
    def about_security(self):
        sc = self._worker.seccheck
        d = sc.load()
        d.pop("notified", None)
        return {"state": d, "running": sc.running, "auto": sc.auto(), "every_hours": 24}

    @_safe
    def about_check(self):
        if not self._worker.seccheck.start(self._uname() or "user"):
            raise ConnectorError("بررسی در حال اجراست.")
        self._store.add_history("security", "به‌روزرسانی", "ok", "بررسی نسخه‌ی تازه و آسیب‌پذیری کتابخانه‌ها")
        return {}

    @_safe
    def about_auto_set(self, on):
        self._settings.update({"updates": {"auto": bool(on)}})
        self._store.add_history("security", "به‌روزرسانی", "ok",
                                "بررسی خودکار روزانه روشن شد" if on else "بررسی خودکار روزانه خاموش شد")
        return {"auto": bool(on)}

    @_safe
    def open_release(self):
        """صفحه‌ی انتشارهای مخزن رسمی در مرورگر پیش‌فرض (نشانی ثابت؛ هیچ نشانی از بیرون پذیرفته نمی‌شود)."""
        import webbrowser

        from .updates import RELEASES_PAGE
        webbrowser.open(RELEASES_PAGE)
        return {}

    # ------------------------------------------------------------ security
    @_safe
    def security_status(self):
        return {"security": self._sec_status()}

    @_safe
    def security_check_password(self, pw):
        return {"errors": check_password(pw or "", self._settings.get("security", "strong_policy", default=True))}

    @_safe
    def security_generate(self):
        strong = self._settings.get("security", "strong_policy", default=True)
        while True:
            pw = pysecrets.token_urlsafe(36)
            if not check_password(pw, strong):
                return {"password": pw}
            pw = pw[:-2] + "7!"
            if not check_password(pw, strong):
                return {"password": pw}

    @_safe
    def security_setup(self, mode, password="", remember=False):
        self._vault.setup(mode, password or "", bool(remember))
        self._worker.emit("ok", {"simple": "حالت ساده فعال شد", "password": "رمز اصلی تنظیم شد"}.get(mode, mode), "security")
        self._worker.request_check()
        return {"security": self._sec_status()}

    @_safe
    def security_unlock(self, password, username=""):
        t0 = time.time()
        wait = int(self._unlock_until - t0)
        if wait > 0:
            raise VaultError(f"به‌خاطر تلاش‌های ناموفق پشت‌سرهم، {wait} ثانیه‌ی دیگر دوباره امتحان کنید.")
        try:
            if self._vault.users_enabled():
                rec = self._vault.unlock_user(username, password or "")
                items = [{**x, "last_login": time.time()} if x["username"] == rec["username"] else x for x in self._vault.users()]
                self._settings.set_users(items)
                self._user = self._vault.find_user(rec["username"])
            else:
                self._vault.unlock(password or "")
        except VaultError:
            time.sleep(max(0.0, 1.0 - (time.time() - t0)))  # کند کردن حدس زدن
            self._unlock_fails += 1
            n = self._unlock_fails
            self._store.add_history("security", "باز کردن قفل", "error", f"رمز اشتباه ({n} بار پشت‌سرهم)"
                                    + (f" — نام کاربری: {str(username)[:40]}" if username else ""))
            if n >= UNLOCK_FREE_TRIES:
                secs = min(UNLOCK_MAX_WAIT, 30 * 2 ** (n - UNLOCK_FREE_TRIES))
                self._unlock_until = time.time() + secs
                raise VaultError(f"رمز اشتباه است. به‌خاطر {n} تلاش ناموفق پشت‌سرهم، {secs} ثانیه صبر کنید.")
            raise
        if self._unlock_fails:
            self._store.add_history("security", "باز کردن قفل", "ok", f"باز شد، پس از {self._unlock_fails} تلاش ناموفق")
        self._unlock_fails, self._unlock_until = 0, 0.0
        self._last_act = time.time()
        self._worker.emit("ok", "قفل برنامه باز شد" + (f" ({self._user['username']})" if self._user else ""), "security")
        if self._user:
            self._store.add_history("security", "ورود", "ok", f"{self._user['username']} وارد شد", user=self._user["username"])
        self._worker.request_check()
        return {"security": self._sec_status()}

    @_safe
    def security_lock(self, full=False):
        if paths.is_server():
            if not full:   # خروج از حساب: فقط همین نشست
                self._term.close_all(self._uname())
                self._xfer.close_all(self._uname())
                if self._server is not None:
                    self._server.drop_session(sid=WEB_SID.get())
                return {"logout": True}
            if (self._current_user() or {}).get("role") != "admin":
                raise VaultError("قفل کامل فقط برای ادمین است.")
            self._store.add_history("security", "سرور", "warn", "قفل کامل: کارها متوقف و کلیدها از حافظه پاک شد")
            self._term.close_all()
            self._xfer.close_all()
            srv = self._server
            threading.Thread(target=lambda: (time.sleep(0.5), srv.tear_down()), daemon=True).start()
            return {"logout": True}
        if full and self._user and self._user.get("role") != "admin":
            raise VaultError("قفل کامل فقط برای ادمین است.")
        self._vault.lock(bool(full))
        self._term.close_all()
        self._xfer.close_all()
        self._user = None
        if full:
            self._worker.pipeline.cancel()
            self._worker.emit("warn", "برنامه کامل قفل شد؛ کارهای خودکار تا وارد کردن رمز اجرا نمی‌شوند", "security")
        else:
            self._worker.emit("info", "رابط برنامه قفل شد؛ کارهای خودکار در پس‌زمینه ادامه دارند", "security")
        return {"security": self._sec_status()}

    def _verify_current(self, current):
        if self._vault.users_enabled():
            self._pw_attempt(lambda: bool(self._user) and self._vault.verify_user(self._user["username"], current or ""))
            return
        if self._vault.mode == "password":
            self._pw_attempt(lambda: bool(current) and hmac.compare_digest(derive_key(current, self._vault._salt), self._vault._key))

    @_safe
    def security_change(self, mode, password="", remember=False, current=""):
        self._verify_current(current)
        self._vault.change(mode, password or "", bool(remember))
        self._worker.emit("ok", "تنظیمات امنیتی تغییر کرد؛ همه‌ی اسرار با کلید جدید دوباره رمز شدند", "security")
        return {"security": self._sec_status()}

    @_safe
    def security_set_remember(self, on, current=""):
        if on:
            self._verify_current(current)
        self._vault.set_remember(bool(on))
        return {"security": self._sec_status()}

    @_safe
    def security_policy(self, strong):
        self._settings.update({"security": {"strong_policy": bool(strong)}})
        return {"security": self._sec_status()}

    # ------------------------------------------------------------ کد بازیابی رمز (1.27.8)
    @_safe
    def security_recovery_create(self, current=""):
        """کد بازیابی تازه (کد قبلی باطل). فقط ادمین، با رمز خودش. کد فقط در همین پاسخ است."""
        import socket
        from . import recovery as rc
        if paths.is_server():
            from . import serverauth
            me = self._current_user() or {}
            if me.get("role") != "admin":
                raise VaultError("ساخت کد بازیابی فقط برای ادمین است.")
            rec = serverauth.find(serverauth.load(), me.get("username", "")) or {}
            if rec.get("source") != "ad":
                self._pw_attempt(lambda: serverauth.verify(me["username"], current or ""))
            code = serverauth.recovery_create(self._server.master)
            where = f"سرور AutoKRP ({socket.gethostname()}) — رمز ادمین‌های محلی"
        else:
            if self._vault.mode != "password":
                raise VaultError("کد بازیابی فقط در حالت «رمز اصلی» معنا دارد.")
            self._verify_current(current)
            code = self._vault.recovery_create()
            where = f"AutoKRP روی {socket.gethostname()}" + (" — رمز ادمین‌ها" if self._vault.users_enabled() else " — رمز اصلی")
        self._store.add_history("security", "کد بازیابی", "ok", "کد بازیابی تازه ساخته شد (کد قبلی دیگر کار نمی‌کند)")
        return {"code": code, "file": rc.file_text(code, where), "filename": "AutoKRP-recovery-code.txt", "security": self._sec_status()}

    @_safe
    def security_recover(self, code, new_password, username=""):
        """کلاینت، صفحه‌ی قفل/ورود: کد بازیابی ← رمز تازه (حالت تک‌رمزی: رمز اصلی؛ با کاربران: رمز یک ادمین) و کد تازه.
        حالت سرور از /auth/recover (پیش از ورود)."""
        import socket
        from . import recovery as rc
        if paths.is_server():
            raise VaultError("در حالت سرور از صفحه‌ی ورود ← «رمز را فراموش کرده‌ام» استفاده کنید.")
        v = self._vault
        if v.mode != "password" or not v.recovery_status()["has"]:
            raise VaultError("برای این برنامه کد بازیابی ساخته نشده است.")
        t0 = time.time()
        wait = int(self._unlock_until - t0)
        if wait > 0:
            raise VaultError(f"به‌خاطر تلاش‌های ناموفق پشت‌سرهم، {wait} ثانیه‌ی دیگر دوباره امتحان کنید.")
        strong = self._settings.get("security", "strong_policy", default=True)
        errs = check_password(new_password or "", strong)
        if errs:
            raise VaultError("رمز تازه شرایط لازم را ندارد: " + "، ".join(errs))
        target = None
        if v.users_enabled():
            target = v.find_user(username)
            if target is None or target.get("role") != "admin" or target.get("disabled"):
                target = False
        try:
            key = v.recovery_open(code)
            if target is False:
                raise VaultError("کد بازیابی یا نام کاربری ادمین درست نیست.")
        except VaultError:
            time.sleep(max(0.0, 1.0 - (time.time() - t0)))
            self._unlock_fails += 1
            n = self._unlock_fails
            self._store.add_history("security", "کد بازیابی", "error", f"کد بازیابی اشتباه ({n} بار پشت‌سرهم)")
            if n >= UNLOCK_FREE_TRIES:
                secs = min(UNLOCK_MAX_WAIT, 30 * 2 ** (n - UNLOCK_FREE_TRIES))
                self._unlock_until = time.time() + secs
            raise VaultError("کد بازیابی یا نام کاربری ادمین درست نیست." if v.users_enabled() else "کد بازیابی درست نیست.")
        self._unlock_fails = 0
        with v._lock:
            if v._key is not None:
                if not hmac.compare_digest(key, v._key):
                    raise VaultError("کد بازیابی با فایل اسرار نمی‌خواند.")
                v.ui_locked = False
            else:
                v._open(key)
            if target:
                rec = v.rewrap(target, new_password)
                self._save_users([rec if x["username"] == target["username"] else x for x in v.users()])
                self._user = v.find_user(target["username"])
                who = f"رمز ادمین «{target['username']}»"
            else:
                v.change("password", new_password, bool(self._settings.get("security", "remember", default=False)))
                who = "رمز اصلی"
        new_code = v.recovery_create()                  # کد استفاده‌شده باطل
        self._store.add_history("security", "کد بازیابی", "warn", f"{who} با کد بازیابی عوض شد؛ کد بازیابی تازه ساخته شد")
        self._worker.emit("warn", f"{who} با کد بازیابی عوض شد", "security")
        self._worker.request_check()
        where = f"AutoKRP روی {socket.gethostname()}" + (" — رمز ادمین‌ها" if v.users_enabled() else " — رمز اصلی")
        return {"code": new_code, "file": rc.file_text(new_code, where), "filename": "AutoKRP-recovery-code.txt",
                "security": self._sec_status()}

    def _pw_attempt(self, ok_fn, msg="رمز فعلی اشتباه است."):
        """بررسی رمز فعلی در کارهای حساس (پاک‌سازی کامل، تغییر رمز/حالت): حداکثر ۵ اشتباه در ۱۵ دقیقه برای هر کاربر.
        1.27.7: قبلاً بدون سقف بود و با نشست دزدیده‌شده می‌شد رمز فعلی را حدس زد."""
        key, now = (self._current_user() or {}).get("username", "") or "-", time.time()
        allf = getattr(self, "_pw_fails", {})
        fails = [t for t in allf.get(key, []) if now - t < 900]
        if len(fails) >= 5:
            raise VaultError("تلاش‌های اشتباه زیاد بود؛ ۱۵ دقیقه‌ی دیگر دوباره امتحان کنید.")
        if not ok_fn():
            allf[key] = fails + [now]
            self._pw_fails = allf
            if len(fails) >= 2:
                self._store.add_history("security", "رمز", "warn", "رمز فعلی چند بار اشتباه وارد شد")
            raise VaultError(msg)
        allf.pop(key, None)
        self._pw_fails = allf

    @_safe
    def security_reset(self, confirm, password=""):
        """پاک‌سازی کامل: همه‌ی داده‌ها، تنظیمات، اسرار، نسخه‌های کانفیگ، تاریخچه و لاگ‌ها. سپس برنامه بسته می‌شود.
        1.27.7: از داخل برنامه (کاربر وارد شده) فقط ادمین و با رمز خودش؛ از صفحه‌ی قفل (رمز فراموش‌شده) مثل قبل."""
        if (confirm or "").strip().upper() != "RESET":
            raise VaultError("برای پاک کردن، کلمه‌ی RESET را دقیق تایپ کنید.")
        if paths.is_server():
            from . import serverauth
            me = self._current_user() or {}
            if me.get("role") != "admin" or not WEB_LOCAL.get():
                raise VaultError("در حالت سرور، پاک‌سازی کامل فقط برای ادمین و فقط از خود سیستم سرور (localhost) ممکن است.")
            rec = serverauth.find(serverauth.load(), me.get("username", "")) or {}
            if rec.get("source") != "ad":            # رمز کاربر AD را خود AD بررسی می‌کند (ورود همین نشست)
                self._pw_attempt(lambda: serverauth.verify(me["username"], password or ""), "برای پاک‌سازی کامل، رمز خودتان را درست وارد کنید.")
        else:
            # 1.27.8 (تصمیم کاربر): RESET فقط از داخل برنامه؛ از صفحه‌ی قفل/ورود هرگز (تا کسی بدون رمز خراب‌کاری نکند).
            # رمز فراموش‌شده ← کد بازیابی؛ اگر آن هم نیست ← بستن برنامه و پاک کردن دستی پوشه‌ی داده.
            v = self._vault
            if v is None or not v.unlocked() or v.ui_locked:
                raise VaultError("پاک‌سازی کامل فقط از داخل برنامه (پس از ورود) ممکن است.")
            msg = "برای پاک‌سازی کامل، رمز خودتان را درست وارد کنید."
            if v.users_enabled():
                u = self._current_user()
                if u is None:
                    raise VaultError("پاک‌سازی کامل فقط از داخل برنامه (پس از ورود) ممکن است.")
                if u.get("role") != "admin":
                    raise VaultError("پاک‌سازی کامل فقط برای ادمین است.")
                self._pw_attempt(lambda: v.verify_user(u["username"], password or ""), msg)
            elif v.mode == "password":
                self._pw_attempt(lambda: v.verify_master(password or ""), msg)
        import logging as _lg
        import threading as _th
        from . import wipe
        root = paths.data_dir()   # در حالت Demo فقط داده‌ی Demo؛ در حالت عادی کل پوشه (شامل Demo)
        log.warning("factory reset requested")
        self._worker.stop(wait=10)
        try:
            n = self._store.wipe_backend()      # MySQL: جدول‌های AutoKRP حذف می‌شوند
            if n:
                log.warning("factory reset: %d MySQL tables dropped", n)
        except Exception as e:
            log.error("factory reset: dropping MySQL tables failed: %s", e)
        self._vault.forget()
        self._store.close()
        from . import atrest
        atrest.forget()
        for h in list(_lg.getLogger().handlers):
            if isinstance(h, _lg.FileHandler):
                h.close()
                _lg.getLogger().removeHandler(h)
        if paths.is_server() and self._server is not None:
            self._server.sessions.clear()
        task_left = False
        if paths.is_server() and not paths.is_demo():
            # 1.26.2: تسک «اجرای خودکار با روشن شدن ویندوز» هم حذف شود (داده‌ای ندارد و بعد از RESET کاری نمی‌کند،
            # ولی نباید باقی بماند). حذف آن دسترسی Administrator می‌خواهد؛ بدون آن فقط به کاربر گفته می‌شود.
            try:
                from . import winsvc
                if winsvc.supported() and winsvc.installed():
                    if winsvc.is_admin():
                        winsvc.remove()
                    else:
                        task_left = True
            except Exception as e:  # noqa — پاک‌سازی داده نباید به‌خاطر تسک متوقف شود
                log.error("factory reset: removing autostart task failed: %s", e)
                task_left = True
        left = wipe.wipe_dir(root)
        if not paths.is_demo():
            paths.clear_location()          # 1.26.2: اجرای بعدی دوباره پوشه‌ی داده را می‌پرسد
        self._wiped = True
        if paths.is_server():   # سرور بعد از پاک‌سازی بسته می‌شود؛ اجرای بعدی از صفر
            def _exit():
                time.sleep(3)
                os._exit(0)
            _th.Thread(target=_exit, daemon=True).start()
            return {"wiped": True, "left": left[:20], "closing": True, "task_left": task_left}
        if self._window:
            def _close():
                time.sleep(4)
                try:
                    self._window.destroy()
                except Exception:
                    pass
            _th.Thread(target=_close, daemon=True).start()
        return {"wiped": True, "left": left[:20], "closing": bool(self._window)}

    # ------------------------------------------------------------ settings export / import (بدون اسرار)
    def _export_settings_dict(self):
        """تنظیمات بدون اسرار (همان خروجی «خروجی تنظیمات»؛ 1.41: در بسته‌ی پیکربندی هم)."""
        data = self._settings.public()
        for c in ("splunk", "abuseipdb", "fortigate", "redmine"):
            for k in list(data.get(c, {})):
                if k.startswith("has_"):
                    del data[c][k]
        data.pop("security", None)
        if isinstance(data.get("events"), dict):       # 1.41.1: community‌های Trap هم راز است
            data["events"] = {k: v for k, v in data["events"].items() if k != "communities"}
        return data

    @_safe
    def export_settings(self):
        data = {"autokrp_settings": 1, "version": __version__, "settings": self._export_settings_dict()}
        name = f"autokrp_settings_{datetime.now():%Y%m%d_%H%M}.json"
        if self._window:
            import webview
            res = self._window.create_file_dialog(webview.SAVE_DIALOG, save_filename=name, file_types=("JSON (*.json)",))
            if not res:
                return {"cancelled": True}
            path = res[0] if isinstance(res, (list, tuple)) else res
        else:
            d = paths.data_dir() / "exports"
            d.mkdir(exist_ok=True)
            path = str(d / name)
        Path(path).write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
        return {"path": path}

    @_safe
    def import_settings(self, path=None):
        path = server_path(path)
        if not path:
            if not self._window:
                raise ConnectorError("انتخاب فایل در این محیط در دسترس نیست.")
            import webview
            res = self._window.create_file_dialog(webview.OPEN_DIALOG, file_types=("JSON (*.json)",))
            if not res:
                return {"cancelled": True}
            path = res[0] if isinstance(res, (list, tuple)) else res
        try:
            from . import atrest
            raw = json.loads(atrest.read_text(path, "utf-8-sig"))
        except (OSError, ValueError) as e:
            raise ConnectorError(f"فایل تنظیمات خوانده نشد: {e}")
        if not isinstance(raw, dict) or raw.get("autokrp_settings") != 1 or not isinstance(raw.get("settings"), dict):
            raise ConnectorError("این فایل خروجی تنظیمات AutoKRP نیست.")
        self._import_settings_dict(raw["settings"])
        self._store.add_history("security", "تنظیمات", "ok", f"ورود تنظیمات از فایل {Path(str(path)).name}")
        return {"settings": self._settings.public()}

    def _import_settings_dict(self, patch):
        """همان بررسی‌های «ذخیره‌ی تنظیمات»؛ هیچ رازی وارد نمی‌شود. خطا = ConnectorError."""
        patch = dict(patch)
        # 1.27.7: همان کلیدهایی که «ذخیره‌ی تنظیمات» هم نمی‌پذیرد (ad و events فقط از متدهای خودشان با اعتبارسنجی)
        for k in ("security", "secrets", "has_password", "users", "server", "ui_users", "jobs", "ssh_schedules", "fbackup_jobs", "ad", "events", "access"):
            patch.pop(k, None)
        from .settings import SECRET_KEYS
        for c, keys in SECRET_KEYS.items():          # هیچ رازی از فایل وارد نمی‌شود (notify هم)
            for k in keys:
                (patch.get(c) or {}).pop(k, None) if isinstance(patch.get(c), dict) else None
        if isinstance(patch.get("branding"), dict):  # نام فایل لوگو/آیکون فقط از set_logo (جلوگیری از خواندن فایل دلخواه)
            for k in ("logo_file", "icon_file", "logo_data"):
                patch["branding"].pop(k, None)
        for k in ("terms", "tools_enabled", "audit"):   # 1.41: پذیرش متن و بخش‌های فعال؛ 1.46: مقصد لاگ ممیزی (فقط ادمین اصلی از audit_cfg_save)
            patch.pop(k, None)
        self._validate(patch)                        # همان بررسی‌های «ذخیره‌ی تنظیمات»
        self._check_secret_dest(patch)               # تغییر مقصد اتصال بدون وارد کردن دوباره‌ی راز رد می‌شود
        self._settings.update(patch)
        return True

    # ------------------------------------------------------------ 1.41: بسته‌ی پیکربندی کامل (بدون اسرار)
    @_safe
    def cfg_export(self):
        from . import cfgpack
        self._need_super()
        pkg = cfgpack.build(self)
        name = f"autokrp_config_{datetime.now():%Y%m%d_%H%M}.json"
        data = json.dumps(pkg, ensure_ascii=False, indent=1).encode("utf-8")
        n = {c: len(pkg.get(c) or []) for c in cfgpack.CATS}
        self._store.add_history("security", "بسته‌ی پیکربندی", "ok", "خروجی بسته‌ی پیکربندی (بدون رمز و توکن): "
                                + "، ".join(f"{cfgpack.CAT_TITLES[c]} {v}" for c, v in n.items() if v))
        return self._save_bytes(name, ".json", data)

    def _cfg_read(self, path):
        from . import atrest, cfgpack
        path = server_path(path)
        if not path:
            if not self._window:
                raise ConnectorError("انتخاب فایل در این محیط در دسترس نیست.")
            import webview
            res = self._window.create_file_dialog(webview.OPEN_DIALOG, file_types=("JSON (*.json)",))
            if not res:
                return None, None
            path = res[0] if isinstance(res, (list, tuple)) else res
        try:
            if Path(path).stat().st_size > cfgpack.MAX_BYTES:
                raise ConnectorError("فایل بزرگ‌تر از حد مجاز (۵۰ مگابایت) است.")
            raw = json.loads(atrest.read_text(path, "utf-8-sig"))
            return path, cfgpack.load(raw)
        except cfgpack.PackError as e:
            raise ConnectorError(str(e))
        except (OSError, ValueError) as e:
            raise ConnectorError(f"فایل خوانده نشد: {e}")

    @_safe
    def cfg_import_preview(self, path=None):
        from . import cfgpack
        self._need_super()
        path, pkg = self._cfg_read(path)
        if pkg is None:
            return {"cancelled": True}
        return {"file": str(path), **cfgpack.preview(self, pkg)}     # «path» در حالت سرور به دانلود تبدیل می‌شد

    @_safe
    def cfg_import_apply(self, path, cats=None, with_settings=False):
        """with_settings: true/false یا فهرست بخش‌های تنظیمات (cfgpack.SET_SECTIONS)."""
        from . import cfgpack
        self._need_super()
        if not self._vault.unlocked():
            raise VaultError("برنامه قفل است.")
        path, pkg = self._cfg_read(path)
        if pkg is None:
            raise ConnectorError("فایل انتخاب نشد.")
        allc = list(cfgpack.CATS) + [x[0] for x in cfgpack.LISTS]
        cats = [c for c in (cats or allc) if c in allc]
        ws = [str(x) for x in with_settings][:20] if isinstance(with_settings, list) else bool(with_settings)
        out = cfgpack.apply(self, pkg, cats, ws)
        tot = sum(v["added"] for v in out["result"].values())
        self._store.add_history("security", "بسته‌ی پیکربندی", "ok" if not out["errors"] else "failed",
                                f"ورود بسته‌ی پیکربندی از {Path(str(path)).name}: {tot} مورد افزوده شد، "
                                f"{sum(v['skipped'] for v in out['result'].values())} مورد هم‌نام رد شد، {len(out['errors'])} خطا")
        return out

    @_safe
    def get_run(self, run_id=None, have=None):
        """have: امضای فهرست‌هایی که رابط از قبل دارد. فهرست‌ها (رکوردهای AbuseIPDB، برنامه‌ی FortiGate، …) با هزاران IP
        چند مگابایت‌اند و رابط هر ثانیه poll می‌کند؛ قبلاً هر بار کامل فرستاده می‌شدند (در دسکتاپ هر بار به‌صورت متن
        اسکریپت به WebView2، که حافظه‌ی آن را تا چند گیگابایت بالا برد). حالا فقط وقتی عوض شده‌اند، و در حین اجرا حداکثر
        هر RUN_LISTS_SECS ثانیه یک بار."""
        run = self._worker.pipeline.current
        if not run or (run_id and run.id != run_id):
            return {"run": None}
        d = run.to_dict()
        sig = _lists_sig(d)
        d["lists_sig"] = sig
        key = (run.id, self._uname())
        now = time.monotonic()
        if have and (have == sig or (run.status == "running" and now - self._run_sent.get(key, 0) < RUN_LISTS_SECS)):
            d.pop("lists", None)
            d["lists_same"] = True
            d["lists_sig"] = have                 # همان نسخه‌ی رابط (در حین اجرا چند ثانیه بعد نسخه‌ی تازه)
            if d.get("approval"):                 # پیش‌نمایش تأیید (برنامه‌ی هزاران IP) هم همان قبلی است؛ id در امضاست
                d["approval"] = {k: v for k, v in d["approval"].items() if k != "preview"} | {"same": True}
        else:
            self._run_sent = {k: v for k, v in self._run_sent.items() if k[0] == run.id}
            self._run_sent[key] = now
        return {"run": d}

    _run_sent = {}

    # ------------------------------------------------------------ settings
    @_safe
    def get_settings(self):
        v = self._vault
        if v is not None and (v.ui_locked or not v.unlocked() or (v.users_enabled() and self._current_user() is None)):
            pub = self._settings.public()   # پیش از ورود: فقط ظاهر برنامه
            return {"settings": {k: pub.get(k) for k in ("ui", "branding", "theme")}, "paths": {}, "template_vars": [], "limited": True}
        pub = self._settings.public()
        u = self._current_user()
        mine = (pub.get("ui_users") or {}).get((u or {}).get("username", "").lower()) if u else None
        pub.pop("ui_users", None)
        if mine:                                      # ترجیحات نمایش همین کاربر (زبان، ستون‌ها، تقویم)
            pub["ui"] = {**(pub.get("ui") or {}), **mine}
        if u and u.get("role") != "admin":
            return {"settings": self._limited_settings(pub), "paths": {}, "template_vars": [], "limited": True}
        return {"settings": pub, "paths": {"data": str(paths.data_dir()),
                                           "logs": str(paths.logs_dir()),
                                           "runs": str(paths.runs_dir())},
                "log_status": atrest.log_status(),
                "template_vars": rm.TEMPLATE_VARS}

    @staticmethod
    def _limited_settings(pub):
        """غیرادمین: فقط آنچه صفحه‌های غیرتنظیمات لازم دارند؛ نه آدرس سرورها، یوزرها، گیرنده‌های ایمیل،
        متن کوئری‌ها، اسکریپت‌ها و کارها."""
        a = pub.get("automation") or {}
        sp = pub.get("splunk") or {}
        sc = pub.get("scan") or {}
        return {
            "ui": pub.get("ui") or {}, "branding": pub.get("branding") or {}, "theme": pub.get("theme"),
            "test_mode": pub.get("test_mode"), "tools_enabled": pub.get("tools_enabled") or {},
            "automation": {"master": bool(a.get("master")),
                           "retry_errors": {"enabled": bool((a.get("retry_errors") or {}).get("enabled"))},
                           "backup": {"enabled": bool((a.get("backup") or {}).get("enabled"))}},
            "splunk": {"earliest": sp.get("earliest", ""), "latest": sp.get("latest", ""),
                       "queries": [{k: q.get(k) for k in ("id", "name", "earliest", "latest")} for q in sp.get("queries") or []]},
            "dns": {"concurrency": (pub.get("dns") or {}).get("concurrency", 20)},
            "scan": {k: sc.get(k) for k in ("allowed_networks", "max_hosts", "workers", "timeout")},
            "intel": {k: bool((pub.get("intel") or {}).get(k, k == "feed_enabled")) for k in ("feed_enabled", "local_enabled")},
            "backup": {}, "notify": {}, "fortigate": {}, "abuseipdb": {},
            # 1.28: تسک‌های FortiGate (گام‌ها قابل دیدن برای اپراتور؛ رازی در آن‌ها نیست)
            "fg_scenarios": pub.get("fg_scenarios") or [],
            "redmine": {"templates": [{"id": t.get("id"), "name": t.get("name")} for t in (pub.get("redmine") or {}).get("templates") or []],
                        "default_template": (pub.get("redmine") or {}).get("default_template", "")},
        }

    @_safe
    def save_settings(self, patch):
        before_master = self._settings.get("automation", "master", default=False)
        before_daily = self._settings.get("automation", "daily", "enabled", default=False)
        patch = dict(patch or {})
        patch.pop("security", None)   # فقط از متدهای security_* تغییر می‌کند
        patch.pop("ad", None)         # فقط از server_ad_save (با اعتبارسنجی)
        patch.pop("events", None)     # فقط از mon_events_cfg_save
        patch.pop("access", None)     # 1.32: گروه‌های دسترسی فقط از access_* (ادمین اصلی)
        patch.pop("audit", None)      # 1.46: ارسال لاگ ممیزی فقط از audit_cfg_save (ادمین اصلی)
        if isinstance(patch.get("branding"), dict):
            for k in ("logo_file", "icon_file", "logo_data"):
                patch["branding"].pop(k, None)
        self._validate(patch or {})
        self._check_secret_dest(patch)
        before_ign = self._settings.get("fortigate", "ignore_networks", default=[])
        added = self._settings.update(patch or {})
        if added or self._settings.get("fortigate", "ignore_networks", default=[]) != before_ign:
            self._cleanup_excluded()
        if added:
            self._store.add_history("security", "رنج‌های مستثنا", "ok", "IP سرورهای برنامه اضافه شد: " + "، ".join(added))
        self._after_auto_change(before_master, before_daily)
        self._apply_enabled()
        self._worker.request_check()
        return {"settings": self._settings.public()}

    def _apply_enabled(self):
        """1.39: بخش خاموش در «ابزارهای فعال» واقعاً متوقف شود (نه فقط پنهان). مانیتورینگ و Trap/Syslog در حلقه‌ی خودش
        (monitor._active و _events_tick)، زمان‌بندی‌ها در worker؛ اینجا نشست‌های باز همه‌ی کاربران بسته می‌شوند."""
        on = perms.enabled_keys(self._settings)
        stopped = []
        try:
            if "term" not in on:
                n = sum(1 for x in list(self._term.sessions.values()) if not x.closed)
                self._term.close_all()
                if n:
                    stopped.append("ترمینال")
            if "term.xfer" not in on and self._xfer.close_conns():
                stopped.append("انتقال فایل")
            if "term.tftp" not in on and self._xfer.tftp:
                self._xfer.tftp_stop(None)
                stopped.append("سرور TFTP")
        except Exception:  # noqa — بستن نشست نباید ذخیره‌ی تنظیمات را خراب کند
            log.exception("apply enabled")
        if stopped:
            self._store.add_history("security", "بخش‌های فعال", "ok", "خاموش و متوقف شد: " + "، ".join(stopped))

    def _check_secret_dest(self, patch):
        """تغییر مقصد اتصال (آدرس/هاست/پورت) بدون وارد کردن دوباره‌ی توکن/رمز ذخیره‌شده پذیرفته نمی‌شود؛
        وگرنه با عوض کردن آدرس، راز ذخیره‌شده به سرور دیگری فرستاده می‌شد."""
        from .settings import SECRET_KEYS
        for conn, keys in SECRET_KEYS.items():
            sub = patch.get(conn)
            if not isinstance(sub, dict):
                continue
            saved = self._settings.get(conn) or {}
            moved = [k for k in ("address", "host", "port") if k in sub and str(saved.get(k) or "").strip()
                     and str(sub.get(k) or "").strip() != str(saved.get(k) or "").strip()]
            if not moved:
                continue
            stored = [k for k in keys if self._settings.secret(conn, k)]
            missing = [k for k in stored if not sub.get(k)]
            if missing:
                title = {"splunk": "Splunk", "abuseipdb": "AbuseIPDB", "fortigate": "FortiGate", "redmine": "Redmine",
                         "notify": "SMTP"}.get(conn, conn)
                raise ConnectorError(f"{title}: مقصد اتصال عوض شده است؛ "
                                     f"{'، '.join({'token': 'توکن', 'extra_tokens': 'کلیدهای اضافه'}.get(k, 'پسورد') for k in missing)} را دوباره وارد کنید "
                                     "(یا با «پاک» حذفش کنید).")

    def _validate(self, p):
        for k in ("poll_minutes", "max_age_hours"):
            if k in p:
                try:
                    if float(p[k]) <= 0:
                        raise ValueError
                except (TypeError, ValueError):
                    raise ConnectorError("فاصله‌ی بررسی و حداکثر قدمت باید عدد مثبت باشند.")
        ab = p.get("abuseipdb")
        if isinstance(ab, dict) and ("export_dir" in ab or "export_enabled" in ab):   # 1.28: خروجی بی‌رمز AbuseIPDB
            cur = self._settings.get("abuseipdb") or {}
            on = bool(ab.get("export_enabled", cur.get("export_enabled")))
            d = str(ab.get("export_dir", cur.get("export_dir")) or "").strip()
            ab["export_dir"] = d
            if on:
                if not d or not os.path.isabs(d):
                    raise ConnectorError("AbuseIPDB: مسیر کامل پوشه‌ی خروجی بی‌رمز را وارد کنید (مثلاً D:\\SOC\\abuse).")
                if not os.path.isdir(d):
                    raise ConnectorError(f"AbuseIPDB: پوشه‌ی «{d}» وجود ندارد.")
                if Path(d).resolve() == paths.data_dir().resolve() or paths.data_dir().resolve() in Path(d).resolve().parents:
                    raise ConnectorError("AbuseIPDB: پوشه‌ی خروجی بی‌رمز نباید داخل پوشه‌ی داده‌های برنامه باشد.")
        from . import banrules            # 1.54: مدت بلاک به روز و قاعده‌های مدت بلاک
        from .settings import FG_EXTRA
        try:
            for conn in ("fortigate",) + FG_EXTRA:
                sub = p.get(conn)
                if isinstance(sub, dict) and "ban_days" in sub:
                    sub["ban_days"] = banrules.clean_days(sub["ban_days"], "مدت بلاک پیش‌فرض")
            fgp = p.get("fortigate")
            if isinstance(fgp, dict) and "ban_rules" in fgp:
                fgp["ban_rules"] = banrules.clean(fgp["ban_rules"])
                if fgp["ban_rules"] != (self._settings.get("fortigate", "ban_rules", default=[]) or []):
                    self._store.add_history("security", "FortiGate", "ok", f"قاعده‌های مدت بلاک تغییر کرد ({len(fgp['ban_rules'])} قاعده)")
        except banrules.RuleError as e:
            raise ConnectorError(str(e))
        ip_ = p.get("intel")
        if isinstance(ip_, dict) and "sources" in ip_:            # 1.59: منابع بررسی تکمیلی
            from . import intel
            try:
                ip_["sources"] = intel.clean_sources(ip_["sources"], paths.is_server())
            except intel.IntelError as e:
                raise ConnectorError(str(e))
            old_s = {x["id"]: x for x in intel.sources(self._settings.get("intel") or {})}
            for x in ip_["sources"]:
                o = old_s.get(x["id"])
                if not o or {k: v for k, v in o.items() if k != "builtin"} != {k: v for k, v in x.items() if k != "builtin"}:
                    self._store.add_history("intel", x["name"], "ok", ("منبع افزوده شد: " if not o else "منبع تغییر کرد: ")
                                            + (x["url"] or x["path"] or "آپلود") + ("" if x["enabled"] else " (خاموش)"))
            for sid, o in old_s.items():
                if sid not in {x["id"] for x in ip_["sources"]}:
                    self._store.add_history("intel", o["name"], "ok", "منبع حذف شد")
        fgp = p.get("fortigate")
        if isinstance(fgp, dict):
            fgp.pop("clean_rules", None)        # 1.59.2: قاعده‌های بلاک غیرمخرب حذف شد
        if "fg_scenarios" in p:           # 1.29: تسک‌های پایتونی FortiGate (فقط ادمین؛ هر تغییر کد در تاریخچه)
            from . import fgtask
            try:
                p["fg_scenarios"] = fgtask.validate_all(p["fg_scenarios"])
            except fgtask.TaskError as e:
                raise ConnectorError(str(e))
            for line in fgtask.changes(self._settings.get("fg_scenarios", default=[]) or [], p["fg_scenarios"]):
                self._store.add_history("security", "تسک FortiGate", "ok", line)
        sq = (p.get("splunk") or {}).get("queries")
        if sq is not None:
            if not isinstance(sq, list):
                raise ConnectorError("فهرست کوئری‌های Splunk نامعتبر است.")
            names = set()
            for q in sq:
                n = str(q.get("name") or "").strip()
                if not n:
                    raise ConnectorError("نام هر کوئری ذخیره‌شده‌ی Splunk لازم است.")
                if n in names or n == "پیش‌فرض":
                    raise ConnectorError(f"نام کوئری تکراری است: {n}")
                names.add(n)
                if not str(q.get("id") or "").strip():
                    q["id"] = os.urandom(6).hex()
        d = p.get("dns")
        if isinstance(d, dict):
            from . import dnstool
            try:
                if d.get("server"):
                    dnstool.Lookup(d["server"], 1, 1)
                for k, lo, hi in (("timeout", 1, 60), ("max_records", 1, 10), ("concurrency", 1, dnstool.MAX_CONCURRENCY)):
                    if k in d and not lo <= int(d[k] or 0) <= hi:
                        raise ConnectorError(f"مقدار DNS «{k}» باید بین {lo} و {hi} باشد.")
            except dnstool.DnsError as e:
                raise ConnectorError(str(e))
            except (TypeError, ValueError):
                raise ConnectorError("تنظیمات DNS باید عدد باشند.")
        rp = p.get("redmine")
        if isinstance(rp, dict) and "templates" in rp:
            from .settings import TEMPLATE_KEYS
            tl = rp["templates"]
            if not isinstance(tl, list) or not tl or len(tl) > 100:
                raise ConnectorError("حداقل یک قالب تیکت لازم است.")
            names, clean = set(), []
            for t in tl:
                if not isinstance(t, dict):
                    raise ConnectorError("قالب تیکت نامعتبر است.")
                n = str(t.get("name") or "").strip()[:80]
                if not n:
                    raise ConnectorError("نام هر قالب تیکت لازم است.")
                if n.lower() in names:
                    raise ConnectorError(f"نام قالب تکراری است: {n}")
                names.add(n.lower())
                tid = str(t.get("id") or "").strip()
                if not re.fullmatch(r"[A-Za-z0-9_-]{1,40}", tid):
                    tid = os.urandom(6).hex()
                c = {"id": tid, "name": n}
                for k in TEMPLATE_KEYS:
                    if k in t:
                        c[k] = t[k]
                if not isinstance(c.get("tracker_values", {}), dict):
                    c["tracker_values"] = {}
                c["subject"] = str(c.get("subject") or "")[:255]
                clean.append(c)
            if len({c["id"] for c in clean}) != len(clean):
                raise ConnectorError("شناسه‌ی قالب‌ها تکراری است.")
            rp["templates"] = clean
            if rp.get("default_template") not in {c["id"] for c in clean}:
                rp["default_template"] = clean[0]["id"]
        it = p.get("intel")
        if isinstance(it, dict):
            if it.get("local_path") and paths.is_server():
                raise ConnectorError("در حالت سرور مسیر فایل لیست داخلی پذیرفته نیست؛ فایل را آپلود کنید.")
            if "feed_url" in it and not str(it.get("feed_url") or "").strip().lower().startswith(("https://", "http://")):
                raise ConnectorError("آدرس فید بررسی تکمیلی باید با https:// شروع شود.")
            if "list_urls" in it:             # 1.46.1: آدرس فهرست‌های عمومی (خالی = پیش‌فرض)
                from .intel import LISTS
                lu = it["list_urls"] if isinstance(it["list_urls"], dict) else {}
                it["list_urls"] = {k: str(v or "").strip()[:500] for k, v in lu.items() if k in LISTS}    # "" = پیش‌فرض
                for k, v in it["list_urls"].items():
                    if v and not v.lower().startswith("https://"):
                        raise ConnectorError(f"آدرس فهرست {LISTS[k]['name']} باید با https:// شروع شود.")
            try:
                for k, lo, hi in (("min_score", 0, 100), ("refresh_minutes", 0, 1440), ("max_age_hours", 1, 720), ("timeout", 10, 600)):
                    if k in it and not lo <= float(it[k] or 0) <= hi:
                        raise ConnectorError(f"مقدار بررسی تکمیلی «{k}» باید بین {lo} و {hi} باشد.")
            except (TypeError, ValueError):
                raise ConnectorError("تنظیمات بررسی تکمیلی باید عدد باشند.")
        sc = p.get("scan")
        if isinstance(sc, dict):
            from . import netscan
            if "allowed_networks" in sc:
                if not isinstance(sc["allowed_networks"], list):
                    raise ConnectorError("رنج‌های مجاز اسکن باید فهرست باشند.")
                _, bad = netscan.parse_networks(sc["allowed_networks"])
                if bad:
                    raise ConnectorError(f"رنج نامعتبر در اسکن شبکه: {', '.join(bad[:5])}")
            try:
                for k, lo, hi in (("max_hosts", 1, netscan.HARD_MAX_HOSTS), ("max_probes", 1, netscan.HARD_MAX_PROBES),
                                  ("workers", 1, netscan.MAX_WORKERS)):
                    if k in sc and not lo <= int(sc[k] or 0) <= hi:
                        raise ConnectorError(f"مقدار اسکن «{k}» باید بین {lo} و {hi} باشد.")
                if "timeout" in sc and not 0.2 <= float(sc["timeout"] or 0) <= 10:
                    raise ConnectorError("Timeout اسکن باید بین 0.2 و 10 ثانیه باشد.")
            except (TypeError, ValueError):
                raise ConnectorError("تنظیمات اسکن شبکه باید عدد باشند.")
        mo = p.get("monitor")
        if isinstance(mo, dict):
            mo.pop("sound_down", None)        # فقط با mon_sound_set
            mo.pop("sound_up", None)
            try:
                if "repeat" in mo and not 1 <= int(mo["repeat"] or 0) <= 20:
                    raise ValueError
            except (TypeError, ValueError):
                raise ConnectorError("تکرار صدا باید بین 1 و 20 باشد.")
            q = mo.get("quiet")
            if isinstance(q, dict):
                for k in ("from", "to"):
                    if k in q:
                        try:
                            datetime.strptime(str(q[k]), "%H:%M")
                        except ValueError:
                            raise ConnectorError("ساعت سکوت باید به شکل HH:MM باشد.")
        tm = p.get("terminal")
        if isinstance(tm, dict):
            try:
                if "idle_minutes" in tm and not 0 <= int(tm["idle_minutes"] or 0) <= 1440:
                    raise ValueError
            except (TypeError, ValueError):
                raise ConnectorError("زمان بی‌کاری ترمینال باید بین 0 و 1440 دقیقه باشد.")
        mo = p.get("monitor")
        if isinstance(mo, dict):
            if "snmp_workers" in mo:
                v = mo["snmp_workers"]
                if v not in ("auto", None, ""):
                    try:
                        if not 0 <= int(v) <= 16:
                            raise ValueError
                        mo["snmp_workers"] = int(v)
                    except (TypeError, ValueError):
                        raise ConnectorError("تعداد کارگرهای SNMP باید «خودکار» یا ۰ تا ۱۶ باشد.")
                else:
                    mo["snmp_workers"] = "auto"
            if "ts_backend" in mo:
                if mo["ts_backend"] not in ("file", "mysql"):
                    raise ConnectorError("محل ذخیره‌ی داده‌ی مانیتورینگ نامعتبر است.")
                if mo["ts_backend"] == "mysql":
                    from . import dbmysql
                    try:
                        has = dbmysql.load_conf() is not None
                    except Exception:
                        has = False
                    if not has:
                        raise ConnectorError("برای ذخیره‌ی داده‌ی مانیتورینگ در پایگاه داده، اول پایگاه داده‌ی برنامه را MySQL یا PostgreSQL کنید (تنظیمات ← پایگاه داده).")
            if "fast" in mo:                      # 1.59.14
                from .snmp import FAST_LIMITS
                f = mo["fast"] if isinstance(mo["fast"], dict) else {}
                names = {"interval": "فاصله‌ی پایش سریع (ثانیه)", "keep_s": "نگهداری داده‌ی ۵ ثانیه‌ای (روز)",
                         "max_ports": "سقف کل پورت‌های پایش سریع"}
                out = {}
                for k, (lo, hi) in FAST_LIMITS.items():
                    try:
                        v = int(f.get(k))
                        if not lo <= v <= hi:
                            raise ValueError
                    except (TypeError, ValueError):
                        raise ConnectorError(f"«{names[k]}» باید {lo} تا {hi} باشد.") from None
                    out[k] = v
                mo["fast"] = out
            for k, lo in (("keep_detail_days", 7), ("keep_hour_days", 30)):
                if k in mo:
                    try:
                        v = int(mo[k] or 0)
                        if v and not lo <= v <= 36500:
                            raise ValueError
                    except (TypeError, ValueError):
                        raise ConnectorError(f"نگهداری داده‌ی مانیتورینگ باید ۰ (بدون محدودیت) یا دست‌کم {lo} روز باشد.")
        he = p.get("health")
        if isinstance(he, dict):
            for k, lo, hi in (("disk_min_gb", 0, 100000), ("disk_min_pct", 0, 90), ("ram_max_mb", 64, 1048576), ("cpu_max_pct", 1, 100)):
                if k in he:
                    try:
                        if not lo <= float(he[k]) <= hi:
                            raise ValueError
                    except (TypeError, ValueError):
                        raise ConnectorError(f"مقدار سلامت سرور «{k}» باید بین {lo} و {hi} باشد.")
        tr = p.get("transfer")
        if isinstance(tr, dict) and "max_mb" in tr:
            try:
                if not 0 <= float(tr["max_mb"] or 0) <= 1024 * 1024:
                    raise ValueError
            except (TypeError, ValueError):
                raise ConnectorError("سقف حجم انتقال فایل باید عدد (مگابایت) باشد؛ 0 یعنی بدون محدودیت.")
        for c in CONN.values():
            port = str((p.get(c) or {}).get("port", "") or "").strip()
            if port and (not port.isdigit() or not 0 < int(port) < 65536):
                raise ConnectorError(f"پورت {c} معتبر نیست: {port}")
        t = ((p.get("automation") or {}).get("daily") or {}).get("time")
        if t is not None:
            try:
                datetime.strptime(str(t), "%H:%M")
            except ValueError:
                raise ConnectorError("ساعت اجرای روزانه باید به شکل HH:MM باشد.")

    def _after_auto_change(self, before_master, before_daily):
        m = self._settings.get("automation", "master", default=False)
        d = self._settings.get("automation", "daily", "enabled", default=False)
        if m and d and not (before_master and before_daily):
            self._store.set_meta("daily_enabled_at", str(time.time()))
        b_now = self._settings.get("automation", "backup", "enabled", default=False)
        if m and b_now and not getattr(self, "_backup_was", False):
            self._store.set_meta("backup_enabled_at", str(time.time()))
        self._backup_was = bool(m and b_now)
        if m and not before_master:   # کلید اصلی روشن شد: نوبت‌های گذشته‌ی کارها اجرا نمی‌شوند
            items = self._settings.get("jobs", default=[]) or []
            for j in items:
                j["enabled_at"] = time.time()
            self._settings.set_jobs(items)
        if m != before_master:
            self._worker.emit("info" if m else "warn", "کار خودکار " + ("روشن شد" if m else "خاموش شد"), "schedule")

    # ------------------------------------------------------------ کارهای ذخیره‌شده
    @_safe
    def jobs_list(self):
        from . import jobs
        items = self._settings.get("jobs", default=[]) or []
        for j in items:
            j["next_at"] = jobs.next_due(j)
        return {"jobs": items, "master": bool(self._settings.get("automation", "master", default=False))}

    @_safe
    def job_save(self, job):
        from . import jobs
        items = self._settings.get("jobs", default=[]) or []
        old = next((j for j in items if j.get("id") == (job or {}).get("id")), None)
        j = jobs.normalize(job or {}, old)
        self._ssh_items_ok(j["items"])
        if paths.is_server():   # فایل‌های CSV کار از آپلودهای موقت به پوشه‌ی ماندگار jobfiles منتقل می‌شوند
            import shutil
            jf = paths.data_dir() / "jobfiles"
            jf.mkdir(exist_ok=True)
            for it in server_items(j["items"]):
                inp = (it.get("opts") or {}).get("input") or {}
                src = Path(inp["path"]) if inp.get("path") else None
                in_jf = bool(src) and src.parent.resolve() == jf.resolve()
                # فایل خود همین کار می‌ماند؛ آپلود تازه یا فایلِ کار دیگری (ذخیره به‌عنوان کار تازه) کپی می‌شود،
                # تا حذف کار قبلی فایل این کار را از بین نبرد
                if src and not (in_jf and src.name.startswith(f"{j['id']}_")):
                    if not src.is_file():
                        raise ConnectorError("فایل آپلودشده‌ی این کار پیدا نشد (شاید منقضی شده)؛ دوباره آپلود کنید.")
                    base = src.name.split("_", 1)[1] if in_jf and "_" in src.name else src.name
                    dst = jf / f"{j['id']}_{base}"
                    shutil.copyfile(src, dst)   # همان بایت‌های رمزشده
                    inp["path"] = str(dst)
        if any(x.get("name") == j["name"] and x.get("id") != j["id"] for x in items):
            raise ConnectorError(f"کاری با نام «{j['name']}» از قبل هست.")
        items = [x for x in items if x.get("id") != j["id"]]
        items.append(j)
        items.sort(key=lambda x: x.get("name") or "")
        self._settings.set_jobs(items)
        return {"job": j}

    @_safe
    def job_delete(self, job_id):
        job_id = str(job_id or "")
        if not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", job_id):
            raise ConnectorError("شناسه‌ی کار نامعتبر است.")
        items = [x for x in self._settings.get("jobs", default=[]) or [] if x.get("id") != job_id]
        self._settings.set_jobs(items)
        from . import wipe
        for sub in ("jobfiles", "scan_baselines"):   # CSVهای همین کار (حالت سرور) و مبنای اسکن
            jf = paths.data_dir() / sub
            if jf.exists():
                for f in jf.glob(f"{job_id}_*"):
                    wipe.overwrite(f)
                    f.unlink(missing_ok=True)
        return {}

    @_safe
    def job_run(self, job_id):
        j = next((x for x in self._settings.get("jobs", default=[]) or [] if x.get("id") == job_id), None)
        if not j:
            raise ConnectorError("کار پیدا نشد.")
        self._need_tools([i["tool"] for i in j["items"]])
        self._ssh_items_ok(j["items"])      # 1.26.2: مثل start_run؛ اپراتور بدون دسترسی دستگاه مشترک، کار SSH را اجرا نمی‌کند
        run = self._worker.pipeline.start({"items": j["items"], "job_name": j["name"], "baseline_job": j["id"], "user": self._who()}, "manual")
        return {"run_id": run.id}

    @_safe
    def set_master(self, on):
        bm = self._settings.get("automation", "master", default=False)
        bd = self._settings.get("automation", "daily", "enabled", default=False)
        self._settings.update({"automation": {"master": bool(on)}})
        self._after_auto_change(bm, bd)
        return {"master": bool(on)}

    @_safe
    def test_connection(self, name, data=None, accept_pin=None):
        """تست بدون ذخیره: مقادیر فرم روی مقادیر ذخیره‌شده اعمال می‌شود.
        accept_pin: {"host", "sha256"} اثر انگشتی که کاربر همین الان دیده و تأیید کرده (پین گواهی)."""
        from .connectors.base import PinUnconfirmed, fmt_fp
        if name not in ("splunk", "abuseipdb", "fortigate", "redmine") and name not in [d["conn"] for d in self._settings.fg_devices()]:
            raise ConnectorError("اتصال ناشناخته")
        data = {k: v for k, v in (data or {}).items() if not str(k).startswith("_")} if isinstance(data, dict) else {}
        cfg = self._settings.conn_config(name, data)
        if isinstance(accept_pin, dict) and accept_pin.get("host") and re.fullmatch(r"[0-9a-f]{64}", str(accept_pin.get("sha256"))):
            cfg["_pin_accept"] = {"host": str(accept_pin["host"]), "sha256": str(accept_pin["sha256"])}
        if not self._demo and not (cfg.get("address") or "").strip():
            raise ConnectorError("آدرس وارد نشده است.")
        t0 = time.time()
        try:
            res = self._worker.test_conn(name, cfg)
        except PinUnconfirmed as e:
            return {"ok": False, "error": str(e), "pin_confirm": {"host": e.hostport, "sha256": e.fp, "fmt": fmt_fp(e.fp)}}
        self._worker.conn_status[name] = {"state": "ok", "message": res.get("message", ""), "at": time.time()}
        return {"message": res.get("message", "") + f" ({time.time() - t0:.1f} ثانیه)"}

    def js_error(self, msg):
        """خطای JavaScript رابط → لاگ برنامه (بدون _safe تا خودش خطا تولید نکند)."""
        try:
            log.error("UI JS error: %s", str(msg)[:2000])
        except Exception:
            pass
        return {"ok": True}

    @_safe
    def open_contact(self, kind):
        """فقط نشانی‌های ثابت سازنده در مرورگر یا برنامه‌ی ایمیل پیش‌فرض باز می‌شوند."""
        import webbrowser
        url = next((u for k, _, u in CONTACTS if k == kind), None)
        if not url:
            raise ConnectorError("نشانی نامعتبر")
        webbrowser.open(url)
        return {}

    # ------------------------------------------------------------ چند FortiGate (1.28)
    @_safe
    def fg_device_add(self, name=""):
        try:
            conn = self._settings.fg_add_device(str(name or ""))
        except ValueError:
            raise ConnectorError("حداکثر ۸ دستگاه FortiGate می‌شود تعریف کرد.")
        nm = next(d["name"] for d in self._settings.fg_devices() if d["conn"] == conn)
        self._store.add_history("security", "FortiGate", "ok", f"دستگاه FortiGate «{nm}» اضافه شد")
        return {"conn": conn, "settings": self._settings.public()}

    @_safe
    def fg_device_delete(self, conn):
        from .settings import FG_EXTRA
        if conn not in FG_EXTRA or conn not in [d["conn"] for d in self._settings.fg_devices()]:
            raise ConnectorError("دستگاه اول را نمی‌شود حذف کرد؛ فقط تنظیماتش را عوض کنید." if conn == "fortigate" else "دستگاه پیدا نشد.")
        nm = next(d["name"] for d in self._settings.fg_devices() if d["conn"] == conn)
        self._settings.fg_delete_device(conn)
        self._worker.conn_status.pop(conn, None)
        self._store.add_history("security", "FortiGate", "ok", f"دستگاه FortiGate «{nm}» و اسرارش حذف شد")
        return {"settings": self._settings.public()}

    @_safe
    def fg_task_dryrun(self, task, device="fortigate", rows_text=""):
        """1.29: اجرای آزمایشی plan تسک (فقط ادمین): خواندن واقعی از دستگاه، هیچ ارسالی. خروجی: کارها و پیام‌ها."""
        from . import fgtask
        from .connectors import make
        try:
            t = fgtask.validate(dict(task or {}, name=(task or {}).get("name") or "آزمایشی"))
        except fgtask.TaskError as e:
            raise ConnectorError(str(e))
        devs = {d["conn"]: d["name"] for d in self._settings.fg_devices()}
        if device not in devs:
            raise ConnectorError("دستگاه پیدا نشد.")
        rows, cols = self._worker.pipeline._parse_table(str(rows_text or "").splitlines(), "ردیف‌های نمونه")
        cli = make(device, self._settings.conn_config(device), None, self._demo)
        ctx = {"device": devs[device], "vdom": cli.vdom, "run": "dryrun", "columns": cols, "test": True,
               "ignore_networks": list(cli.cfg.get("ignore_networks") or [])}
        t0 = time.time()
        try:
            acts, logs = fgtask.plan(cli, t, rows, ctx, timeout=min(t["timeout"], 120))
        except fgtask.TaskError as e:
            return {"ok": False, "error": str(e), "rows": len(rows), "columns": cols}
        return {"actions": acts[:500], "total": len(acts), "logs": logs[-200:], "rows": len(rows), "columns": cols,
                "seconds": round(time.time() - t0, 2)}

    @_safe
    def fg_task_templates(self):
        from . import fgtask
        return {"templates": fgtask.TEMPLATES}

    @_safe
    def forget_cert_pin(self, name):
        """حذف پین گواهی؛ اتصال بعدی گواهی فعلی سرور را دوباره پین می‌کند."""
        from .settings import PIN_CONNS
        if name not in PIN_CONNS:
            raise ConnectorError("اتصال ناشناخته")
        old = (self._settings.get(name, "cert_pin") or {}).get("host", "")
        self._settings.set_cert_pin(name, None)
        self._store.add_history("security", name, "ok", f"پین گواهی {old} به درخواست کاربر حذف شد")
        return {"settings": self._settings.public()}

    @_safe
    def splunk_diagnose(self, data=None, earliest=None, latest=None):
        """اجرای آزمایشی کوئری با تنظیمات فرم (بدون ذخیره)."""
        from .connectors import make
        from .connectors import splunk as sp
        cfg = self._settings.conn_config("splunk", data or {})
        d = make("splunk", cfg, None, self._demo).diagnose(earliest or None, latest or None, limit=20)
        d["fields"] = sp.resolve_fields(d["columns"], cfg)
        d["suggest"] = sp.suggest_fields(d["columns"], self._settings.get("splunk") or {})
        d["confirmed"] = bool(self._settings.get("splunk", "fields_hash")) and \
            self._settings.get("splunk", "fields_hash") == sp.query_hash(cfg.get("query"))
        return {"diag": d}

    @_safe
    def splunk_optimize(self, query, accept=None):
        """دستیار کوئری: تحلیل متن کوئری خام (محلی؛ بدون اتصال به Splunk)."""
        from . import splq
        q = str(query or "")
        if len(q) > 100_000:
            raise ConnectorError("کوئری بیش از حد طولانی است.")
        acc = [str(a) for a in accept] if isinstance(accept, list) else None
        return {"opt": splq.optimize(q, acc)}

    @_safe
    def splunk_check_fields(self, data=None, query="", earliest=None, latest=None):
        """«بررسی فیلدها» هنگام تنظیم کوئری: فهرست فیلدهای موجود در حداکثر ۵۰۰۰ رخداد جستجوی پایه (fieldsummary) و
        مقایسه با فیلدهایی که کوئری لازم دارد. فقط با دکمه اجرا می‌شود، نه در اجرای ابزار."""
        from . import splq
        from .connectors import make
        probe, need, base = splq.fields_probe_query(str(query or ""))
        if not base.strip():
            raise ConnectorError("بررسی فیلدها برای کوئری‌ای ممکن است که با جستجوی رخدادها (مثل index=…) شروع شود، "
                                 "نه با «|» (tstats، inputlookup …).")
        cfg = dict(self._settings.conn_config("splunk", data or {}))

        def run(q):
            c = dict(cfg, query=q)
            return make("splunk", c, None, self._demo).diagnose(earliest or None, latest or None, limit=5000)
        d = run(probe)
        note = ""
        if not d["rows"] and splq.index_only(base) != base:
            only = splq.index_only(base)
            d2 = run(probe.replace(base, only, 1))
            if d2["rows"]:
                note = (f"جستجوی پایه («{base}») هیچ رخدادی نداد، ولی «{only}» رخداد دارد؛ یکی از شرط‌های جستجوی پایه "
                        "روی فیلدی است که در داده نیست یا مقدارش فرق دارد. فیلدهای زیر از همان رخدادها خوانده شد.")
                d = d2
        present = [str(r.get("field") or "") for r in d["rows"]]
        return {"check": {"base": base, "need": need, "present": present, "missing": splq.compare_fields(need, present),
                          "note": note, "messages": d.get("messages") or [], "http": d.get("http"), "events": splq.PROBE_EVENTS}}

    @_safe
    def splunk_save_mapping(self, query, fields, app=None):
        """ذخیره‌ی کوئری همراه با نگاشت ستون‌هایی که کاربر در پیش‌نمایش تأیید کرده است."""
        from .connectors import splunk as sp
        fields = {k: str((fields or {}).get(k) or "").strip() for k in sp.FIELD_CANDIDATES}
        if not fields["src"] or fields["src"] == "-":
            raise ConnectorError("ستون IP مبدأ باید انتخاب شود.")
        patch = {"query": query or "", "fields": fields, "fields_hash": sp.query_hash(query), "src_field": fields["src"]}
        if app is not None:
            patch["app"] = (app or "search").strip()
        self._settings.update({"splunk": patch})
        return {"settings": self._settings.public()}

    @_safe
    def redmine_load_meta(self, data=None, admin_key=""):
        """خواندن Trackerها و فیلدها؛ کلید ادمین اختیاری فقط برای همین درخواست استفاده و ذخیره نمی‌شود."""
        from .connectors import make
        over = dict(data or {})
        if (admin_key or "").strip():
            over.update(auth_type="header", header_name="X-Redmine-API-Key", token=admin_key.strip())
        cfg = self._settings.conn_config("redmine", over)
        meta = make("redmine", cfg, None, self._demo).load_meta()
        self._settings.set_redmine_meta(meta)
        n = sum(len(v) for v in meta["fields"].values())
        self._store.add_history("redmine", "فیلدها", "ok", f"{len(meta['trackers'])} Tracker و فیلدها خوانده شد (کاربر {meta['by']})")
        return {"settings": self._settings.public(), "message": f"{len(meta['trackers'])} Tracker خوانده شد ({n} فیلد)."}

    @_safe
    def redmine_discover(self, data=None):
        from .connectors import make
        cfg = self._settings.conn_config("redmine", data or {})
        return {"discover": make("redmine", cfg, None, self._demo).discover()}

    @_safe
    def preview_template(self, template):
        sample = {k: v for k, v in {
            "date": datetime.now().strftime(self._settings.get("redmine", "date_format") or "%d/%m/%Y"),
            "src_count": 24, "dest_count": 5, "checked_count": 22, "abuse_count": 15, "clean_count": 6,
            "error_count": 1, "banned_count": 9, "already_banned_count": 3, "address_match_count": 2,
            "ignored_count": 1, "ban_failed_count": 0, "abuse_list": "| 45.155.205.12 | 89.248.165.3 |",
            "banned_list": "| 45.155.205.12 |", "clean_list": "| 162.142.125.9 | 5.160.1.20 |",
            "clean_foreign_count": 4, "clean_review_count": 2, "clean_review_list": "| 5.160.1.20 |"}.items()}
        return {"text": rm.render_template(template or "", sample)}

    # ------------------------------------------------------------ runs
    def _need_tools(self, tools):
        deny = perms.check_tools(self._current_user(), self._settings, tools, self._levels())
        if deny:
            raise ConnectorError(deny)

    def _who(self):
        u = self._current_user()
        return u["username"] if u else ""

    @_safe
    def start_run(self, options):
        from .pipeline import legacy_items
        o = dict(options or {})
        self._need_tools([i.get("tool") for i in (o.get("items") or legacy_items(o))])
        self._ssh_items_ok(o.get("items") or [])
        for k in ("abuse_input", "fortigate_input", "redmine_input"):
            if isinstance(o.get(k), dict) and o[k].get("path"):
                o[k]["path"] = server_path(o[k]["path"])
        server_items(o.get("items"))
        o["user"] = self._who()
        run = self._worker.pipeline.start(o, "manual")
        return {"run_id": run.id}

    @_safe
    def start_full_sync(self):
        """کل IPهای دیتابیس که طبق قانون فعلی باید بلاک باشند، با FortiGate مقایسه و جامانده‌ها بلاک می‌شوند."""
        run = self._worker.pipeline.start({"steps": {"fortigate": True}, "fortigate_input": {"source": "db"}}, "sync")
        return {"run_id": run.id}

    @_safe
    def cancel_run(self):
        run = self._worker.pipeline.current
        if run is not None:                      # فقط کسی که همه‌ی ابزارهای این اجرا را دارد
            self._need_tools(sorted({i["tool"] for i in run.items}))
        return {"cancelled": self._worker.pipeline.cancel()}

    @_safe
    def decide(self, run_id, approve, payload=None):
        run = self._worker.pipeline.current
        step = (run.approval or {}).get("step", "") if run else ""
        if step:
            self._need_tools([step])
        if isinstance(payload, dict) and payload.get("switch_template") is not None:
            if step != "redmine" or not re.fullmatch(r"[A-Za-z0-9_-]{1,40}", str(payload["switch_template"])):
                raise ConnectorError("قالب نامعتبر است.")
        self._worker.pipeline.decide(run_id, approve, payload if isinstance(payload, dict) else {})
        from .pipeline import STEP_TITLES
        sw = (payload or {}).get("switch_template") if isinstance(payload, dict) else None
        if sw and not approve:
            self._store.add_history("approval", STEP_TITLES.get(step, step) or "-", "ok", f"قالب تیکت عوض شد ({sw})", run_id)
            return {}
        self._store.add_history("approval", STEP_TITLES.get(step, step) or "-", "ok" if approve else "warn",
                                "تأیید شد" if approve else "رد شد", run_id)
        return {}

    # ------------------------------------------------------------ data
    @staticmethod
    def _is_repeat(status, malicious, tban, seen_days, fw_status, fw_until, now):
        """1.59.2 «غیرمخرب (تکرار)»: قبلاً بلاک مدت‌دار خورده، بلاکش تمام شده، بعد از آن دوباره در گزارش‌ها آمده و هنوز غیرمخرب است."""
        try:
            tban = int(tban or 0)
        except (TypeError, ValueError):
            tban = 0
        if status != "CLEAN" or malicious or tban <= 0 or seen_days < 1:
            return False
        return not (fw_status in ("banned", "already") and (not fw_until or str(fw_until) > now))

    @_safe
    def list_ips(self, compact=False):
        """compact (رابط): {"cols": [...], "data": [[...], ...]} — نام ستون‌ها یک بار، نه برای هر ردیف (با ۵۰ هزار IP
        حدود یک‌سوم حجم؛ در دسکتاپ کل پاسخ به‌صورت متن از پل pywebview به WebView2 می‌رود)."""
        from .pipeline import block_reason_v
        cols, raw = self._store.list_ips_raw()
        acfg = self._settings.get("abuseipdb") or {}
        seen = self._store.seen_days()
        ix = {c: i for i, c in enumerate(cols)}
        i_ip, i_st, i_sc, i_wl, i_fw = ix["ip"], ix["abuse_status"], ix["score"], ix.get("is_whitelisted"), ix["fw_status"]
        i_tb, i_fu = ix.get("tban_count"), ix.get("fw_until")
        now = time.strftime("%Y-%m-%d %H:%M:%S")
        data = []
        for t in raw:
            sb = bool(block_reason_v(t[i_st], t[i_sc], t[i_wl] if i_wl is not None else None, acfg))
            sd = (seen.get(t[i_ip]) or (0,))[0]
            data.append(t + (sb, sb and t[i_fw] not in FW_DONE, sd, self._is_repeat(t[i_st], sb, t[i_tb] if i_tb is not None else 0, sd,
                                                                                  t[i_fw], t[i_fu] if i_fu is not None else "", now)))
        cols = cols + ["should_block", "fw_pending", "seen_days", "repeat"]
        rd = int(acfg.get("repeat_days") or 0)
        if compact:
            return {"repeat_days": rd, **_pack_rows(cols, data)}
        return {"rows": [dict(zip(cols, t)) for t in data], "repeat_days": rd}

    # ------------------------------------------------------------ بررسی تکمیلی (فید و لیست داخلی؛ فقط ادمین)
    @_safe
    def intel_status(self):
        from . import intel
        return {"feed": intel.feed_meta(), "local": intel.local_meta(), "server": paths.is_server(),
                "lists": {k: {"name": v["name"], **intel.list_meta(k), "url": intel.list_url(k, self._settings.get("intel") or {}),
                              "default_url": v["url"]} for k, v in intel.LISTS.items()}}

    # 1.59: مدیر منابع بررسی تکمیلی
    @_safe
    def intel_sources(self):
        from . import intel
        cfg = self._settings.get("intel") or {}
        out = []
        for x in intel.sources(cfg):
            m = intel.src_meta(x["id"])
            if not m and x["id"] == "local":
                lm = intel.local_meta()
                m = {"name": lm.get("name"), "uploaded": lm.get("uploaded"), "ips": lm.get("ips"), "nets": lm.get("nets")} if lm else {}
            out.append({**x, "meta": {k: m.get(k) for k in ("fetched", "uploaded", "name", "ips", "nets", "size", "last_error", "last_try")}})
        return {"sources": out, "defaults": intel.default_sources(), "server": paths.is_server()}

    def _intel_src(self, sid):
        from . import intel
        src = next((x for x in intel.sources(self._settings.get("intel") or {}) if x["id"] == sid), None)
        if not src:
            raise ConnectorError("منبع پیدا نشد؛ اگر تازه است اول تنظیمات را ذخیره کنید.")
        return src

    @_safe
    def intel_source_update(self, sid):
        from . import intel
        src = self._intel_src(str(sid))
        if src["kind"] != "url":
            raise ConnectorError("این منبع اینترنتی نیست؛ هر اجرا خوانده می‌شود.")
        if self._demo:
            raise ConnectorError("در حالت Demo چیزی دانلود نمی‌شود.")
        try:
            meta, note = intel.update_source(src, self._settings.get("intel") or {}, force=True)
        except intel.IntelError as e:
            self._store.add_history("intel", src["name"], "error", str(e))
            raise ConnectorError(str(e))
        self._store.add_history("intel", src["name"], "ok", note)
        return {"meta": meta, "message": note}

    @_safe
    def intel_source_test(self, src):
        """«آزمایش» در فرم منبع (بدون ذخیره)."""
        from . import intel
        try:
            x = intel.clean_sources([src], paths.is_server())[0]
            if x["kind"] == "upload" and not str((src or {}).get("id") or ""):
                raise intel.IntelError("فایل را بعد از ذخیره‌ی منبع آپلود کنید، بعد آزمایش.")
            x["id"] = str((src or {}).get("id") or x["id"])
            if self._demo and x["kind"] == "url":
                raise intel.IntelError("در حالت Demo چیزی دانلود نمی‌شود.")
            return intel.test_source(x, self._settings.get("intel") or {})
        except intel.IntelError as e:
            raise ConnectorError(str(e))
        except Exception as e:      # requests و شبکه
            raise ConnectorError(f"دانلود یا خواندن ناموفق: {e.__class__.__name__}: {str(e)[:200]}")

    @_safe
    def intel_source_upload(self, sid, path):
        from . import intel
        src = self._intel_src(str(sid))
        if src["kind"] != "upload":
            raise ConnectorError("نوع این منبع «آپلود» نیست.")
        try:
            p = paths.user_file(path)
        except PermissionError as e:
            raise ConnectorError(str(e))
        if not p:
            raise ConnectorError("فایلی انتخاب نشده است.")
        try:
            meta = intel.save_upload(src["id"], p)
            _ips, desc = intel.source_lookup(src, self._settings.get("intel") or {}, [])
        except intel.IntelError as e:
            raise ConnectorError(str(e))
        self._store.add_history("intel", src["name"], "ok", f"فایل «{meta['name']}» آپلود شد ({desc})")
        return {"meta": meta, "message": desc}

    @_safe
    def intel_list_update(self, lid):
        """1.44: دریافت الان یک فهرست عمومی (FireHOL Level 1، IPsum)."""
        from . import intel
        if lid not in intel.LISTS:
            raise ConnectorError("فهرست ناشناخته.")
        if self._demo:
            raise ConnectorError("در حالت Demo فهرست دانلود نمی‌شود.")
        try:
            meta, note = intel.update_list(lid, self._settings.get("intel") or {}, force=True)
        except intel.IntelError as e:
            self._store.add_history("intel", intel.LISTS[lid]["name"], "error", str(e))
            raise ConnectorError(str(e))
        self._store.add_history("intel", intel.LISTS[lid]["name"], "ok", note)
        return {"list": meta, "message": note}

    @_safe
    def intel_feed_update(self):
        from . import intel
        if self._demo:
            raise ConnectorError("در حالت Demo فید دانلود نمی‌شود.")
        try:
            meta, note = intel.update_feed(self._settings.get("intel") or {}, force=True)
        except intel.IntelError as e:
            self._store.add_history("intel", "فید آنلاین", "error", str(e))
            raise ConnectorError(str(e))
        self._store.add_history("intel", "فید آنلاین", "ok", note)
        return {"feed": meta, "message": note}

    @_safe
    def intel_local_upload(self, path):
        from . import intel
        try:
            p = paths.user_file(path)
        except PermissionError as e:
            raise ConnectorError(str(e))
        if not p:
            raise ConnectorError("فایلی انتخاب نشده است.")
        try:
            meta = intel.save_local(p, Path(p).name)
        except intel.IntelError as e:
            raise ConnectorError(str(e))
        self._settings.update({"intel": {"local_enabled": True}})
        self._store.add_history("intel", "لیست داخلی", "ok", f"لیست داخلی «{meta['name']}» بارگذاری شد: {meta['ips']}\u200f IP و "
                                f"{meta['nets']} رنج" + (f"؛ {meta['invalid']} خط نامعتبر" if meta["invalid"] else ""))
        return {"local": meta, "settings": self._settings.public()}

    @_safe
    def intel_local_clear(self):
        from . import intel
        intel.clear_local()
        self._settings.update({"intel": {"local_enabled": bool(self._settings.get("intel", "local_path", default=""))}})
        self._store.add_history("intel", "لیست داخلی", "ok", "لیست داخلی آپلودشده حذف شد")
        return {"settings": self._settings.public()}

    @_safe
    def repeat_ips(self, min_days=0, only_clean=True):
        """آمار ← IPهای تکراری: تعداد روزهای مختلفی که هر IP به AbuseIPDB رسیده، با وضعیت فعلی‌اش."""
        n = int(self._settings.get("abuseipdb", "repeat_days", default=5) or 0)
        try:
            min_days = max(1, int(min_days or 0) or n or 2)
        except (TypeError, ValueError):
            min_days = n or 2
        seen = self._store.seen_days()
        cand = [ip for ip, v in seen.items() if v[0] >= min_days]
        alerted = self._store.repeat_alerts(cand)
        rows = self._store.get_ips(cand)
        out = []
        for ip in cand:
            cur = rows.get(ip) or {}
            st = cur.get("abuse_status") or ""
            blocked = cur.get("fw_status") in ("banned", "already")
            if only_clean and (st != "CLEAN" or blocked):
                continue
            d, first, last = seen[ip]
            out.append({"ip": ip, "days": d, "first": first, "last": last, "abuse_status": st or ("REMOVED" if not cur else ""),
                        "score": cur.get("score"), "country_code": cur.get("country_code") or "", "isp": cur.get("isp") or "",
                        "fw_status": cur.get("fw_status") or "", "review": cur.get("review") or "", "alerted": alerted.get(ip) or 0,
                        "intel_status": cur.get("intel_status") or "", "intel_source": cur.get("intel_source") or "",
                        "checked_at": cur.get("checked_at") or ""})
        out.sort(key=lambda r: (-r["days"], -(r["last"] or 0)))
        return {"rows": out[:5000], "total": len(out), "min_days": min_days, "threshold": n}

    @_safe
    def ip_detail(self, ip):
        row = self._store.get_ip(ip)
        if not row:
            raise ConnectorError("این IP در داده‌ها نیست.")
        hist = self._store.history_query(target=ip, limit=30)[0]
        row["seen_days"] = (self._store.seen_days([ip]).get(ip) or (0,))[0]
        from .pipeline import block_reason_v
        mal = bool(block_reason_v(row.get("abuse_status"), row.get("score"), row.get("is_whitelisted"), self._settings.get("abuseipdb") or {}))
        row["repeat"] = self._is_repeat(row.get("abuse_status"), mal, row.get("tban_count"), row["seen_days"], row.get("fw_status"),
                                        row.get("fw_until"), time.strftime("%Y-%m-%d %H:%M:%S"))
        return {"ip": row, "history": hist}

    @_safe
    def ips_ban_check(self, ips):
        """1.59.2: خلاصه برای پنجره‌ی تأیید بلاک: چندتا در رنج مستثناست، چندتا الان بلاک است، چندتا مخرب و چندتا «غیرمخرب (تکرار)»."""
        ips = [str(i).strip() for i in (ips or []) if str(i).strip()][:200000]
        self._need_tools(["fortigate"])
        ex = self._excluded_fn()
        excluded = [ip for ip in ips if ex(ip)]
        info = self._store.ips_info(ips, "ip, abuse_status, score, is_whitelisted, fw_status, fw_until, tban_count") if ips else {}
        seen = self._store.seen_days(ips) if ips else {}
        from .pipeline import block_reason_v
        acfg = self._settings.get("abuseipdb") or {}
        now = time.strftime("%Y-%m-%d %H:%M:%S")
        banned = malicious = repeat = 0
        for ip in ips:
            r = info.get(ip) or {}
            mal = bool(block_reason_v(r.get("abuse_status"), r.get("score"), r.get("is_whitelisted"), acfg))
            if r.get("fw_status") in ("banned", "already") and (not r.get("fw_until") or str(r["fw_until"]) > now):
                banned += 1
            malicious += mal
            repeat += self._is_repeat(r.get("abuse_status"), mal, r.get("tban_count"), (seen.get(ip) or (0,))[0], r.get("fw_status"),
                                      r.get("fw_until"), now)
        return {"total": len(ips), "excluded": len(excluded), "banned": banned, "malicious": malicious, "repeat": repeat}

    @_safe
    def ips_action(self, action, ips, opts=None):
        ips = [str(i).strip() for i in (ips or []) if str(i).strip()]
        if not ips:
            raise ConnectorError("هیچ IPای انتخاب نشده است.")
        need = {"recheck": "abuse", "ban": "fortigate"}.get(action)
        if need:
            self._need_tools([need])
        elif action == "ignore" and self._current_user() and self._current_user().get("role") != "admin":
            raise ConnectorError("افزودن به رنج‌های مستثنا فقط برای ادمین است.")
        elif action == "delete" and self._current_user() and self._current_user().get("role") != "admin":
            raise ConnectorError("حذف آدرس فقط برای ادمین است.")
        if action == "recheck":
            ex = self._excluded_fn()
            out = [ip for ip in ips if ex(ip)]
            ips = [ip for ip in ips if ip not in out]
            removed = self._cleanup_excluded(out) if out else 0
            note = f"؛ {len(out)}\u200f IP خصوصی یا داخل رنج‌های مستثنا بود و {removed} مورد از فهرست حذف شد" if out else ""
            if not ips:
                return {"message": "چیزی برای بررسی نماند" + note}
            run = self._worker.pipeline.start({"steps": {"abuse": True}, "user": self._who(),
                                               "abuse_input": {"source": "list", "text": "\n".join(ips), "force": True}}, "manual")
            return {"run_id": run.id, "message": f"چک مجدد {len(ips)}\u200f IP شروع شد" + note}
        if action == "ban":
            # 1.54: مدت بلاک به روز (۰ = دائم). بدون days = طبق قاعده‌های تنظیمات. با days صریح، IPهای از قبل بلاک‌شده هم
            # با همین مدت دوباره بلاک می‌شوند (تغییر مدت)، همه با پیش‌نمایش و تأیید.
            o = {"steps": {"fortigate": True}, "user": self._who(), "fortigate_input": {"source": "list", "text": "\n".join(ips)}}
            days = (opts or {}).get("days") if isinstance(opts, dict) else None
            # 1.59.2: بلاک مستقیم از صفحه‌ی آدرس‌ها — کاربر IPها و مدت را در پنجره‌ی تأیید دیده؛ اجرا دیگر منتظر تأیید نمی‌ماند
            direct = isinstance(opts, dict) and bool(opts.get("confirmed")) and days not in (None, "", "rules")
            if direct:
                o["confirmed"] = True
            if days not in (None, "", "rules"):
                from . import banrules
                try:
                    o["ban_days"] = banrules.clean_days(days)
                except banrules.RuleError as e:
                    raise ConnectorError(str(e))
            run = self._worker.pipeline.start(o, "ban" if direct else "manual")
            return {"run_id": run.id, "message": f"بلاک {len(ips)}\u200f IP شروع شد" if direct else "پیش‌نمایش بلاک آماده می‌شود"}
        if action in ("reviewed", "pending"):
            for ip in ips:
                self._store.upsert_ip(ip, review=action)
            return {"message": f"{len(ips)}\u200f IP به‌روزرسانی شد"}
        if action == "delete":
            # 1.43: آدرس از فهرست حذف می‌شود تا دفعه‌ی بعد که از Splunk یا ورودی دیگر آمد، از نو بررسی شود (کش AbuseIPDB همین ردیف است).
            # آمار و تاریخچه‌ی گذشته دست نمی‌خورد. نشانه‌ی «بلاک‌شده» هم برداشته می‌شود تا بلاک دوباره پیشنهاد شود.
            have = {r["ip"] for r in self._store.ips_brief()}
            gone = [ip for ip in ips if ip in have]
            if gone:
                self._store.delete_ips(gone)
                self._store.unmark_processed([f"ban:{ip}" for ip in gone])
                self._store.add_history("import", f"{len(gone)} IP", "ok", f"حذف از فهرست آدرس‌ها (بررسی دوباره در دیدن بعدی): {'، '.join(gone[:20])}"
                                        + (" …" if len(gone) > 20 else ""), "", "")
            return {"message": f"{len(gone)}\u200f IP از فهرست حذف شد؛ دفعه‌ی بعد که دیده شوند دوباره بررسی می‌شوند"}
        if action == "ignore":
            cur = self._settings.get("fortigate", "ignore_networks", default=[]) or []
            add = [f"{ip}/32" for ip in ips if f"{ip}/32" not in cur and ip not in cur]
            self._settings.update({"fortigate": {"ignore_networks": cur + add}})
            removed = self._cleanup_excluded()
            return {"message": f"{len(add)}\u200f IP به رنج‌های مستثنا اضافه شد و {removed} مورد از فهرست حذف شد"}
        raise ConnectorError("عملیات ناشناخته")

    # ------------------------------------------------------------ import / manual add
    def _threshold(self):
        return int(self._settings.get("abuseipdb", "threshold", default=0) or 0)

    @_safe
    def import_preview(self, path):
        path = server_path(path)
        return {"preview": importer.preview(self._store, path, self._threshold())}

    @_safe
    def import_commit(self, path, overwrite=False):
        path = server_path(path)
        res = importer.commit(self._store, path, self._threshold(), bool(overwrite), self._excluded_fn())
        self._worker.emit("ok", f"ورود داده: {res['written']}\u200f IP از {Path(path.strip().strip(chr(34))).name}", "import")
        return {"result": res}

    @_safe
    def add_manual(self, text, status, country_code="", note=""):
        res = importer.add_manual(self._store, text, status, country_code, note, self._excluded_fn())
        self._worker.emit("ok", f"افزودن دستی: {res['written']}\u200f IP", "import")
        return {"result": res}

    @_safe
    def export_ips(self, ips=None, fmt="script"):
        rows = self._store.list_ips(limit=1_000_000)
        if ips is not None:
            want = set(ips)
            rows = [r for r in rows if r["ip"] in want]
        if not rows:
            raise ConnectorError("داده‌ای برای خروجی نیست.")
        name = f"{'ipabuse_report' if fmt == 'script' else 'autokrp_ips_full'}_{datetime.now():%Y%m%d_%H%M}.csv"
        path = None
        if self._window:
            import webview
            res = self._window.create_file_dialog(webview.SAVE_DIALOG, save_filename=name,
                                                  file_types=("CSV (*.csv)",))
            if not res:
                return {"cancelled": True}
            path = res[0] if isinstance(res, (list, tuple)) else res
            if not str(path).lower().endswith(".csv"):
                path = str(path) + ".csv"
        else:
            d = paths.data_dir() / "exports"
            d.mkdir(exist_ok=True)
            path = str(d / name)
        n = importer.export_rows(rows, path, fmt)
        self._store.add_history("export", Path(path).name, "ok", f"{n}\u200f IP ({'فرمت اسکریپت' if fmt == 'script' else 'کامل'})", "", path)
        return {"path": path, "count": n}

    # ------------------------------------------------------------ stats
    @_safe
    def get_stats(self, range_key="30d", calendar="jalali"):
        if range_key not in stats.RANGES:
            range_key = "30d"
        calendar = "gregorian" if calendar == "gregorian" else "jalali"
        key = (range_key, calendar)
        # نتیجه تا رویداد آماری تازه (یا روز تازه) معتبر است؛ STATS_TTL فقط برای اجرای فرایند و عکس روزانه
        mark = (self._store._stat_ver, datetime.now().strftime("%Y-%m-%d"))
        valid = lambda h: h and h[2] == mark and time.time() - h[0] < STATS_TTL * 30
        hit = self._stats_cache.get(key)
        if valid(hit):
            return {"stats": hit[1]}
        with self._stats_lock:                 # دو درخواست هم‌زمان (چند نمودار/تب) یک بار حساب شوند
            hit = self._stats_cache.get(key)
            if valid(hit):
                return {"stats": hit[1]}
            if time.time() - self._snap_at > 300:
                self._snap_at = time.time()
                self._worker.snapshot()
            res = stats.compute(self._store, range_key, calendar)
            self._stats_cache[key] = (time.time(), res, mark)
        return {"stats": res}

    def ui_perf(self, name, ms):
        try:
            log.info("UI slow call: %s %s ms", str(name)[:60], int(ms))
        except Exception:
            pass
        return {"ok": True}

    @_safe
    def save_export(self, name, content, is_base64=False):
        """ذخیره‌ی خروجی ساخته‌شده در رابط (PNG نمودار، CSV آمار) با پنجره‌ی ذخیره."""
        name = Path(str(name)).name or "export.txt"
        ext = Path(name).suffix.lower()
        if ext not in (".png", ".csv", ".svg", ".txt", ".json", ".xml"):
            raise ConnectorError("نوع فایل مجاز نیست.")
        data = base64.b64decode(content) if is_base64 else str(content).encode("utf-8-sig" if ext == ".csv" else "utf-8")
        if len(data) > 20 * 1024 * 1024:
            raise ConnectorError("فایل بزرگ‌تر از حد مجاز است.")
        if ext == ".csv":
            from .csvsafe import sanitize_bytes
            data = sanitize_bytes(data)
        return self._save_bytes(name, ext, data)

    def _save_bytes(self, name, ext, data):
        """پنجره‌ی ذخیره (دسکتاپ) یا exports/ (سرور ← دانلود یک‌بارمصرف با _webfile). فقط برای داده‌ای که خود برنامه ساخته."""
        if self._window:
            import webview
            res = self._window.create_file_dialog(webview.SAVE_DIALOG, save_filename=name,
                                                  file_types=(f"{ext[1:].upper()} (*{ext})",))
            if not res:
                return {"cancelled": True}
            path = res[0] if isinstance(res, (list, tuple)) else res
            if not str(path).lower().endswith(ext):
                path = str(path) + ext
        else:
            d = paths.data_dir() / "exports"
            d.mkdir(exist_ok=True)
            path = str(d / name)
        Path(path).write_bytes(data)
        return {"path": path}

    # ------------------------------------------------------------ SSH
    @property
    def _ssh(self):
        return self._worker.ssh

    # ------------------------------------------------------------ دستگاه‌های مشترک و شخصی
    def _uname(self):
        u = self._current_user()
        return (u or {}).get("username", "").lower()

    def _can_shared(self):
        """1.32: آیا کاربر دست‌کم بخشی از دستگاه‌های مشترک را می‌بیند (گروه‌های دسترسی؛ ادمین اصلی همه)."""
        sc = self._dev_scope()
        return bool(sc["all"] or sc["grps"] or sc["ids"])

    def _dev_visible(self, d):
        owner = (d.get("owner") or "").lower()
        return perms.device_ok(self._dev_scope(), d) if not owner else owner == self._uname()

    def _check_devs(self, ids, shared_only=False):
        out = []
        for i in ids or []:
            d = self._store.ssh_device(int(i))
            if not d or not self._dev_visible(d):
                raise ConnectorError("دستگاه پیدا نشد یا دسترسی به آن ندارید.")
            if shared_only and d.get("owner"):
                raise ConnectorError(f"«{d.get('name') or d['host']}» دستگاه شخصی است؛ در پشتیبان‌گیری، کارها و به‌روزرسانی فقط دستگاه‌های مشترک مجازند.")
            out.append(d)
        return out

    # ------------------------------------------------------------ ترمینال زنده
    def _target(self, target):
        """دستگاه ذخیره‌شده (مشترک یا شخصی، با دسترسی) یا اتصال موقت. خروجی: (dev, creds, adhoc)"""
        t = target if isinstance(target, dict) else {}
        if t.get("device_id"):
            d = self._check_devs([t["device_id"]])[0]
            c = self._ssh.creds(d["id"])
            if not c.get("username") or not c.get("password"):
                raise ConnectorError("یوزر یا پسورد این دستگاه ذخیره نشده است.")
            return d, c, False
        a = t.get("adhoc") if isinstance(t.get("adhoc"), dict) else None
        if not a:
            raise ConnectorError("دستگاه یا اتصال موقت انتخاب نشده است.")
        proto = "telnet" if a.get("protocol") == "telnet" else "ssh"
        d = self._clean_dev({"host": a.get("host"), "port": a.get("port") or (23 if proto == "telnet" else 22),
                             "device_type": a.get("device_type") or "linux", "name": a.get("host"), "legacy": a.get("legacy"),
                             "protocol": proto, "use_enable": False})
        return d, {"username": str(a.get("username") or "").strip(), "password": str(a.get("password") or ""), "secret": ""}, True

    def _term_closed(self, s):
        mins = int((time.time() - s.created) // 60)
        self._store.add_history("terminal", s.title, "ok", f"قطع اتصال ({s.host}:{s.port}) — {mins} دقیقه — {s.reason}"
                                + ("؛ متن نشست ضبط شد" if s.rec_path else ""), "", str(s.rec_path) if s.rec_path else "",
                                user=s.owner)

    @_safe
    def term_open(self, target, cols=120, rows=32, accept_fp=None, attempt=None):
        if not self._vault.unlocked():
            raise VaultError("برنامه قفل است.")
        from .term import TermError
        if isinstance(target, dict) and target.get("serial") is not None:
            return self._term_serial(target.get("serial"))
        d, c, adhoc = self._target(target)
        att = self._attempt_begin(attempt)
        if isinstance(att, dict):
            return att
        try:
            res = self._term.open(self._uname(), d, c, cols, rows, accept_fp, adhoc, attempt=att)
        except TermError as e:
            if att.cancelled:
                return self._attempt_cancelled("terminal", d)
            raise ConnectorError(str(e))
        finally:
            self._attempts.end(self._uname(), attempt)
        if "session" in res:
            s = res["session"]
            self._store.add_history("terminal", s["title"], "ok", f"اتصال ترمینال {s['proto'].upper()} به {s['host']}:{s['port']}"
                                    + (f" (موقت، یوزر {c['username'] or '-'})" if adhoc else "")
                                    + ("؛ Telnet بدون رمزنگاری" if s["proto"] == "telnet" else "")
                                    + ("؛ ضبط روشن" if s["recording"] else ""))
        return res

    def _term_serial(self, opts):
        """کابل کنسول (فقط حالت کلاینت: پورت سریال روی همان کامپیوتری است که برنامه اجرا می‌شود)."""
        from .term import TermError, clean_serial
        if paths.is_server():
            raise ConnectorError("اتصال با کابل کنسول فقط در حالت کلاینت (دسکتاپ) در دسترس است.")
        try:
            res = self._term.open_serial(self._uname(), clean_serial(opts))
        except TermError as e:
            raise ConnectorError(str(e))
        s = res["session"]
        self._store.add_history("terminal", s["title"], "ok", f"اتصال کابل کنسول {s['host']} ({s['info']})")
        return res

    @_safe
    def serial_ports(self):
        """فهرست پورت‌های COM این کامپیوتر (فقط کلاینت)."""
        if paths.is_server():
            raise ConnectorError("اتصال با کابل کنسول فقط در حالت کلاینت (دسکتاپ) در دسترس است.")
        from .term import BAUDS, list_serial
        try:
            import serial  # noqa: F401
            have = True
        except ImportError:
            have = False
        return {"ports": list_serial(), "bauds": list(BAUDS), "available": have}

    @_safe
    def term_snips_save(self, items):
        """دستورهای ذخیره‌شده‌ی ترمینال (دکمه‌های آماده) برای همین کاربر؛ فقط متن، اجرا با کلیک خود کاربر."""
        if not isinstance(items, list) or len(items) > 200:
            raise ConnectorError("حداکثر ۲۰۰ دستور.")
        out = []
        for it in items:
            if not isinstance(it, dict):
                raise ConnectorError("مقدار نامعتبر است.")
            name, text = str(it.get("name") or "").strip()[:60], str(it.get("text") or "")
            if not text.strip() or len(text) > 8000:
                raise ConnectorError("متن دستور خالی یا بیش از حد بلند است.")
            out.append({"name": name or text.strip().splitlines()[0][:40], "text": text.replace("\r\n", "\n"),
                        "enter": it.get("enter", True) is not False})
        u = self._current_user()
        if u:
            self._settings.set_user_ui(u["username"].lower(), "term_snips", out)
        else:
            self._settings.update({"ui": {"term_snips": out}})
        return {"items": out}

    @_safe
    def term_break(self, sid):
        return self._term_call(self._term.send_break, sid, self._uname())

    # ------------------------------------------------------------ لغو اتصال در حال برقراری
    def _attempt_begin(self, aid):
        from .abort import Aborted
        try:
            return self._attempts.begin(self._uname(), aid)
        except Aborted as e:
            return {"ok": False, "error": str(e), "cancelled": True}

    def _attempt_cancelled(self, kind, dev):
        from .abort import CANCEL_MSG
        self._store.add_history(kind, dev.get("name") or dev.get("host") or "", "warn",
                                f"اتصال به {dev.get('host')} پیش از برقراری توسط کاربر لغو شد")
        return {"ok": False, "error": CANCEL_MSG, "cancelled": True}

    @_safe
    def conn_cancel(self, attempt):
        """لغو فوری اتصال ترمینال/انتقال فایلی که هنوز برقرار نشده (شناسه را خود رابط ساخته است)."""
        return {"cancelled": self._attempts.cancel(self._uname(), attempt)}

    def _term_call(self, fn, *a):
        from .term import TermError
        try:
            return fn(*a)
        except TermError as e:
            raise ConnectorError(str(e))

    @_safe
    def term_read(self, sid, since=0):
        return self._term_call(self._term.read, sid, self._uname(), since, 1.0)

    @_safe
    def term_write(self, sid, data):
        return self._term_call(self._term.write, sid, self._uname(), data)

    @_safe
    def term_resize(self, sid, cols, rows):
        return self._term_call(self._term.resize, sid, self._uname(), cols, rows)

    @_safe
    def term_stats(self, sid):
        return self._term_call(self._term.stats, sid, self._uname())

    @_safe
    def term_close(self, sid):
        return self._term_call(self._term.close, sid, self._uname())

    @_safe
    def term_log(self, sid):
        """ذخیره‌ی لاگ کل نشست ترمینال (متن خالص). لاگ فقط در حافظه است و با بستن ترمینال پاک می‌شود."""
        s, text = self._term_call(self._term.session_log, str(sid), self._uname())
        safe = re.sub(r"[^A-Za-z0-9._-]+", "_", s.title or s.host).strip("_")[:40] or "terminal"
        r = self._save_bytes(f"terminal_{safe}_{time.strftime('%Y%m%d_%H%M%S')}.txt", ".txt", text.encode("utf-8"))
        if not r.get("cancelled"):
            self._store.add_history("terminal", s.host, "ok", f"ذخیره‌ی لاگ نشست ترمینال — {s.title} — {len(text) // 1024 + 1} کیلوبایت",
                                    user=self._uname())
        return r

    @_safe
    def term_list(self):
        return {"sessions": self._term.list(self._uname()), "settings": self._term.cfg()}

    # ------------------------------------------------------------ انتقال فایل
    def _xfer_history(self, owner, target, status, detail, file=""):
        self._store.add_history("transfer", target, status, detail, "", file, user=owner)

    def _xc(self, fn, *a):
        from .xfer import XferError
        try:
            return fn(*a)
        except XferError as e:
            raise ConnectorError(str(e))
        except OSError as e:
            raise ConnectorError(self._xfer._err(e))

    @_safe
    def xfer_open(self, target, proto="sftp", accept_fp=None, opts=None, attempt=None):
        if not self._vault.unlocked():
            raise VaultError("برنامه قفل است.")
        d, c, adhoc = self._target(target)
        o = opts if isinstance(opts, dict) else {}
        o = {"port": int(o["port"]) if str(o.get("port") or "").isdigit() and 0 < int(o["port"]) < 65536 else None,
             "active": bool(o.get("active"))}
        att = self._attempt_begin(attempt)
        if isinstance(att, dict):
            return att
        try:
            res = self._xc(self._xfer.connect, self._uname(), d, c, proto, adhoc, accept_fp, o, att)
        except ConnectorError:
            if att.cancelled:
                return self._attempt_cancelled("transfer", d)
            raise
        finally:
            self._attempts.end(self._uname(), attempt)
        if "conn" in res:
            x = res["conn"]
            self._store.add_history("transfer", x["title"], "ok", f"اتصال {x['proto'].upper()} به {x['host']}:{x['port']}"
                                    + (f" (موقت، یوزر {c['username']})" if adhoc else ""))
        return res

    @_safe
    def xfer_from_term(self, sid):
        """1.59.14: دکمه‌ی «انتقال فایل» ترمینال: SFTP روی همان اتصال SSH (همان یوزر و دستگاه، بدون رمز دوباره)."""
        if not self._vault.unlocked():
            raise VaultError("برنامه قفل است.")
        from .term import TermError
        try:
            s = self._term._get(str(sid), self._uname())
        except TermError as e:
            raise ConnectorError(str(e)) from None
        if s.closed:
            raise ConnectorError("این ترمینال بسته شده است.")
        if s.proto != "ssh" or getattr(s.t, "client", None) is None:
            raise ConnectorError("انتقال فایل فقط روی ترمینال SSH است (نه Telnet یا کابل کنسول).")
        user = ""
        try:
            user = s.t.client.get_transport().get_username() or ""
        except Exception:  # noqa — فقط نمایش
            pass
        res = self._xc(self._xfer.attach, self._uname(), s.t.client, s.title, s.host, s.port, user)
        x = res["conn"]
        self._store.add_history("transfer", x["title"], "ok", f"انتقال فایل SFTP روی ترمینال باز {x['host']}:{x['port']}"
                                + (f" (یوزر {user})" if user else ""))
        return res

    @_safe
    def xfer_conns(self):
        from .xfer import human
        lim = self._xfer.limit()
        return {"conns": self._xfer.list(self._uname()), "limit": lim, "limit_h": human(lim) if lim else "",
                "desktop": not paths.is_server()}

    @_safe
    def xfer_ls(self, cid, path=""):
        r = self._xc(lambda: self._xfer.get(cid, self._uname()).ls(path))
        return {"cwd": r["path"], "items": r["items"]}

    @_safe
    def xfer_mkdir(self, cid, path):
        self._xc(lambda: self._xfer.get(cid, self._uname()).mkdir(path))
        return {}

    @_safe
    def xfer_delete(self, cid, items):
        c = self._xc(self._xfer.get, cid, self._uname())
        done = []
        for it in items or []:
            self._xc(c.delete, it.get("path"), bool(it.get("dir")))
            done.append(str(it.get("path")))
        if done:
            self._store.add_history("transfer", c.title, "ok", f"حذف روی {c.proto.upper()}: {', '.join(done[:10])}"
                                    + (f" و {len(done) - 10} مورد دیگر" if len(done) > 10 else ""))
        return {"deleted": len(done)}

    @_safe
    def xfer_rename(self, cid, src, dst):
        c = self._xc(self._xfer.get, cid, self._uname())
        self._xc(c.rename, src, dst)
        self._store.add_history("transfer", c.title, "ok", f"تغییر نام: {src} ← {dst}")
        return {}

    @_safe
    def xfer_close(self, cid):
        self._xc(self._xfer.close, cid, self._uname())
        return {}

    @_safe
    def xfer_put_begin(self, cid, remote_dir, name, size, overwrite=False):
        return self._xc(self._xfer.put_begin, self._uname(), cid, remote_dir, name, size, overwrite)

    @_safe
    def xfer_put(self, jid, off, b64):
        return self._xc(self._xfer.put_chunk, self._uname(), jid, off, b64)

    @_safe
    def xfer_get(self, cid, rpath):
        """حالت وب: آدرس دانلود جریانی یک‌بارمصرف."""
        if not paths.is_server():
            raise ConnectorError("در حالت دسکتاپ فایل را به پنل «این کامپیوتر» بکشید.")
        r = self._xc(self._xfer.get_begin, self._uname(), cid, rpath)
        return {"url": "/xfer/" + r["token"], "job": r["job"]}

    # ---- ویرایشگر متن (1.58)
    def _tedit(self):
        from . import textedit
        if not getattr(self, "_tevers", None):
            self._tevers = textedit.Versions(self._vault)
        return textedit

    @_safe
    def xfer_read_text(self, cid, path):
        te = self._tedit()
        c = self._xc(self._xfer.get, cid, self._uname())
        try:
            r = self._xc(te.read, c, str(path or ""))
        except te.EditError as e:
            raise ConnectorError(str(e))
        r["versions"] = len(self._tevers.list(self._uname(), te.conn_key(c), r["path"]))
        return r

    @_safe
    def xfer_write_text(self, cid, path, text, enc="utf-8", eol="LF", expect_hash=None, keep_prev=False, force=False):
        te = self._tedit()
        c = self._xc(self._xfer.get, cid, self._uname())
        path = str(path or "")
        try:
            r, old, _new = self._xc(te.write, c, path, str(text or ""), str(enc or "utf-8"), str(eol or "LF"),
                                    expect_hash, bool(force))
        except te.EditError as e:
            raise ConnectorError(str(e))
        if r.get("conflict"):
            return r
        if keep_prev and old is not None:
            try:
                self._tevers.add(self._uname(), te.conn_key(c), path, old, c.title)
            except Exception:
                log.exception("edit version")
        self._store.add_history("transfer", c.title, "ok", f"ویرایش و ذخیره‌ی فایل {path}", "", path, user=self._uname())
        r["versions"] = len(self._tevers.list(self._uname(), te.conn_key(c), path))
        return r

    @_safe
    def xfer_text_versions(self, cid, path):
        te = self._tedit()
        c = self._xc(self._xfer.get, cid, self._uname())
        return {"versions": self._tevers.list(self._uname(), te.conn_key(c), str(path or ""))}

    @_safe
    def xfer_text_version(self, cid, path, vid):
        te = self._tedit()
        c = self._xc(self._xfer.get, cid, self._uname())
        try:
            return {"text": self._tevers.get(self._uname(), te.conn_key(c), str(path or ""), str(vid))}
        except te.EditError as e:
            raise ConnectorError(str(e))

    @_safe
    def xfer_local(self, cid, direction, items, target_dir, overwrite=False):
        if paths.is_server():
            raise ConnectorError("این بخش در حالت سرور در دسترس نیست.")
        return self._xc(self._xfer.local_transfer, self._uname(), cid, "up" if direction == "up" else "down",
                        items, target_dir, bool(overwrite))

    @_safe
    def local_ls(self, path=""):
        """پنل «این کامپیوتر» (فقط حالت دسکتاپ)."""
        if paths.is_server():
            raise ConnectorError("این بخش در حالت سرور در دسترس نیست.")
        p = str(path or "").strip()
        if not p:
            if os.name == "nt":
                import string
                drives = [f"{d}:\\" for d in string.ascii_uppercase if os.path.exists(f"{d}:\\")]
                return {"cwd": "", "items": [{"name": d, "dir": True, "size": 0, "mtime": 0} for d in drives],
                        "home": str(Path.home())}
            p = "/"
        base = Path(p).expanduser().resolve()
        if not base.is_dir():
            raise ConnectorError("پوشه پیدا نشد.")
        items = []
        try:
            with os.scandir(base) as it:
                for e in it:
                    try:
                        isdir = e.is_dir()
                        stt = e.stat()
                        items.append({"name": e.name, "dir": isdir, "size": 0 if isdir else stt.st_size, "mtime": stt.st_mtime})
                    except OSError:
                        continue
        except PermissionError:
            raise ConnectorError("دسترسی به این پوشه نیست.")
        parent = str(base.parent) if base.parent != base else ("" if os.name == "nt" else "/")
        return {"cwd": str(base), "items": items, "parent": parent, "home": str(Path.home()), "sep": os.sep}

    @_safe
    def xfer_jobs(self):
        return {"jobs": self._xfer.job_list(self._uname())}

    @_safe
    def xfer_cancel(self, jid):
        self._xc(self._xfer.cancel, self._uname(), jid)
        return {}

    @_safe
    def xfer_clear(self):
        self._xfer.clear_jobs(self._uname())
        return {}

    @_safe
    def xfer_clear_one(self, jid):
        self._xfer.clear_jobs(self._uname(), str(jid or ""))
        return {}

    @_safe
    def tftp_start(self, device_ids=None, hosts=None, port=69, write=True):
        devs = self._check_devs(device_ids or [])
        allowed = [d["host"] for d in devs] + [str(h).strip() for h in hosts or [] if str(h).strip()]
        try:
            port = int(port or 69)
            if not 0 < port < 65536:
                raise ValueError
        except ValueError:
            raise ConnectorError("پورت نامعتبر است.")
        st = self._xc(self._xfer.tftp_start, self._uname(), allowed, port, bool(write))
        return self._tftp_cmds(st, devs)

    def _tftp_cmds(self, st, devs=None):
        from .xfer import ready_commands
        if st.get("running") and st.get("local_ip"):
            types = {d.get("device_type") for d in devs or []} or {"cisco_ios", "fortinet", "linux"}
            st["commands"] = {t: ready_commands(t, st["local_ip"]) for t in sorted(types)}
            st["commands"] = {k: v for k, v in st["commands"].items() if v}
        return st

    @_safe
    def tftp_status(self):
        return self._tftp_cmds(self._xfer.tftp_status(self._uname()))

    @_safe
    def tftp_stop(self):
        self._xfer.tftp_stop(self._uname())
        return {}

    @_safe
    def tftp_add_local(self, files=None):
        if paths.is_server():
            raise ConnectorError("این بخش در حالت سرور در دسترس نیست.")
        return self._tftp_cmds(self._xc(self._xfer.tftp_add_local, self._uname(), files))

    @_safe
    def tftp_remove(self, name):
        return self._tftp_cmds(self._xfer.tftp_remove(self._uname(), str(name)))

    def _received_ok(self, rid):
        """فایل دریافتی TFTP فقط برای کسی که دریافتش کرده (یا ادمین)."""
        p = self._xfer.received_path(rid)
        if not p:
            raise ConnectorError("فایل پیدا نشد.")
        u = self._current_user()
        if u and u.get("role") != "admin":
            row = self._store.history_by_file(str(p))
            if not row or (row.get("user") or "").lower() != self._uname():
                raise ConnectorError("فایل پیدا نشد.")
        return p

    @_safe
    def tftp_received_get(self, rid):
        p = self._received_ok(rid)
        name = p.name.split("_", 3)[-1][:-5] if p.name.endswith(".akrp") else p.name
        if paths.is_server():
            return {"url": "/xfer/" + self._xfer.get_file_begin(self._uname(), p, name)}
        if not self._window:
            raise ConnectorError("پنجره در دسترس نیست.")
        import webview
        from .xfer import enc_iter
        res = self._window.create_file_dialog(webview.SAVE_DIALOG, save_filename=name)
        if not res:
            return {"cancelled": True}
        dest = res[0] if isinstance(res, (list, tuple)) else res
        with open(dest, "wb") as f:
            for c in enc_iter(p):
                f.write(c)
        return {"saved": str(dest)}

    # ------------------------------------------------------------ ابزارهای شبکه (1.31)
    def _net(self, fn, *a):
        from .nettools import NetError
        try:
            return fn(*a)
        except NetError as e:
            raise ConnectorError(str(e))

    @property
    def _netjobs(self):
        if not hasattr(self, "_nj"):
            from .nettools import Jobs
            self._nj = Jobs()
        return self._nj

    @_safe
    def net_oui(self, text):
        """سازنده‌ی MACهای یک متن (تا ۵۰۰۰ مورد)؛ آفلاین از جدول IEEE."""
        from .nettools import OUI, extract_macs
        text = str(text or "")[:2_000_000]
        macs = extract_macs(text)
        return {"items": [{"mac": m, "vendor": OUI.lookup(m)} for m in macs], "info": OUI.info()}

    @_safe
    def net_oui_update(self):
        """به‌روزرسانی جدول سازنده‌ها از سایت IEEE (فقط ادمین؛ داده‌ی عمومی)."""
        from .nettools import OUI
        try:
            info = self._net(OUI.update_from_ieee)
        except ConnectorError:
            raise
        except Exception as e:
            raise ConnectorError(f"دریافت از سایت IEEE ناموفق بود: {str(e)[:200]}")
        self._store.add_history("nettools", "OUI", "ok", f"جدول سازنده‌های MAC از IEEE به‌روز شد ({info['entries']} مورد)")
        return info

    @_safe
    def net_oui_import(self, path=None):
        """1.45.1: ورود فایل CSV رسمی IEEE (وقتی سایت IEEE از این شبکه باز نمی‌شود؛ فقط ادمین)."""
        from .nettools import OUI
        if paths.is_server():
            path = server_path(path)
        elif not path:
            if not self._window:
                raise ConnectorError("انتخاب فایل در این محیط در دسترس نیست.")
            import webview
            res = self._window.create_file_dialog(webview.OPEN_DIALOG, allow_multiple=True, file_types=("CSV (*.csv)", "All files (*.*)"))
            if not res:
                return {"cancelled": True}
            path = list(res) if isinstance(res, (list, tuple)) else [res]
        files = path if isinstance(path, list) else [path]
        texts = []
        for f in files[:3]:
            p = Path(str(f))
            if not p.is_file() or p.stat().st_size > 20 * 1024 * 1024:
                raise ConnectorError("فایل پیدا نشد یا خیلی بزرگ است.")
            texts.append(atrest.read_bytes(p).decode("utf-8", "replace"))
        info = self._net(OUI.import_files, texts)
        self._store.add_history("nettools", "OUI", "ok", f"جدول سازنده‌های MAC از فایل IEEE به‌روز شد ({info['imported']} پیشوند، کل {info['entries']})")
        return info

    @_safe
    def net_rdap(self, ip):
        from .nettools import rdap_lookup
        res = self._net(rdap_lookup, ip)
        self._store.add_history("nettools", res["ip"], "ok", f"RDAP: {res.get('name') or '-'} ({res.get('country') or '-'})")
        return res

    @_safe
    def net_trace_start(self, host, hops=30, wait=2, resolve=False):
        from .nettools import clean_host, traceroute
        h = self._net(clean_host, host)
        try:
            hops, wait = max(1, min(int(hops or 30), 64)), max(1, min(int(wait or 2), 10))
        except (TypeError, ValueError):
            raise ConnectorError("مقدار نامعتبر است.")
        self._store.add_history("nettools", h, "ok", f"Traceroute به {h}")
        return self._net(self._netjobs.start, self._uname(), "trace", h,
                         lambda j: traceroute(j, h, hops, wait, bool(resolve)))

    def _net_targets(self):
        return [t for t in self._mon.targets().values() if t.get("kind") == "snmp" and t.get("enabled") and self._mon_visible(t)]

    @_safe
    def net_locate_targets(self):
        return {"targets": [{"id": t["id"], "name": t["name"], "host": t.get("host") or "", "grp": t.get("grp") or ""}
                            for t in self._net_targets()]}

    @_safe
    def net_locate_start(self, query, ids=None):
        """محل IP/MAC: جدول ARP و MAC هدف‌های SNMP مانیتورینگ (فقط خواندن SNMP؛ هیچ تغییری روی دستگاه)."""
        from .nettools import locate
        ts = self._net_targets()
        if ids:
            want = {int(x) for x in ids if str(x).isdigit()}
            ts = [t for t in ts if t["id"] in want]
        if len(ts) > 300:
            raise ConnectorError("حداکثر ۳۰۰ دستگاه در هر جستجو.")
        topo = self._mon.topo.load() or {}
        up = {}
        for lk in topo.get("links") or []:
            up.setdefault(lk["a"], set()).add(lk.get("a_port") or "")
            if lk.get("b"):
                up.setdefault(lk["b"], set()).add(lk.get("b_port") or "")
        snmp = self._mon.snmp
        q = str(query or "").strip()[:100]
        self._store.add_history("nettools", q, "ok", f"جستجوی محل {q} روی {len(ts)} دستگاه SNMP")
        return self._net(self._netjobs.start, self._uname(), "locate", q,
                         lambda j: locate(j, q, ts, snmp.cred_for, snmp.client, up, self._demo))

    @_safe
    def net_job(self, jid, since=0):
        from .nettools import Jobs
        j = self._net(self._netjobs.get, jid, self._uname())
        return Jobs.public(j, int(since or 0))

    @_safe
    def net_job_cancel(self, jid):
        return self._net(self._netjobs.cancel, jid, self._uname())

    # ------------------------------------------------------------ مانیتورینگ
    @property
    def _mon(self):
        return self._worker.monitor

    def _mon_admin(self):
        u = self._current_user()
        return u is None or u.get("role") == "admin"

    def _mon_can_add(self):
        u = self._current_user()
        return (u is None or u.get("role") in ("admin", "operator")) and self._level("monitor") == "run"

    def _mon_visible(self, t):
        return self._mon_admin() or not t.get("owner") or t.get("owner") == self._uname()

    def _mon_get(self, tid, edit=False):
        t = self._store.mon_target(int(tid))
        if not t or not self._mon_visible(t):
            raise ConnectorError("هدف پیدا نشد.")
        if edit and not self._mon_admin() and t.get("owner") != self._uname():
            raise ConnectorError("هدف‌های مشترک را فقط ادمین تغییر می‌دهد.")
        return t

    def _mon_cfg(self):
        c = self._settings.get("monitor") or {}
        return {"repeat": int(c.get("repeat", 3) or 1), "sound_on_up": c.get("sound_on_up", True) is not False,
                "quiet": c.get("quiet") or {}, "sound_down": bool(c.get("sound_down")), "sound_up": bool(c.get("sound_up")),
                "background": c.get("background", True) is not False, "show_window": c.get("show_window", True) is not False}

    @_safe
    def mon_list(self):
        from .monitor import ICONS, MAX_TARGETS
        ts = [self._mon.public(t) for t in self._store.mon_targets() if self._mon_visible(t)]
        for t in ts:
            t["mine"] = bool(t.get("owner")) and t["owner"] == self._uname()
            t["can_edit"] = self._mon_admin() or (t["mine"] and self._mon_can_add())
        out = {"targets": ts, "icons": list(ICONS), "max": MAX_TARGETS, "cfg": self._mon_cfg(), "seq": self._mon.seq,
               "can_add": self._mon_can_add(), "admin": self._mon_admin(), "desktop": not paths.is_server(),
               "policies": [{"id": p["id"], "name": p["name"]} for p in self._store.pol_list()],
               "templates": self._tpl_brief(), "cfg_rev": self._mon.cfg_rev}
        if self._mon_admin():
            cap = self._mon.capacity()
            out["capacity"] = {k: cap[k] for k in ("targets", "per_min", "need_per_min", "late")}
            out["capacity"]["degraded"] = (cap.get("workers") or {}).get("degraded") or ""
        return out

    @_safe
    def mon_state(self, since=0):
        """poll سبک رابط (هر چند ثانیه): هشدارهای تازه و تعداد قطع‌ها."""
        if "monitor" not in perms.enabled_features(self._settings) or self._level("monitor") == "none":
            return {"seq": self._mon.seq, "alerts": [], "down": [], "alarm": [], "total": 0, "cfg": self._mon_cfg(), "disabled": True}
        vis = {t["id"]: t for t in self._store.mon_targets() if self._mon_visible(t)}
        down = [vis[i].get("name") for i, st in self._mon.state.items() if i in vis and st.get("status") == "down"
                and vis[i].get("enabled") and not st.get("maint")]
        alarm = [vis[i].get("name") for i, lv in self._mon.snmp.live.items() if i in vis and vis[i].get("enabled")
                 and lv.get("level") == "crit" and vis[i].get("name") not in down]
        alerts = [a for a in list(self._mon.alerts) if a["seq"] > int(since or 0) and a["target"] in vis]
        return {"seq": self._mon.seq, "alerts": alerts, "down": down, "alarm": alarm, "total": len(vis), "cfg": self._mon_cfg()}

    @_safe
    def mon_save(self, target):
        from .monitor import MAX_TARGETS, MonitorError, clean_target
        t = target if isinstance(target, dict) else {}
        old = None
        if t.get("id"):
            old = self._mon_get(t["id"], edit=True)
            owner = old.get("owner") or ""
        else:
            if len(self._store.mon_targets()) >= MAX_TARGETS:
                raise ConnectorError(f"حداکثر {MAX_TARGETS} هدف مانیتورینگ مجاز است.")
            owner = "" if self._mon_admin() else self._uname()
        try:
            c = clean_target(t, owner)
        except MonitorError as e:
            raise ConnectorError(str(e))
        if c["kind"] == "snmp":
            c["cred_id"] = self._snmp_cred(t.get("cred_id"), owner)
        c["parent_id"] = self._mon_parent_ok(c.get("parent_id"), owner, t.get("id"))
        pid = t.get("policy_id")
        if pid in (None, "", 0, "0", "custom"):
            c["policy_id"] = None
        else:
            try:
                pid = int(pid)
            except (TypeError, ValueError):
                raise ConnectorError("سیاست پایش نامعتبر است.")
            if pid not in {p["id"] for p in self._store.pol_list()}:
                raise ConnectorError("سیاست پایش پیدا نشد.")
            c["policy_id"] = pid
        c["tpl"] = self._tpl_ok(t.get("tpl", (old or {}).get("tpl") if t.get("id") else ""))
        tid = self._store.mon_save(c)
        self._mon.state.pop(tid, None)
        self._mon.reload()
        if c["kind"] != "snmp":
            self._mon.snmp.clear(tid)
        else:
            self._mon.snmp.prev.pop(tid, None)      # آدرس یا شمارنده‌ها ممکن است عوض شده باشند
        self._store.add_history("monitor", c["name"], "ok", ("ویرایش هدف" if t.get("id") else "هدف تازه") +
                                f" — {c['kind']} {c['url'] or c['host']}{':' + str(c['port']) if c['port'] else ''} — هر {c['interval']} ثانیه",
                                owner=c.get("owner") or "")
        return {"id": tid}

    def _mon_parent_ok(self, pid, owner, tid=None):
        """پدر باید هدفی باشد که صاحب فرزند هم می‌بیند (هدف مشترک فقط پدر مشترک)، و حلقه نسازد."""
        if not pid:
            return None
        p = self._store.mon_target(int(pid))
        if not p or (p.get("owner") and p["owner"] != owner) or not self._mon_visible(p):
            raise ConnectorError("هدف «وابسته به» پیدا نشد یا برای این هدف مجاز نیست (هدف مشترک فقط به هدف مشترک وابسته می‌شود).")
        if tid:
            ts = {t["id"]: t for t in self._store.mon_targets()}
            cur, seen = p, set()
            while cur and cur["id"] not in seen:
                if cur["id"] == int(tid):
                    raise ConnectorError("این وابستگی حلقه می‌سازد (هدف نمی‌تواند به فرزند خودش وابسته باشد).")
                seen.add(cur["id"])
                cur = ts.get(cur.get("parent_id"))
        return p["id"]

    @_safe
    def mon_parent_group(self, grp, parent_id):
        """«وابسته به» برای همه‌ی هدف‌های یک گروه که کاربر می‌تواند ویرایش کند (به‌جز خود پدر و پدرهایش)."""
        grp = str(grp or "").strip()
        if not grp:
            raise ConnectorError("گروه خالی است.")
        mine = [t for t in self._store.mon_targets() if (t.get("grp") or "") == grp and t["id"] != int(parent_id or 0)
                and (self._mon_admin() or t.get("owner") == self._uname())]
        done = []
        for t in mine:
            try:
                done.append((t["id"], self._mon_parent_ok(parent_id, t.get("owner") or "", t["id"])))
            except ConnectorError:
                continue
        for tid, pid in done:
            self._store.mon_set_parent([tid], pid)
        self._mon.reload()
        p = self._store.mon_target(int(parent_id)) if parent_id else None
        self._store.add_history("monitor", grp, "ok", f"وابستگی گروه: {len(done)} هدف ← {p['name'] if p else 'بدون پدر'}")
        return {"count": len(done), "skipped": len(mine) - len(done)}

    @_safe
    def mon_noc(self, dash=None):
        """نمای NOC (هر چند ثانیه): وضعیت فشرده‌ی هدف‌های قابل دیدن + رخدادهای اخیر.
        1.35: dash = شناسه‌ی داشبورد (چیدمان، هدف‌ها، نمودارها)؛ ردیف‌های کامل جدول/کاشی هم برمی‌گردند.
        عمداً در POLL نیست: صفحه‌ی NOC باز = فعالیت (نشست مانیتور دیواری منقضی نشود)."""
        if "monitor" not in perms.enabled_features(self._settings):
            return {"targets": [], "alerts": [], "disabled": True}
        from .monviews import in_scope
        D = self._noc_dash(dash) if dash else None
        now = time.time()
        out = []
        eff = self._mon.targets()
        for t in self._store.mon_targets():
            if not self._mon_visible(t) or (D and not in_scope(t, D)):
                continue
            st = self._mon.state.get(t["id"]) or {}
            lv = self._mon.snmp.live.get(t["id"]) if t.get("kind") == "snmp" else None
            out.append({"id": t["id"], "name": t.get("name") or t["host"], "grp": t.get("grp") or "", "icon": t.get("icon"),
                        "status": (st.get("status") or "unknown") if t.get("enabled") else "paused", "since": st.get("since"),
                        "rtt": st.get("rtt"), "maint": st.get("maint") or "", "cause": st.get("cause") or "", "err": st.get("err") or "",
                        "level": (lv or {}).get("level") or "", "alarms": [a.get("msg") for a in (lv or {}).get("alarms") or []][:3],
                        "kind": t.get("kind"), "host": t.get("host") or "", "url": t.get("url") or "", "port": t.get("port"),
                        "tpl": ((eff.get(t["id"]) or {}).get("_tpl") or {}).get("card") or []})
        vis = {t["id"] for t in out}
        alerts = [a for a in list(self._mon.alerts) if a["target"] in vis][-30:]
        res = {"targets": out, "alerts": alerts[::-1], "now": now}
        if D:
            _, rows = self._mon.rows.changed(0, [t["id"] for t in out])
            res["rows"], res["dash"] = rows, D
            res["dash"]["charts"] = [c for c in D["charts"] if c["tid"] in vis]
        return res

    # ---- رخدادهای دستگاه: Trap و Syslog (1.25)
    @_safe
    def mon_events_query(self, rng="24h", kinds=None, sev=None, q="", tid=None):
        from . import trange
        try:
            since, until = trange.resolve(rng if isinstance(rng, dict) else str(rng))
        except ValueError as e:
            raise ConnectorError(str(e))
        kinds = [k for k in (kinds or []) if k in ("trap", "syslog")] or None
        sev = [x for x in (sev or []) if x in ("crit", "warn", "info", "ok")] or None
        vis = {t["id"] for t in self._store.mon_targets() if self._mon_visible(t)}
        tids = None
        if tid:
            if int(tid) not in vis:
                raise ConnectorError("هدف پیدا نشد.")
            tids = {int(tid)}
        elif not self._mon_admin():
            tids = vis                     # منبع ناشناخته (بدون هدف) فقط برای ادمین
        from .devevents import EventsError
        try:
            r = self._mon.events.query(since, until, kinds, sev, str(q or "")[:200], None, tids)
        except EventsError as e:
            raise ConnectorError(str(e))
        return {**r, "since": since, "until": until}

    @_safe
    def mon_events_status(self):
        from .devevents import trapdb
        ev = self._mon.events
        db = trapdb()
        return {"cfg": ev.cfg(), "status": ev.status, "stats": ev.stats, "recent": list(ev.recent)[:20],
                "trapdb": {"traps": len(db.get("traps") or {}), "source": db.get("source", "")}}

    @_safe
    def mon_events_cfg_save(self, cfg):
        from .devevents import EventsError, clean_cfg
        try:
            c = clean_cfg(cfg if isinstance(cfg, dict) else {})
        except EventsError as e:
            raise ConnectorError(str(e))
        self._settings.update({"events": c})
        self._mon._ev_sig = "restart"        # حلقه‌ی مانیتور با امضای تازه دوباره راه می‌اندازد
        self._store.add_history("monitor", "Trap و Syslog", "ok",
                                f"Trap: {'روشن، UDP ' + str(c['trap_port']) if c['trap_enabled'] else 'خاموش'} — "
                                f"Syslog: {'روشن، ' + str(c['syslog_port']) if c['syslog_enabled'] else 'خاموش'}")
        return {"cfg": c}

    # ---- توپولوژی (1.26)
    @_safe
    def mon_topo(self, root=None):
        from .topology import suggest
        vis = {t["id"]: t for t in self._store.mon_targets() if self._mon_visible(t)}
        d = self._mon.topo.load() or {}
        links = [lk for lk in d.get("links") or [] if lk["a"] in vis and (not lk.get("b") or lk["b"] in vis)]
        # 1.27.1: نقشه فقط پس از راه‌اندازی ادمین (انتخاب دستگاه‌ها و اسکن)؛ فقط همان دستگاه‌ها و همسایه‌هایشان رسم می‌شوند
        ids = [int(x) for x in (self._settings.get("topology", "ids", default=[]) or []) if str(x).isdigit()]
        if not ids or not d.get("at"):                  # راه‌اندازی نشده (یا نقشه‌ی نسخه‌های قبل بدون انتخاب ادمین): هیچ نقشه‌ای
            d, links = {}, []
        links = [lk for lk in links if lk["a"] in ids]
        show = (set(ids) | {lk["b"] for lk in links if lk.get("b")}) if d.get("at") else set()

        def node(t):
            return {"id": t["id"], "name": t["name"], "grp": t.get("grp") or "", "kind": t["kind"], "icon": t.get("icon"),
                    "parent_id": t.get("parent_id"), "status": (self._mon.state.get(t["id"]) or {}).get("status", "unknown")
                    if t.get("enabled") else "paused"}
        out = {"at": d.get("at"), "scanned": d.get("scanned", 0), "links": links, "scanning": self._mon.topo.scanning,
               "progress": self._mon.topo.progress, "errors": {k: v for k, v in (d.get("errors") or {}).items() if int(k) in vis},
               "ids": [i for i in ids if i in vis],
               "nodes": [node(t) for t in vis.values() if t["id"] in show],
               "candidates": [{"id": t["id"], "name": t["name"], "host": t.get("host") or "", "grp": t.get("grp") or ""}
                              for t in vis.values() if t["kind"] == "snmp"] if self._mon_admin() else []}
        if root and int(root) in vis:
            sg = suggest(links, int(root), set(vis))
            out["suggest"] = [{"id": k, "parent": v, "current": vis[k].get("parent_id")} for k, v in sorted(sg.items())]
        return out

    @_safe
    def mon_topo_scan(self, ids=None):
        """اسکن همسایه‌ها فقط روی دستگاه‌های SNMPی که ادمین انتخاب کرده (1.27.1؛ هرگز خودکار)."""
        u = self._current_user() or {}
        snmp_ids = {t["id"] for t in self._store.mon_targets() if t["kind"] == "snmp" and self._mon_visible(t)}
        if ids is None:
            ids = self._settings.get("topology", "ids", default=[]) or []
        ids = sorted({int(x) for x in ids if str(x).isdigit() and int(x) in snmp_ids})
        if not ids:
            raise ConnectorError("دست‌کم یک دستگاه SNMP برای نقشه انتخاب کنید.")
        self._settings.update({"topology": {"ids": ids}})
        if not self._mon.topo.scan_async(u.get("username") or "", ids):
            raise ConnectorError("اسکن توپولوژی در حال اجراست.")
        return {}

    @_safe
    def mon_topo_apply(self, root, ids):
        from .topology import suggest
        vis = {t["id"]: t for t in self._store.mon_targets() if self._mon_visible(t)}
        d = self._mon.topo.load() or {}
        sg = suggest(d.get("links") or [], int(root), set(vis))
        done = 0
        want = {int(x) for x in ids or [] if str(x).isdigit()}
        for i in [k for k in sg if k in want]:             # به ترتیب BFS از ریشه (بدون حلقه‌ی موقت)
            if i in vis:
                try:
                    pid = self._mon_parent_ok(sg[i], vis[i].get("owner") or "", i)
                except ConnectorError:
                    continue
                self._store.mon_set_parent([i], pid)
                done += 1
        self._mon.reload()
        self._store.add_history("monitor", "توپولوژی", "ok", f"وابستگی از نقشه برای {done} هدف (ریشه: {vis.get(int(root), {}).get('name', root)})")
        return {"count": done}

    # ---- پنجره‌های نگهداری
    def _maint_visible(self, w):
        return self._mon_admin() or not w.get("owner") or w.get("owner") == self._uname()

    @_safe
    def mon_maint_list(self):
        from .monitor import maint_on, maint_scope
        now = time.time()
        vis = {t["id"] for t in self._store.mon_targets() if self._mon_visible(t)}
        out = []
        for w in self._store.maint_list():
            if not self._maint_visible(w):
                continue
            ids, groups = maint_scope(w)
            w = {k: v for k, v in w.items() if k != "scope"}       # شناسه‌ی هدف‌هایی که کاربر نمی‌بیند فرستاده نمی‌شود
            out.append({**w, "ids": sorted(ids & vis), "groups": sorted(groups), "active": maint_on(w | {"scope": "{}"}, now),
                        "can_edit": self._mon_admin() or (w.get("owner") == self._uname() and self._mon_can_add())})
        return {"windows": out, "can_add": self._mon_can_add()}

    @_safe
    def mon_maint_save(self, w):
        from .monitor import MonitorError, clean_maint
        w = w if isinstance(w, dict) else {}
        if w.get("id"):
            old = self._store.maint_get(int(w["id"]))
            if not old or not (self._mon_admin() or old.get("owner") == self._uname()):
                raise ConnectorError("پنجره پیدا نشد یا اجازه‌ی تغییرش را ندارید.")
            owner = old.get("owner") or ""
        else:
            if len(self._store.maint_list()) >= 500:
                raise ConnectorError("حداکثر ۵۰۰ پنجره‌ی نگهداری.")
            owner = "" if self._mon_admin() else self._uname()
        sc = w.get("scope") if isinstance(w.get("scope"), dict) else {}
        vis = {t["id"] for t in self._store.mon_targets() if self._mon_visible(t)}
        w["scope"] = {"ids": [i for i in (sc.get("ids") or []) if str(i).isdigit() and int(i) in vis], "groups": sc.get("groups") or []}
        try:
            c = clean_maint(w, owner)
        except MonitorError as e:
            raise ConnectorError(str(e))
        mid = self._store.maint_save(c)
        self._mon.reload()
        when = (f"{time.strftime('%Y-%m-%d %H:%M', time.localtime(c['start']))} تا {time.strftime('%Y-%m-%d %H:%M', time.localtime(c['end']))}"
                if c["kind"] == "once" else f"هفتگی {c['t_from']}–{c['t_to']}")
        self._store.add_history("monitor", c["name"], "ok", ("ویرایش" if w.get("id") else "تعریف") + f" پنجره‌ی نگهداری — {when}", owner=c.get("owner") or "")
        return {"id": mid}

    @_safe
    def mon_maint_delete(self, mid):
        w = self._store.maint_get(int(mid))
        if not w or not (self._mon_admin() or w.get("owner") == self._uname()):
            raise ConnectorError("پنجره پیدا نشد یا اجازه‌ی حذفش را ندارید.")
        self._store.maint_delete(w["id"])
        self._mon.reload()
        self._store.add_history("monitor", w["name"], "ok", "پنجره‌ی نگهداری حذف شد", owner=w.get("owner") or "")
        return {}

    @_safe
    def mon_delete(self, tid):
        t = self._mon_get(tid, edit=True)
        self._store.mon_delete(t["id"])
        for x in self._store.lay_list("disc"):         # 1.45: نتیجه‌ی کشف اتصال همین دستگاه
            if str(x["name"]) == str(t["id"]):
                self._store.lay_delete(x["id"], "disc")
        self._mon.state.pop(t["id"], None)
        self._mon.minutes.pop(t["id"], None)
        self._mon.snmp.clear(t["id"])
        self._mon.snmp.remove_files(t["id"])
        self._mon.reload()
        self._store.add_history("monitor", t["name"], "ok", "هدف حذف شد", owner=t.get("owner") or "")
        return {}

    @_safe
    def mon_toggle(self, tid, enabled):
        t = self._mon_get(tid, edit=True)
        t["enabled"] = 1 if enabled else 0
        self._store.mon_save(t)
        self._mon.state.pop(t["id"], None)
        self._mon.reload()
        self._store.add_history("monitor", t["name"], "ok", "بررسی از سر گرفته شد" if enabled else "بررسی متوقف شد",
                                owner=t.get("owner") or "")
        return {}

    @_safe
    def mon_check_now(self, tid):
        t = self._mon_get(tid)
        st = self._mon.state.get(t["id"])
        if st:
            st["next"] = 0
        return {}

    @_safe
    def mon_report(self, rng="24h", ids=None):
        """rng: بازه‌ی آماده («24h»، «7d»…) یا {"from": ts, "to": ts}."""
        vis = {t["id"]: t for t in self._store.mon_targets() if self._mon_visible(t)}
        if ids in (None, "", []):
            want = list(vis)
        else:
            # 1.59.11: شناسه‌ی تکی هم پذیرفته می‌شود؛ شناسه‌ی نامعتبر یا ناپیدا دیگر به «همه‌ی هدف‌های قابل دیدن» برنمی‌گردد
            ids = ids if isinstance(ids, (list, tuple)) else [ids]
            want = []
            for i in ids:
                try:
                    if isinstance(i, bool):
                        raise ValueError
                    i = int(i)
                except (TypeError, ValueError):
                    raise ConnectorError("شناسه‌ی هدف نامعتبر است.") from None
                if i in vis and i not in want:
                    want.append(i)
            if not want:
                raise ConnectorError("هدف پیدا نشد.")
        try:
            S = self._mon.series(rng if isinstance(rng, dict) else str(rng), set(want))
        except ValueError as e:
            return {"ok": False, "error": str(e)}
        step, since, until, data = S["step"], S["since"], S["until"], S["data"]
        now = time.time()
        evs = self._store.mon_events(since, until, set(want))
        rows = []
        for tid in want:
            b = data.get(tid) or []
            n, ok = sum(x[1] for x in b), sum(x[2] for x in b)
            rs, rn = sum(x[3] for x in b), sum(x[4] for x in b)
            mine = [e for e in evs if e["target_id"] == tid]
            real = [e for e in mine if (e.get("kind") or "down") == "down"]
            dur = lambda es: sum(max(0, min(e["end"] or now, until) - max(e["start"], since)) for e in es)  # noqa: E731
            down = dur([e for e in mine if (e.get("kind") or "down") != "maint"])
            rows.append({"id": tid, "name": vis[tid]["name"], "host": vis[tid]["url"] or vis[tid]["host"], "kind": vis[tid]["kind"],
                         "icon": vis[tid]["icon"], "grp": vis[tid]["grp"], "checks": n,
                         "avail": round(100 * ok / n, 3) if n else None, "outages": len(real), "downtime": int(max(0, down)),
                         "unreach": len([e for e in mine if e.get("kind") == "unreach"]),
                         "maint_time": int(dur([e for e in mine if e.get("kind") == "maint"])),
                         "rtt_avg": round(rs / rn, 1) if rn else None, "rtt_max": round(max((x[5] for x in b), default=0), 1) if rn else None,
                         "avail_series": [None if x[1] == 0 else round(100 * x[2] / x[1], 2) for x in b],
                         "rtt_series": [None if x[4] == 0 else round(x[3] / x[4], 1) for x in b]})
        keys = [x[0] for x in next(iter(data.values()), [])]
        from .trange import label
        return {"range": rng if isinstance(rng, str) else label(since, until), "step": step, "since": since, "until": until,
                "res": S["res"], "keys": keys, "rows": rows,
                "events": [{**e, "dur": int((e["end"] or now) - e["start"])} for e in evs[:500]]}

    @_safe
    def srv_health(self):
        """سلامت سرور و برنامه (فقط ادمین): دیسک، RAM، CPU، حجم داده‌ها، مشکل‌های فعلی."""
        return self._worker.health.view()

    @_safe
    def mon_storage(self):
        """حجم داده‌های مانیتورینگ و پایگاه داده (فقط ادمین؛ تنظیمات)."""
        out = self._mon.storage()
        db = 0
        for f in paths.data_dir().glob("state.*"):
            try:
                db += f.stat().st_size
            except OSError:
                pass
        out["db"] = db
        runs = 0
        for f in paths.runs_dir().rglob("*"):
            try:
                runs += f.stat().st_size if f.is_file() else 0
            except OSError:
                pass
        out["runs"] = runs
        return out

    # ------------------------------------------------------------ سیاست پایش و ظرفیت (1.34)
    @_safe
    def mon_pol_list(self):
        from .monitor import clean_policy, MonitorError
        use = self._store.pol_usage()
        out = []
        for p in self._store.pol_list():
            try:
                d = clean_policy(p["data"])
            except MonitorError:
                d = p["data"]
            out.append({"id": p["id"], "name": p["name"], "data": d, "used": use.get(p["id"], 0)})
        return {"policies": out, "can_edit": self._mon_admin()}

    @_safe
    def mon_pol_save(self, pol):
        """ساخت/ویرایش سیاست (فقط ادمین)."""
        from .monitor import POLICY_MAX, MonitorError, clean_policy
        if not self._mon_admin():
            raise ConnectorError("سیاست‌های پایش را فقط ادمین تغییر می‌دهد.")
        p = pol if isinstance(pol, dict) else {}
        name = str(p.get("name") or "").strip()[:60]
        if not name:
            raise ConnectorError("نام سیاست را وارد کنید.")
        pid = int(p["id"]) if p.get("id") else None
        have = self._store.pol_list()
        if pid and pid not in {x["id"] for x in have}:
            raise ConnectorError("سیاست پیدا نشد.")
        if any(x["name"] == name and x["id"] != pid for x in have):
            raise ConnectorError("سیاستی با همین نام هست.")
        if not pid and len(have) >= POLICY_MAX:
            raise ConnectorError(f"حداکثر {POLICY_MAX} سیاست پایش.")
        try:
            data = clean_policy(p.get("data"))
        except MonitorError as e:
            raise ConnectorError(str(e))
        pid = self._store.pol_save(pid, name, data)
        self._mon.reload()
        self._store.add_history("monitor", name, "ok", f"سیاست پایش ویرایش شد — هر {data['interval']} ثانیه" if p.get("id")
                                else f"سیاست پایش ساخته شد — هر {data['interval']} ثانیه")
        return {"id": pid}

    @_safe
    def mon_pol_delete(self, pid):
        if not self._mon_admin():
            raise ConnectorError("سیاست‌های پایش را فقط ادمین تغییر می‌دهد.")
        pid = int(pid)
        p = next((x for x in self._store.pol_list() if x["id"] == pid), None)
        if not p:
            raise ConnectorError("سیاست پیدا نشد.")
        n = self._store.pol_usage().get(pid, 0)
        if n:
            raise ConnectorError(f"این سیاست به {n} هدف داده شده؛ اول سیاست آن هدف‌ها را عوض کنید.")
        self._store.pol_delete(pid)
        self._mon.reload()
        self._store.add_history("monitor", p["name"], "ok", "سیاست پایش حذف شد")
        return {}

    # ------------------------------------------------------------ 1.35: ردیف‌ها، قالب نمایش، پورت‌های نمایشی، داشبورد NOC
    @_safe
    def mon_rows(self, since=0):
        """poll سبک صفحه‌ی مانیتورینگ: فقط ردیف‌های تغییرکرده از rev قبلی + فهرست شناسه‌ها (برای حذف‌شده‌ها)."""
        vis = [t["id"] for t in self._store.mon_targets() if self._mon_visible(t)]
        rev, rows = self._mon.rows.changed(since, vis)
        return {"rev": rev, "cfg_rev": self._mon.cfg_rev, "ids": vis, "rows": rows}

    def _tpl_brief(self):
        from .monviews import BUILTIN_TPL
        return ([{"id": k, "name": v["name"], "builtin": True} for k, v in BUILTIN_TPL.items()]
                + [{"id": str(k), "name": v["name"], "builtin": False} for k, v in self._mon.templates().items()])

    def _tpl_ok(self, tpl):
        tpl = str(tpl or "")
        if not tpl:
            return ""
        from .monviews import BUILTIN_TPL
        if tpl in BUILTIN_TPL or (tpl.isdigit() and int(tpl) in self._mon.templates()):
            return tpl
        raise ConnectorError("قالب نمایش پیدا نشد.")

    @_safe
    def mon_tpl_list(self):
        from .monviews import BLOCKS, BUILTIN_TPL, CARD_FIELDS, DEFAULT_BLOCKS, SUM_CHARTS, TABS
        use = {}
        for t in self._store.mon_targets():
            if t.get("tpl"):
                use[str(t["tpl"])] = use.get(str(t["tpl"]), 0) + 1
        out = [{"id": k, "name": v["name"], "builtin": True, "vendor": v.get("vendor") or "",
                "data": {**{x: v[x] for x in ("card", "tabs", "sum_charts", "ports")}, "blocks": list(v.get("blocks") or DEFAULT_BLOCKS)},
                "used": use.get(k, 0)} for k, v in BUILTIN_TPL.items()]
        out += [{"id": str(k), "name": v["name"], "builtin": False, "data": v["data"], "used": use.get(str(k), 0)}
                for k, v in self._mon.templates().items()]
        return {"templates": out, "can_edit": self._mon_admin(), "fields": list(CARD_FIELDS), "tabs": list(TABS),
                "charts": list(SUM_CHARTS), "blocks": list(BLOCKS)}

    @_safe
    def mon_tpl_save(self, tpl):
        from .monviews import TPL_MAX, ViewError, clean_tpl
        if not self._mon_admin():
            raise ConnectorError("قالب‌های نمایش را فقط ادمین تغییر می‌دهد.")
        p = tpl if isinstance(tpl, dict) else {}
        name = str(p.get("name") or "").strip()[:60]
        if not name:
            raise ConnectorError("نام قالب را وارد کنید.")
        have = self._store.lay_list("tpl")
        lid = int(p["id"]) if str(p.get("id") or "").isdigit() else None
        if lid and lid not in {x["id"] for x in have}:
            raise ConnectorError("قالب پیدا نشد.")
        if not lid and len(have) >= TPL_MAX:
            raise ConnectorError(f"حداکثر {TPL_MAX} قالب نمایش.")
        try:
            data = clean_tpl(p.get("data"))
        except ViewError as e:
            raise ConnectorError(str(e))
        lid = self._store.lay_save(lid, "tpl", name, data)
        self._mon.reload()
        self._store.add_history("monitor", name, "ok", "قالب نمایش ذخیره شد")
        return {"id": str(lid)}

    @_safe
    def mon_tpl_delete(self, lid):
        if not self._mon_admin():
            raise ConnectorError("قالب‌های نمایش را فقط ادمین تغییر می‌دهد.")
        lid = int(lid)
        x = next((x for x in self._store.lay_list("tpl") if x["id"] == lid), None)
        if not x:
            raise ConnectorError("قالب پیدا نشد.")
        self._store.lay_delete(lid, "tpl")          # هدف‌هایش «خودکار» می‌شوند
        self._mon.reload()
        self._store.add_history("monitor", x["name"], "ok", "قالب نمایش حذف شد")
        return {}

    @_safe
    def mon_tpl_set(self, ids, tpl):
        """قالب نمایش چند هدف (حالت ویرایش جدول). فقط هدف‌هایی که کاربر اجازه‌ی ویرایششان را دارد."""
        tpl = self._tpl_ok(tpl)
        ok = []
        for i in [int(x) for x in (ids or [])][:2000]:
            self._mon_get(i, edit=True)
            ok.append(i)
        self._store.mon_set_tpl(ok, tpl)
        self._mon.reload()
        return {"n": len(ok)}

    @_safe
    def mon_show_ports(self, tid, names):
        """پورت‌های نمایشی یک هدف SNMP (ترافیک در جدول، کارت و NOC؛ حداکثر ۴)؛ خالی = خودکار."""
        from .snmp import load_cfg
        t = self._mon_get(tid, edit=True)
        if t.get("kind") != "snmp":
            raise ConnectorError("فقط برای هدف SNMP.")
        cfg = load_cfg(t)
        cfg["show_ports"] = [str(x).strip()[:80] for x in (names or [])[:4] if str(x).strip()]
        t["snmp"] = json.dumps(cfg, ensure_ascii=False)
        self._store.mon_save(t)
        self._mon.reload()
        return {"show_ports": cfg["show_ports"]}

    def _noc_dash(self, did):
        from .monviews import ViewError, clean_noc
        x = next((x for x in self._store.lay_list("noc") if x["id"] == int(did)), None)
        if not x:
            raise ConnectorError("داشبورد پیدا نشد.")
        try:
            return {"id": x["id"], "name": x["name"], **clean_noc(x["data"])}
        except ViewError:
            return {"id": x["id"], "name": x["name"], **clean_noc({})}

    @_safe
    def mon_noc_list(self):
        from .monviews import clean_noc
        out = []
        for x in self._store.lay_list("noc"):
            try:
                d = clean_noc(x["data"])
            except Exception:  # noqa
                d = clean_noc({})
            out.append({"id": x["id"], "name": x["name"], "data": d})
        return {"dashboards": out, "can_edit": self._mon_admin()}

    @_safe
    def mon_noc_save(self, dash):
        from .monviews import NOC_MAX, ViewError, clean_noc
        if not self._mon_admin():
            raise ConnectorError("داشبوردهای NOC را فقط ادمین تغییر می‌دهد.")
        p = dash if isinstance(dash, dict) else {}
        name = str(p.get("name") or "").strip()[:60]
        if not name:
            raise ConnectorError("نام داشبورد را وارد کنید.")
        have = self._store.lay_list("noc")
        lid = int(p["id"]) if str(p.get("id") or "").isdigit() else None
        if lid and lid not in {x["id"] for x in have}:
            raise ConnectorError("داشبورد پیدا نشد.")
        if not lid and len(have) >= NOC_MAX:
            raise ConnectorError(f"حداکثر {NOC_MAX} داشبورد NOC.")
        try:
            data = clean_noc(p.get("data"))
        except ViewError as e:
            raise ConnectorError(str(e))
        lid = self._store.lay_save(lid, "noc", name, data)
        self._store.add_history("monitor", name, "ok", "داشبورد NOC ذخیره شد")
        return {"id": lid}

    @_safe
    def mon_noc_delete(self, lid):
        if not self._mon_admin():
            raise ConnectorError("داشبوردهای NOC را فقط ادمین تغییر می‌دهد.")
        d = self._noc_dash(lid)
        self._store.lay_delete(int(lid), "noc")
        self._store.add_history("monitor", d["name"], "ok", "داشبورد NOC حذف شد")
        return {}

    # ---- داشبوردهای ویجتی (1.42)
    def _dash_visible(self, x):
        o = (x.get("owner") or "").lower()
        return not o or o == (self._uname() or "").lower()

    def _dash_can_edit(self, x):
        return self._dash_visible(x) and (bool(x.get("owner")) or self._mon_can_add())

    @_safe
    def dash_list(self):
        from .dashboards import clean
        out = []
        for x in self._store.lay_list("dash"):
            if not self._dash_visible(x):
                continue
            try:
                d = clean(x["data"])
            except Exception:  # noqa
                d = clean({})
            out.append({"id": x["id"], "name": x["name"], "personal": bool(x.get("owner")), "can_edit": self._dash_can_edit(x), "data": d})
        out.sort(key=lambda z: (z["personal"], z["name"].lower()))
        return {"dashboards": out, "can_shared": self._mon_can_add(), "personal_ok": bool(self._uname())}

    @_safe
    def dash_save(self, dash):
        from .dashboards import DASH_MAX, DASH_USER_MAX, clean
        p = dash if isinstance(dash, dict) else {}
        name = str(p.get("name") or "").strip()[:60]
        if not name:
            raise ConnectorError("نام داشبورد را وارد کنید.")
        have = self._store.lay_list("dash")
        did = int(p["id"]) if str(p.get("id") or "").isdigit() else None
        if did:
            old = next((x for x in have if x["id"] == did), None)
            if not old or not self._dash_visible(old):
                raise ConnectorError("داشبورد پیدا نشد.")
            if not self._dash_can_edit(old):
                raise ConnectorError("داشبوردهای مشترک را فقط ادمین یا کاربر با دسترسی «اجرا»ی مانیتورینگ تغییر می‌دهد.")
            owner = old.get("owner") or ""
        else:
            personal = (bool(p.get("personal")) or not self._mon_can_add()) and bool(self._uname())
            if not personal and not self._mon_can_add():
                raise ConnectorError("ساخت داشبورد مشترک نیاز به دسترسی «اجرا»ی مانیتورینگ دارد.")
            owner = self._uname() if personal else ""
            # 1.59.10 (G2): سقف جدا — شخصی برای هر کاربر، مشترک برای همه (قبلاً شخصی‌های یک کاربر جای بقیه را می‌گرفت)
            if owner and sum(1 for x in have if (x.get("owner") or "") == owner) >= DASH_USER_MAX:
                raise ConnectorError(f"حداکثر {DASH_USER_MAX} داشبورد شخصی برای هر کاربر.")
            if not owner and sum(1 for x in have if not x.get("owner")) >= DASH_MAX:
                raise ConnectorError(f"حداکثر {DASH_MAX} داشبورد مشترک.")
        data = clean(p.get("data"))
        if did:
            self._store.lay_save(did, "dash", name, data)
        else:
            did = self._store.lay_save(None, "dash", name, data, owner)
        self._store.add_history("monitor", name, "ok", "داشبورد " + ("شخصی " if owner else "") + "ذخیره شد", owner=owner or "")
        return {"id": did}

    @_safe
    def dash_admin_list(self):
        """1.59.10 (G2): فقط ادمین — داشبوردهای شخصی همه‌ی کاربران (بدون محتوا) برای پاکسازی."""
        self._need_admin_role()
        out = []
        for x in self._store.lay_list("dash"):
            if not x.get("owner"):
                continue
            try:
                n = sum(len(pg.get("widgets") or []) for pg in (x.get("data") or {}).get("pages") or [])
            except (AttributeError, TypeError):
                n = 0
            out.append({"id": x["id"], "name": x["name"], "owner": x["owner"], "widgets": n, "created": x.get("created")})
        out.sort(key=lambda z: (z["owner"], z["name"].lower()))
        return {"items": out}

    @_safe
    def dash_admin_delete(self, ids):
        self._need_admin_role()
        want = {int(i) for i in (ids or [])[:500] if str(i).isdigit()}
        done = []
        for x in self._store.lay_list("dash"):
            if x["id"] in want and x.get("owner"):
                self._store.lay_delete(x["id"], "dash")
                done.append(x)
        if done:
            self._store.add_history("monitor", "داشبوردها", "ok", f"{len(done)} داشبورد شخصی کاربران با ادمین حذف شد: "
                                    + ", ".join(sorted({x["owner"] for x in done}))[:300])
        return {"deleted": len(done)}

    def _need_admin_role(self):
        u = self._current_user()
        if u is not None and u.get("role") != "admin":
            raise ConnectorError("فقط ادمین.")

    def _drop_user_objects(self, username):
        """1.59.10 (G2): با حذف کاربر داشبوردهای شخصی‌اش هم حذف می‌شود (جای کس دیگری را نگیرد و بی‌صاحب نماند)."""
        name = str(username or "").lower()
        try:
            for x in self._store.lay_list("dash"):
                if (x.get("owner") or "") == name:
                    self._store.lay_delete(x["id"], "dash")
        except Exception:  # noqa — بیلد بدون مانیتورینگ یا پایگاه داده‌ی بسته
            log.exception("حذف داشبوردهای کاربر حذف‌شده")

    @_safe
    def dash_delete(self, did):
        x = next((x for x in self._store.lay_list("dash") if x["id"] == int(did)), None) if str(did or "").isdigit() else None
        if not x or not self._dash_visible(x):
            raise ConnectorError("داشبورد پیدا نشد.")
        if not self._dash_can_edit(x):
            raise ConnectorError("داشبوردهای مشترک را فقط ادمین یا کاربر با دسترسی «اجرا»ی مانیتورینگ حذف می‌کند.")
        self._store.lay_delete(x["id"], "dash")
        self._store.add_history("monitor", x["name"], "ok", "داشبورد حذف شد", owner=x.get("owner") or "")
        return {}

    # ---- نقشه‌های دستی شبکه (1.38)
    def _map_get(self, mid):
        mid = int(mid)
        x = next((x for x in self._store.lay_list("map") if x["id"] == mid), None)
        if not x:
            raise ConnectorError("نقشه پیدا نشد.")
        return x

    def _map_edit_ok(self):
        if not self._mon_can_add():
            raise ConnectorError("ساخت و ویرایش نقشه نیاز به دسترسی «اجرا» در مانیتورینگ دارد.")

    def _map_ctx(self):
        vis = {t["id"]: t for t in self._store.mon_targets() if self._mon_visible(t)}
        return vis, {x["id"]: x for x in self._store.lay_list("map")}

    def _map_dev_states(self, data, vis, maps, depth=0, seen=None):
        """وضعیت همه‌ی دستگاه‌های یک نقشه (و زیرنقشه‌هایش تا سه سطح، بدون حلقه) برای کارت و گره‌ی زیرنقشه."""
        from .netmap import MapStatus
        seen = set(seen or ())
        out = []
        for n in data.get("nodes") or []:
            if n["t"] == "dev" and n.get("tid") in vis:
                t = vis[n["tid"]]
                out.append(MapStatus().node(t, self._mon.state.get(t["id"]) or {}, self._mon.snmp.live.get(t["id"]))["st"])
            elif n["t"] == "map" and depth < 3 and n.get("map") in maps and n["map"] not in seen:
                out += self._map_dev_states(maps[n["map"]]["data"], vis, maps, depth + 1, seen | {n["map"]})
        return out

    @_safe
    def mon_map_list(self):
        from .netmap import worst
        vis, maps = self._map_ctx()
        out = []
        for mid, x in maps.items():
            d = x["data"]
            w, c = worst(self._map_dev_states(d, vis, maps, 0, {mid}))
            out.append({"id": mid, "name": x["name"], "grp": d.get("grp") or "", "worst": w, "counts": c,
                        "n_links": len(d.get("links") or []), "updated": d.get("updated") or x.get("created"),
                        "w": d.get("w"), "h": d.get("h"),
                        "nodes": [{"t": n["t"], "x": n["x"], "y": n["y"], "w": n.get("w"), "h": n.get("h"), "id": n["id"]}
                                  for n in d.get("nodes") or [] if n["t"] != "text"],
                        "links": [[lk["a"], lk["b"]] for lk in d.get("links") or []]})
        out.sort(key=lambda m: m["name"].lower())
        grps = sorted({t.get("grp") or "" for t in vis.values()} - {""})
        return {"maps": out, "can_edit": self._mon_can_add(), "groups": grps}

    @_safe
    def mon_map_get(self, mid):
        x = self._map_get(mid)
        vis, maps = self._map_ctx()
        d = dict(x["data"])
        d["bg"] = any(b["name"] == str(x["id"]) for b in self._store.lay_list("mapbg"))
        devs = [{"id": t["id"], "name": t.get("name") or t["host"], "host": t.get("host") or "", "grp": t.get("grp") or "",
                 "kind": t["kind"], "icon": t.get("icon") or ""} for t in vis.values()]
        return {"id": x["id"], "name": x["name"], "data": d, "can_edit": self._mon_can_add(),
                "devices": devs, "maps": [{"id": k, "name": v["name"]} for k, v in maps.items() if k != x["id"]]}

    @_safe
    def mon_map_bg(self, mid):
        x = self._map_get(mid)
        b = next((b for b in self._store.lay_list("mapbg") if b["name"] == str(x["id"])), None)
        return {"img": (b or {}).get("data", {}).get("img") or ""}

    @_safe
    def mon_map_save(self, m):
        from .netmap import MAP_MAX, MapError, clean_bg, clean_map
        self._map_edit_ok()
        p = m if isinstance(m, dict) else {}
        name = str(p.get("name") or "").strip()[:60]
        if not name:
            raise ConnectorError("نام نقشه را وارد کنید.")
        have = self._store.lay_list("map")
        mid = int(p["id"]) if str(p.get("id") or "").isdigit() else None
        old = next((x for x in have if x["id"] == mid), None) if mid else None
        if mid and not old:
            raise ConnectorError("نقشه پیدا نشد.")
        if not mid and len(have) >= MAP_MAX:
            raise ConnectorError(f"حداکثر {MAP_MAX} نقشه.")
        try:
            data = clean_map(p.get("data"))
            bg = clean_bg(p.get("bg")) if p.get("bg") not in (None, True) else None
        except MapError as e:
            raise ConnectorError(str(e))
        vis = {t["id"] for t in self._store.mon_targets() if self._mon_visible(t)}
        # دستگاه‌هایی که این کاربر نمی‌بیند: از نقشه‌ی قبلی حفظ می‌شوند، ولی کاربر نمی‌تواند تازه اضافه‌شان کند
        prev = {n["id"]: n for n in ((old or {}).get("data") or {}).get("nodes") or []}
        data["nodes"] = [n for n in data["nodes"] if n["t"] != "dev" or n["tid"] in vis
                         or (n["id"] in prev and prev[n["id"]].get("tid") == n["tid"])]
        keep = {n["id"] for n in data["nodes"]}
        data["links"] = [lk for lk in data["links"] if lk["a"] in keep and lk["b"] in keep]
        data["grp"] = str(p.get("grp") or "").strip()[:60]
        data["updated"] = time.time()
        mid = self._store.lay_save(mid, "map", name, data)
        if bg is not None:
            b = next((b for b in self._store.lay_list("mapbg") if b["name"] == str(mid)), None)
            if bg:
                self._store.lay_save(b["id"] if b else None, "mapbg", str(mid), {"img": bg})
            elif b:
                self._store.lay_delete(b["id"], "mapbg")
        self._store.add_history("monitor", name, "ok", "نقشه‌ی شبکه ذخیره شد")
        return {"id": mid}

    @_safe
    def mon_map_delete(self, mid):
        self._map_edit_ok()
        x = self._map_get(mid)
        self._store.lay_delete(x["id"], "map")
        for b in self._store.lay_list("mapbg"):
            if b["name"] == str(x["id"]):
                self._store.lay_delete(b["id"], "mapbg")
        self._store.add_history("monitor", x["name"], "ok", "نقشه‌ی شبکه حذف شد")
        return {}

    @_safe
    def mon_map_status(self, mid):
        """وضعیت زنده‌ی گره‌ها و لینک‌های یک نقشه (هر ۱۵ ثانیه از رابط). دستگاهی که کاربر نمی‌بیند: «hidden» بدون نام."""
        from .netmap import find_if, worst
        x = self._map_get(mid)
        vis, maps = self._map_ctx()
        allt = {t["id"]: t for t in self._store.mon_targets()}
        now = time.time()
        if not hasattr(self, "_mapst"):
            from .netmap import MapStatus
            self._mapst = MapStatus()
        ms = self._mapst
        nodes, lives = {}, {}
        for n in x["data"].get("nodes") or []:
            if n["t"] == "dev":
                if n["tid"] not in vis:
                    nodes[n["id"]] = {"st": "gone"} if n["tid"] not in allt else {"st": "hidden"}
                    continue
                t = vis[n["tid"]]
                lv = self._mon.snmp.live.get(t["id"]) if t.get("kind") == "snmp" else None
                lives[n["id"]] = lv
                nodes[n["id"]] = ms.node(t, self._mon.state.get(t["id"]) or {}, lv)
            elif n["t"] == "map":
                sub = maps.get(n.get("map"))
                if not sub:
                    nodes[n["id"]] = {"st": "gone"}
                    continue
                w, c = worst(self._map_dev_states(sub["data"], vis, maps, 1, {x["id"], sub["id"]}))
                nodes[n["id"]] = {"st": w, "counts": c, "name": sub["name"]}
        links = {}
        for lk in x["data"].get("links") or []:
            na, nb = nodes.get(lk["a"]), nodes.get(lk["b"])
            na = na if na and "name" in na and na.get("kind") else None
            nb = nb if nb and "name" in nb and nb.get("kind") else None
            ia = find_if(lives.get(lk["a"]), lk.get("pa")) if na else None
            ib = find_if(lives.get(lk["b"]), lk.get("pb")) if nb else None
            links[lk["id"]] = ms.link(f"{x['id']}:{lk['id']}", lk, na, nb, ia, ib, now)
        return {"nodes": nodes, "links": links, "now": now}

    @_safe
    def mon_map_ports(self, tid):
        """فهرست پورت‌های یک دستگاه SNMP برای انتخاب در ویرایشگر لینک (از آخرین poll؛ بدون درخواست تازه) + همسایه‌ی LLDP اگر اسکن شده."""
        self._map_edit_ok()
        t = self._mon_get(tid)
        lv = self._mon.snmp.live.get(t["id"]) if t.get("kind") == "snmp" else None
        nb = {}
        for lk in (self._mon.topo.load() or {}).get("links") or []:
            if lk.get("a") == t["id"]:
                nb[lk.get("a_port") or ""] = {"tid": lk.get("b"), "port": lk.get("b_port") or "", "name": lk.get("b_name") or ""}
            elif lk.get("b") == t["id"]:
                nb[lk.get("b_port") or ""] = {"tid": lk.get("a"), "port": lk.get("a_port") or "", "name": ""}
        ports = [{"name": x["name"], "alias": x.get("alias") or "", "descr": x.get("descr") or "", "oper": x.get("oper"),
                  "admin": x.get("admin"), "speed": x.get("speed"), "nb": nb.get(x["name"])} for x in (lv or {}).get("ifs") or []]
        return {"ports": ports, "polled": bool(lv), "kind": t.get("kind")}

    @_safe
    def mon_map_lldp(self, mid=None, tids=None):
        """پیشنهاد لینک بین دستگاه‌های روی نقشه از آخرین اسکن LLDP/CDP (اگر اسکنی انجام شده باشد؛ اختیاری)."""
        self._map_edit_ok()
        vis = {t["id"] for t in self._store.mon_targets() if self._mon_visible(t)}
        on = {int(i) for i in (tids or []) if str(i).isdigit()} & vis
        d = self._mon.topo.load() or {}
        out = [{"a": lk["a"], "b": lk["b"], "pa": lk.get("a_port") or "", "pb": lk.get("b_port") or ""}
               for lk in d.get("links") or [] if lk.get("b") and lk["a"] in on and lk["b"] in on]
        return {"links": out, "scanned": bool(d.get("at"))}

    # ---- 1.45: کشف اتصال‌ها از ARP/MAC (فقط با دکمه؛ نتیجه‌ی هر دستگاه برای نقشه‌های دیگر نگه داشته می‌شود)
    def _disc_jobs(self):
        if getattr(self, "_discj", None) is None:
            from .nettools import Jobs
            self._discj = Jobs()
        return self._discj

    def _disc_cache(self):
        """نتیجه‌های ذخیره‌شده؛ داده (IP و MAC شبکه) جدا رمز می‌شود چون ستون mon_layouts در MySQL رمز ستونی ندارد."""
        import base64
        from . import atrest
        out = {}
        for x in self._store.lay_list("disc"):
            if not str(x["name"]).isdigit():
                continue
            try:
                x["data"] = json.loads(atrest.decrypt(base64.b64decode(x["data"]["enc"])).decode("utf-8"))
            except Exception:  # noqa — خراب یا کلید عوض شده ← انگار بررسی نشده
                continue
            out[int(x["name"])] = x
        return out

    def _disc_save(self, lid, tid, d):
        import base64
        from . import atrest
        enc = base64.b64encode(atrest.encrypt(json.dumps(d, ensure_ascii=False).encode("utf-8"))).decode("ascii")
        self._store.lay_save(lid, "disc", str(tid), {"v": 1, "enc": enc})

    @_safe
    def mon_map_disc_info(self, tids=None):
        """آخرین بررسی ذخیره‌شده‌ی هر دستگاه (زمان و خطاها؛ خود جدول‌ها به رابط نمی‌روند)."""
        self._map_edit_ok()
        vis = {t["id"] for t in self._store.mon_targets() if self._mon_visible(t)}
        want = {int(i) for i in (tids or []) if str(i).isdigit()} & vis
        out = {}
        for tid, x in self._disc_cache().items():
            if tid in want:
                d = x["data"]
                out[str(tid)] = {"t": d.get("t"), "full": d.get("fdb") is not None, "errors": d.get("errors") or [],
                                 "ports": len({(f[2], f[3]) for f in d.get("fdb") or []}), "macs": len(d.get("fdb") or [])}
        return {"info": out}

    @_safe
    def mon_map_disc_start(self, tids, refresh=False, peers=True, edge_max=4, peer_tids=None):
        """tids: دستگاه‌هایی که نتیجه برایشان لازم است (یک دستگاه انتخاب‌شده یا همه‌ی دستگاه‌های نقشه).
        refresh: دوباره خواندن حتی اگر نتیجه‌ی ذخیره‌شده هست. peers: MAC اینترفیس‌های بقیه‌ی دستگاه‌های peer_tids (فقط ifPhysAddress)
        وقتی هنوز بررسی نشده‌اند. edge_max: حداکثر MAC روی پورت برای «دستگاه ناشناس»."""
        from . import mapdisc
        self._map_edit_ok()
        vis = {t["id"]: t for t in self._mon.targets().values() if self._mon_visible(t)}
        snmp_ok = lambda tid: tid in vis and vis[tid].get("kind") == "snmp" and vis[tid].get("enabled")  # noqa: E731
        scope = [int(i) for i in (tids or []) if str(i).isdigit() and snmp_ok(int(i))][:300]
        if not scope:
            raise ConnectorError("هیچ دستگاه SNMP فعالی برای کشف اتصال انتخاب نشده است.")
        peer = [int(i) for i in (peer_tids or []) if str(i).isdigit() and snmp_ok(int(i)) and int(i) not in scope][:300]
        edge = max(1, min(64, int(edge_max or 4)))
        cache = self._disc_cache()
        snmp, demo = self._mon.snmp, self._demo
        devs = {tid: {"host": t.get("host") or "", "name": t.get("name") or ""} for tid, t in vis.items()}
        names = ", ".join(vis[t]["name"] for t in scope[:5]) + (" …" if len(scope) > 5 else "")
        self._store.add_history("monitor", names, "ok", f"کشف اتصال‌ها از ARP/MAC برای {len(scope)} دستگاه")

        def job(j):
            discs = {tid: x["data"] for tid, x in cache.items() if tid in vis}
            todo = [t for t in scope if refresh or t not in discs or discs[t].get("fdb") is None]
            ptodo = [t for t in peer if peers and t not in discs]
            j["progress"] = [0, len(todo) + len(ptodo)]
            allp = scope + peer

            def save(tid, d):
                old = cache.get(tid)
                self._disc_save(old["id"] if old else None, tid, d)

            for tid in todo:
                if j["cancel"].is_set():
                    break
                t = vis[tid]
                try:
                    d = mapdisc.demo_scan(t, [p for p in allp if p != tid], allp.index(tid)) if demo else mapdisc.scan(snmp.client, snmp.cred_for(t), t)
                    discs[tid] = d
                    save(tid, d)
                    j["lines"].append(f"{t['name']}: {len(d['fdb'])} MAC، {len(d['arp'])} ARP" + (f" — {'؛ '.join(d['errors'][:2])}" if d["errors"] else ""))
                except Exception as e:  # noqa
                    j["lines"].append(f"{t['name']}: {str(e)[:200]}")
                j["progress"][0] += 1
            for tid in ptodo:
                if j["cancel"].is_set():
                    break
                t = vis[tid]
                try:
                    own = ([f"00:1a:00:00:{tid // 256 % 256:02x}:{tid % 256:02x}"] if demo else
                           mapdisc.own_macs(snmp.client, snmp.cred_for(t), t["host"], int(t.get("port") or 161), float(t.get("timeout") or 3)))
                    d = {"t": time.time(), "own": own, "fdb": None, "arp": [], "errors": []}
                    discs[tid] = d
                    save(tid, d)
                    j["lines"].append(f"{t['name']}: {len(own)} MAC اینترفیس")
                except Exception as e:  # noqa
                    j["lines"].append(f"{t['name']}: {str(e)[:200]}")
                j["progress"][0] += 1
            res = mapdisc.analyze(scope, discs, devs, edge)
            res["scope"] = scope
            res["ages"] = {str(t): discs[t].get("t") for t in scope if t in discs}
            return res
        return self._net(self._disc_jobs().start, self._uname(), "mapdisc", names, job)

    @_safe
    def mon_map_disc_job(self, jid, since=0):
        from .nettools import Jobs
        j = self._net(self._disc_jobs().get, jid, self._uname())
        return Jobs.public(j, int(since or 0))

    @_safe
    def mon_map_disc_cancel(self, jid):
        return self._net(self._disc_jobs().cancel, jid, self._uname())

    # ---- 1.46: لاگ ممیزی
    @_safe
    def audit_status(self):
        from .auditlog import CATS, clean_cfg
        self._need_super()
        f = self._worker.audit
        st = self._store.audit_stats()
        sent = int(self._store.meta("audit_sent", 0) or 0)
        return {"cfg": clean_cfg(self._settings.get("audit") or {}), "cats": CATS, "stats": st, "status": f.status,
                "pending": max(0, st["last_id"] - sent) if clean_cfg(self._settings.get("audit") or {})["enabled"] else 0, "sent_id": sent}

    # ================================================================ 1.47: کارهای من (چک‌لیست تکراری) — 1.48 To-do — 1.49 اشتراک و پیام
    def _todo_workdays(self):
        from .todo import clean_workdays
        return clean_workdays((self._settings.get("todo") or {}).get("workdays"))

    def _todo_people(self):
        """کاربران فعال دیگر (برای اشتراک، سپردن و پیام). بدون مدیریت کاربران ← خالی (بخش‌های تیمی پنهان)."""
        if self._current_user() is None:
            return []
        me = self._uname()
        out = []
        for u in self._all_users():
            n = str(u.get("username") or "").lower()
            if n and n != me and not u.get("disabled"):
                out.append({"username": n, "role": u.get("role") or ""})
        return sorted(out, key=lambda x: x["username"])

    def _todo_visible_items(self):
        from .todo import item_row, visible
        me = self._uname()
        return [it for it in (item_row(r) for r in self._store.todo_items()) if visible(it, me)]

    def _todo_get(self, iid, edit=False):
        """کار چک‌لیست قابل دیدن (edit=True: فقط سازنده‌اش)."""
        from .todo import item_row, visible
        r = self._store.todo_get(iid) if str(iid).isdigit() else None
        it = item_row(r) if r else None
        if not it or not visible(it, self._uname()) or (edit and (it.get("owner") or "") != self._uname()):
            raise ConnectorError("کار پیدا نشد." if not it or not visible(it, self._uname()) else "فقط سازنده‌ی این کار می‌تواند آن را تغییر دهد.")
        return it

    def _todo_mine(self, iid):              # سازگاری با 1.47
        return self._todo_get(iid, edit=True)

    def _todo_view(self):
        from datetime import date, datetime, timedelta
        from .todo import DONE_KEEP_DAYS, LOOKBACK, task_badge, task_remind, task_row, view
        me = self._uname()
        items = self._todo_visible_items()
        since = (date.today() - timedelta(days=max(LOOKBACK, 30) + 1)).isoformat()
        marks = self._store.todo_marks([x["id"] for x in items], since)
        v = view(items, marks, self._todo_workdays(), me=me)
        v["items"] = [{**{k: x.get(k) for k in ("id", "title", "note", "rule", "start", "time", "email", "email_to", "active", "created", "share")},
                       "owner": x.get("owner") or "", "mine": (x.get("owner") or "") == me} for x in items]
        # 1.48: To-do — باز + انجام‌شده‌های ۳۰ روز اخیر (1.49: + سپرده‌شده به من)
        now = datetime.now()
        tasks = [task_row(r) for r in self._store.task_list(me, time.time() - DONE_KEEP_DAYS * 86400)]
        for t in tasks:
            t["remind"] = task_remind(t, now)
            t["mine"] = (t.get("owner") or "") == me
        v["tasks"] = [{k: t.get(k) for k in ("id", "title", "note", "due", "time", "prio", "email", "email_to", "done", "done_at", "done_by", "created",
                                              "remind", "owner", "assignee", "mine")} for t in tasks]
        v["tbadge"] = task_badge(tasks, now.date())
        v["badge"] += v["tbadge"]
        return v

    @_safe
    def todo_state(self):
        v = self._todo_view()
        v["workdays"] = self._todo_workdays()
        v["can_cfg"] = (self._current_user() or {"role": "admin"}).get("role") == "admin"
        n = self._worker.notifier.cfg() if self._worker else {}
        v["mail_ok"] = bool(n.get("host") and n.get("to"))
        v["me"] = self._uname()
        v["people"] = self._todo_people()
        v["unread"] = self._store.msg_unread(v["me"])[0] if v["people"] else 0
        return v

    @_safe
    def todo_badge(self):
        """درخواست دوره‌ای رابط: عدد نوار کناری، یادآوری‌های رسیده و آخرین پیام نخوانده."""
        v = self._todo_view()
        names = {x["id"]: x["title"] for x in v["items"]}
        out = {"badge": v["badge"], "today": v["today"],
               "due": [{"id": x["id"], "title": names.get(x["id"], "")} for x in v["items_today"] if x["remind"]]
               + [{"id": -t["id"], "title": t["title"]} for t in v["tasks"] if t["remind"]]}
        if self._current_user() is not None:
            n, last = self._store.msg_unread(self._uname())
            out["unread"], out["last_msg"] = n, last
        return out

    def _task_get(self, tid, edit=False):
        """کار To-do قابل دیدن (سازنده یا کسی که به او سپرده شده)؛ edit=True فقط سازنده."""
        t = self._store.task_get(tid) if str(tid).isdigit() else None
        me = self._uname()
        if not t or me not in ((t.get("owner") or ""), (t.get("assignee") or "")):
            raise ConnectorError("کار پیدا نشد.")
        if edit and (t.get("owner") or "") != me:
            raise ConnectorError("فقط سازنده‌ی این کار می‌تواند آن را تغییر دهد.")
        return t

    def _task_mine(self, tid):              # سازگاری با 1.48
        return self._task_get(tid, edit=True)

    @_safe
    def task_save(self, task):
        """1.48: کار To-do (یک‌باره با سررسید اختیاری). 1.49: assignee = سپردن به کاربر دیگر (+ پیام خودکار)."""
        from .todo import TASK_MAX, TodoError, clean_task
        p = task if isinstance(task, dict) else {}
        try:
            t = clean_task(p)
        except TodoError as e:
            raise ConnectorError(str(e)) from None
        me = self._uname()
        if t["assignee"] == me:
            t["assignee"] = ""
        if t["assignee"] and t["assignee"] not in {x["username"] for x in self._todo_people()}:
            raise ConnectorError("کاربر انتخاب‌شده پیدا نشد یا غیرفعال است.")
        tid = p.get("id")
        old = self._task_get(tid, edit=True) if tid else None
        if not tid and len(self._store.task_list(me)) >= TASK_MAX:
            raise ConnectorError(f"حداکثر {TASK_MAX} کار.")
        nid = self._store.task_save(int(tid) if tid else None, t, me)
        if t["assignee"] and (not old or (old.get("assignee") or "") != t["assignee"]):
            self._store.msg_add(me, t["assignee"], "این کار به شما سپرده شد.", "task", nid, t["title"])
        return {"id": nid, **self.todo_state()}

    @_safe
    def task_done(self, tid, done=True):
        t = self._task_get(tid)
        self._store.task_done(int(tid), bool(done), self._uname())
        me = self._uname()
        if done and (t.get("assignee") or "") == me and (t.get("owner") or "") != me:          # انجام کار سپرده‌شده ← خبر به سازنده
            self._store.msg_add(me, t["owner"], "این کار انجام شد.", "task", int(tid), t.get("title") or "")
        return self.todo_state()

    @_safe
    def task_delete(self, tid):
        self._task_get(tid, edit=True)
        self._store.task_delete(int(tid))
        return self.todo_state()

    @_safe
    def todo_month(self, a, b):
        """کارهای هر روز برای تقویم (حداکثر ۴۵ روز)."""
        from datetime import date
        from .todo import month, pday, task_row
        da, db = pday(a), pday(b)
        if not da or not db or db < da or (db - da).days > 45:
            raise ConnectorError("بازه‌ی تقویم نامعتبر.")
        items = self._todo_visible_items()
        tasks = [task_row(r) for r in self._store.task_list(self._uname())]
        names = {t["id"]: {"title": t["title"], "prio": t["prio"], "time": t.get("time") or ""} for t in tasks if da.isoformat() <= (t.get("due") or "") <= db.isoformat()}
        return {"days": month(items, tasks, self._todo_workdays(), da, db), "tasks": names, "today": date.today().isoformat()}

    @_safe
    def todo_save(self, item):
        from .todo import ITEM_MAX, TodoError, clean_item
        p = item if isinstance(item, dict) else {}
        try:
            it = clean_item(p)
        except TodoError as e:
            raise ConnectorError(str(e)) from None
        if it["share"]:
            if self._current_user() is None:
                it["share"] = {}
            else:
                ok = {x["username"] for x in self._todo_people()}
                it["share"]["users"] = [u for u in it["share"]["users"] if u in ok]
        iid = p.get("id")
        if iid:
            self._todo_get(iid, edit=True)
        elif len(self._store.todo_items(self._uname())) >= ITEM_MAX:
            raise ConnectorError(f"حداکثر {ITEM_MAX} کار.")
        nid = self._store.todo_save(int(iid) if iid else None, it, self._uname())
        return {"id": nid, **self.todo_state()}

    @_safe
    def todo_delete(self, iid):
        self._todo_get(iid, edit=True)
        self._store.todo_delete(int(iid))
        return self.todo_state()

    @_safe
    def todo_mark(self, iid, dues, status, note=""):
        """status: done، skip یا "" (برداشتن تیک). dues: یک تاریخ یا فهرست (همه‌ی نوبت‌های جامانده‌ی یک کار با هم).
        کار مشترک «یک نفر برای همه»: تیک هر عضو برای همه؛ «هر نفر جدا»: تیک هر عضو مال خودش."""
        from datetime import date
        from .todo import mkey, occurs, pday
        it = self._todo_get(iid)
        if status not in ("done", "skip", ""):
            raise ConnectorError("وضعیت نامعتبر.")
        dl = dues if isinstance(dues, list) else [dues]
        wd, today, me = self._todo_workdays(), date.today(), self._uname()
        note = re.sub(r"[\x00-\x1f\x7f]", " ", str(note or "")).strip()[:300]
        n = 0
        for x in dl[:400]:
            d = pday(x)
            if not d or d > today or not occurs(it, d, wd):
                continue                       # نوبت آینده یا روزی که این کار نوبت ندارد ← نه
            self._store.todo_mark(it["id"], mkey(it, d.isoformat(), me), status, me, note)
            n += 1
        if not n and dl:
            raise ConnectorError("این نوبت قابل ثبت نیست.")
        return self.todo_state()

    @_safe
    def todo_history(self, iid):
        self._todo_get(iid)
        rows = self._store.todo_history(int(iid))
        for r in rows:
            r["due"] = str(r["due"]).split("@")[0]
        return {"rows": rows}

    @_safe
    def todo_cfg_save(self, workdays):
        """روزهای کاری شرکت (فقط ادمین)."""
        from .todo import clean_workdays
        if not isinstance(workdays, list) or not workdays:
            raise ConnectorError("دست‌کم یک روز کاری انتخاب کنید.")
        wd = clean_workdays(workdays)
        self._settings.update({"todo": {**(self._settings.get("todo") or {}), "workdays": wd}})
        return self.todo_state()

    # ---------------------------------------------------------------- 1.49: پیام‌های کوتاه بین کاربران
    def _chat_peer(self, peer):
        if self._current_user() is None:
            raise ConnectorError("پیام فقط وقتی کاربران تعریف شده‌اند در دسترس است.")
        p = str(peer or "").strip().lower()
        if p not in {x["username"] for x in self._todo_people()}:
            raise ConnectorError("کاربر پیدا نشد یا غیرفعال است.")
        return p

    def _chat_rows(self, rows):
        return [{k: r.get(k) for k in ("id", "ts", "sender", "recipient", "text", "ref_kind", "ref_id", "ref_title", "read_at")} for r in rows]

    @_safe
    def chat_list(self):
        """هم‌صحبت‌ها (همه‌ی کاربران فعال) با آخرین پیام و شمار نخوانده."""
        if self._current_user() is None:
            return {"peers": [], "me": ""}
        me = self._uname()
        info = self._store.msg_peers(me)
        out = []
        for u in self._todo_people():
            x = info.get(u["username"]) or {}
            last = x.get("last")
            out.append({**u, "unread": x.get("unread", 0), "last": self._chat_rows([last])[0] if last else None})
        out.sort(key=lambda z: (-(z["last"]["id"] if z["last"] else 0), z["username"]))
        return {"peers": out, "me": me}

    @_safe
    def chat_thread(self, peer, before=None):
        p = self._chat_peer(peer)
        me = self._uname()
        rows = self._store.msg_thread(me, p, 100, before=before)
        self._store.msg_read(me, p)
        return {"peer": p, "me": me, "msgs": self._chat_rows(rows), "more": len(rows) == 100}

    @_safe
    def chat_poll(self, peer, after=0):
        """درخواست دوره‌ای پنجره‌ی باز گفت‌وگو: پیام‌های تازه بعد از after (و خوانده شدن آن‌ها)."""
        p = self._chat_peer(peer)
        me = self._uname()
        rows = self._store.msg_thread(me, p, 200, after=int(after or 0))
        if any(r["recipient"] == me and not r["read_at"] for r in rows):
            self._store.msg_read(me, p)
        return {"msgs": self._chat_rows(rows)}

    @_safe
    def chat_send(self, peer, text, ref=None):
        """ref: {"kind": "task"|"item", "id": n} — یادآوری یک کار (عنوانش همراه پیام می‌رود)."""
        p = self._chat_peer(peer)
        me = self._uname()
        text = re.sub(r"[\x00-\x09\x0b-\x1f\x7f]", " ", str(text or "")).strip()[:2000]
        kind, rid, title = "", 0, ""
        if isinstance(ref, dict) and ref.get("kind") in ("task", "item"):
            if ref["kind"] == "task":
                title = self._task_get(ref.get("id")).get("title") or ""
            else:
                title = self._todo_get(ref.get("id")).get("title") or ""
            kind, rid = ref["kind"], int(ref.get("id"))
        if not text and not kind:
            raise ConnectorError("متن پیام خالی است.")
        mid = self._store.msg_add(me, p, text, kind, rid, title)
        return {"id": mid}

    @_safe
    def audit_cfg_save(self, cfg, from_start=False):
        """from_start: فرستادن همه‌ی ردیف‌های قبلی هم (وگرنه فقط از همین حالا)."""
        from .auditlog import clean_cfg
        self._need_super()
        c = clean_cfg(cfg)
        if c["enabled"] and not c["host"]:
            raise ConnectorError("آدرس سرور Syslog/SIEM را وارد کنید.")
        old = clean_cfg(self._settings.get("audit") or {})
        if c["enabled"] and (not old["enabled"] or old["host"] != c["host"] or old["port"] != c["port"]):
            self._store.set_meta("audit_sent", 0 if from_start else self._store.audit_stats()["last_id"])
        self._settings.update({"audit": c})
        self._store.add_history("security", "لاگ ممیزی", "ok",
                                (f"ارسال به {c['proto'].upper()} {c['host']}:{c['port']} با قالب {c['format'].upper()} روشن شد"
                                 if c["enabled"] else "ارسال لاگ ممیزی خاموش شد") + f" (دسته‌ها: {'، '.join(c['cats'])})")
        return {"cfg": c}

    @_safe
    def audit_test(self, cfg):
        from .auditlog import clean_cfg
        self._need_super()
        c = clean_cfg(cfg)
        if not c["host"]:
            raise ConnectorError("آدرس سرور Syslog/SIEM را وارد کنید.")
        try:
            self._worker.audit.test(c)
        except (OSError, ValueError) as e:
            raise ConnectorError(f"ارسال آزمایشی ناموفق: {e.__class__.__name__}: {str(e)[:200]}")
        return {"message": f"پیام آزمایشی به {c['host']}:{c['port']} ({c['proto'].upper()}) فرستاده شد" + ("؛ در UDP رسیدن تأیید نمی‌شود" if c["proto"] == "udp" else "")}

    @_safe
    def audit_verify(self):
        self._need_super()
        self._store.audit_seal()
        r = self._store.audit_verify()
        self._store.add_history("security", "لاگ ممیزی", "ok" if r.get("ok") else "error",
                                f"بررسی یکپارچگی: {r.get('checked', 0)} ردیف" + ("، سالم" if r.get("ok") else f"، مشکل: {r.get('reason')}"))
        return {"result": r}

    @_safe
    def mon_capacity(self):
        """بار بررسی‌ها، کارگرهای SNMP و محل ذخیره‌ی سری زمانی (فقط ادمین)."""
        if not self._mon_admin():
            raise ConnectorError("فقط ادمین.")
        out = self._mon.capacity()
        out["ts"] = self._mon.ts.status()
        return out

    @_safe
    def mon_ts_migrate(self):
        """انتقال فایل‌های محلی مانیتورینگ به MySQL (همین حالا، در پس‌زمینه)."""
        if not self._mon_admin():
            raise ConnectorError("فقط ادمین.")
        if self._mon.ts.target != "mysql":
            raise ConnectorError("محل ذخیره‌ی داده‌ی مانیتورینگ MySQL نیست.")
        threading.Thread(target=self._mon.ts.migrate, kwargs={"min_age": 120}, daemon=True).start()
        return {}

    @_safe
    def mon_icons(self):
        d = paths.data_dir() / "monitor" / "icons"
        out = {}
        if d.exists():
            for f in sorted(d.glob("*.bin")):
                try:
                    raw = atrest.read_bytes(f)
                    mime = "image/svg+xml" if raw.lstrip()[:5] in (b"<svg ", b"<?xml") or b"<svg" in raw[:200] else \
                        "image/png" if raw[:8] == b"\x89PNG\r\n\x1a\n" else "image/jpeg"
                    out[f.stem] = f"data:{mime};base64," + base64.b64encode(raw).decode("ascii")
                except Exception:
                    continue
        return {"icons": out}

    @_safe
    def mon_icon_upload(self, name, b64):
        u = self._current_user()
        if u and u.get("role") == "readonly":
            raise ConnectorError("دسترسی ندارید.")
        try:
            raw = base64.b64decode(str(b64 or ""), validate=True)
        except ValueError:
            raise ConnectorError("فایل نامعتبر است.")
        if not raw or len(raw) > 200 * 1024:
            raise ConnectorError("آیکن باید کمتر از ۲۰۰ کیلوبایت باشد.")
        if not (raw[:8] == b"\x89PNG\r\n\x1a\n" or raw[:3] == b"\xff\xd8\xff" or b"<svg" in raw[:400]):
            raise ConnectorError("فقط PNG، JPG یا SVG.")
        d = paths.data_dir() / "monitor" / "icons"
        d.mkdir(parents=True, exist_ok=True)
        if len(list(d.glob("*.bin"))) >= 60:
            raise ConnectorError("حداکثر ۶۰ آیکن سفارشی.")
        iid = os.urandom(6).hex()
        (d / f"{iid}.bin").write_bytes(raw)        # 1.22: آیکن داده‌ی حساس نیست؛ ساده (خواندن هر دو قالب را می‌فهمد)
        return {"icon": "custom:" + iid}

    def _sound_bytes(self, which):
        """(bytes, ext) صدای قطع/وصل: سفارشی (رمزشده) یا پیش‌فرض."""
        which = "up" if which == "up" else "down"
        ext = (self._settings.get("monitor", f"sound_{which}") or "").replace("custom:", "")
        p = paths.data_dir() / "monitor" / "sounds" / f"{which}.bin"
        if ext and p.exists():
            try:
                return atrest.read_bytes(p), ext
            except Exception:
                log.exception("sound")
        return (paths.ui_dir() / "sounds" / f"{which}.wav").read_bytes(), "wav"

    @_safe
    def mon_sound_get(self, which="down"):
        c = self._settings.get("monitor", f"sound_{'up' if which == 'up' else 'down'}") or ""
        if not c:
            return {"default": True, "url": f"sounds/{'up' if which == 'up' else 'down'}.wav"}
        data, ext = self._sound_bytes(which)
        mime = {"mp3": "audio/mpeg", "wav": "audio/wav", "ogg": "audio/ogg"}.get(ext, "audio/wav")
        return {"default": False, "mime": mime, "b64": base64.b64encode(data).decode("ascii")}

    @_safe
    def mon_sound_set(self, which, name, b64):
        which = "up" if which == "up" else "down"
        if not b64:
            self._settings.update({"monitor": {f"sound_{which}": ""}})
            p = paths.data_dir() / "monitor" / "sounds" / f"{which}.bin"
            if p.exists():
                p.unlink()
            return {}
        try:
            raw = base64.b64decode(str(b64), validate=True)
        except ValueError:
            raise ConnectorError("فایل نامعتبر است.")
        if len(raw) > 2 * 1024 * 1024:
            raise ConnectorError("فایل صدا باید کمتر از ۲ مگابایت باشد.")
        if raw[:4] == b"RIFF" and raw[8:12] == b"WAVE":
            ext = "wav"
        elif raw[:3] == b"ID3" or raw[:2] in (b"\xff\xfb", b"\xff\xf3", b"\xff\xf2"):
            ext = "mp3"
        elif raw[:4] == b"OggS":
            ext = "ogg"
        else:
            raise ConnectorError("فقط فایل WAV، MP3 یا OGG.")
        d = paths.data_dir() / "monitor" / "sounds"
        d.mkdir(parents=True, exist_ok=True)
        (d / f"{which}.bin").write_bytes(raw)      # 1.22: صدا داده‌ی حساس نیست؛ ساده
        self._settings.update({"monitor": {f"sound_{which}": "custom:" + ext}})
        self._store.add_history("monitor", "صدا", "ok", f"صدای {'وصل' if which == 'up' else 'قطع'} عوض شد ({str(name)[:60]})")
        return {"ext": ext}

    # ------------------------------------------------------------ SNMP (پروفایل‌ها، تست، مرورگر OID، داده‌ی زنده)
    # قاعده‌ی پروفایل همان SSH است: هدف مشترک (ادمین) فقط پروفایل مشترک، هدف شخصی فقط پروفایل شخصی صاحبش؛
    # وگرنه اپراتور با گذاشتن آدرس دستگاه خودش community/رمز مشترک را می‌گرفت (community در v2c رمزنشده می‌رود).
    def _snmp_profile_public(self, p, usage):
        from .snmp import cred_from_vault
        c = cred_from_vault(self._vault, p["id"])
        pfx = f"cred.{p['id']}."
        return {"id": p["id"], "name": p["name"], "notes": p.get("notes") or "", "personal": bool(p.get("owner")),
                "version": c["v"], "username": c.get("user", ""), "auth": c.get("auth", ""), "priv": c.get("priv", ""),
                "ctx": c.get("ctx", ""), "has_password": self._vault.has(pfx + "password"),
                "has_secret": self._vault.has(pfx + "secret"), "targets": usage.get(p["id"], 0)}

    @_safe
    def snmp_cred_list(self):
        from .snmp import AUTH_PROTOS, PRIV_PROTOS
        usage = {}
        for t in self._store.mon_targets():
            if t.get("cred_id"):
                usage[t["cred_id"]] = usage.get(t["cred_id"], 0) + 1
        return {"profiles": [self._snmp_profile_public(p, usage) for p in self._store.creds_list("snmp") if self._cred_visible(p)],
                "auth": AUTH_PROTOS, "priv": PRIV_PROTOS, "admin": self._mon_admin(),
                "can_add": self._mon_can_add()}

    @_safe
    def snmp_cred_save(self, profile, password="", secret=""):
        """profile: {id?, name, version 2c/3, username, auth, priv, ctx, notes, personal}.
        v2c: password = community. v3: password = رمز auth، secret = رمز priv. خالی در ویرایش = بدون تغییر."""
        from .snmp import SnmpError, clean_cred, cred_from_vault
        if not self._vault.unlocked():
            raise VaultError("برنامه قفل است.")
        u = self._current_user()
        if u and u.get("role") == "readonly":
            raise ConnectorError("دسترسی ندارید.")
        p = profile if isinstance(profile, dict) else {}
        name = str(p.get("name") or "").strip()[:80]
        if not name:
            raise ConnectorError("نام پروفایل خالی است.")
        admin = self._mon_admin()
        old = None
        if p.get("id"):
            old = self._cred_check(p["id"], edit=True)
            if old["kind"] != "snmp":
                raise ConnectorError("این پروفایل برای SNMP نیست.")
            oc = cred_from_vault(self._vault, old["id"])
            prev = {"community": oc.get("community"), "auth_key": oc.get("auth_key"), "priv_key": oc.get("priv_key")}
            if str(p.get("version") or "2c") != oc["v"] or (oc["v"] == "3" and str(p.get("username") or "").strip() != oc.get("user")):
                prev = {}          # نسخه یا کاربر عوض شد: رمزها دوباره لازم است
        else:
            prev = {}
        try:
            meta, sec = clean_cred(p, str(password or "") if str(p.get("version") or "2c") != "3" else "",
                                   str(password or "") if str(p.get("version") or "2c") == "3" else "", str(secret or ""), prev)
        except SnmpError as e:
            raise ConnectorError(str(e))
        if old:
            cid = self._store.cred_save({"id": old["id"], "name": name, "notes": str(p.get("notes") or "")[:500]})
        else:
            personal = bool(p.get("personal")) or not admin
            if personal and not self._uname():
                raise ConnectorError("پروفایل شخصی فقط با کاربران فعال (ورود با نام کاربری) معنا دارد.")
            cid = self._store.cred_save({"name": name, "kind": "snmp", "owner": self._uname() if personal else "",
                                         "notes": str(p.get("notes") or "")[:500]})
        pfx = f"cred.{cid}."
        ch = {pfx + "snmp": json.dumps({k: meta[k] for k in ("v", "auth", "priv", "ctx") if k in meta}),
              pfx + "username": meta.get("user", "")}
        if meta["v"] == "2c":
            ch[pfx + "secret"] = ""
            if sec.get("community"):
                ch[pfx + "password"] = sec["community"]
        else:
            if meta["auth"] == "none":
                ch[pfx + "password"] = ""
            elif sec.get("auth_key"):
                ch[pfx + "password"] = sec["auth_key"]
            if meta["priv"] == "none":
                ch[pfx + "secret"] = ""
            elif sec.get("priv_key"):
                ch[pfx + "secret"] = sec["priv_key"]
        self._vault.set_many(ch)
        self._mon.snmp.client.forget()
        n = len(self._store.cred_users(cid))
        self._store.add_history("monitor", name, "ok", f"پروفایل SNMP {'ساخته' if not old else 'به‌روز'} شد (v{meta['v']})"
                                + (f"؛ {n} هدف از آن استفاده می‌کنند" if n else ""),
                                owner=(old.get("owner") if old else (self._uname() if personal else "")) or "")
        return {"id": cid}

    @_safe
    def snmp_cred_delete(self, cid):
        p = self._cred_check(cid, edit=True)
        if p["kind"] != "snmp":
            raise ConnectorError("این پروفایل برای SNMP نیست.")
        used = self._store.cred_users(p["id"])
        if used:
            names = "، ".join((d.get("name") or d["host"]) for d in used[:10]) + (" …" if len(used) > 10 else "")
            raise ConnectorError(f"{len(used)} هدف از این پروفایل استفاده می‌کنند ({names}); اول پروفایل آن‌ها را عوض کنید.")
        self._store.cred_delete(p["id"])
        self._vault.delete_prefix(f"cred.{p['id']}.")
        self._mon.snmp.client.forget()
        self._store.add_history("monitor", p["name"], "ok", "پروفایل SNMP حذف شد", owner=p.get("owner") or "")
        return {}

    def _snmp_cred(self, cred_id, owner):
        if cred_id in (None, "", 0, "0"):
            raise ConnectorError("پروفایل اعتبارنامه‌ی SNMP را انتخاب کنید.")
        p = self._cred_check(cred_id)
        if p["kind"] != "snmp":
            raise ConnectorError("این پروفایل برای SNMP نیست.")
        if (p.get("owner") or "").lower() != (owner or "").lower():
            raise ConnectorError("هدف مشترک فقط از پروفایل مشترک و هدف شخصی فقط از پروفایل شخصی خودتان استفاده می‌کند.")
        return int(p["id"])

    def _snmp_adhoc(self, target):
        """هدف ذخیره‌شده یا فرم ذخیره‌نشده (تست / مرورگر OID) با همان قاعده‌ی دسترسی ذخیره."""
        from .monitor import MonitorError, clean_target
        from .snmp import cred_from_vault, load_cfg
        u = self._current_user()
        if u and u.get("role") == "readonly":
            raise ConnectorError("دسترسی ندارید.")
        t = target if isinstance(target, dict) else {"id": target}
        if t.get("id") and not t.get("host"):
            old = self._mon_get(t["id"], edit=True)
            if old["kind"] != "snmp":
                raise ConnectorError("این هدف SNMP نیست.")
            return old, load_cfg(old), cred_from_vault(self._vault, self._snmp_cred(old.get("cred_id"), old.get("owner")))
        owner = (self._mon_get(t["id"], edit=True).get("owner") or "") if t.get("id") else ("" if self._mon_admin() else self._uname())
        try:
            c = clean_target({**t, "kind": "snmp"}, owner)
        except MonitorError as e:
            raise ConnectorError(str(e))
        cid = self._snmp_cred(t.get("cred_id"), owner)
        c["cred_id"] = cid
        return c, json.loads(c["snmp"]), cred_from_vault(self._vault, cid)

    # ------------------------------------------------------------ کتابخانه‌ی SNMP (1.27): MIB، Walk، قالب دستگاه
    def _read_user_files(self, path, title, exts, multiple=False, limit=64 * 1024 * 1024):
        """[(نام، bytes)]: حالت سرور ← فایل آپلودشده (رمزشده در uploads)؛ دسکتاپ ← پنجره‌ی انتخاب فایل اگر path خالی است."""
        from . import atrest
        names = [path] if isinstance(path, str) and path else (list(path) if isinstance(path, (list, tuple)) else [])
        if paths.is_server():
            if not names:
                return []
            out = []
            for n in names[:200]:
                p = Path(server_path(str(n)))
                if not p.is_file():
                    raise ConnectorError("فایل آپلودشده پیدا نشد.")
                data = atrest.read_bytes(p)
                if len(data) > limit:
                    raise ConnectorError("فایل بیش از حد بزرگ است.")
                out.append((p.name.split("_", 1)[-1], data))
            return out
        if not names:
            if not self._window:
                raise ConnectorError("انتخاب فایل در این محیط در دسترس نیست.")
            import webview
            res = self._window.create_file_dialog(webview.OPEN_DIALOG, allow_multiple=multiple,
                                                  file_types=(f"{title} ({';'.join('*' + e for e in exts)})", "All files (*.*)"))
            if not res:
                return []
            names = list(res) if isinstance(res, (list, tuple)) else [res]
        out = []
        for n in names[:500]:
            p = Path(str(n))
            if str(n).startswith(("\\\\", "//")):
                raise ConnectorError("مسیر شبکه‌ای پشتیبانی نمی‌شود.")
            if not p.is_file():
                raise ConnectorError(f"فایل پیدا نشد: {p.name}")
            if p.stat().st_size > limit:
                raise ConnectorError(f"فایل {p.name} بیش از حد بزرگ است.")
            out.append((p.name, p.read_bytes()))
        return out

    # ---- MIB
    @_safe
    def mib_list(self):
        from .mibs import LIB
        out = LIB.modules()
        out["compiling"] = bool(getattr(self, "_mib_busy", False))
        out["can_edit"] = self._mon_admin()
        out["types"] = [{"name": p["name"], "match": p["match"], "modules": p["modules"], "count": len(p["metrics"]),
                         "items": [m["name"] for m in p["metrics"]]} for p in LIB.auto_profiles()]
        return out

    def _mib_compile_async(self):
        from .mibs import LIB
        if getattr(self, "_mib_busy", False):
            self._mib_again = True
            return

        def run():
            try:
                while True:
                    self._mib_again = False
                    LIB.compile_all()
                    if not self._mib_again:
                        break
            except Exception as e:  # noqa — نتیجه در وضعیت ماژول‌ها
                log.exception("mib compile")
                self._store.add_history("monitor", "MIB", "error", f"کامپایل MIB ناموفق: {e}", user=self._who())
            finally:
                self._mib_busy = False
        self._mib_busy = True
        threading.Thread(target=run, name="mib-compile", daemon=True).start()

    @_safe
    def mib_upload(self, path=None):
        """فایل‌های MIB (متن یا zip، از سایت سازنده). ماژول هم‌نام جایگزین می‌شود؛ سپس همه دوباره کامپایل می‌شوند."""
        import io
        import zipfile
        from .mibs import LIB, MibError
        files = self._read_user_files(path, "MIB", (".mib", ".my", ".txt", ".zip"), multiple=True)
        if not files:
            return {"cancelled": True}
        names, bad = [], []

        def add(fname, data):
            try:
                txt = data.decode("utf-8")
            except UnicodeDecodeError:
                txt = data.decode("latin-1")
            try:
                names.extend(LIB.add_text(txt))
            except MibError as e:
                bad.append(f"{fname}: {e}")
        for fname, data in files:
            if data[:4] == b"PK\x03\x04":
                try:
                    z = zipfile.ZipFile(io.BytesIO(data))
                except zipfile.BadZipFile:
                    bad.append(f"{fname}: zip خراب است")
                    continue
                total = 0
                for info in z.infolist()[:5000]:
                    if info.is_dir() or info.file_size > 4 * 1024 * 1024 or info.filename.startswith("__MACOSX"):
                        continue
                    total += info.file_size
                    if total > 200 * 1024 * 1024:
                        bad.append(f"{fname}: حجم بازشده بیش از ۲۰۰ مگابایت")
                        break
                    raw = z.read(info)
                    if b"DEFINITIONS" in raw[:200000]:
                        add(info.filename.rsplit("/", 1)[-1], raw)
            else:
                add(fname, data)
        if names:
            self._mib_compile_async()
            self._store.add_history("monitor", "MIB", "ok", f"{len(names)} ماژول MIB بارگذاری شد", user=self._who())
        return {"added": sorted(set(names)), "errors": bad[:30]}

    @_safe
    def mib_delete(self, names):
        from .mibs import LIB, MibError
        for n in (names if isinstance(names, list) else [names])[:500]:
            try:
                LIB.delete(n)
            except MibError as e:
                raise ConnectorError(str(e))
        self._mib_compile_async()
        return {}

    @_safe
    def mib_compile(self):
        self._mib_compile_async()
        return {}

    @_safe
    def mib_types(self):
        """انواع دستگاه که از MIBهای بارگذاری‌شده خودکار ساخته شده‌اند (برای «نوع دستگاه» در فرم هدف)."""
        from .mibs import LIB
        return {"types": [{"id": p["id"], "name": p["name"], "match": p["match"], "count": len(p["metrics"])} for p in LIB.auto_profiles()]}

    @_safe
    def snmp_test(self, target):
        """تست اتصال و کشف: system، سازنده، و این‌که کدام بخش‌ها روی دستگاه پاسخ دارند (بدون ذخیره)."""
        from .snmp import SnmpError, VENDOR_NAMES, collect
        t, cfg, cred = self._snmp_adhoc(target)
        from .mibs import LIB
        cfg = {**cfg, "_profiles": LIB.auto_profiles()}
        if self._demo and not str(t["host"]).startswith("127."):
            from .snmp import demo_raw
            raw = demo_raw({**t, "id": t.get("id") or 0}, cfg)
        else:
            try:
                raw = self._mon.snmp.client.run(collect(self._mon.snmp.client, cred, t["host"], t["port"], cfg,
                                                        float(t["timeout"]), cfg["retries"]), 120)
            except SnmpError as e:
                raise ConnectorError(str(e))
        return {"sys": raw["sys"], "vendor": raw["vendor"], "vendor_name": VENDOR_NAMES.get(raw["vendor"], raw["vendor"]),
                "rtt": raw["rtt"], "errors": raw["errors"], "cpu": raw["cpu"]["value"] if raw["cpu"] else None,
                "cpu_src": raw["cpu"]["src"] if raw["cpu"] else "", "mem": raw["mem"]["pct"] if raw["mem"] else None,
                "mem_src": raw["mem"]["src"] if raw["mem"] else "", "disks": len(raw["disks"]), "temps": len(raw["temps"]),
                "fans": len(raw["fans"]), "psus": len(raw["psus"]), "sensors": len(raw["sensors"]),
                "ifs": [{"name": x["name"], "alias": x["alias"], "oper": x["oper"], "admin": x["admin"]} for x in raw["ifs"][:1024]],
                "if_count": len(raw["ifs"]),
                "oids": [{"oid": o["oid"], "value": o["raw"], "type": o["tn"]} for o in raw["oids"]],
                "profile": {"name": raw["prof"]["name"], "count": len(raw["prof"]["items"])} if raw.get("prof") else None}

    @_safe
    def snmp_walk(self, target, oid, max_rows=500):
        """مرورگر OID: گشتن یک زیرشاخه روی دستگاه (حداکثر ۲۰۰۰ ردیف)."""
        from .snmp import SnmpError, norm_oid
        t, cfg, cred = self._snmp_adhoc(target)
        try:
            base = norm_oid(oid)
        except SnmpError as e:
            raise ConnectorError(str(e))
        n = max(1, min(2000, int(max_rows or 500)))
        if self._demo and not str(t["host"]).startswith("127."):
            return {"rows": [[base + ".0", "OctetString", "Demo"]], "more": False}
        try:
            rows = self._mon.snmp.client.run(self._mon.snmp.client.abrowse(cred, t["host"], t["port"], base, float(t["timeout"]),
                                                                           cfg["retries"], n + 1), 180)
        except SnmpError as e:
            raise ConnectorError(str(e))
        return {"rows": rows[:n], "more": len(rows) > n}

    @_safe
    def mon_snmp_live(self, tid, have=0, with_ifs=True, hf=0):
        """داده‌ی زنده‌ی یک هدف SNMP (poll سبک: اگر از have تغییری نیست فقط same برمی‌گردد)."""
        t = self._mon_get(tid)
        lv = self._mon.snmp.live.get(t["id"])
        if not lv:
            return {"none": True}
        if have and float(have) == lv["t"] and float(hf or 0) == float(lv.get("ft") or 0):   # 1.59.15: داده‌ی پایش سریع هم «تازه» حساب می‌شود
            return {"same": True, "t": lv["t"], "ft": lv.get("ft") or 0}
        out = {k: v for k, v in lv.items() if k != "ifs"}
        if with_ifs:            # «پیگیری» از تنظیمات فعلی (تغییر از جدول، پیش از خواندن بعدی هم دیده شود)
            from .snmp import FAST_PER_DEVICE, load_cfg
            c = load_cfg(t)
            w, fp = set(c["watch"]), set(c.get("fast_ports") or [])
            out["ifs"] = [{**x, "watch": x["name"] in w, "fastp": x["name"] in fp} for x in lv["ifs"]]
            out["fast"] = {**(self._mon.snmp.fast.status(t["id"]) or {}), "n": len(fp), "max": FAST_PER_DEVICE,
                           "interval": self._mon.snmp.fast.cfg()["interval"]}
        out["if_count"] = len(lv["ifs"])
        return out

    @_safe
    def mon_snmp_series(self, tid, rng="24h", keys=None):
        t = self._mon_get(tid)
        keys = [str(k)[:120] for k in (keys or ["cpu", "mem", "temp", "rtt"])][:40]
        e = self._mon.targets().get(t["id"]) or t
        keep = self._mon.keep_for(e)[0]
        res = ((e.get("_cfg") or {}).get("res")) or 300
        fast = (e.get("_cfg") or {}).get("fast_ports") or []
        try:
            return self._mon.snmp.series(t["id"], rng if isinstance(rng, dict) else str(rng), keys, keep, res, fast)
        except ValueError as e:
            return {"ok": False, "error": str(e)}

    @_safe
    def mon_snmp_ifheat(self, tid, rng="24h"):
        """1.37: ترافیک همه‌ی پورت‌ها در یک نگاه (نقشه‌ی حرارتی)."""
        t = self._mon_get(tid)
        e = self._mon.targets().get(t["id"]) or t
        keep = self._mon.keep_for(e)[0]
        res = ((e.get("_cfg") or {}).get("res")) or 300
        try:
            return self._mon.snmp.if_heat(t["id"], rng if isinstance(rng, dict) else str(rng), keep, res)
        except ValueError as e:
            return {"ok": False, "error": str(e)}

    def _live(self):
        if getattr(self, "_liveprobe", None) is None:
            from .snmp import LiveProbe
            self._liveprobe = LiveProbe(self._mon.snmp)
        return self._liveprobe

    @_safe
    def mon_live_start(self, tid, sec=10):
        """1.37: بررسی زنده‌ی موقت (۵/۱۰/۳۰ ثانیه) برای عیب‌یابی؛ ذخیره نمی‌شود و به بررسی عادی کاری ندارد."""
        t = self._mon_get(tid)
        if t.get("kind") != "snmp":
            raise ConnectorError("بررسی زنده فقط برای هدف SNMP است.")
        if self._level("monitor") != "run":
            raise ConnectorError("برای بررسی زنده دسترسی «اجرا»ی مانیتورینگ لازم است.")
        e = self._mon.targets().get(t["id"]) or t
        x = self._live().start(e, sec)
        self._store.add_history("monitor", t["name"], "ok", f"بررسی زنده‌ی موقت هر {x['iv']} ثانیه شروع شد", owner=t.get("owner") or "")
        return {"iv": x["iv"], "left": round(x["end"] - time.time())}

    @_safe
    def mon_live_get(self, tid, since=0):
        t = self._mon_get(tid)
        r = self._live().get(t["id"], since)
        return r or {"stopped": True}

    @_safe
    def mon_live_stop(self, tid):
        t = self._mon_get(tid)
        self._live().stop(t["id"])
        return {}

    @_safe
    def mon_snmp_watch(self, tid, names, on):
        """پیگیری پورت (هشدار قطع، مصرف و خطا) از جدول پورت‌ها."""
        from .snmp import load_cfg
        t = self._mon_get(tid, edit=True)
        cfg = load_cfg(t)
        w = list(cfg["watch"])
        for n in [str(x)[:80] for x in (names or [])][:300]:
            if on and n not in w:
                w.append(n)
            elif not on and n in w:
                w.remove(n)
        cfg["watch"] = w[:300]
        t["snmp"] = json.dumps(cfg, ensure_ascii=False)
        self._store.mon_save(t)
        self._mon.reload()
        self._store.add_history("monitor", t["name"], "ok", f"پیگیری پورت: {'، '.join(str(x) for x in names[:10])}" if on else f"پایان پیگیری پورت: {'، '.join(str(x) for x in names[:10])}", owner=t.get("owner") or "")
        return {"watch": w}

    @_safe
    def mon_snmp_fast(self, tid, names, on):
        """1.59.14: پایش سریع (۵ ثانیه‌ای) پورت از جدول پورت‌ها."""
        from .snmp import FAST_PER_DEVICE, fast_cfg, load_cfg
        t = self._mon_get(tid, edit=True)
        if t.get("kind") != "snmp":
            raise ConnectorError("پایش سریع فقط برای هدف SNMP است.")
        cfg = load_cfg(t)
        f = list(cfg.get("fast_ports") or [])
        names = [str(x)[:80] for x in (names or []) if str(x or "").strip()][:FAST_PER_DEVICE]
        for n in names:
            if on and n not in f:
                f.append(n)
            elif not on and n in f:
                f.remove(n)
        if len(f) > FAST_PER_DEVICE:
            raise ConnectorError(f"حداکثر {FAST_PER_DEVICE} پورت پایش سریع در هر دستگاه.")
        if on:
            mx = fast_cfg(self._settings.get("monitor"))["max_ports"]
            others = sum(len(load_cfg(x).get("fast_ports") or []) for x in self._store.mon_targets()
                         if x.get("kind") == "snmp" and x["id"] != t["id"])
            if others + len(f) > mx:
                raise ConnectorError(f"سقف کل پورت‌های پایش سریع ({mx}) پر است؛ در تنظیمات ← مانیتورینگ بیشترش کنید.")
        cfg["fast_ports"] = f
        t["snmp"] = json.dumps(cfg, ensure_ascii=False)
        self._store.mon_save(t)
        self._mon.reload()
        iv = fast_cfg(self._settings.get("monitor"))["interval"]
        self._store.add_history("monitor", t["name"], "ok",
                                (f"پایش سریع ({iv} ثانیه) پورت: " if on else "پایان پایش سریع پورت: ") + "، ".join(names[:10]),
                                owner=t.get("owner") or "")
        return {"fast_ports": f, "max": FAST_PER_DEVICE, "interval": iv}

    # ------------------------------------------------------------ مدیریت دارایی (1.21)
    # هر تغییرِ پیدا شده با اسکن فقط پیشنهاد است و ادمین تأیید می‌کند؛ تغییر دستی اپراتور هم پیشنهاد است.
    @property
    def _assets(self):
        return self._worker.assets

    def _asset_can_view(self):
        if "asset" not in perms.enabled_tools(self._settings):
            return False
        return self._level("asset") in ("view", "run")

    def _asset_view(self):
        if "asset" not in perms.enabled_tools(self._settings):
            raise ConnectorError("ابزار «مدیریت دارایی» در تنظیمات خاموش است.")
        if not self._asset_can_view():
            raise ConnectorError("دسترسی به مدیریت دارایی ندارید.")

    def _asset_role(self):
        u = self._current_user()
        return "admin" if u is None else u.get("role")

    def _asset_public(self, a, parts_n=None, pend=None):
        return {**a, "parts_n": parts_n.get(a["id"], 0) if parts_n is not None else None,
                "pending": bool(pend and a["serial"] in pend), "name": a.get("label") or a.get("hostname") or ""}

    @_safe
    def asset_list(self):
        self._asset_view()
        parts_n = {}
        for p in self._store.asset_parts():
            parts_n[p["asset_id"]] = parts_n.get(p["asset_id"], 0) + 1
        pend = {c["serial"] for c in self._store.asset_changes("pending", None, 5000)}
        role = self._asset_role()
        return {"assets": [self._asset_public(a, parts_n, pend) for a in self._store.assets()], "pending": len(pend),
                "admin": role == "admin", "can_edit": role in ("admin", "operator"), "titles": __import__("autokrp.assets", fromlist=["x"]).TITLES}

    @_safe
    def asset_get(self, aid):
        self._asset_view()
        a = self._store.asset(int(aid))
        if not a:
            raise ConnectorError("دارایی پیدا نشد.")
        ch = self._store.asset_changes(None, a["serial"], 200)
        return {"asset": self._asset_public(a), "parts": self._store.asset_parts(a["id"]), "history": self._store.asset_history(a["id"], 2000),
                "changes": [self._chg_public(c) for c in ch]}

    def _chg_public(self, c):
        a = self._store.asset(c["asset_id"]) if c.get("asset_id") else self._store.asset_by_serial(c["serial"])
        f = (c["data"].get("fields") or {}) if c["kind"] == "new" else {}
        return {**c, "summary": self._assets.change_summary(c), "asset_name": (a and (a.get("label") or a.get("hostname"))) or f.get("hostname") or "",
                "asset_id": a["id"] if a else None}

    @_safe
    def asset_changes(self, status="pending"):
        self._asset_view()
        st = status if status in ("pending", "approved", "rejected", "obsolete") else None
        return {"changes": [self._chg_public(c) for c in self._store.asset_changes(st, None, 3000)], "admin": self._asset_role() == "admin"}

    @_safe
    def asset_history(self):
        self._asset_view()
        names = {a["id"]: a.get("label") or a.get("hostname") or "" for a in self._store.assets()}
        return {"rows": [{**h, "asset_name": names.get(h["asset_id"], "")} for h in self._store.asset_history(None, 5000)]}

    @_safe
    def asset_save(self, aid=None, fields=None, new_serial="", new_fields=None):
        """ادمین: مستقیم (با ثبت در تاریخچه). اپراتور با ابزار «مدیریت دارایی»: پیشنهاد در انتظار تأیید ادمین."""
        from .assets import AssetError
        self._asset_view()
        role = self._asset_role()
        if role not in ("admin", "operator"):
            raise ConnectorError("دسترسی ندارید.")
        try:
            r = self._assets.manual(int(aid) if aid else None, fields if isinstance(fields, dict) else {}, self._uname() or "admin",
                                    role == "admin", new_serial, new_fields if isinstance(new_fields, dict) else {})
        except AssetError as e:
            raise ConnectorError(str(e))
        if r.get("pending"):
            self._store.add_history("asset", str(new_serial or aid), "ok", "پیشنهاد تغییر دستی دارایی ثبت شد (در انتظار تأیید ادمین)")
            self._worker.notifier.notify("asset_change", f"کاربر {self._uname()} تغییر دستی دارایی را پیشنهاد داد؛ منتظر تأیید ادمین است.")
        return r

    @_safe
    def asset_decide(self, ids, approve, note=""):
        self._asset_view()
        ids = [int(i) for i in (ids or [])][:2000]
        return self._assets.decide(ids, bool(approve), self._uname() or "admin", str(note or "")[:300])

    @_safe
    def asset_restore(self, ids):
        self._asset_view()
        return {"restored": self._assets.restore([int(i) for i in (ids or [])][:2000], self._uname() or "admin")}

    @_safe
    def asset_delete(self, aid):
        self._asset_view()
        a = self._store.asset(int(aid))
        if not a:
            raise ConnectorError("دارایی پیدا نشد.")
        self._store.asset_delete(a["id"])
        self._store.asset_hist_add(None, a["serial"], "deleted", a.get("label") or a.get("hostname") or "", "", self._uname() or "admin", "دستی")
        self._store.add_history("asset", a["serial"], "ok", f"دارایی حذف شد ({a.get('label') or a.get('hostname') or ''})")
        return {}

    @_safe
    def asset_sources(self):
        self._asset_view()
        return {"sources": self._assets.sources(), "cfg": self._assets.cfg(), "job": self._assets.public_job()}

    @_safe
    def asset_settings_save(self, cfg):
        self._asset_view()
        c = cfg if isinstance(cfg, dict) else {}
        t = str(c.get("scan_time") or "03:00")
        if not re.fullmatch(r"([01]\d|2[0-3]):[0-5]\d", t):
            raise ConnectorError("ساعت اسکن باید به شکل HH:MM باشد.")
        src = c.get("sources")
        if src is not None:
            known = {x["id"] for x in self._assets.sources()}
            src = {"ids": [str(i) for i in (src.get("ids") if isinstance(src, dict) else src) or [] if str(i) in known]}
        try:
            conc = max(1, min(10, int(c.get("concurrency") or 4)))
        except (TypeError, ValueError):
            conc = 4
        new = {"scan_enabled": bool(c.get("scan_enabled")), "scan_time": t, "sources": src, "loc_default": bool(c.get("loc_default")),
               "concurrency": conc}
        old = self._settings.get("assets") or {}
        if new["scan_enabled"] and (not old.get("scan_enabled") or old.get("scan_time") != new["scan_time"]):
            # روشن کردن یا عوض کردن ساعت: ساعتی که امروز گذشته فوراً اجرا نشود
            self._store.set_meta("assets_enabled_at", str(time.time()))
        self._settings.update({"assets": new})
        self._store.add_history("asset", "تنظیمات اسکن دارایی", "ok",
                                f"اسکن روزانه {'روشن' if new['scan_enabled'] else 'خاموش'} ({t})؛ منابع: {'همه' if src is None else len(src['ids'])}")
        return {"cfg": self._assets.cfg()}

    @_safe
    def asset_scan_start(self, ids=None):
        from .assets import AssetError
        self._asset_view()
        try:
            return {"job": self._assets.scan_start([str(i) for i in ids] if ids else None, self._uname() or "admin")}
        except AssetError as e:
            raise ConnectorError(str(e))

    @_safe
    def asset_scan_status(self):
        self._asset_view()
        return {"job": self._assets.public_job()}

    @_safe
    def asset_scan_cancel(self):
        self._asset_view()
        return {"cancelled": self._assets.scan_cancel()}

    def _mon_alert(self, a):
        """هشدار مانیتورینگ وقتی رابطی برای پخش صدا نیست (دسکتاپ در پس‌زمینه) یا «پخش روی سرور» روشن است."""
        from .monitor import play_sound, quiet_now
        c = self._settings.get("monitor") or {}
        srv = paths.is_server()
        if srv and not c.get("server_sound"):
            return
        locked = self._vault is not None and self._vault.ui_locked
        if not srv and not self._hidden and not locked:
            return                  # پنجره باز است: رابط خودش صدا را پخش می‌کند
        st = "up" if a["state"] in ("up", "clear") else "down"       # هشدار آستانه‌ی SNMP مثل قطعی
        if st == "up" and c.get("sound_on_up", True) is False:
            return
        if not srv and st == "down" and c.get("show_window", True) is not False and self._window:
            try:
                self._hidden = False
                self._window.show()
                self._window.restore()
            except Exception:
                log.exception("show window")
        if quiet_now(c):
            return
        data, ext = self._sound_bytes(st)
        if ext == "ogg":            # پخش‌کننده‌ی داخلی ویندوز OGG ندارد
            data, ext = (paths.ui_dir() / "sounds" / f"{st}.wav").read_bytes(), "wav"
        threading.Thread(target=play_sound, args=(data, ext, int(c.get("repeat", 3) or 1) if st == "down" else 1),
                         daemon=True).start()

    # ---- پنجره‌ی دسکتاپ: ماندن در پس‌زمینه
    def _on_closing(self):
        """True = واقعاً بسته شود؛ False = پنجره پنهان و برنامه برای مانیتورینگ در پس‌زمینه می‌ماند."""
        if self._quitting:
            return True
        c = self._settings.get("monitor") or {}
        action = c.get("close_action") or ("quit" if c.get("background") is False else "ask")
        try:
            active = "monitor" in perms.enabled_features(self._settings) and any(t.get("enabled") for t in self._store.mon_targets())
        except Exception:
            active = False
        if not active:
            return True
        if self._vault is not None and not self._vault.unlocked():
            return True             # قفل کامل: مانیتورینگ از قبل متوقف است
        ui_locked = self._vault is not None and self._vault.ui_locked
        if action == "background":
            self._go_background()
            return False
        if action == "quit" and not ui_locked:
            return True
        # پرسیدن در خود پنجره (پس از برگشتن از رویداد closing؛ صدا زدن پنجره داخل همین رویداد قفل می‌کند).
        # 1.51: رابط قفل (مانیتورینگ ادامه دارد): پنجره روی صفحه‌ی قفل؛ «بستن کامل» فقط با رمز (کسی که پشت سیستم قفل است
        # نتواند مانیتورینگ را متوقف کند)، حتی اگر «بستن = خروج» انتخاب شده باشد
        js = "window.monCloseAskLocked && window.monCloseAskLocked()" if ui_locked else "window.monCloseAsk && window.monCloseAsk()"
        w = self._window
        threading.Thread(target=lambda: (time.sleep(0.15), w and w.evaluate_js(js)), daemon=True).start()
        return False

    def _go_background(self):
        self._hidden = True
        self._worker.emit("info", "پنجره بسته شد؛ برنامه برای مانیتورینگ در پس‌زمینه باز است (برای باز کردن دوباره روی آیکن AutoKRP کنار ساعت ویندوز کلیک کنید)", "monitor")
        w = self._window
        threading.Thread(target=lambda: (time.sleep(0.15), w and w.hide()), daemon=True).start()

    @_safe
    def app_close_choice(self, action, remember=False):
        """پاسخ پنجره‌ی «بستن برنامه؟»: background = ادامه در پس‌زمینه، quit = بستن کامل."""
        if paths.is_server():
            raise ConnectorError("این بخش در حالت سرور در دسترس نیست.")
        action = "quit" if action == "quit" else "background"
        if remember:
            self._settings.update({"monitor": {"close_action": action}})
        if action == "background":
            self._go_background()
        else:
            self._quitting = True
            w = self._window
            threading.Thread(target=lambda: (time.sleep(0.2), w and w.destroy()), daemon=True).start()
        return {}

    def _show_window(self):
        if self._window:
            self._hidden = False
            self._window.show()
            self._window.restore()

    @_safe
    def app_hide_locked(self):
        """1.51: رابط قفل ← «ادامه در پس‌زمینه» (بدون رمز؛ مانیتورینگ ادامه دارد)."""
        if paths.is_server():
            raise ConnectorError("این بخش در حالت سرور در دسترس نیست.")
        self._go_background()
        return {}

    @_safe
    def app_quit_locked(self, password="", username=""):
        """1.51: رابط قفل ← «بستن کامل» فقط با رمز اصلی یا رمز یک ادمین (مانیتورینگ متوقف می‌شود)."""
        if paths.is_server():
            raise ConnectorError("این بخش در حالت سرور در دسترس نیست.")
        v = self._vault
        t0 = time.time()
        if v is None or not v.unlocked():
            ok, who = True, ""
        elif v.users_enabled():
            rec = v.find_user(username or "")
            ok = bool(rec and not rec.get("disabled") and rec.get("role") == "admin" and v.verify_user(rec["username"], password or ""))
            who = rec["username"] if rec else ""
            if not ok and rec is None:
                derive_key(password or "x", b"0" * 16)
        else:
            ok, who = v.verify_master(password or ""), ""
        if not ok:
            time.sleep(max(0.0, 1.0 - (time.time() - t0)))
            self._store.add_history("security", "بستن کامل", "failed", "رمز اشتباه برای بستن کامل از صفحه‌ی قفل")
            raise ConnectorError("رمز اشتباه است (بستن کامل در حالت قفل فقط با رمز ادمین).")
        self._store.add_history("security", "بستن کامل", "ok", "بستن کامل از صفحه‌ی قفل؛ مانیتورینگ متوقف شد", user=who)
        self._quitting = True
        w = self._window
        threading.Thread(target=lambda: (time.sleep(0.3), w and w.destroy()), daemon=True).start()
        return {}

    @_safe
    def app_quit(self):
        """خروج کامل (دسکتاپ)، حتی وقتی مانیتورینگ در پس‌زمینه می‌ماند."""
        if paths.is_server():
            raise ConnectorError("این بخش در حالت سرور در دسترس نیست.")
        u = self._current_user()
        if u and u.get("role") != "admin":
            raise ConnectorError("خروج کامل فقط برای ادمین است.")
        self._quitting = True
        w = self._window
        threading.Thread(target=lambda: (time.sleep(0.3), w and w.destroy()), daemon=True).start()
        return {}

    def _ssh_items_ok(self, items):
        """ابزار SSH در ابزارها و کارها: فقط دستگاه‌های مشترکی که کاربر به آن‌ها دسترسی دارد."""
        for it in items or []:
            if isinstance(it, dict) and it.get("tool") == "ssh":
                self._check_devs((it.get("opts") or {}).get("device_ids") or [], shared_only=True)

    def _dev_public(self, d, profiles=None):
        d = dict(d)
        d["backup_on"] = bool(d.get("backup")) if d.get("backup") is not None else d["device_type"] != "linux"
        pfx = sshmod.cred_prefix(d)
        d["username"] = self._vault.get(pfx + "username", "")   # یوزرنیم هم در vault است
        d["has_password"] = self._vault.has(pfx + "password")
        d["has_secret"] = self._vault.has(pfx + "secret")
        if d.get("cred_id"):
            p = (profiles or {}).get(d["cred_id"]) if profiles is not None else self._store.cred_get(d["cred_id"])
            d["cred_name"] = p["name"] if p else "(حذف شده)"
        return d

    # ------------------------------------------------------------ پروفایل اعتبارنامه
    # پروفایل مشترک (owner خالی، فقط ادمین می‌سازد) فقط برای دستگاه مشترک؛ پروفایل شخصی فقط برای دستگاه شخصی همان کاربر.
    # دلیل: اگر دستگاه شخصی می‌توانست از پروفایل مشترک استفاده کند، اپراتور با گذاشتن آدرس سرور خودش رمز ادمین را می‌گرفت.
    CRED_KINDS = ("ssh",)

    def _cred_visible(self, p):
        owner = (p.get("owner") or "").lower()
        return self._can_shared() if not owner else owner == self._uname()

    def _cred_check(self, cid, edit=False):
        p = self._store.cred_get(int(cid)) if str(cid or "").isdigit() else None
        if not p or not self._cred_visible(p):
            raise ConnectorError("پروفایل اعتبارنامه پیدا نشد یا دسترسی به آن ندارید.")
        if edit and not p.get("owner") and (self._current_user() or {"role": "admin"}).get("role") != "admin":
            raise ConnectorError("پروفایل‌های مشترک را فقط ادمین تغییر می‌دهد.")
        return p

    def _cred_public(self, p, usage=None):
        pfx = f"cred.{p['id']}."
        return {"id": p["id"], "name": p["name"], "kind": p["kind"], "notes": p.get("notes") or "", "personal": bool(p.get("owner")),
                "username": self._vault.get(pfx + "username", ""), "has_password": self._vault.has(pfx + "password"),
                "has_secret": self._vault.has(pfx + "secret"), "devices": usage.get(p["id"], 0) if usage is not None else None}

    # ------------------------------------------------------------ 1.40: ابزار API
    def _api_visible(self, c):
        owner = (c.get("owner") or "").lower()
        return not owner or owner == (self._uname() or "").lower()

    def _api_conn(self, cid, edit=False):
        c = self._store.api_conn_get(int(cid)) if str(cid or "").isdigit() else None
        if not c or not self._api_visible(c):
            raise ConnectorError("اتصال پیدا نشد یا دسترسی به آن ندارید.")
        if edit and not c.get("owner") and (self._current_user() or {"role": "admin"}).get("role") != "admin":
            raise ConnectorError("اتصال‌های مشترک را فقط ادمین تغییر می‌دهد.")
        return c

    def _api_pub(self, c):
        import json as _j
        pfx = f"api.{c['id']}."
        u = self._current_user() or {"role": "admin"}
        return {"id": c["id"], "name": c["name"], "base_url": c["base_url"], "auth": c["auth"], "key_name": c.get("key_name") or "",
                "verify": bool(c.get("verify")), "timeout": c.get("timeout") or 30, "headers": _j.loads(c.get("headers") or "[]"),
                "notes": c.get("notes") or "", "personal": bool(c.get("owner")), "username": self._vault.get(pfx + "username", "") if c["auth"] == "basic" else "",
                "has_secret": self._vault.has(pfx + "secret"),
                "can_edit": bool(c.get("owner")) or u.get("role") == "admin"}

    @_safe
    def api_conn_list(self):
        import json as _j
        conns = [c for c in self._store.api_conns() if self._api_visible(c)]
        ids = {c["id"] for c in conns}
        reqs = {}
        for r in self._store.api_reqs():
            if r["conn_id"] in ids:
                reqs.setdefault(r["conn_id"], []).append({"id": r["id"], "conn_id": r["conn_id"], "name": r["name"], "method": r["method"], "path": r["path"],
                                                          "params": _j.loads(r["params"] or "[]"), "headers": _j.loads(r["headers"] or "[]"),
                                                          "body": r["body"] or "", "body_type": r["body_type"] or "json"})
        u = self._current_user() or {"role": "admin"}
        return {"conns": [self._api_pub(c) for c in conns], "reqs": reqs, "admin": u.get("role") == "admin", "me": self._uname()}

    @_safe
    def api_conn_save(self, conn, secret="", username=None):
        """secret خالی = بدون تغییر، "__clear__" = پاک. اتصال تازه‌ی غیرادمین همیشه شخصی است."""
        from . import apitool
        if not self._vault.unlocked():
            raise VaultError("برنامه قفل است.")
        p = conn if isinstance(conn, dict) else {}
        try:
            d = apitool.clean_conn(p)
        except apitool.ApiError as e:
            raise ConnectorError(str(e))
        admin = (self._current_user() or {"role": "admin"}).get("role") == "admin"
        if p.get("id"):
            old = self._api_conn(p["id"], edit=True)
            d["owner"] = old.get("owner") or ""
            d["id"] = old["id"]
        else:
            if len(self._store.api_conns()) >= apitool.CONN_MAX:
                raise ConnectorError(f"حداکثر {apitool.CONN_MAX} اتصال.")
            personal = bool(p.get("personal")) or not admin
            if personal and not self._uname():
                raise ConnectorError("اتصال شخصی فقط با کاربران فعال (ورود با نام کاربری) معنا دارد.")
            d["owner"] = self._uname() if personal else ""
        cid = self._store.api_conn_save(d)
        pfx = f"api.{cid}."
        ch = {}
        if username is not None:
            ch[pfx + "username"] = str(username or "").strip()[:200]
        if secret == "__clear__" or d["auth"] == "none":
            ch[pfx + "secret"] = ""
        elif secret:
            ch[pfx + "secret"] = str(secret)[:8000]
        if ch:
            self._vault.set_many(ch)
        self._store.add_history("api", d["name"], "ok", "اتصال API " + ("به‌روز شد" if p.get("id") else "ساخته شد"))
        self._protect_bg()
        return {"id": cid}

    @_safe
    def api_conn_delete(self, cid):
        c = self._api_conn(cid, edit=True)
        self._store.api_conn_delete(c["id"])
        self._vault.delete_prefix(f"api.{c['id']}.")
        self._store.add_history("api", c["name"], "ok", "اتصال API حذف شد")
        return {}

    @_safe
    def api_req_save(self, req):
        import json as _j
        from . import apitool
        p = req if isinstance(req, dict) else {}
        c = self._api_conn(p.get("conn_id"), edit=True)
        name = str(p.get("name") or "").strip()[:100]
        if not name:
            raise ConnectorError("نام درخواست را وارد کنید.")
        try:
            r = apitool.clean_req(p)
        except apitool.ApiError as e:
            raise ConnectorError(str(e))
        rid = None
        if p.get("id"):
            old = self._store.api_req_get(int(p["id"]))
            if not old or old["conn_id"] != c["id"]:
                raise ConnectorError("درخواست پیدا نشد.")
            rid = old["id"]
        elif len(self._store.api_reqs()) >= apitool.REQ_MAX:
            raise ConnectorError(f"حداکثر {apitool.REQ_MAX} درخواست ذخیره‌شده.")
        rid = self._store.api_req_save({"id": rid, "conn_id": c["id"], "name": name, "method": r["method"], "path": r["path"],
                                        "params": _j.dumps(r["params"], ensure_ascii=False), "headers": _j.dumps(r["headers"], ensure_ascii=False),
                                        "body": r["body"], "body_type": r["body_type"]})
        return {"id": rid}

    @_safe
    def api_req_delete(self, rid):
        old = self._store.api_req_get(int(rid)) if str(rid or "").isdigit() else None
        if not old:
            raise ConnectorError("درخواست پیدا نشد.")
        self._api_conn(old["conn_id"], edit=True)
        self._store.api_req_delete(old["id"])
        return {}

    @_safe
    def api_send(self, conn_id, req):
        from . import apitool
        if not self._vault.unlocked():
            raise VaultError("برنامه قفل است.")
        c = self._api_conn(conn_id)
        try:
            r = apitool.clean_req(req)
        except apitool.ApiError as e:
            raise ConnectorError(str(e))
        pfx = f"api.{c['id']}."
        try:
            out = apitool.send(c, self._vault.get(pfx + "secret", ""), self._vault.get(pfx + "username", ""), r)
        except apitool.ApiError as e:
            raise ConnectorError(str(e))
        lg = out.pop("log")
        lid = self._store.api_log_add({**lg, "ts": time.time(), "user": self._uname(), "conn_id": c["id"], "conn_name": c["name"], "method": r["method"]})
        st = out.get("status")
        self._store.add_history("api", c["name"], "ok" if st and st < 400 else "failed",
                                f"{r['method']} {lg['url']} → {st if st else out.get('error', '')[:120]}")
        out["log_id"] = lid
        return out

    @_safe
    def api_log_list(self, q="", conn_id=None, offset=0, limit=100):
        u = self._current_user() or {"role": "admin"}
        rows, total = self._store.api_log_list(None if u.get("role") == "admin" else self._uname(), conn_id, q,
                                               max(0, int(offset or 0)), max(1, min(500, int(limit or 100))))
        return {"rows": rows, "total": total, "all_users": u.get("role") == "admin"}

    @_safe
    def api_log_get(self, lid):
        r = self._store.api_log_get(int(lid)) if str(lid or "").isdigit() else None
        u = self._current_user() or {"role": "admin"}
        if not r or (u.get("role") != "admin" and r.get("user") != self._uname()):
            raise ConnectorError("مورد پیدا نشد.")
        return {"row": r}

    @_safe
    def cred_list(self):
        usage = {}
        for d in self._store.ssh_devices():
            if d.get("cred_id"):
                usage[d["cred_id"]] = usage.get(d["cred_id"], 0) + 1
        return {"profiles": [self._cred_public(p, usage) for p in self._store.creds_list("ssh") if self._cred_visible(p)]}

    @_safe
    def cred_save(self, profile, password="", secret=""):
        """profile: {id?, name, kind, username, notes, personal}؛ password/secret خالی = بدون تغییر، "__clear__" = پاک."""
        if not self._vault.unlocked():
            raise VaultError("برنامه قفل است.")
        p = profile if isinstance(profile, dict) else {}
        name = str(p.get("name") or "").strip()[:80]
        if not name:
            raise ConnectorError("نام پروفایل خالی است.")
        admin = (self._current_user() or {"role": "admin"}).get("role") == "admin"
        if p.get("id"):
            old = self._cred_check(p["id"], edit=True)
            if old["kind"] != "ssh":
                raise ConnectorError("این پروفایل برای SSH نیست.")
            cid = self._store.cred_save({"id": old["id"], "name": name, "notes": str(p.get("notes") or "")[:500]})
            kind = old["kind"]
        else:
            kind = str(p.get("kind") or "ssh")
            if kind not in self.CRED_KINDS:
                raise ConnectorError("نوع پروفایل نامعتبر است.")
            personal = bool(p.get("personal")) or not admin
            if personal and not self._uname():
                raise ConnectorError("پروفایل شخصی فقط با کاربران فعال (ورود با نام کاربری) معنا دارد.")
            if not str(p.get("username") or "").strip() or not password:
                raise ConnectorError("برای پروفایل تازه یوزر و پسورد لازم است.")
            cid = self._store.cred_save({"name": name, "kind": kind, "owner": self._uname() if personal else "",
                                         "notes": str(p.get("notes") or "")[:500]})
        ch = {f"cred.{cid}.username": str(p.get("username") or "").strip()}
        for k, v in (("password", password), ("secret", secret)):
            if v == "__clear__":
                ch[f"cred.{cid}.{k}"] = ""
            elif v:
                ch[f"cred.{cid}.{k}"] = str(v)
        self._vault.set_many(ch)
        n = len(self._store.cred_users(cid))
        self._store.add_history("ssh", name, "ok", f"پروفایل اعتبارنامه {'ساخته' if not p.get('id') else 'به‌روز'} شد"
                                + (f"؛ {n} دستگاه از آن استفاده می‌کنند" if n else ""),
                                owner=(self._store.cred_get(cid) or {}).get("owner") or "")
        self._protect_bg()
        return {"id": cid}

    @_safe
    def cred_delete(self, cid):
        p = self._cred_check(cid, edit=True)
        if p["kind"] != "ssh":
            raise ConnectorError("این پروفایل برای SSH نیست.")
        used = self._store.cred_users(p["id"])
        if used:
            names = "، ".join((d.get("name") or d["host"]) for d in used[:10]) + (" …" if len(used) > 10 else "")
            raise ConnectorError(f"{len(used)} دستگاه از این پروفایل استفاده می‌کنند ({names}); اول اعتبارنامه‌ی آن‌ها را عوض کنید.")
        self._store.cred_delete(p["id"])
        self._vault.delete_prefix(f"cred.{p['id']}.")
        self._store.add_history("ssh", p["name"], "ok", "پروفایل اعتبارنامه حذف شد", owner=p.get("owner") or "")
        return {}

    def _dev_cred(self, cred_id, owner):
        """اعتبارسنجی پروفایل انتخاب‌شده برای دستگاهی با صاحب owner ('' = مشترک)."""
        if cred_id in (None, "", 0, "0"):
            return None
        p = self._cred_check(cred_id)
        if p["kind"] != "ssh":
            raise ConnectorError("این پروفایل برای SSH نیست.")
        if (p.get("owner") or "").lower() != (owner or "").lower():
            raise ConnectorError("دستگاه مشترک فقط از پروفایل مشترک و دستگاه شخصی فقط از پروفایل شخصی خودتان استفاده می‌کند.")
        return int(p["id"])

    @_safe
    def ssh_list(self):
        prof = {p["id"]: p for p in self._store.creds_list()}
        devs = [self._dev_public(d, prof) for d in self._store.ssh_devices() if self._dev_visible(d)]
        for d in devs:
            d["personal"] = bool(d.get("owner"))
        return {"devices": devs, "scripts": self._store.ssh_scripts(), "types": sshmod.DEVICE_TYPES,
                "telnet_types": list(sshmod.TELNET_TYPES), "groups": sorted({d["grp"] for d in devs if d.get("grp")}), "vars": list(sshmod.VARS)}

    def _clean_dev(self, d):
        host = str(d.get("host") or "").strip()
        if not host or any(c in host for c in " /\\@"):
            raise ConnectorError(f"آدرس دستگاه معتبر نیست: {host or '(خالی)'}")
        try:
            port = int(d.get("port") or 22)
            if not 0 < port < 65536:
                raise ValueError
        except ValueError:
            raise ConnectorError(f"پورت معتبر نیست: {d.get('port')}")
        dt = str(d.get("device_type") or "linux").strip()
        if not dt.replace("_", "").isalnum():
            raise ConnectorError(f"نوع دستگاه معتبر نیست: {dt}")
        proto = "telnet" if d.get("protocol") == "telnet" else "ssh"
        if proto == "telnet":
            from .ssh import TELNET_TYPES
            if dt not in TELNET_TYPES:
                raise ConnectorError("Telnet برای این نوع دستگاه پشتیبانی نمی‌شود (فقط تجهیزات شبکه‌ای که netmiko برایشان Telnet دارد).")
        cid = d.get("cred_id")
        return {"id": d.get("id"), "cred_id": int(cid) if str(cid or "").isdigit() and int(cid) > 0 else None,
                "name": str(d.get("name") or "").strip() or host, "host": host, "port": port,
                "device_type": dt, "username": str(d.get("username") or "").strip(), "grp": str(d.get("grp") or "").strip(),
                "use_enable": 1 if d.get("use_enable") else 0, "notes": str(d.get("notes") or ""),
                "legacy": 1 if d.get("legacy") else 0, "protocol": proto,
                "backup": None if d.get("backup") in (None, "", "default") else (1 if d.get("backup") else 0)}

    def _set_creds(self, dev_id, password=None, secret=None, username=None):
        ch = {}
        if username is not None:
            ch[f"ssh.{dev_id}.username"] = username
        for k, v in (("password", password), ("secret", secret)):
            if v == "__clear__":
                ch[f"ssh.{dev_id}.{k}"] = ""
            elif v:
                ch[f"ssh.{dev_id}.{k}"] = v
        if ch:
            self._vault.set_many(ch)

    @_safe
    def ssh_save_device(self, dev, password="", secret=""):
        if not self._vault.unlocked():
            raise VaultError("برنامه قفل است.")
        d = self._clean_dev(dev or {})
        username = d.pop("username")
        admin = (self._current_user() or {"role": "admin"}).get("role") == "admin"
        if d.get("id"):
            old = self._check_devs([d["id"]])[0]
            if not old.get("owner") and not admin:
                raise ConnectorError("دستگاه‌های مشترک را فقط ادمین ویرایش می‌کند.")
            d["owner"] = old.get("owner") or ""
        else:
            personal = bool((dev or {}).get("personal")) or not admin
            if personal and not self._uname():
                raise ConnectorError("دستگاه شخصی فقط با کاربران فعال (ورود با نام کاربری) معنا دارد.")
            d["owner"] = self._uname() if personal else ""
        if d["owner"]:
            d["backup"] = 0                       # پشتیبان خودکار فقط برای دستگاه‌های مشترک
        d["cred_id"] = self._dev_cred(d.get("cred_id"), d["owner"])
        dev_id = self._store.ssh_save_device(d)
        if d["cred_id"]:
            self._vault.delete_prefix(f"ssh.{dev_id}.")      # اعتبارنامه‌ی اختصاصی قبلی دیگر استفاده نمی‌شود
        else:
            self._set_creds(dev_id, password, secret, username)
        self._protect_bg()
        return {"id": dev_id}

    @_safe
    def ssh_delete_devices(self, ids):
        admin = (self._current_user() or {"role": "admin"}).get("role") == "admin"
        for d in self._check_devs(ids):
            if not d.get("owner") and not admin:
                raise ConnectorError("دستگاه‌های مشترک را فقط ادمین حذف می‌کند.")
        ids = [int(i) for i in ids or []]
        self._store.ssh_delete_devices(ids)
        for i in ids:
            self._vault.delete_prefix(f"ssh.{i}.")
        return {"deleted": len(ids)}

    @_safe
    def ssh_bulk_add(self, text, defaults=None, preview=False):
        """
        هر خط یک دستگاه:  host  یا  host:port  یا CSV:  host,port,username,password,device_type,secret,name,group
        ستون‌های خالی از «مقادیر مشترک» پر می‌شوند.
        """
        import csv as _csv
        dfl = defaults or {}
        rows, errors = [], []
        lines = [l for l in (text or "").splitlines() if l.strip() and not l.strip().startswith("#")]
        for n, row in enumerate(_csv.reader(lines), 1):
            row = [c.strip() for c in row]
            if len(row) == 1 and ":" in row[0] and row[0].count(":") == 1:
                row = row[0].split(":") 
            if row and row[0].lower() in ("host", "ip", "address"):
                continue
            g = lambda i, k: (row[i] if len(row) > i and row[i] else dfl.get(k, ""))
            proto = "telnet" if dfl.get("protocol") == "telnet" else "ssh"
            d = {"host": g(0, "host"), "port": g(1, "port") or (23 if proto == "telnet" else 22), "username": g(2, "username"),
                 "device_type": g(4, "device_type") or "linux", "name": g(6, "name"), "grp": g(7, "grp"),
                 "use_enable": dfl.get("use_enable"), "protocol": proto}
            try:
                cd = self._clean_dev(d)
            except ConnectorError as e:
                errors.append(f"خط {n}: {e}")
                continue
            if dfl.get("cred_id"):
                cd["cred_id"] = dfl["cred_id"]
            rows.append((cd, g(3, "password"), g(5, "secret")))
        if preview:
            return {"count": len(rows), "errors": errors[:20],
                    "sample": [{**r[0], "has_password": bool(r[1]), "has_secret": bool(r[2])} for r in rows[:10]]}
        # یوزرنیم هم مثل پسورد فقط در vault ذخیره می‌شود
        if not self._vault.unlocked():
            raise VaultError("برنامه قفل است.")
        owner = self._uname() if dfl.get("personal") and self._uname() else ""     # افزودن گروهی فقط ادمین (perms)
        cid = self._dev_cred(dfl.get("cred_id"), owner) if dfl.get("cred_id") else None
        creds = {}
        for cd, pw, sec in rows:
            user = cd.pop("username")
            cd["owner"], cd["cred_id"] = owner, cid
            if owner:
                cd["backup"] = 0
            dev_id = self._store.ssh_save_device(cd)
            if cid:
                continue                                  # اعتبارنامه از پروفایل
            if user:
                creds[f"ssh.{dev_id}.username"] = user
            if pw:
                creds[f"ssh.{dev_id}.password"] = pw
            if sec:
                creds[f"ssh.{dev_id}.secret"] = sec
        if creds:
            self._vault.set_many(creds)
        self._worker.emit("ok", f"SSH: {len(rows)} دستگاه اضافه شد", "ssh")
        self._protect_bg()
        return {"count": len(rows), "errors": errors[:20]}

    @_safe
    def ssh_save_script(self, sc):
        sc = sc or {}
        if not str(sc.get("name") or "").strip():
            raise ConnectorError("نام اسکریپت خالی است.")
        clean = {"id": sc.get("id"), "name": str(sc["name"]).strip(), "device_type": sc.get("device_type") or "any",
                 "mode": "config" if sc.get("mode") == "config" else "exec", "body": str(sc.get("body") or ""),
                 "use_sudo": 1 if sc.get("use_sudo") else 0, "save_config": 1 if sc.get("save_config") else 0}
        return {"id": self._store.ssh_save_script(clean)}

    @_safe
    def ssh_delete_script(self, sid):
        self._store.ssh_delete_script(int(sid))
        return {}

    @_safe
    def ssh_preview(self, device_ids, body):
        self._check_devs(device_ids)
        out = []
        for i in device_ids or []:
            d = self._store.ssh_device(int(i))
            if d:
                d["username"] = self._vault.get(sshmod.cred_prefix(d) + "username", "")
                out.append({"name": d.get("name") or d["host"], "host": d["host"], "text": sshmod.render(body or "", d)})
        return {"items": out[:50]}

    @_safe
    def ssh_start(self, device_ids, script, options=None):
        self._check_devs(device_ids)
        job = self._ssh.start([int(i) for i in device_ids or []], script or {}, options or {}, "run")
        return {"job_id": job["id"]}

    @_safe
    def ssh_test(self, device_ids):
        self._check_devs(device_ids)
        job = self._ssh.start([int(i) for i in device_ids or []], {"name": "تست اتصال"}, {"concurrency": 10, "timeout": 30}, "test")
        return {"job_id": job["id"]}

    @_safe
    def ssh_job(self):
        j = self._ssh.public()
        if j:                                     # نتیجه‌ی دستگاه شخصی کاربر دیگر نمایش داده نمی‌شود
            vis = {d["id"] for d in self._store.ssh_devices() if self._dev_visible(d)}
            j["results"] = [r for r in j["results"] if r.get("device_id") in vis]
        return {"job": j}

    @_safe
    def ssh_cancel(self):
        return {"cancelled": self._ssh.cancel()}

    @_safe
    def ssh_jobs(self):
        return {"jobs": self._store.ssh_jobs()}

    @_safe
    def ssh_job_results(self, job_id):
        vis = {d["id"] for d in self._store.ssh_devices() if self._dev_visible(d)}
        return {"results": [r for r in self._store.ssh_results(job_id) if r.get("device_id") in vis]}

    @_safe
    def ssh_output(self, job_id, dev_id):
        self._out_check(dev_id)
        return {"text": self._ssh.output(str(job_id), int(dev_id))}

    @_safe
    def ssh_export_output(self, job_id):
        parts = []
        vis = {d["id"] for d in self._store.ssh_devices() if self._dev_visible(d)}   # 1.26.2: مثل ssh_job_results
        for r in self._store.ssh_results(job_id):
            if r.get("device_id") not in vis:
                continue
            try:
                txt = self._ssh.output(job_id, r["device_id"]) if r.get("out_file") else ""
            except Exception as e:
                txt = f"[خروجی خوانده نشد: {e}]"
            parts.append(f"===== {r['name']} ({r['host']}) — {r['status']} — {r['message']} =====\n{txt}\n")
        return self.save_export(f"autokrp_ssh_{job_id}.txt", "\n".join(parts), False)

    @_safe
    def ssh_hostkeys(self):
        return {"keys": self._ssh.hostkeys.list()}

    @_safe
    def ssh_forget_hostkey(self, entry):
        return {"removed": self._ssh.hostkeys.forget(str(entry))}

    @_safe
    def save_export_many(self, items):
        """چند فایل (مثلاً همه‌ی نمودارها) در یک پوشه‌ی انتخابی."""
        items = [(Path(str(n)).name, c) for n, c in (items or []) if n and c]
        if not items:
            raise ConnectorError("چیزی برای ذخیره نیست.")
        if self._window:
            import webview
            res = self._window.create_file_dialog(webview.FOLDER_DIALOG)
            if not res:
                return {"cancelled": True}
            folder = Path(res[0] if isinstance(res, (list, tuple)) else res)
        else:
            folder = paths.data_dir() / "exports"
            folder.mkdir(exist_ok=True)
        for name, content in items:
            if Path(name).suffix.lower() != ".png":
                continue
            (folder / name).write_bytes(base64.b64decode(content))
        return {"path": str(folder), "count": len(items)}

    # ------------------------------------------------------------ FortiGate offline update
    # ------------------------------------------------------------ زمان‌بندی SSH
    @_safe
    def ssh_sched_list(self):
        from .fgupdate import PKG_BY_FILE
        fgu = self._settings.get("fgupdate") or {}
        return {"schedules": self._settings.get("ssh_schedules", default=[]) or [],
                "fgu_current": {**fgu, "package_names": [PKG_BY_FILE[f][0] for f in (fgu.get("packages") or []) if f in PKG_BY_FILE]}}

    @_safe
    def ssh_sched_save(self, sch):
        """ذخیره‌ی یک زمان‌بندی. در نوع fgupdate، تنظیمات فعلی تب «به‌روزرسانی FortiGate» برداشته می‌شود."""
        import re
        from .fgupdate import PKG_BY_FILE
        sch = dict(sch or {})
        items = self._settings.get("ssh_schedules", default=[]) or []
        old = next((x for x in items if x.get("id") == sch.get("id")), None)
        name = str(sch.get("name") or "").strip()[:80]
        if not name:
            raise ConnectorError("نام زمان‌بندی را وارد کنید.")
        kind = sch.get("kind") if sch.get("kind") in ("script", "fgupdate", "fbackup") else "script"
        t = str(sch.get("time") or "")
        if not re.fullmatch(r"([01]\d|2[0-3]):[0-5]\d", t):
            raise ConnectorError("ساعت اجرا معتبر نیست.")
        days = sorted({int(d) for d in sch.get("days") or [] if str(d).isdigit() and 0 <= int(d) <= 6})
        devs = {d["id"]: d for d in self._store.ssh_devices() if not d.get("owner")}   # زمان‌بندی فقط دستگاه‌های مشترک
        fbj = None
        if kind == "fbackup":
            fbj = next((x for x in (self._settings.get("fbackup_jobs", default=[]) or []) if x.get("id") == sch.get("fb_id")), None)
            if not fbj:
                raise ConnectorError("یک کار پشتیبان پوشه انتخاب کنید.")
            sch["device_ids"] = [fbj["device_id"]]
        ids = [int(i) for i in sch.get("device_ids") or [] if int(i) in devs]
        if not ids:
            raise ConnectorError("حداقل یک دستگاه انتخاب کنید.")
        out = {"id": (old or {}).get("id") or pysecrets.token_hex(4), "name": name, "kind": kind, "time": t,
               "days": days, "device_ids": ids, "enabled": bool(sch.get("enabled", True))}
        if kind == "fbackup":
            out["fb_id"] = fbj["id"]
        elif kind == "script":
            sid = int(sch.get("script_id") or 0)
            if not self._store.ssh_script(sid):
                raise ConnectorError("یک اسکریپت ذخیره‌شده انتخاب کنید.")
            o = sch.get("options") or {}
            out["script_id"] = sid
            out["options"] = {"concurrency": max(1, min(50, int(o.get("concurrency") or 5))),
                              "timeout": max(10, min(3600, int(o.get("timeout") or 120)))}
        else:
            bad = [devs[i].get("name") or devs[i]["host"] for i in ids if devs[i]["device_type"] != "fortinet"]
            if bad:
                raise ConnectorError("این دستگاه‌ها از نوع FortiGate نیستند: " + "، ".join(bad))
            fgu = dict(self._settings.get("fgupdate") or {})
            if not [f for f in fgu.get("packages") or [] if f in PKG_BY_FILE]:
                raise ConnectorError("در «SSH ← به‌روزرسانی FortiGate» ابتدا پوشه و پکیج‌ها را تنظیم و یک بار اجرا کنید؛ "
                                     "زمان‌بندی همان تنظیمات را برمی‌دارد.")
            out["fgu"] = fgu
        # «اولین اجرا از همین لحظه»: اگر تازه روشن شده، ساعتِ گذشته‌ی امروز اجرا نمی‌شود
        if out["enabled"] and not (old or {}).get("enabled"):
            out["enabled_at"] = time.time()
        else:
            out["enabled_at"] = (old or {}).get("enabled_at", time.time())
        for k in ("last_at", "last_status", "last_message"):
            if old and k in old:
                out[k] = old[k]
        items = [out if x.get("id") == out["id"] else x for x in items] if old else items + [out]
        self._settings.set_ssh_schedules(items)
        return {"schedules": items}

    # ------------------------------------------------------------ 1.58: پشتیبان پوشه‌ی لینوکس
    def _fbk(self):
        if not self._fb:
            raise ConnectorError("پشتیبان پوشه در این حالت در دسترس نیست.")
        return self._fb

    def _fbk_call(self, fn, *a):
        from .fbackup import FbError
        from .term import TermError
        try:
            return fn(*a)
        except (FbError, TermError) as e:
            raise ConnectorError(str(e))

    @_safe
    def fbk_list(self):
        fb = self._fbk()
        devs = [{"id": d["id"], "name": d.get("name") or d["host"], "host": d["host"]} for d in self._store.ssh_devices()
                if not d.get("owner") and d.get("device_type") == "linux" and d.get("protocol") != "telnet"]
        return {"jobs": fb.jobs(), "running": fb.status(), "devices": devs, "desktop": not paths.is_server(),
                "master": bool(self._settings.get("automation", "master", default=False))}

    @_safe
    def fbk_save(self, job):
        from .fbackup import normalize
        fb = self._fbk()
        job = dict(job or {})
        items = fb.jobs()
        old = next((x for x in items if x.get("id") == job.get("id")), None) if job.get("id") else None
        if job.get("id") and not old:
            raise ConnectorError("کار پشتیبان پیدا نشد.")
        out = self._fbk_call(normalize, job, old, [d for d in self._store.ssh_devices() if not d.get("owner")])
        if any(x.get("name", "").strip().lower() == out["name"].lower() and x.get("id") != out["id"] for x in items):
            raise ConnectorError("کار دیگری با همین نام هست.")
        items = [out if x.get("id") == out["id"] else x for x in items] if old else items + [out]
        self._settings.set_fbackup_jobs(items)
        self._store.add_history("ssh", out["name"], "ok", "ذخیره‌ی کار پشتیبان پوشه")
        return {"job": out}

    @_safe
    def fbk_delete(self, jid):
        fb = self._fbk()
        if jid in fb.status():
            raise ConnectorError("این کار در حال اجراست؛ اول متوقفش کنید.")
        j = self._fbk_call(fb.job, jid)
        self._settings.set_fbackup_jobs([x for x in fb.jobs() if x.get("id") != jid])
        # زمان‌بندی‌های همین کار هم حذف می‌شوند
        self._settings.set_ssh_schedules([x for x in self._settings.get("ssh_schedules", default=[]) or []
                                          if not (x.get("kind") == "fbackup" and x.get("fb_id") == jid)])
        self._store.add_history("ssh", j["name"], "ok", "حذف کار پشتیبان پوشه (فایل‌های پشتیبان روی دیسک می‌مانند)")
        return {}

    @_safe
    def fbk_run(self, jid):
        if not self._vault.unlocked():
            raise VaultError("برنامه قفل است.")
        return self._fbk_call(self._fbk().start, str(jid), self._uname(), "manual")

    @_safe
    def fbk_cancel(self, jid):
        self._fbk_call(self._fbk().cancel, str(jid))
        return {}

    @_safe
    def fbk_test(self, job):
        """بررسی پیش از ذخیره: اتصال، نوع هر مسیر، وجود tar، sudo."""
        from .fbackup import normalize
        j = self._fbk_call(normalize, {**dict(job or {}), "dest": "/x"}, None,
                           [d for d in self._store.ssh_devices() if not d.get("owner")])
        return self._fbk_call(self._fbk().test, j)

    @_safe
    def fbk_pick_dir(self):
        if paths.is_server():
            raise ConnectorError("در حالت سرور مسیر پوشه‌ی روی سرور را بنویسید.")
        import webview
        res = self._window.create_file_dialog(webview.FOLDER_DIALOG)
        return {"path": (res[0] if isinstance(res, (list, tuple)) else res) if res else ""}

    @_safe
    def ssh_sched_toggle(self, sid, on):
        items = self._settings.get("ssh_schedules", default=[]) or []
        for x in items:
            if x.get("id") == sid:
                if on and not x.get("enabled"):
                    x["enabled_at"] = time.time()
                x["enabled"] = bool(on)
        self._settings.set_ssh_schedules(items)
        return {"schedules": items}

    @_safe
    def ssh_sched_delete(self, sid):
        items = [x for x in self._settings.get("ssh_schedules", default=[]) or [] if x.get("id") != sid]
        self._settings.set_ssh_schedules(items)
        return {"schedules": items}

    @_safe
    def fgu_info(self):
        from . import fgupdate
        devs = [self._dev_public(d) for d in self._store.ssh_devices()
                if d["device_type"] == "fortinet" and not d.get("owner") and self._dev_visible(d)]
        for d in devs:
            try:
                d["local_ip"] = fgupdate.local_ip_for(d["host"], d.get("port") or 22)
            except OSError:
                d["local_ip"] = ""
        return {"devices": devs, "packages": [{"kind": k, "file": f, "title": t} for k, f, t in fgupdate.PACKAGES],
                "opts": self._settings.get("fgupdate") or {}}

    @_safe
    def fgu_check_folder(self, folder, packages):
        from . import fgupdate
        folder = self._fgu_folder(folder)
        return {"check": fgupdate.check_folder(folder, packages or [p[1] for p in fgupdate.PACKAGES])}

    def _fgu_folder(self, folder):
        """حالت سرور: بسته‌های FortiGate فقط از پوشه‌ی fgupdate داخل پوشه‌ی داده‌ی سرور (روی خود سیستم سرور کپی شوند)."""
        if not paths.is_server():
            return folder
        d = paths.data_dir() / "fgupdate"
        d.mkdir(exist_ok=True)
        return server_path(folder or str(d), "fgupdate")

    @_safe
    def pick_folder(self):
        if paths.is_server():
            return {"web_upload": True}
        if not self._window:
            raise ConnectorError("انتخاب پوشه در این محیط در دسترس نیست؛ مسیر را دستی وارد کنید.")
        import webview
        res = self._window.create_file_dialog(webview.FOLDER_DIALOG)
        if not res:
            return {"path": ""}
        return {"path": res[0] if isinstance(res, (list, tuple)) else res}

    @_safe
    def fgu_start(self, device_ids, opts):
        opts = dict(opts or {})
        if (opts.get("source") or "local") == "local":
            opts["folder"] = self._fgu_folder(opts.get("folder"))
        self._check_devs(device_ids, shared_only=True)
        keep = {k: opts.get(k) for k in ("source", "folder", "tftp_ip", "tftp_port", "multi_vdom", "vdom", "delay", "timeout", "packages")}
        self._settings.update({"fgupdate": keep})
        job = self._worker.fgu.start([int(i) for i in device_ids or []], opts)
        return {"job_id": job["id"]}

    @_safe
    def fgu_job(self):
        return {"job": self._worker.fgu.public()}

    @_safe
    def fgu_cancel(self):
        return {"cancelled": self._worker.fgu.cancel()}

    # ------------------------------------------------------------ config backups
    @_safe
    def backup_overview(self):
        devs = [self._dev_public(d) for d in self._store.ssh_devices() if not d.get("owner") and self._dev_visible(d)]
        last = {}
        for b in self._store.backups(limit=100000):
            last.setdefault(b["device_id"], []).append(b)
        for d in devs:
            vs = last.get(d["id"], [])
            d["versions"] = len(vs)
            d["last_version"] = vs[0]["ts"] if vs else None
        cfg = self._settings.get("backup") or {}
        return {"devices": devs, "commands": cfg.get("commands") or {}, "keep": cfg.get("keep"),
                "types": sshmod.DEVICE_TYPES}

    @_safe
    def ssh_set_backup(self, ids, on):
        self._check_devs(ids, shared_only=True)
        ids = [int(i) for i in ids or []]
        self._store.ssh_set_backup_flag(ids, bool(on))
        return {"count": len(ids)}

    @_safe
    def backup_versions(self, dev_id):
        self._check_devs([dev_id], shared_only=True)
        return {"versions": self._store.backups(int(dev_id), limit=1000)}

    def _bk_check(self, bid):
        if not self._can_shared():
            raise ConnectorError("دسترسی به دستگاه‌های مشترک ندارید.")
        row = self._store.backup(int(bid))       # 1.26.2: دستگاه همین نسخه هم باید برای کاربر قابل‌دید باشد
        d = self._store.ssh_device(int(row["device_id"])) if row else None
        if d and not self._dev_visible(d):
            raise ConnectorError("دسترسی به این دستگاه ندارید.")

    def _out_check(self, dev_id):
        """خروجی SSH یک دستگاه: فقط اگر دستگاه برای کاربر قابل‌دید باشد؛ خروجی دستگاه حذف‌شده فقط برای ادمین."""
        d = self._store.ssh_device(int(dev_id))
        if d is None:
            u = self._current_user()
            if u is not None and u.get("role") != "admin":
                raise ConnectorError("دسترسی به خروجی این دستگاه ندارید.")
        elif not self._dev_visible(d):
            raise ConnectorError("دسترسی به خروجی این دستگاه ندارید.")

    @_safe
    def backup_view(self, bid):
        self._bk_check(bid)
        row, text = self._worker.backups.text(int(bid))
        return {"version": row, "text": text}

    @_safe
    def backup_delete(self, ids):
        for i in ids or []:
            self._bk_check(i)
        n = sum(1 for i in ids or [] if self._worker.backups.delete(int(i)))
        self._worker.emit("info", f"پشتیبان کانفیگ: {n} نسخه حذف شد", "backup")
        return {"deleted": n}

    # متن‌های بزرگ (کانفیگ کامل FortiGate چند مگابایت است) تکه‌تکه به رابط فرستاده می‌شوند؛
    # پل pywebview با پاسخ چندمگابایتی ممکن است بی‌صدا گیر کند.
    # تکه‌ی کوچک: پاسخ‌های خیلی بزرگ در پل pywebview روی WebView2 (ویندوز) ممکن است صفحه را از کار بیندازند
    CHUNK = 48 * 1024

    def _big_text(self, kind, a, b=None):
        # 1.26.2: بررسی دسترسی پیش از کش (قبلاً text_chunk بدون بررسی، پشتیبان و خروجی دستگاه دیگران را می‌داد)
        if kind == "backup":
            self._bk_check(a)
        else:
            self._out_check(b)
        key = (self._uname(), kind, str(a), str(b))
        cache = getattr(self, "_txt_cache", None)
        if cache and cache[0] == key and time.time() - cache[1] < 300:
            return cache[2], cache[3]
        meta = {}
        if kind == "backup":
            row, text = self._worker.backups.text(int(a))
            meta = {"version": row}
        else:
            text = self._ssh.output(str(a), int(b))
        self._txt_cache = (key, time.time(), text, meta)
        return text, meta

    @_safe
    def text_chunk(self, kind, a, b=None, offset=0):
        if kind not in ("backup", "ssh"):
            raise ConnectorError("نوع نامعتبر")
        if int(offset or 0) == 0:
            self._txt_cache = None   # بار اول همیشه تازه خوانده شود
        text, meta = self._big_text(kind, a, b)
        off = max(0, int(offset or 0))
        chunk = text[off:off + self.CHUNK]
        nxt = off + len(chunk)
        out = {"chunk": chunk, "next": nxt, "total": len(text), "done": nxt >= len(text)}
        if off == 0:
            out["meta"] = meta
        if out["done"]:
            self._txt_cache = None
        return out

    @_safe
    def backup_diff(self, old_id, new_id):
        self._bk_check(old_id)
        self._bk_check(new_id)
        return {"diff": self._worker.backups.diff(int(old_id), int(new_id))}

    @_safe
    def backup_export(self, bid):
        self._bk_check(bid)
        row, text = self._worker.backups.text(int(bid))
        d = self._store.ssh_device(row["device_id"]) or {"name": str(row["device_id"])}
        safe = "".join(ch if ch.isalnum() or ch in "-_." else "_" for ch in (d.get("name") or "device"))
        return self.save_export(f"{safe}_{time.strftime('%Y%m%d_%H%M', time.localtime(row['ts']))}.txt", text, False)

    @_safe
    def backup_export_latest(self, ids):
        """1.27.10: آخرین نسخه‌ی پشتیبان چند دستگاه (انتخاب کاربر) در یک فایل zip؛ هر دستگاه یک فایل متنی."""
        import io
        import zipfile
        if not self._can_shared():
            raise ConnectorError("دسترسی به دستگاه‌های مشترک ندارید.")
        ids = list(dict.fromkeys(int(i) for i in (ids or [])))[:1000]
        if not ids:
            raise ConnectorError("هیچ دستگاهی انتخاب نشده است.")
        devs = self._check_devs(ids, shared_only=True)
        buf, used, n, skipped = io.BytesIO(), set(), 0, []
        with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
            for d in devs:
                last = self._store.backups(int(d["id"]), limit=1)
                if not last:
                    skipped.append(d.get("name") or d["host"])
                    continue
                row, text = self._worker.backups.text(int(last[0]["id"]))
                safe = "".join(ch if ch.isalnum() or ch in "-_." else "_" for ch in (d.get("name") or d["host"]))[:60] or "device"
                fn = f"{safe}_{time.strftime('%Y%m%d_%H%M', time.localtime(row['ts']))}.txt"
                k = 2
                while fn in used:
                    fn = f"{safe}_{k}_{time.strftime('%Y%m%d_%H%M', time.localtime(row['ts']))}.txt"
                    k += 1
                used.add(fn)
                z.writestr(fn, text)
                n += 1
            if skipped:
                z.writestr("_no_backup.txt", "\n".join(["دستگاه‌های بدون نسخه‌ی پشتیبان / Devices without a backup:", ""] + skipped) + "\n")
        if not n:
            raise ConnectorError("هیچ‌کدام از دستگاه‌های انتخاب‌شده نسخه‌ی پشتیبان ندارند.")
        data = buf.getvalue()
        if len(data) > 200 * 1024 * 1024:
            raise ConnectorError("حجم خروجی بیش از ۲۰۰ مگابایت است؛ دستگاه‌های کمتری انتخاب کنید.")
        out = self._save_bytes(f"autokrp_backups_{time.strftime('%Y%m%d_%H%M')}.zip", ".zip", data)
        if not out.get("cancelled"):
            self._store.add_history("export", "پشتیبان کانفیگ", "ok", f"آخرین نسخه‌ی {n} دستگاه در یک فایل zip"
                                    + (f"؛ {len(skipped)} دستگاه نسخه نداشت" if skipped else ""))
        return {**out, "count": n, "skipped": skipped}

    @_safe
    def backup_now(self, ids=None):
        if ids:
            self._check_devs(ids, shared_only=True)
        elif not self._can_shared():
            raise ConnectorError("دسترسی به دستگاه‌های مشترک ندارید.")
        elif not self._dev_scope()["all"]:          # 1.32: فقط دستگاه‌های گروه‌های همین کاربر
            ids = [d["id"] for d in self._store.ssh_devices() if not d.get("owner") and self._dev_visible(d)]
            if not ids:
                raise ConnectorError("دستگاه مشترکی برای پشتیبان‌گیری ندارید.")
        try:
            job = self._worker.start_backup([int(i) for i in ids] if ids else None)
        except RuntimeError as e:
            raise ConnectorError(str(e))
        return {"job_id": job["id"]}

    # ------------------------------------------------------------ notifications
    @_safe
    def notify_test(self, data=None):
        from .notify import NotifyError, friendly as nfriendly
        trace = []
        try:
            self._worker.notifier.test(data or {}, trace)
        except NotifyError as e:
            return {"sent": False, "message": str(e), "trace": trace}
        except Exception as e:
            return {"sent": False, "message": nfriendly(e), "trace": trace}
        return {"sent": True, "message": "ایمیل آزمایشی ارسال شد.", "trace": trace}

    @_safe
    def list_history(self, f="all", q="", rng="", offset=0, limit=200):
        """1.37: صفحه‌بندی، فیلتر و جستجو سمت سرور (قبلاً فقط ۳۰۰۰ ردیف آخر؛ قدیمی‌ترها «پاک‌شده» به نظر می‌رسیدند)."""
        lv = self._levels()
        hide = sorted({k for k, t in perms.HISTORY_KIND.items() if lv.get(t, "none") == "none"})   # 1.32
        f = str(f or "all")
        kinds, status = None, None
        if f == "error":
            status = "error"
        elif f == "ban":
            kinds = ["ban", "fortigate"]
        elif f == "ticket":
            kinds = ["ticket", "redmine"]
        elif f != "all" and re.fullmatch(r"[a-z_]{1,20}", f):
            kinds = [f]
        since = None
        days = {"24h": 1, "7d": 7, "30d": 30, "90d": 90, "365d": 365}.get(str(rng or ""))
        if days:
            since = time.time() - days * 86400
        try:
            offset, limit = max(0, int(offset or 0)), max(1, min(1000, int(limit or 200)))
        except (TypeError, ValueError):
            offset, limit = 0, 200
        vw, hn = self._hist_scope()
        rows, total = self._store.history_query(kinds, status, str(q or "")[:200], since, None, hide, offset, limit,
                                                viewer=vw, hide_names=hn)
        ids = {r.get("run_id") for r in rows if r.get("run_id")}
        runs = [x for x in self._store.list_runs(5000) if x["id"] in ids]
        return {"rows": rows, "runs": runs, "total": total, "offset": offset}

    def _hist_scope(self):
        """1.59.10 (G1): (viewer، نام اشیای شخصی دیگران) برای غیرادمین؛ (None، ()) برای ادمین و کلاینت بدون کاربر."""
        u = self._current_user()
        if u is None or u.get("role") == "admin":
            return None, ()
        me = self._uname()
        names = set()
        try:
            names |= {t["name"] for t in self._store.mon_targets() if t.get("owner") and t["owner"] != me}
            names |= {x["name"] for x in self._store.lay_list("dash") if x.get("owner") and x["owner"] != me}
            names |= {w["name"] for w in self._store.maint_list() if w.get("owner") and w["owner"] != me}
        except Exception:  # noqa — بیلد بدون مانیتورینگ
            log.debug("history scope", exc_info=True)
        return me, names

    def _hist_row_ok(self, row):
        vw, hn = self._hist_scope()
        if vw is None:
            return True
        user = (row.get("user") or "").lower()
        if row.get("kind") == "security" and user != vw:
            return False
        if (row.get("owner") or "") not in ("", vw):
            return False
        if row.get("kind") in ("terminal", "transfer") and user != vw:
            return False
        return not (row.get("kind") == "monitor" and not row.get("owner") and user != vw and row.get("target") in hn)

    @_safe
    def history_view(self, hid, fname=None, q=None):
        """نمایش داده‌ی یک ردیف تاریخچه: جدول CSV و گزارش اجرا، خروجی SSH، متن ضبط‌شده‌ی ترمینال، فایل دریافتی."""
        import csv as csvmod
        import io
        row = self._store.history_get(int(hid))
        if not row or self._level(perms.HISTORY_KIND.get(row.get("kind"), "")) == "none" and row.get("kind") in perms.HISTORY_KIND \
                or not self._hist_row_ok(row):
            raise ConnectorError("ردیف پیدا نشد.")
        u = self._current_user()
        admin = u is None or u.get("role") == "admin"
        own = (row.get("user") or "").lower() == self._uname()
        f = row.get("file") or ""
        if not f and row.get("run_id"):
            rd = paths.runs_dir() / str(row["run_id"])
            f = str(rd) if rd.is_dir() else ""
        kind = row.get("kind")
        if kind in ("terminal", "transfer"):
            if not (admin or own):
                raise ConnectorError("فقط کاربری که این نشست را باز کرده (یا ادمین) می‌تواند آن را ببیند.")
            if kind == "terminal":
                p = paths.inside(f, [paths.data_dir() / "term_logs"]) if f else None
                if p is None or not p.is_file():
                    raise ConnectorError("متن این نشست ضبط نشده است (ضبط ترمینال در تنظیمات خاموش بود).")
                from .term import read_recording
                text = read_recording(p)
                cut = len(text) > 3_000_000
                return {"type": "term", "text": text[-3_000_000:], "cut": cut, "title": row["target"]}
            p = paths.inside(f, [paths.data_dir() / "received"]) if f else None
            if p is None or not p.is_file():
                raise ConnectorError("فایلی برای این ردیف نیست.")
            from .xfer import enc_size
            return {"type": "received", "rid": p.name, "size": enc_size(p), "title": row["target"]}
        if kind == "ssh" and f:
            if self._level("ssh") == "none":
                raise ConnectorError("دسترسی به خروجی SSH ندارید.")
            p = paths.inside(f, [paths.data_dir() / "ssh_runs"])
            if p is None or not p.is_dir():
                raise ConnectorError("خروجی پیدا نشد.")
            for b in sorted(p.glob("*.bin")):
                d = self._store.ssh_device(int(b.stem)) if b.stem.isdigit() else None
                if d and f"({d['host']})" in (row.get("target") or "") and self._dev_visible(d):
                    return {"type": "text", "text": self._ssh.output(p.name, int(b.stem)), "title": row["target"]}
            raise ConnectorError("خروجی این دستگاه پیدا نشد یا دسترسی ندارید.")
        p = paths.inside(f, [paths.runs_dir()]) if f else None
        if (p is None or not p.exists()) and row.get("run_id"):     # 1.37: پوشه‌ی اجرا پاک شده؛ گزارش از پایگاه داده
            text = self._store.run_get_log(row["run_id"])
            if text is not None:
                return {"type": "text", "text": text, "files": ["run.log"], "file": "run.log", "title": row["target"]}
        if p is not None and not p.exists() and p.parent.is_dir() and p.parent != paths.runs_dir().resolve():
            p = p.parent          # فایل کمکی اجرا (مثلاً test_*.json نسخه‌های قبل) پاک شده؛ پوشه‌ی همان اجرا
        if p is None or not p.exists():
            raise ConnectorError("داده‌ای برای نمایش در این ردیف نیست.")
        base = p if p.is_dir() else p.parent
        files = sorted([x.name for x in base.iterdir() if x.suffix.lower() == ".csv"])
        if (base / "run.log").is_file():
            files.append("run.log")
        if not files:
            raise ConnectorError("فایلی برای نمایش نیست.")
        pick = fname if fname in files else (p.name if p.is_file() and p.name in files else files[0])
        fp = base / pick
        if pick == "run.log":
            return {"type": "text", "text": "\n".join(atrest.read_log_lines(fp)), "files": files, "file": pick, "title": row["target"]}
        rd = csvmod.reader(io.StringIO(atrest.read_text(fp)))
        head = next(rd, [])
        needle = str(q or "").strip().casefold()[:200]
        rows, total, matched = [], 0, 0
        for r in rd:            # جستجو روی همه‌ی ردیف‌های فایل (نه فقط ۲۰۰۰ ردیف نمایش‌داده‌شده)
            total += 1
            if needle and not any(needle in str(c).casefold() for c in r):
                continue
            matched += 1
            if len(rows) < 2000:
                rows.append(r)
        return {"type": "csv", "columns": head, "rows": rows, "total": total, "matched": matched, "q": needle,
                "files": files, "file": pick, "title": row["target"]}

    @_safe
    def save_ui(self, key, value):
        """ترجیحات نمایش. فقط کلیدهای مشخص با مقدار کوچک؛ با کاربران، برای هر کاربر جدا."""
        if key == "lang":
            if value not in ("fa", "en"):
                raise ConnectorError("زبان نامعتبر است.")
            if not paths.is_server():
                paths.set_ui_lang(value)       # پنجره‌های بومی (tray، پیام‌ها) هم همین زبان
        elif key == "calendar":
            if not isinstance(value, str) or len(value) > 20:
                raise ConnectorError("مقدار نامعتبر است.")
        elif key == "hidden_tools":     # «ابزارهای من»: فقط نمایش برای همین کاربر؛ دسترسی‌ها عوض نمی‌شوند
            if not isinstance(value, list) or not all(x in perms.TOOLS + perms.FEATURES for x in value):
                raise ConnectorError("مقدار نامعتبر است.")
        elif key == "ip_columns":
            if value is not None and (not isinstance(value, list) or len(value) > 60
                                      or not all(isinstance(x, str) and len(x) <= 40 for x in value)):
                raise ConnectorError("مقدار نامعتبر است.")
        elif key == "mon_views":          # 1.35: نماهای ذخیره‌شده‌ی صفحه‌ی مانیتورینگ (برای هر کاربر)
            from .monviews import ViewError, clean_views
            try:
                value = clean_views(value)
            except ViewError as e:
                raise ConnectorError(str(e))
        else:
            raise ConnectorError("کلید نامعتبر است.")
        u = self._current_user()
        if u:
            self._settings.set_user_ui(u["username"].lower(), key, value)
        else:
            self._settings.update({"ui": {key: value}})
        return {}

    # ------------------------------------------------------------ files
    def _webfile(self, res):
        """حالت سرور: خروجی ساخته‌شده در پوشه‌ی exports/downloads به دانلود یک‌بارمصرف برای همین کاربر تبدیل می‌شود.
        فایل یا پوشه‌ی دیگری (داده‌های برنامه) هرگز از این راه دانلود نمی‌شود."""
        import zipfile
        p = Path(res["path"]).resolve()
        dl = paths.data_dir() / "downloads"
        dl.mkdir(exist_ok=True)
        roots = [dl.resolve(), (paths.data_dir() / "exports").resolve()]
        if not any(r == p.parent or r in p.parents for r in roots):
            return {k: v for k, v in res.items() if k != "path"}
        if p.is_dir():
            zp = dl / (p.name + ".zip")
            with zipfile.ZipFile(zp, "w", zipfile.ZIP_DEFLATED) as z:
                for f in p.rglob("*"):
                    if f.is_file():
                        z.write(f, f.relative_to(p))
            shutil.rmtree(p, ignore_errors=True)
            p = zp
        if not p.is_file():
            return {k: v for k, v in res.items() if k != "path"}
        if p.parent != dl.resolve():
            q = dl / f"{os.urandom(4).hex()}_{p.name}"
            os.replace(p, q)
            name, p = p.name, q
        else:
            name = p.name
        user = (self._current_user() or {}).get("username", "")
        tok = self._server.add_download(p, name, user)
        return {**{k: v for k, v in res.items() if k != "path"}, "download": "/download/" + tok, "filename": name}

    def _pick_folder(self):
        if paths.is_server():
            d = paths.data_dir() / "downloads"
            d.mkdir(exist_ok=True)
            return d
        if self._window:
            import webview
            res = self._window.create_file_dialog(webview.FOLDER_DIALOG)
            if not res:
                return None
            return Path(res[0] if isinstance(res, (list, tuple)) else res)
        d = paths.data_dir() / "exports"
        d.mkdir(exist_ok=True)
        return d

    def _export_plain(self, src, name):
        """فایل‌های رمزشده‌ی داده را در پوشه‌ی انتخابی کاربر به‌صورت ساده ذخیره می‌کند."""
        from . import atrest
        dest = self._pick_folder()
        if dest is None:
            return {"cancelled": True}
        dest = dest / name
        n = atrest.export_dir(src, dest)
        self._store.add_history("export", name, "ok", f"{n} فایل", "", str(dest))
        return {"path": str(dest), "count": n}

    @_safe
    def export_run_files(self, path):
        p = paths.inside(path, [paths.runs_dir()])
        if p is None:
            raise ConnectorError("پوشه‌ی اجرا پیدا نشد.")
        if p.is_file():
            p = p.parent
        if p == paths.runs_dir().resolve() or not p.is_dir():
            raise ConnectorError("پس از پایان اجرا فقط گزارش اجرا نگه داشته می‌شود؛ آن را از «تاریخچه ← نمایش» ببینید.")
        return self._export_plain(p, p.name)

    @_safe
    def export_logs(self):
        return self._export_plain(paths.logs_dir(), "AutoKRP-logs-" + time.strftime("%Y%m%d-%H%M%S"))

    @_safe
    def open_folder(self, path=None):
        if path and paths.inside(path, [paths.runs_dir()]) is not None:
            return self.export_run_files(str(path))   # فایل‌های اجرا رمزشده‌اند؛ خروجی ساده با انتخاب پوشه
        if paths.is_server():
            raise ConnectorError("در حالت سرور باز کردن پوشه‌ها روی دیسک سرور ممکن نیست.")
        u = self._current_user()
        if u and u.get("role") != "admin":
            raise ConnectorError("باز کردن پوشه‌های برنامه فقط برای ادمین است.")
        p = Path(path) if path else paths.data_dir()
        if str(path or "").startswith(("\\\\", "//")):
            raise ConnectorError("مسیر شبکه‌ای پشتیبانی نمی‌شود.")
        if p.is_file():
            p = p.parent
        if not p.exists():
            raise ConnectorError(f"پوشه پیدا نشد: {p}")
        if sys.platform == "win32":
            os.startfile(str(p))  # noqa
        else:
            subprocess.Popen(["xdg-open", str(p)])
        return {}

    @_safe
    def pick_csv(self):
        if paths.is_server():
            return {"web_upload": True}
        if not self._window:
            raise ConnectorError("انتخاب فایل در این محیط در دسترس نیست؛ مسیر را دستی وارد کنید.")
        import webview
        res = self._window.create_file_dialog(webview.OPEN_DIALOG, allow_multiple=False,
                                              file_types=("CSV (*.csv)", "All files (*.*)"))
        if not res:
            return {"path": ""}
        return {"path": res[0] if isinstance(res, (list, tuple)) else res}


def _strip_build():
    """1.56: در بیلد ماژولار، متدهای API ماژول‌هایی که در این بیلد نیستند از کلاس برداشته می‌شوند (نه فقط مسدود)."""
    from . import buildcfg
    if tuple(buildcfg.MODULES) == buildcfg.ALL_MODULES:
        return
    for n in [k for k, v in vars(Api).items() if callable(v) and not k.startswith("_")]:
        if perms.build_block(n):
            delattr(Api, n)


_strip_build()
