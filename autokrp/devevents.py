"""رخدادهای دستگاه (1.25): دریافت SNMP Trap (UDP، v1/v2c و Inform) و Syslog (UDP و TCP).

- فهرست Trapها، OID، اشیاء و enumها از trapdb.json (ساخته‌شده از فایل‌های MIB واقعی با dev/trapdb_build.py)؛ Trap ناشناخته
  با OID عددی ذخیره می‌شود.
- Syslog: سرآیند RFC 5424 و RFC 3164 (BSD)، پیام سیسکو «%FACILITY-SEVERITY-MNEMONIC:» (راهنمای System Message سیسکو)،
  لاگ key=value فورتی‌گیت (FortiOS Log Reference: logid، type، subtype، level، msg). قالب‌های دیگر خام ذخیره می‌شوند.
- فقط از منبع‌های شناخته (آدرس هدف‌های مانیتورینگ یا رنج‌های تعریف‌شده) پذیرفته می‌شود مگر «پذیرش منبع ناشناخته» روشن باشد.
- ذخیره: فایل روزانه‌ی رمزشده monitor/events/e_YYYYMMDD.log (بدون پاک شدن، مثل بقیه‌ی مانیتورینگ؛ سقف اختیاری).
- هشدار: سطح «بحرانی» (یا قاعده‌ی کاربر) برای منبعی که هدف مانیتورینگ است ← همان هشدار مانیتورینگ (بنر، صدا، ایمیل)،
  مگر هدف در پنجره‌ی نگهداری یا «در دسترس نیست» باشد. هر کلید حداکثر هر ۵ دقیقه یک هشدار.
"""
import ipaddress
import json
import logging
import re
import socket
import socketserver
import threading
import time
from collections import deque
from pathlib import Path

from . import atrest

log = logging.getLogger(__name__)
DEFAULTS = {"trap_enabled": False, "trap_port": 162, "syslog_enabled": False, "syslog_port": 514, "syslog_tcp": True,
            "bind": "0.0.0.0", "allow_unknown": False, "sources": [], "communities": [], "min_store": 6,  # nosec B104 — گیرنده باید روی شبکه بشنود
            "forti_traffic": False, "alert_level": "crit", "rules": [], "keep_days": 0}
SEV_RANK = {"crit": 0, "warn": 1, "info": 2, "ok": 3}
MAX_MSG = 8192
RATE = 200                      # حداکثر پیام در ثانیه از هر منبع (بقیه شمرده و دور ریخته می‌شود)
DAY_CAP = 500_000               # حداکثر رکورد ذخیره‌شده از هر منبع در روز (دیسک با یک دستگاه پرحرف یا جعل پر نشود)
TCP_MAX, TCP_PER_IP = 200, 20   # اتصال هم‌زمان Syslog/TCP
SCAN_CAP = 2_000_000            # حداکثر خطی که یک جستجو می‌خواند
ALERT_GAP = 300
ALERT_BURST = 20          # 1.59.19: حداکثر هشدار هر دستگاه در ALERT_GAP ثانیه (پیام‌هایی که فقط در نام کاربر/IP فرق دارند سیل نسازند)
TRAP_OID = "1.3.6.1.6.3.1.1.4.1.0"
UPTIME_OID = "1.3.6.1.2.1.1.3.0"
GENERIC = ["coldStart", "warmStart", "linkDown", "linkUp", "authenticationFailure", "egpNeighborLoss"]
_DB = None


def trapdb():
    global _DB
    if _DB is None:
        try:
            _DB = json.loads((Path(__file__).with_name("trapdb.json")).read_text(encoding="utf-8"))
        except (OSError, ValueError):
            log.exception("trapdb.json")
            _DB = {"traps": {}, "objs": {}}
    return _DB


def cfg_of(settings):
    c = dict(DEFAULTS)
    c.update({k: v for k, v in (settings.get("events") or {}).items() if k in DEFAULTS})
    return c



# 1.59.3: پورت‌هایی که گیرنده‌ی Trap/Syslog روی آن‌ها گوش می‌دهد (برای قانون فایروال ویندوز در پنجره‌ی سرور)
LISTEN = {"udp": [], "tcp": [], "known": False}

class EventsError(Exception):
    pass


def clean_cfg(c):
    c = {**DEFAULTS, **{k: v for k, v in (c or {}).items() if k in DEFAULTS}}
    for k in ("trap_enabled", "syslog_enabled", "syslog_tcp", "allow_unknown", "forti_traffic"):
        c[k] = bool(c[k])
    for k in ("trap_port", "syslog_port"):
        try:
            c[k] = int(c[k])
            if not 0 < c[k] < 65536:
                raise ValueError
        except (TypeError, ValueError):
            raise EventsError("پورت نامعتبر است.") from None
    if c["trap_enabled"] and c["syslog_enabled"] and c["trap_port"] == c["syslog_port"]:
        raise EventsError("پورت Trap و Syslog یکی است.")
    try:
        ipaddress.ip_address(str(c["bind"]).strip())
    except ValueError:
        raise EventsError("آدرس bind نامعتبر است (مثلاً 0.0.0.0).") from None
    c["bind"] = str(c["bind"]).strip()
    src = []
    for x in c["sources"] if isinstance(c["sources"], list) else re.split(r"[\s,]+", str(c["sources"] or "")):
        x = str(x).strip()
        if not x:
            continue
        try:
            src.append(str(ipaddress.ip_network(x, strict=False)))
        except ValueError:
            raise EventsError(f"رنج نامعتبر: {x}") from None
    c["sources"] = src[:200]
    com = [str(x).strip() for x in (c["communities"] if isinstance(c["communities"], list) else str(c["communities"] or "").split("\n"))]
    c["communities"] = [x for x in com if x and len(x) <= 128][:50]
    try:
        c["min_store"] = max(0, min(7, int(c["min_store"])))
    except (TypeError, ValueError):
        c["min_store"] = 6
    c["alert_level"] = c["alert_level"] if c["alert_level"] in ("crit", "warn", "none") else "crit"
    rules = []
    for r in c["rules"] if isinstance(c["rules"], list) else []:
        pat, lv = str((r or {}).get("match") or "").strip(), (r or {}).get("level")
        if not pat:
            continue
        if len(pat) > 200 or lv not in ("crit", "warn", "info", "ignore"):
            raise EventsError(f"قاعده‌ی نامعتبر: {pat[:40]}")
        try:
            re.compile(pat, re.I)
        except re.error as e:
            raise EventsError(f"الگوی نامعتبر «{pat[:40]}»: {e}") from None
        if redos_risk(pat):                      # 1.59.18 (M4): تکرار تو در تو ← پس‌روی نمایی (گیرنده قفل می‌شد)
            raise EventsError(f"الگوی «{pat[:40]}» تکرار تو در تو دارد (مثل (a+)+) و ممکن است گیرنده را کند کند؛ ساده‌اش کنید.")
        rules.append({"match": pat, "level": lv})
    c["rules"] = rules[:100]
    try:
        c["keep_days"] = max(0, int(c["keep_days"] or 0))
        if c["keep_days"]:
            c["keep_days"] = max(30, c["keep_days"])
    except (TypeError, ValueError):
        c["keep_days"] = 0
    return c


# ---------------------------------------------------------------------------- Syslog
try:                                                     # 3.11+: re._parser؛ قبلی: sre_parse
    from re import _parser as _sp, _constants as _sc
except ImportError:                                      # pragma: no cover
    import sre_parse as _sp, sre_constants as _sc
_UNI = frozenset(chr(i) for i in range(256)) | frozenset(chr(i) for i in (0x627, 0x628, 0x660, 0x661, 0x662, 0x663))
_BIG = 40            # تکرار «بی‌پایان» = حداکثر ≥ این مقدار


def _cat_set(cat):
    n = str(cat)
    base = {"DIGIT": str.isdigit, "SPACE": str.isspace, "WORD": lambda c: c.isalnum() or c == "_"}
    for k, f in base.items():
        if n.endswith("NOT_" + k):
            return frozenset(c for c in _UNI if not f(c))
        if n.endswith("_" + k) or n.endswith("CATEGORY_" + k):
            return frozenset(c for c in _UNI if f(c))
    return _UNI


def _node_set(op, av, ic):
    """مجموعه‌ی نویسه‌هایی که یک گره‌ی تک‌نویسه‌ای می‌پذیرد."""
    if op == _sc.LITERAL:
        r = {chr(av)}
    elif op == _sc.NOT_LITERAL:
        r = set(_UNI) - {chr(av)}
    elif op == _sc.ANY:
        r = set(_UNI) - {"\n"}
    elif op == _sc.IN:
        neg, r = False, set()
        for o2, a2 in av:
            if o2 == _sc.NEGATE:
                neg = True
            elif o2 == _sc.LITERAL:
                r.add(chr(a2))
            elif o2 == _sc.RANGE:
                r |= {chr(i) for i in range(a2[0], min(a2[1], 0x10ffff) + 1) if i < 600 or a2[1] - a2[0] < 600} if a2[1] - a2[0] < 70000 else set(_UNI)
            elif o2 == _sc.CATEGORY:
                r |= _cat_set(a2)
        r = (set(_UNI) - r) if neg else r
    else:
        r = set(_UNI)
    if ic:
        r |= {c.swapcase() for c in r}
    return frozenset(r)


def _first(seq, ic):
    """(مجموعه‌ی نویسه‌ی اول, تهی‌پذیر؟) برای دنباله‌ی گره‌ها."""
    out = set()
    for op, av in seq:
        if op in (_sc.LITERAL, _sc.NOT_LITERAL, _sc.ANY, _sc.IN):
            return frozenset(out | _node_set(op, av, ic)), False
        if op == _sc.SUBPATTERN:
            f, nl = _first(av[-1], ic)
            out |= f
            if not nl:
                return frozenset(out), False
        elif op in (_sc.MAX_REPEAT, _sc.MIN_REPEAT):
            f, nl = _first(av[2], ic)
            out |= f
            if av[0] > 0 and not nl:
                return frozenset(out), False
        elif op == _sc.BRANCH:
            nl_any = False
            for b in av[1]:
                f, nl = _first(b, ic)
                out |= f
                nl_any = nl_any or nl
            if not nl_any:
                return frozenset(out), False
        elif op in (_sc.AT, _sc.ASSERT, _sc.ASSERT_NOT, _sc.GROUPREF):
            continue
        else:
            out |= _UNI
    return frozenset(out), True


def _tail_unbounded(seq, ic):
    """اگر دنباله به یک تکرار بی‌پایان ختم شود (حتی از میان گروه/گزینه)، مجموعه‌ی نویسه‌ی آن؛ وگرنه None."""
    for op, av in reversed(list(seq)):
        if op in (_sc.MAX_REPEAT, _sc.MIN_REPEAT):
            if av[1] >= _BIG:
                f, _ = _first(av[2], ic)
                return f
            t = _tail_unbounded(av[2], ic)
            if t is not None:
                return t
            if av[0] > 0:
                return None
        elif op == _sc.SUBPATTERN:
            t = _tail_unbounded(av[-1], ic)
            if t is not None:
                return t
            _f, nl = _first(av[-1], ic)
            if not nl:
                return None
        elif op == _sc.BRANCH:
            u = set()
            for b in av[1]:
                t = _tail_unbounded(b, ic)
                if t is not None:
                    u |= t
            if u:
                return frozenset(u)
            return None
        elif op in (_sc.AT, _sc.ASSERT, _sc.ASSERT_NOT):
            continue
        else:
            return None
    return None


def _branches_overlap(seq, ic):
    """گزینه‌هایی (a|a)، (a|ab) که نویسه‌ی اول مشترک دارند، در هر جای دنباله."""
    for op, av in seq:
        if op == _sc.BRANCH:
            if sum(1 for b in av[1] if _first(b, ic)[1]) >= 2:      # دو گزینه‌ی تهی‌پذیر (مثل (a|a) که sre آن را a(|) می‌کند)
                return True
            sets = [_first(b, ic)[0] for b in av[1]]
            for i in range(len(sets)):
                for j in range(i + 1, len(sets)):
                    if sets[i] & sets[j]:
                        return True
            if any(_branches_overlap(b, ic) for b in av[1]):
                return True
        elif op == _sc.SUBPATTERN:
            if _branches_overlap(av[-1], ic):
                return True
        elif op in (_sc.MAX_REPEAT, _sc.MIN_REPEAT):
            if _branches_overlap(av[2], ic):
                return True
    return False


def _adjacent_overlap(seq, ic):
    """x+ یا .* که بلافاصله بعدش چیزی با همان نویسه‌ها می‌آید ((.*a)  (x+x+)): در حلقه‌ی بی‌پایان نمایی می‌شود."""
    seq = list(seq)
    for i, (op, av) in enumerate(seq):
        if op in (_sc.MAX_REPEAT, _sc.MIN_REPEAT) and av[1] >= _BIG and i + 1 < len(seq):
            mine, _ = _first(av[2], ic)
            nxt, _ = _first(seq[i + 1:], ic)
            if mine & nxt:
                return True
        if op == _sc.SUBPATTERN and _adjacent_overlap(av[-1], ic):
            return True
    return False


def _walk_redos(seq, ic):
    for op, av in seq:
        if op in (_sc.MAX_REPEAT, _sc.MIN_REPEAT):
            body = av[2]
            if av[1] >= _BIG:                             # حلقه‌ی بی‌پایان
                first, _nl = _first(body, ic)
                tail = _tail_unbounded(body, ic)
                if tail is not None and (tail & first):   # (a+)+  (\s*\w+\s*)+
                    return True
                if _branches_overlap(body, ic):           # (a|a)+
                    return True
                if _adjacent_overlap(body, ic):           # (.*a)+  (x+x+)+
                    return True
            if _walk_redos(body, ic):
                return True
        elif op == _sc.SUBPATTERN:
            if _walk_redos(av[-1], ic):
                return True
        elif op == _sc.BRANCH:
            if any(_walk_redos(b, ic) for b in av[1]):
                return True
    return False


def redos_risk(pat, flags=re.I):
    """1.59.19: بررسی ساختاری الگو (نه شکل ظاهری): تکرار بی‌پایانی که بدنه‌اش دوباره با همان نویسه‌ها شروع می‌شود
    یا گزینه‌های هم‌پوشان دارد (پس‌روی نمایی). الگوهای معمولی مثل (\\d{1,3}\\.){3} یا (port \\d+, )*down امن می‌مانند."""
    try:
        tree = _sp.parse(pat, flags)
    except re.error:
        return False
    return _walk_redos(list(tree), bool(flags & re.I))


TEXT_MAX = 1000                                         # حداکثر طول متنِ بررسی‌شده با قاعده‌های کاربر
PRI_RE = re.compile(r"^<(\d{1,3})>")
R5424 = re.compile(r"^1 (\S+) (\S+) (\S+) (\S+) (\S+) (-|(?:\[(?:[^\]\\]|\\.)*\])+)\s?(.*)$", re.S)
R3164 = re.compile(r"^([A-Z][a-z]{2}\s+\d{1,2}\s\d{2}:\d{2}:\d{2})\s+(\S+)\s+(.*)$", re.S)
CISCO = re.compile(r"%([A-Z0-9_]+(?:-[A-Z0-9_]+)*)-(\d)-([A-Z0-9_]+):\s*(.*)$", re.S)
KV = re.compile(r'(\w+)=("(?:[^"\\]|\\.)*"|\S+)')
TAG = re.compile(r"^([A-Za-z0-9_./-]{1,48})(?:\[(\d+)\])?:\s*(.*)$", re.S)
SYS_SEV = ["emerg", "alert", "crit", "err", "warning", "notice", "info", "debug"]
FORTI_LEVEL = {"emergency": 0, "alert": 1, "critical": 2, "error": 3, "warning": 4, "notice": 5, "information": 6, "debug": 7}


def sev_of(n):
    """شدت syslog (۰ تا ۷) ← سطح برنامه."""
    return "crit" if n <= 2 else "warn" if n <= 4 else "info"


def parse_syslog(raw):
    """dict: sev (۰–۷)، fac، host، app، name (شناسه‌ی پیام)، msg، vendor، kv (فورتی‌گیت)."""
    s = raw.decode("utf-8", "replace") if isinstance(raw, (bytes, bytearray)) else str(raw)
    s = s.replace("\x00", "").strip()[:MAX_MSG]
    if s.startswith("﻿"):
        s = s[1:]
    out = {"sev": 5, "fac": 1, "host": "", "app": "", "name": "", "msg": s, "vendor": ""}
    m = PRI_RE.match(s)
    if m and int(m.group(1)) <= 191:
        pri = int(m.group(1))
        out["fac"], out["sev"] = pri >> 3, pri & 7
        s = s[m.end():]
    m = R5424.match(s)
    if m:
        out["host"] = "" if m.group(2) == "-" else m.group(2)
        out["app"] = "" if m.group(3) == "-" else m.group(3)
        out["name"] = "" if m.group(5) == "-" else m.group(5)
        body = m.group(7).lstrip("﻿")
        if m.group(6) != "-":
            out["sd"] = m.group(6)[:1000]
        s = body
    else:
        m = R3164.match(s)
        if m:
            out["host"], s = m.group(2), m.group(3)
        t = TAG.match(s)
        if t and not CISCO.match(s):
            out["app"], s = t.group(1), t.group(3)
    c = CISCO.search(s)
    if c:
        out.update(vendor="cisco", name=f"{c.group(1)}-{c.group(2)}-{c.group(3)}", sev=int(c.group(2)), msg=c.group(4).strip())
        return out
    if "logid=" in s and ("devname=" in s or "devid=" in s):
        kv = {k: v.strip('"') for k, v in KV.findall(s)}
        out.update(vendor="fortinet", kv={k: kv[k] for k in list(kv)[:60]},
                   name=f"{kv.get('type', '')}/{kv.get('subtype', '')} {kv.get('logid', '')}".strip(),
                   msg=kv.get("msg") or kv.get("logdesc") or s)
        if kv.get("level") in FORTI_LEVEL:
            out["sev"] = FORTI_LEVEL[kv["level"]]
        if kv.get("devname"):
            out["host"] = kv["devname"]
        return out
    out["msg"] = s.strip()
    return out


# ---------------------------------------------------------------------------- Trap
def _val(v):
    """مقدار pyasn1 ← متن قابل نمایش."""
    try:
        name = v.__class__.__name__
        if name in ("OctetString", "Opaque"):
            b = bytes(v)
            try:
                t = b.decode("utf-8")
                if t.isprintable():
                    return t
            except UnicodeDecodeError:
                pass
            return "0x" + b.hex()
        if name == "IpAddress":
            return ".".join(str(x) for x in bytes(v))
        if name == "ObjectIdentifier":
            return ".".join(str(x) for x in v)
        if name in ("Integer", "Integer32", "Counter32", "Counter64", "Gauge32", "Unsigned32", "TimeTicks"):
            return int(v)
        return v.prettyPrint()
    except Exception:  # noqa — مقدار عجیب
        return str(v)[:500]


def oid_name(oid):
    """نام شیء MIB از trapdb (با اندیس): 1.3.6.1.2.1.2.2.1.2.5 ← ifDescr.5"""
    objs = trapdb()["objs"]
    parts = oid.split(".")
    for i in range(len(parts), 6, -1):
        base = ".".join(parts[:i])
        if base in objs:
            suf = ".".join(parts[i:])
            return objs[base]["n"] + ("." + suf if suf else ""), objs[base]
    fixed = {"1.3.6.1.2.1.1.3.0": "sysUpTime.0", "1.3.6.1.6.3.1.1.4.1.0": "snmpTrapOID.0",
             "1.3.6.1.6.3.18.1.3.0": "snmpTrapAddress.0", "1.3.6.1.6.3.18.1.4.0": "snmpTrapCommunity.0"}
    if oid in fixed:
        return fixed[oid], None
    try:                                  # 1.27: MIBهای کتابخانه (استاندارد + بارگذاری‌شده‌ی کاربر)
        from .mibs import LIB
        e, rest = LIB.lookup(oid)
        if e and e.get("k") in ("s", "c"):
            return e["n"] + ("." + rest if rest else ""), {"e": {str(k): v for k, v in (e.get("e") or {}).items()}}
    except Exception:  # noqa — نام اختیاری است
        pass
    return oid, None


def decode_trap(data):
    """بسته‌ی UDP ← dict یا None (نه Trap). v3 پشتیبانی نمی‌شود (ProtocolError)."""
    from pyasn1.codec.ber import decoder
    from pysnmp.proto import api
    ver = int(api.decodeMessageVersion(data))
    if ver not in api.PROTOCOL_MODULES:
        raise ValueError("نسخه‌ی SNMP پشتیبانی نمی‌شود (فقط v1 و v2c)")
    pm = api.PROTOCOL_MODULES[ver]
    msg, _ = decoder.decode(data, asn1Spec=pm.Message())
    pdu = pm.apiMessage.get_pdu(msg)
    community = bytes(pm.apiMessage.get_community(msg)).decode("utf-8", "replace")
    inform = ver == 1 and pdu.isSameTypeWith(pm.InformRequestPDU())
    if not (pdu.isSameTypeWith(pm.TrapPDU()) or inform):
        return None
    vbs = []
    if ver == 0:
        ent = ".".join(str(x) for x in pm.apiTrapPDU.get_enterprise(pdu))
        gen, spec = int(pm.apiTrapPDU.get_generic_trap(pdu)), int(pm.apiTrapPDU.get_specific_trap(pdu))
        trap_oid = f"1.3.6.1.6.3.1.1.5.{gen + 1}" if gen < 6 else f"{ent}.0.{spec}"      # RFC 3584 بخش 3.1
        agent = ".".join(str(x) for x in bytes(pm.apiTrapPDU.get_agent_address(pdu)))
        for o, v in pm.apiTrapPDU.get_varbinds(pdu):
            vbs.append((".".join(str(x) for x in o), _val(v)))
    else:
        trap_oid, agent = "", ""
        for o, v in pm.apiPDU.get_varbinds(pdu):
            oid = ".".join(str(x) for x in o)
            if oid == TRAP_OID:
                trap_oid = _val(v)
            elif oid != UPTIME_OID:
                vbs.append((oid, _val(v)))
    resp = None
    if inform:
        r = pm.apiMessage.get_response(msg)
        from pyasn1.codec.ber import encoder
        resp = encoder.encode(r)
    return {"ver": "1" if ver == 0 else "2c", "community": community, "oid": trap_oid, "agent": agent, "vbs": vbs, "inform": inform,
            "resp": resp}


def describe_trap(t):
    """نام، سطح، سازنده و متن خوانا از trapdb."""
    db = trapdb()["traps"].get(t["oid"]) or {}
    if not db:
        try:                              # 1.27: Trap سازنده از MIB بارگذاری‌شده (NOTIFICATION-TYPE / TRAP-TYPE)
            from .mibs import LIB, trap_level
            e = LIB.trap(t["oid"])
            if e:
                db = {"n": e["n"], "m": e["m"], "d": e.get("d", ""), "s": trap_level(e["n"])}
        except Exception:  # noqa
            db = {}
    name = db.get("n") or {f"1.3.6.1.6.3.1.1.5.{i + 1}": g for i, g in enumerate(GENERIC)}.get(t["oid"]) or t["oid"]
    sev = db.get("s") or ("warn" if name in ("coldStart", "warmStart", "linkDown", "authenticationFailure") else
                          "ok" if name == "linkUp" else "info")
    parts = []
    for oid, v in t["vbs"][:20]:
        n, o = oid_name(oid)
        if o and o.get("e") and str(v) in o["e"]:
            v = f"{o['e'][str(v)]}({v})"
        parts.append(f"{n}={v}")
    msg = (db.get("d") or "") if not parts else "، ".join(str(x) for x in parts)
    return {"name": name, "sev": sev, "vendor": db.get("v") or "", "module": db.get("m") or "", "msg": msg[:2000],
            "descr": db.get("d") or ""}


# ---------------------------------------------------------------------------- مدیریت
class _TCPHandler(socketserver.StreamRequestHandler):
    timeout = 300

    def handle(self):
        mgr, ip = self.server.mgr, self.client_address[0]
        buf = b""
        while not mgr.stop_ev.is_set():
            try:
                chunk = self.request.recv(65536)
            except OSError:
                return
            if not chunk:
                return
            buf += chunk
            while buf:
                m = re.match(rb"^(\d{1,6}) (?=<)", buf)       # RFC 6587: octet counting (پیام syslog با «<» شروع می‌شود)
                if m:
                    n = int(m.group(1))
                    if n > MAX_MSG * 4:
                        return
                    if len(buf) < m.end() + n:
                        break
                    msg, buf = buf[m.end():m.end() + n], buf[m.end() + n:]
                else:
                    i = buf.find(b"\n")
                    if i < 0:
                        if len(buf) > MAX_MSG * 4:
                            return
                        break
                    msg, buf = buf[:i], buf[i + 1:]
                if msg.strip():
                    mgr.on_syslog(msg, ip)


class _TCPServer(socketserver.ThreadingMixIn, socketserver.TCPServer):
    daemon_threads = True
    allow_reuse_address = True
    request_queue_size = 64

    def __init__(self, *a, **k):
        super().__init__(*a, **k)
        self._cl = threading.Lock()
        self._conns = {}

    def verify_request(self, request, client_address):
        """منبع ناشناخته همان لحظه رد؛ سقف اتصال کل و هر IP (بدون ترد برای هر اتصال اضافه)."""
        ip = client_address[0]
        if not self.mgr._accept(ip)[1]:
            self.mgr.stats["dropped_unknown"] += 1
            return False
        with self._cl:
            if sum(self._conns.values()) >= TCP_MAX or self._conns.get(ip, 0) >= TCP_PER_IP:
                self.mgr.stats["dropped_rate"] += 1
                return False
            self._conns[ip] = self._conns.get(ip, 0) + 1
        return True

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            with self._cl:
                ip = client_address[0]
                self._conns[ip] = self._conns.get(ip, 1) - 1
                if self._conns[ip] <= 0:
                    self._conns.pop(ip, None)


class DevEvents:
    def __init__(self, monitor):
        self.mon = monitor
        self.settings = monitor.settings
        self.stop_ev = threading.Event()
        self._threads, self._socks, self._tcp = [], [], None
        self._lock = threading.Lock()
        self._rate = {}                    # ip ← [ثانیه، تعداد]
        self._day = {}                     # ip ← [روز، تعداد ذخیره‌شده]
        self._wlock = threading.Lock()     # نوشتن هم‌زمان چند ترد (UDP/TCP) در یک فایل روزانه
        self._qlock = threading.Lock()     # یک جستجوی سنگین در هر لحظه
        self._last_alert = {}
        self._supp = {}                     # (هدف، کلید) ← تعداد هشدار سرکوب‌شده
        self._burst = {}                    # هدف ← [زمان شروع پنجره، تعداد هشدار، تعداد سرکوب‌شده]
        self._up, self._failed = set(), {}
        self._src_map, self._src_at = {}, 0
        self.stats = {"trap": 0, "syslog": 0, "dropped_unknown": 0, "dropped_rate": 0, "dropped_auth": 0, "errors": 0, "started": None}
        self.status = {"trap": "off", "syslog": "off"}
        self._listen_txt = {}
        self.recent = deque(maxlen=50)

    def cfg(self):
        return cfg_of(self.settings)

    # ---- چرخه
    def start(self):
        self.stop()
        self.stop_ev = threading.Event()
        self._up, self._failed = set(), {}
        self._open_all()
        self.stats["started"] = time.time()
        stop = self.stop_ev

        def watch():
            # 1.59.18 (M2): پورت اشغال/ممنوع ← هر ۶۰ ثانیه دوباره تلاش؛ شکست و بازگشت رویداد و تاریخچه دارند
            while not stop.wait(60):
                try:
                    if self._failed:
                        self._open_all()
                except Exception:  # noqa — نگهبان نباید بمیرد
                    log.exception("events watch")
        th = threading.Thread(target=watch, name="events-watch", daemon=True)
        th.start()
        self._threads.append(th)

    @staticmethod
    def _port_err(e):
        n = getattr(e, "winerror", None) or getattr(e, "errno", None)
        if n in (10048, 98, 48):
            return "پورت در اختیار برنامه‌ی دیگری است"
        if n in (10013, 13):
            return "پورت اشغال است یا دسترسی به آن ممنوع است (برنامه‌ی دیگر، مجوز یا فایروال)"      # 1.59.19: ویندوز برای پورت TCP اشغال هم 10013 می‌دهد
        if n in (10049, 99, 49):
            return "آدرس شنیدن روی این سرور وجود ندارد"
        return str(e)

    def _note_fail(self, kind, port, e, proto="UDP"):
        msg = f"گیرنده‌ی {'Trap' if kind == 'trap' else 'Syslog'} روی {proto} {port} باز نشد: {self._port_err(e)}؛ هر ۶۰ ثانیه دوباره تلاش می‌شود"
        key = (kind, proto)
        first = key not in self._failed
        self._failed[key] = msg
        self._refresh_status()
        log.error("%s: %s", kind, msg)
        if first:
            self.mon.emit("error", msg, "monitor")
            if self.mon.history:
                self.mon.history("monitor", "Trap/Syslog", "error", msg, "")

    def _refresh_status(self):
        """وضعیت هر گیرنده از روی خطاهای فعلی ساخته می‌شود (پیام قدیمی بعد از باز شدن دوباره نمی‌ماند و تکرار نمی‌شود)."""
        for kind in ("trap", "syslog"):
            fails = []
            for (k, _pr), v in self._failed.items():
                if k == kind and v not in fails:
                    fails.append(v)
            if fails:
                self.status[kind] = "؛ ".join(fails)
            elif self._listen_txt.get(kind):
                self.status[kind] = self._listen_txt[kind]

    def _note_ok(self, kind, proto):
        was = self._failed.pop((kind, proto), None)
        self._refresh_status()
        if was:
            msg = f"گیرنده‌ی {'Trap' if kind == 'trap' else 'Syslog'} ({proto}) دوباره باز شد"
            self.mon.emit("info", msg, "monitor")
            if self.mon.history:
                self.mon.history("monitor", "Trap/Syslog", "ok", msg, "")

    def _open_all(self):
        c = self.cfg()
        if c["trap_enabled"] and ("trap", "UDP") not in self._up:
            if self._udp("trap", c["bind"], c["trap_port"], self._on_trap_pkt):
                self._up.add(("trap", "UDP")); self._note_ok("trap", "UDP")
        if c["syslog_enabled"]:
            if ("syslog", "UDP") not in self._up and self._udp("syslog", c["bind"], c["syslog_port"], lambda d, a, s: self.on_syslog(d, a[0])):
                self._up.add(("syslog", "UDP")); self._note_ok("syslog", "UDP")
            if c["syslog_tcp"] and ("syslog", "TCP") not in self._up:
                try:
                    srv = _TCPServer((c["bind"], c["syslog_port"]), _TCPHandler)
                    srv.mgr = self
                    self._tcp = srv
                    th = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.5}, name="syslog-tcp", daemon=True)
                    th.start()
                    self._threads.append(th)
                    self._up.add(("syslog", "TCP")); self._note_ok("syslog", "TCP")
                except OSError as e:
                    self._note_fail("syslog", c["syslog_port"], e, "TCP")
        LISTEN.update(udp=sorted({p for p, on in ((c["trap_port"], c["trap_enabled"] and ("trap", "UDP") in self._up),
                                                  (c["syslog_port"], c["syslog_enabled"] and ("syslog", "UDP") in self._up)) if on}),
                      tcp=[c["syslog_port"]] if ("syslog", "TCP") in self._up else [], known=True)

    def stop(self):
        self.stop_ev.set()
        for s in self._socks:
            try:
                s.close()
            except OSError:
                pass
        if self._tcp:
            try:
                self._tcp.shutdown()
                self._tcp.server_close()
            except OSError:
                pass
        self._socks, self._tcp, self._threads = [], None, []
        LISTEN.update(udp=[], tcp=[])
        self.status = {"trap": "off", "syslog": "off"}
        self._listen_txt = {}

    def _udp(self, kind, bind, port, handler):
        try:
            fam = socket.AF_INET6 if ":" in bind else socket.AF_INET
            s = socket.socket(fam, socket.SOCK_DGRAM)
            s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 * 1024 * 1024)
            s.bind((bind, port))
            s.settimeout(0.5)
        except OSError as e:
            try:
                s.close()
            except (OSError, UnboundLocalError):
                pass
            self._note_fail(kind, port, e)
            return False
        self._socks.append(s)
        self._listen_txt[kind] = f"در حال شنیدن روی UDP {bind}:{port}"
        self._refresh_status()
        stop = self.stop_ev

        def loop():
            while not stop.is_set():
                try:
                    data, addr = s.recvfrom(65535)
                except socket.timeout:
                    continue
                except OSError:
                    return
                try:
                    handler(data, addr, s)
                except Exception:  # noqa — یک بسته‌ی خراب گیرنده را متوقف نکند
                    self.stats["errors"] += 1
                    log.debug("event packet", exc_info=True)
        th = threading.Thread(target=loop, name=f"{kind}-udp", daemon=True)
        th.start()
        self._threads.append(th)
        return True

    # ---- منبع
    def _sources(self):
        """آدرس هدف‌های مانیتورینگ ← هدف (نام میزبان یک بار resolve، هر ۱۰ دقیقه تازه).
        تازه کردن در ترد جدا تا DNS کند ترد دریافت را معطل نکند (تا آماده شدن، نقشه‌ی قبلی)."""
        if (time.time() - self._src_at > 600 or not self._src_map) and not getattr(self, "_src_busy", False):
            if self._src_map:
                self._src_busy = True
                threading.Thread(target=self._sources_build, name="events-dns", daemon=True).start()
            else:
                self._sources_build()
        return self._src_map

    def _sources_build(self):
        try:
            m = {}
            for t in self.mon.targets().values():
                h = t.get("host") or ""
                try:
                    ips = {ipaddress.ip_address(h).compressed}
                except ValueError:
                    try:
                        ips = {ai[4][0] for ai in socket.getaddrinfo(h, None)} if h else set()
                    except OSError:
                        ips = set()
                for ip in ips:
                    m.setdefault(ip, []).append(t["id"])
            self._src_map, self._src_at = m, time.time()
        finally:
            self._src_busy = False

    def invalidate(self):
        self._src_at = 0

    def _accept(self, ip):
        """(target یا None، پذیرفته؟)"""
        ip = ip.split("%")[0]
        if ip.startswith("::ffff:"):
            ip = ip[7:]
        tids = self._sources().get(ip) or []
        t = self.mon.targets().get(tids[0]) if tids else None
        if t:
            return t, True
        c = self.cfg()
        try:
            a = ipaddress.ip_address(ip)
            if any(a in ipaddress.ip_network(n) for n in c["sources"]):
                return None, True
        except ValueError:
            return None, False
        return None, bool(c["allow_unknown"])

    def _rate_ok(self, ip):
        now = int(time.time())
        with self._lock:
            r = self._rate.get(ip)
            if not r or r[0] != now:
                if len(self._rate) > 5000:
                    self._rate.clear()
                self._rate[ip] = [now, 1]
                return True
            r[1] += 1
            return r[1] <= RATE

    # ---- ورودی‌ها
    def _on_trap_pkt(self, data, addr, sock):
        ip = addr[0]
        t, ok = self._accept(ip)
        if not ok:
            self.stats["dropped_unknown"] += 1
            return
        if not self._rate_ok(ip):
            self.stats["dropped_rate"] += 1
            return
        tr = decode_trap(data)
        if not tr:
            return
        if not self._community_ok(t, tr["community"]):
            self.stats["dropped_auth"] += 1
            return
        if tr["resp"]:
            try:
                sock.sendto(tr["resp"], addr)
            except OSError:
                pass
        d = describe_trap(tr)
        for r in self.cfg()["rules"]:                 # قاعده‌های کاربر برای Trap هم (روی نام و متن)
            if re.search(r["match"], f"{d['name']} {d['msg']}"[:TEXT_MAX], re.I):
                d["sev"] = r["level"]
                break
        if d["sev"] == "ignore":
            return
        self.stats["trap"] += 1
        self._record({"k": "trap", "src": ip, "agent": tr["agent"] if tr["agent"] not in ("", "0.0.0.0", ip) else "",  # nosec B104 — مقایسه، نه bind
                      "ver": tr["ver"], "oid": tr["oid"], "name": d["name"], "sev": d["sev"], "vendor": d["vendor"], "msg": d["msg"],
                      "vbs": [[o, v] for o, v in tr["vbs"][:40]]}, t)

    def _community_ok(self, t, community):
        """اگر هدف پروفایل SNMP v2c دارد یا community سراسری تعریف شده، باید یکی باشد؛ وگرنه منبع شناخته کافی است."""
        allowed = set(self.cfg()["communities"])
        if t and t.get("cred_id"):
            try:
                from .snmp import cred_from_vault
                cr = cred_from_vault(self.settings.vault, t["cred_id"])
                if cr.get("v") == "2c" and cr.get("community"):
                    allowed.add(cr["community"])
            except Exception:  # noqa
                pass
        return not allowed or community in allowed

    def on_syslog(self, data, ip):
        t, ok = self._accept(ip)
        if not ok:
            self.stats["dropped_unknown"] += 1
            return
        if not self._rate_ok(ip):
            self.stats["dropped_rate"] += 1
            return
        p = parse_syslog(data)
        c = self.cfg()
        if p.get("vendor") == "fortinet" and not c["forti_traffic"] and (p.get("kv") or {}).get("type") in ("traffic", "utm"):
            return                    # لاگ ترافیک/UTM فورتی‌گیت حجم زیاد دارد؛ پیش‌فرض ذخیره نمی‌شود
        level = sev_of(p["sev"])
        for r in c["rules"]:
            if re.search(r["match"], f"{p['name']} {p['msg']}"[:TEXT_MAX], re.I):
                level = r["level"]
                break
        if level == "ignore":
            return
        if p["sev"] > c["min_store"] and level not in ("crit", "warn"):
            return
        self.stats["syslog"] += 1
        self._record({"k": "syslog", "src": ip, "sev": level, "pri": p["sev"], "fac": p["fac"], "host": p["host"][:120],
                      "app": p["app"][:60], "name": p["name"][:120], "vendor": p["vendor"], "msg": p["msg"][:MAX_MSG]}, t)

    # ---- ذخیره و هشدار
    def _record(self, rec, t):
        now = time.time()
        day = int(now // 86400)
        with self._lock:
            c = self._day.get(rec["src"])
            if not c or c[0] != day:
                if len(self._day) > 5000:
                    self._day.clear()
                c = self._day[rec["src"]] = [day, 0]
            c[1] += 1
            if c[1] > DAY_CAP:
                self.stats["dropped_cap"] = self.stats.get("dropped_cap", 0) + 1
                return
        rec["t"] = round(now, 3)
        if t:
            rec["tid"], rec["tname"] = t["id"], t.get("name") or t["host"]
        try:
            from . import tsdb                  # 1.35: فایل روزانه‌ی رمزشده یا جدول akrp_ev در MySQL (محل ذخیره‌ی مانیتورینگ)
            with self._wlock:
                tsdb.store().put([("ev", 0, rec)])
        except Exception:  # noqa
            self.stats["errors"] += 1
            log.exception("event write")
        self.recent.appendleft({k: rec[k] for k in ("t", "k", "src", "sev", "name", "msg") if k in rec} | {"tname": rec.get("tname", "")})
        self._maybe_alert(rec, t)

    def _maybe_alert(self, rec, t):
        lvl = self.cfg()["alert_level"]
        if lvl == "none" or SEV_RANK.get(rec["sev"], 9) > SEV_RANK.get(lvl, 0):
            return
        src = rec.get("tname") or rec["src"]
        what = "Trap" if rec["k"] == "trap" else "Syslog"
        msg = f"«{src}» {what}: {(rec.get('name') + ' — ') if rec.get('name') else ''}{rec.get('msg', '')[:300]}"
        if not t:
            self.mon.emit("warn" if rec["sev"] == "warn" else "error", msg, "monitor")
            return
        st = self.mon.state.get(t["id"]) or {}
        if st.get("maint") or st.get("status") == "unreachable":
            self.mon.emit("info", msg + " (در نگهداری / به‌خاطر پدر؛ بدون هشدار)", "monitor", tid=t["id"])
            return
        key = f"{rec['k']}:{rec.get('name') or rec.get('oid') or ''}"
        if not (rec.get("name") or rec.get("oid")):
            # 1.59.18 (M1): پیام بدون mnemonic ← کلید از متن نرمال‌شده (عدد/زمان حذف) + app/facility، تا خطاهای متفاوت یکدیگر را سرکوب نکنند
            norm = re.sub(r"\d+", "#", re.sub(r"\s+", " ", str(rec.get("msg", "")).lower())).strip()[:160]
            key = f"{rec['k']}:{rec.get('app') or ''}/{rec.get('fac', '')}:{norm}"
        now = time.time()
        with self._lock:
            if now - self._last_alert.get((t["id"], key), 0) < ALERT_GAP:
                self._supp[(t["id"], key)] = self._supp.get((t["id"], key), 0) + 1
                return
            bw = self.__dict__.setdefault("_burst", {}).setdefault(t["id"], [now, 0, 0])
            if now - bw[0] >= ALERT_GAP:
                bw[:] = [now, 0, 0]
            if bw[1] >= ALERT_BURST:
                bw[2] += 1
                if bw[2] == 1:
                    cap = f"«{src}»: بیش از {ALERT_BURST} هشدار Trap/Syslog در ۵ دقیقه؛ بقیه‌ی هشدارهای این دستگاه تا پایان این بازه شمرده می‌شوند و جدا هشدار نمی‌دهند"
                else:
                    cap = ""
            else:
                bw[1] += 1
                cap = None
            if cap is not None:
                if cap:
                    self.mon.emit("warn", cap, "monitor", tid=t["id"])
                    if self.mon.history:
                        self.mon.history("monitor", t.get("name") or t["host"], "warn", cap, t.get("owner") or "")
                return
            self._last_alert[(t["id"], key)] = now
            if len(self._last_alert) > 5000:                 # سقف حافظه
                for k0 in sorted(self._last_alert, key=self._last_alert.get)[:1000]:
                    self._last_alert.pop(k0, None); self._supp.pop(k0, None)
            supp = self._supp.pop((t["id"], key), 0)
        if supp:
            msg += f" ({supp} هشدار مشابه در ۵ دقیقه‌ی قبل سرکوب شد)"
        self.mon.emit("error" if rec["sev"] == "crit" else "warn", msg, "monitor", tid=t["id"])
        if self.mon.history:
            nm = rec.get("name")
            self.mon.history("monitor", t.get("name") or t["host"], "error" if rec["sev"] == "crit" else "warn",
                             f"{what}: {nm + ' — ' if nm else ''}{rec.get('msg', '')[:300]}"
                             + (f" ({supp} هشدار مشابه در ۵ دقیقه‌ی قبل سرکوب شد)" if supp else ""), t.get("owner") or "")
        if rec["sev"] == "crit":
            if t.get("notify"):
                self.mon.notify("dev_event", msg)
            self.mon._alert(t, "alarm", msg, key)

    # ---- خواندن برای رابط
    def query(self, since, until, kinds=None, sev=None, q="", src=None, tids=None, limit=2000):
        """جدیدترین‌ها اول؛ فقط فایل‌های روزانه‌ی همان بازه، خط‌به‌خط (حافظه‌ی محدود: حداکثر limit ردیف)،
        حداکثر SCAN_CAP خط در هر جستجو و یک جستجو در هر لحظه (کاربر فقط‌خواندنی هم می‌تواند جستجو کند)."""
        from . import tsdb
        S = tsdb.store()
        out, counts, total, scanned, partial = [], {"trap": 0, "syslog": 0, "crit": 0, "warn": 0, "info": 0, "ok": 0}, 0, 0, False
        ql = (q or "").lower()
        if not self._qlock.acquire(timeout=30):
            raise EventsError("جستجوی دیگری در حال اجراست؛ کمی بعد دوباره امتحان کنید.")
        try:
            def keep(r, line_l):
                nonlocal total
                if not since <= r.get("t", 0) <= until:
                    return False
                if kinds and r.get("k") not in kinds:
                    return False
                if tids is not None and r.get("tid") not in tids:
                    return False
                if src and r.get("src") != src:
                    return False
                if ql and ql not in line_l:
                    return False
                counts[r.get("k")] = counts.get(r.get("k"), 0) + 1
                counts[r.get("sev")] = counts.get(r.get("sev"), 0) + 1
                if sev and r.get("sev") not in sev:
                    return False
                total += 1
                return True
            # MySQL (اگر داده آنجاست): فیلتر نوع/هدف/منبع در خود پایگاه داده
            for r in S.ev_mysql(since, until, kinds, tids, src):
                scanned += 1
                if scanned > SCAN_CAP:
                    partial = True
                    break
                if keep(r, json.dumps(r, ensure_ascii=False).lower() if ql else "") and len(out) < limit:
                    out.append(r)
            for f in ([] if partial else S.files.ev_days(since, until)):
                recs = deque(maxlen=max(0, limit - len(out)))     # جدیدترین‌های همین روز (فایل به ترتیب زمان است)
                for line in atrest.iter_log_lines(f):
                    scanned += 1
                    if scanned > SCAN_CAP:
                        partial = True
                        break
                    try:
                        r = json.loads(line)
                    except ValueError:
                        continue
                    if keep(r, line.lower() if ql else "") and recs.maxlen:
                        recs.append(r)
                out.extend(reversed(recs))
                if partial:
                    break
        finally:
            self._qlock.release()
        out.sort(key=lambda r: r.get("t", 0), reverse=True)
        return {"rows": out[:limit], "total": total, "counts": counts, "partial": partial}

    def purge(self):
        kd = self.cfg()["keep_days"]
        if not kd:
            return
        from . import tsdb
        S = tsdb.store()
        lim = time.time() - (kd + 1) * 86400
        S.purge("ev", lim)                       # فایل‌های روزانه و ردیف‌های MySQL
        if S.mysql is not None:
            try:
                S.mysql.drop_before("akrp_ev", lim)
            except Exception:  # noqa
                log.exception("events partitions")
