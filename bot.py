import os
import sys
import json
import time
import math
import random
import re
import secrets
import shutil
import string
import subprocess
import threading
import traceback
import base64
import gzip
import hashlib
import hmac
import datetime
import urllib.request
import urllib.error
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote, urlparse
import chess
import chess.engine
from patchright.sync_api import sync_playwright

SITE = (os.getenv("SITE") or "chess.com").strip().lower()
TIME_CONTROL = (os.getenv("TIME_CONTROL") or "10+0").strip()
STOCKFISH_PATH = os.getenv("STOCKFISH_PATH", "/usr/games/stockfish")
CLOUDFLARED_PATH = os.getenv("CLOUDFLARED_PATH", "./bin/cloudflared")
MAX_GAMES = max(1, int((os.getenv("MAX_GAMES") or "1").strip()))
ACCURACY_PROFILE = (os.getenv("ACCURACY_PROFILE") or "70-80").strip()
LIVE_VIEW = (os.getenv("LIVE_VIEW") or "true").strip().lower() == "true"
GAME_MODE = (os.getenv("GAME_MODE") or "normal").strip().lower()
if GAME_MODE not in ("normal", "friend_accept", "friend_link", "friend_challenge"):
    GAME_MODE = "normal"
FRIEND_TARGET = (os.getenv("FRIEND_TARGET") or "").strip()
FRIENDLY_RATED = (os.getenv("FRIENDLY_RATED") or "casual").strip().lower()
if FRIENDLY_RATED not in ("casual", "rated"):
    FRIENDLY_RATED = "casual"

if GAME_MODE == "friend_link" and FRIEND_TARGET:
    _ft_low = FRIEND_TARGET.lower()
    if "lichess.org" in _ft_low:
        SITE = "lichess.org"
    elif "chess.com" in _ft_low:
        SITE = "chess.com"


def extract_friend_username(raw: str) -> str:
    s = (raw or "").strip()
    if not s:
        return ""
    m = re.search(r"lichess\.org/@/([A-Za-z0-9_-]+)", s, re.I)
    if m:
        return m.group(1)
    m = re.search(r"chess\.com/(?:member|players)/([A-Za-z0-9_-]+)", s, re.I)
    if m:
        return m.group(1)
    return s.lstrip("@").split()[0].strip()

# Sabit panel linki ayarları (GitHub Secrets üzerinden verilir)
PANEL_TOKEN_ENV = (os.getenv("PANEL_TOKEN") or "").strip()
PANEL_REPO = (os.getenv("PANEL_REPO") or "").strip()  # Örn: kullaniciadi/satranc-panel
PANEL_PAT = (os.getenv("PANEL_PAT") or os.getenv("WORKFLOW_PAT") or "").strip()
PANEL_BRANCH = (os.getenv("PANEL_BRANCH") or "main").strip()
SERVEO_SUBDOMAIN = (os.getenv("SERVEO_SUBDOMAIN") or "").strip()
CF_TUNNEL_TOKEN = (os.getenv("CLOUDFLARE_TUNNEL_TOKEN") or "").strip()
CF_TUNNEL_URL = (os.getenv("CLOUDFLARE_TUNNEL_URL") or "").strip().rstrip("/")
FCM_SERVICE_ACCOUNT_JSON = (os.getenv("FCM_SERVICE_ACCOUNT_JSON") or "").strip()
WORKER_URL = (os.getenv("WORKER_URL") or "").strip().rstrip("/")
PROXY_URL = (os.getenv("PROXY_URL") or "").strip()
CAPTCHA_API_KEY = (os.getenv("CAPTCHA_API_KEY") or "").strip()
CAPTCHA_PROVIDER = (os.getenv("CAPTCHA_PROVIDER") or "").strip().lower()
if not CAPTCHA_PROVIDER and CAPTCHA_API_KEY:
    CAPTCHA_PROVIDER = "capsolver" if CAPTCHA_API_KEY.upper().startswith("CAP-") else "2captcha"


def sanitize_account_id(raw: str) -> str:
    s = (raw or "").strip().lower()
    s = re.sub(r"[^a-z0-9_-]", "", s)[:28].strip("_-")
    if not s or s == "default":
        return ""
    return s


ACCOUNT_ID = sanitize_account_id(os.getenv("ACCOUNT_ID") or "")
CREDS_BLOB = (os.getenv("CREDS_BLOB") or "").strip()
LIVE_JSON_FILENAME = f"live_{ACCOUNT_ID}.json" if ACCOUNT_ID else "live.json"
_raw_fcm_topic = (os.getenv("FCM_TOPIC") or "").strip()
if _raw_fcm_topic:
    FCM_TOPIC = _raw_fcm_topic
elif ACCOUNT_ID:
    FCM_TOPIC = f"chess_bot_{ACCOUNT_ID}"
else:
    FCM_TOPIC = "chess_bot_results"


class AccountAuthError(RuntimeError):
    """Kullanıcının girdiği hesap/giriş bilgilerinden kaynaklanan hata."""

    def __init__(self, code: str, message: str, site: str = ""):
        super().__init__(message)
        self.code = code
        self.user_message = message
        self.site = site or SITE


def decrypt_creds_blob(blob: str, password: str) -> dict:
    """Hesap sekmesinden AES-256-CBC + HMAC-SHA256 ile şifrelenip gönderilen kullanıcı bilgilerini çözer."""
    s = (blob or "").strip()
    if not s:
        return {}
    if not password:
        raise AccountAuthError(
            "MISSING_PANEL_TOKEN",
            "Hesap bilgilerini çözmek için advanced-chess deposunda PANEL_TOKEN tanımlı olmalıdır.",
        )
    try:
        env = json.loads(base64.b64decode("".join(s.split())).decode("utf-8"))
        if not isinstance(env, dict) or env.get("v") != 1:
            raise ValueError("Geçersiz şifre paketi sürümü")
        salt = base64.b64decode(env["s"])
        iv = base64.b64decode(env["i"])
        ct = base64.b64decode(env["c"])
        mac = base64.b64decode(env["m"])
        iters = max(1000, min(600000, int(env.get("it") or 100000)))
        dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iters, dklen=64)
        enc_key, mac_key = dk[:32], dk[32:]
        expected_mac = hmac.new(mac_key, salt + iv + ct, hashlib.sha256).digest()
        if not hmac.compare_digest(mac, expected_mac):
            raise ValueError("MAC doğrulaması başarısız")
        proc = subprocess.run(
            ["openssl", "enc", "-aes-256-cbc", "-d", "-K", enc_key.hex(), "-iv", iv.hex()],
            input=ct,
            capture_output=True,
            timeout=10,
            check=True,
        )
        parsed = json.loads(proc.stdout.decode("utf-8"))
        return parsed if isinstance(parsed, (dict, list)) else {}
    except AccountAuthError:
        raise
    except Exception:
        raise AccountAuthError(
            "DECRYPT_ERROR",
            "Hesap bilgileri çözülemedi! Uygulamadaki PANEL_TOKEN ile depodaki PANEL_TOKEN aynı olmalıdır.",
        )


PUBLIC_SAFE_MODE = (os.getenv("PUBLIC_SAFE_MODE") or "true").strip().lower() == "true"
PRIVATE_VIEW = (os.getenv("PRIVATE_VIEW") or ("true" if PUBLIC_SAFE_MODE else "false")).strip().lower() == "true"
try:
    WEEKLY_GAME_LIMIT = max(0, int((os.getenv("WEEKLY_GAME_LIMIT") or "10").strip()))
except ValueError:
    WEEKLY_GAME_LIMIT = 10
QUOTA_EXEMPT_ACCOUNTS = {
    x.strip().lower()
    for x in (os.getenv("QUOTA_EXEMPT_ACCOUNTS") or "").split(",")
    if x.strip()
}
QUOTA_FILE_NAME = (os.getenv("QUOTA_FILE_NAME") or "quota_ledger.json").strip()


class QuotaExceededError(AccountAuthError):
    """Haftalık oyun limiti aşıldığında fırlatılır."""

    def __init__(self, message: str, site: str = "", used: int = 0, limit: int = 10):
        super().__init__("WEEKLY_QUOTA_EXCEEDED", message, site=site or SITE)
        self.used = used
        self.limit = limit


def encrypt_json_blob(payload_obj, password: str) -> str:
    """JSON verisini PBKDF2-HMAC-SHA256 + AES-256-CBC + HMAC-SHA256 ile şifreler (decrypt_creds_blob ile tam uyumlu)."""
    if not password:
        return ""
    plain = json.dumps(payload_obj, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    salt = os.urandom(16)
    iv = os.urandom(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 100000, dklen=64)
    enc_key, mac_key = dk[:32], dk[32:]
    proc = subprocess.run(
        ["openssl", "enc", "-aes-256-cbc", "-e", "-K", enc_key.hex(), "-iv", iv.hex()],
        input=plain,
        capture_output=True,
        timeout=10,
        check=True,
    )
    ct = proc.stdout
    mac = hmac.new(mac_key, salt + iv + ct, hashlib.sha256).digest()
    env = {
        "v": 1,
        "s": base64.b64encode(salt).decode("ascii"),
        "i": base64.b64encode(iv).decode("ascii"),
        "c": base64.b64encode(ct).decode("ascii"),
        "m": base64.b64encode(mac).decode("ascii"),
    }
    return base64.b64encode(json.dumps(env, separators=(",", ":")).encode("utf-8")).decode("ascii")


def save_debug_screenshot(page, filename: str):
    """Public Güvenli Mod kapalıysa hata ekran görüntüsü alır; Public modda sızıntıyı önlemek için almaz."""
    if PUBLIC_SAFE_MODE:
        return
    try:
        page.screenshot(path=filename)
    except Exception:
        pass


class WeeklyQuotaManager:
    """Satranç hesabı, uygulama hesabı, cihaz ve IP bazında haftalık 10 maç sınırını sunucu tarafında zorunlu kılar."""

    def __init__(self):
        self.limit: int = WEEKLY_GAME_LIMIT
        self.used: int = 0
        self.remaining: int = self.limit if self.limit > 0 else 999
        self.exempt: bool = False
        self._keys: dict[str, str] = {}
        self._raw: dict[str, str] = {"account_id": "default", "site": SITE, "chess_user": "", "ip": "", "dev": ""}
        self._lock = threading.Lock()

    @staticmethod
    def _current_week_key() -> str:
        now = datetime.datetime.now(datetime.timezone.utc)
        iso = now.isocalendar()
        return f"{iso[0]}-W{iso[1]:02d}"

    @staticmethod
    def _recent_weeks() -> set[str]:
        now = datetime.datetime.now(datetime.timezone.utc)
        prev = now - datetime.timedelta(days=7)
        i1, i2 = now.isocalendar(), prev.isocalendar()
        return {f"{i1[0]}-W{i1[1]:02d}", f"{i2[0]}-W{i2[1]:02d}"}

    @staticmethod
    def _hash_id(kind: str, value: str, week_key: str) -> str:
        secret = (PANEL_TOKEN_ENV or PANEL_PAT or "chess_quota_salt_v1").encode("utf-8")
        msg = f"q1|{kind}|{value.strip().lower()}|{week_key}".encode("utf-8")
        digest = hmac.new(secret, msg, hashlib.sha256).hexdigest()[:20]
        return f"{kind}:{digest}"

    def _is_exempt(self, account_id: str, chess_user: str) -> bool:
        if self.limit <= 0:
            return True
        if not QUOTA_EXEMPT_ACCOUNTS:
            return False
        if (account_id or "default").strip().lower() in QUOTA_EXEMPT_ACCOUNTS:
            return True
        if chess_user and chess_user.strip().lower() in QUOTA_EXEMPT_ACCOUNTS:
            return True
        return False

    def configure_identities(
        self,
        site_key: str,
        account_id: str = "",
        chess_user: str = "",
        client_ip: str = "",
        device_id: str = "",
    ):
        wk = self._current_week_key()
        acc_clean = (account_id or "default").strip().lower()
        cu_clean = (chess_user or "").strip().lower()
        ip_clean = (client_ip or "").strip().lower()
        dev_clean = (device_id or "").strip().lower()
        sk = "lichess" if "lichess" in (site_key or "").lower() else "chesscom"

        with self._lock:
            self.exempt = self._is_exempt(acc_clean, cu_clean)
            if site_key:
                self._raw["site"] = site_key
            if acc_clean:
                self._raw["account_id"] = acc_clean
                self._keys["acct"] = self._hash_id("acct", acc_clean, wk)
            if cu_clean and cu_clean not in ("?", "guest", "anonymous", "rakip", "opponent"):
                self._raw["chess_user"] = cu_clean
            if ip_clean and len(ip_clean) >= 7:
                self._raw["ip"] = ip_clean
            if dev_clean and len(dev_clean) >= 6:
                self._raw["dev"] = dev_clean
            if cu_clean and cu_clean not in ("?", "guest", "anonymous", "rakip", "opponent"):
                self._keys["chess"] = self._hash_id("chess", f"{sk}:{cu_clean}", wk)
            if ip_clean and len(ip_clean) >= 7:
                self._keys["ip"] = self._hash_id("ip", ip_clean, wk)
            if dev_clean and len(dev_clean) >= 6:
                self._keys["dev"] = self._hash_id("dev", dev_clean, wk)

    def _github_api_info(self):
        if not PANEL_REPO or not PANEL_PAT or "/" not in PANEL_REPO:
            return None, None
        clean_repo = PANEL_REPO.strip().strip("/")
        owner, repo_name = clean_repo.split("/", 1)
        api_url = f"https://api.github.com/repos/{owner}/{repo_name}/contents/{QUOTA_FILE_NAME}"
        headers = {
            "Authorization": f"Bearer {PANEL_PAT}",
            "Accept": "application/vnd.github+json",
            "User-Agent": "chess-bot-quota",
            "Content-Type": "application/json",
        }
        return api_url, headers

    def _fetch_ledger(self) -> tuple[dict, str | None]:
        api_url, headers = self._github_api_info()
        if not api_url:
            return {"weeks": {}}, None
        try:
            req = urllib.request.Request(f"{api_url}?ref={PANEL_BRANCH}", headers=headers, method="GET")
            with urllib.request.urlopen(req, timeout=10) as resp:
                obj = json.loads(resp.read().decode("utf-8"))
                sha = obj.get("sha")
                raw = base64.b64decode("".join(str(obj.get("content") or "").split())).decode("utf-8")
                data = json.loads(raw)
                if not isinstance(data, dict):
                    data = {"weeks": {}}
                if not isinstance(data.get("weeks"), dict):
                    data["weeks"] = {}
                return data, sha
        except urllib.error.HTTPError as he:
            if he.code == 404:
                return {"weeks": {}}, None
        except Exception:
            pass
        return {"weeks": {}}, None

    def _worker_post(self, path: str, payload: dict) -> dict | None:
        if not WORKER_URL or not PANEL_TOKEN_ENV:
            return None
        try:
            req = urllib.request.Request(
                f"{WORKER_URL}{path}",
                data=json.dumps(payload, ensure_ascii=False).encode("utf-8"),
                headers={
                    "Content-Type": "application/json",
                    "X-Internal-Secret": PANEL_TOKEN_ENV,
                    "User-Agent": "chess-bot-worker-client",
                },
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=12) as resp:
                if 200 <= resp.status < 300:
                    data = json.loads(resp.read().decode("utf-8"))
                    return data if isinstance(data, dict) else None
        except Exception as e:
            print(f"[!] Worker kota isteği ({path}) hatası: {e}", flush=True)
        return None

    def check_and_enforce(self, requested_games: int) -> int:
        """Haftalık limiti denetler; kalan hak 0 ise QuotaExceededError fırlatır, yoksa izin verilen maç sayısını döner."""
        with self._lock:
            raw_snap = dict(self._raw)
            local_exempt = self.exempt or self.limit <= 0
            keys_snap = dict(self._keys)

        if WORKER_URL and PANEL_TOKEN_ENV:
            wres = self._worker_post("/internal/quota/check", {**raw_snap, "requested_games": requested_games})
            if wres and wres.get("ok"):
                w_exempt = bool(wres.get("exempt"))
                w_used = int(wres.get("used") or 0)
                w_limit = int(wres.get("limit") or self.limit)
                w_rem = int(wres.get("remaining") or 0)
                w_allowed = int(wres.get("allowedGames") or 0)
                w_hit = str(wres.get("hitReason") or "bu hesap")
                with self._lock:
                    self.exempt = w_exempt
                    self.limit = w_limit
                    self.used = w_used
                    self.remaining = 50 if w_exempt else w_rem
                if w_exempt or w_limit <= 0:
                    return max(1, requested_games)
                if w_rem <= 0:
                    raise QuotaExceededError(
                        f"Haftalık {w_limit} oyun limitine ulaşıldı ({w_hit}: {w_used}/{w_limit}). Limit her Pazartesi sıfırlanır.",
                        site=SITE,
                        used=w_used,
                        limit=w_limit,
                    )
                return max(1, min(requested_games, w_allowed or w_rem))

        if local_exempt:
            with self._lock:
                self.used = 0
                self.remaining = 50
            return max(1, requested_games)

        wk = self._current_week_key()
        ledger, _ = self._fetch_ledger()
        week_map = ledger.get("weeks", {}).get(wk, {})
        if not isinstance(week_map, dict):
            week_map = {}

        max_used = 0
        hit_reason = ""
        reason_labels = {
            "chess": "bu satranç hesabı",
            "acct": "bu uygulama hesabı",
            "ip": "bu internet bağlantısı (IP)",
            "dev": "bu cihaz",
        }
        for kind, hkey in keys_snap.items():
            cnt = int(week_map.get(hkey) or 0)
            if cnt > max_used:
                max_used = cnt
                hit_reason = reason_labels.get(kind, "bu hesap")

        rem = max(0, self.limit - max_used)
        with self._lock:
            self.used = max_used
            self.remaining = rem

        if rem <= 0:
            raise QuotaExceededError(
                f"Haftalık {self.limit} oyun limitine ulaşıldı ({hit_reason}: {max_used}/{self.limit}). Limit her Pazartesi sıfırlanır.",
                site=SITE,
                used=max_used,
                limit=self.limit,
            )
        return max(1, min(requested_games, rem))

    def record_game_played(self) -> tuple[int, int]:
        """Tamamlanan bir maçı tüm aktif kimlik (satranç hesabı, uygulama hesabı, cihaz, IP) sayaçlarına +1 yazar."""
        with self._lock:
            raw_snap = dict(self._raw)
            local_exempt = self.exempt or self.limit <= 0
            keys_snap = dict(self._keys)

        if WORKER_URL and PANEL_TOKEN_ENV:
            wres = self._worker_post("/internal/quota/record", raw_snap)
            if wres and wres.get("ok"):
                w_exempt = bool(wres.get("exempt"))
                w_used = int(wres.get("used") or 0)
                w_limit = int(wres.get("limit") or self.limit)
                w_rem = int(wres.get("remaining") or 0)
                with self._lock:
                    self.exempt = w_exempt
                    self.limit = w_limit
                    self.used = w_used
                    self.remaining = 50 if w_exempt else w_rem
                return (0, 50) if w_exempt else (w_used, w_rem)

        if local_exempt:
            return 0, 50

        if not keys_snap:
            return self.used, self.remaining

        api_url, headers = self._github_api_info()
        if not api_url:
            with self._lock:
                self.used += 1
                self.remaining = max(0, self.limit - self.used)
                return self.used, self.remaining

        wk = self._current_week_key()
        keep_weeks = self._recent_weeks()
        max_used = self.used + 1

        for attempt in range(1, 6):
            ledger, sha = self._fetch_ledger()
            weeks = ledger.get("weeks")
            if not isinstance(weeks, dict):
                weeks = {}
            # Eski haftaları temizle
            weeks = {k: v for k, v in weeks.items() if k in keep_weeks and isinstance(v, dict)}
            cur_map = weeks.setdefault(wk, {})

            local_max = 0
            for hkey in keys_snap.values():
                nv = int(cur_map.get(hkey) or 0) + 1
                cur_map[hkey] = nv
                if nv > local_max:
                    local_max = nv

            payload = {"updated_at": int(time.time()), "weeks": weeks}
            encoded = base64.b64encode(
                (json.dumps(payload, separators=(",", ":")) + "\n").encode("utf-8")
            ).decode("ascii")
            body = {
                "message": "chore: haftalık kota güncelle",
                "content": encoded,
                "branch": PANEL_BRANCH,
            }
            if sha:
                body["sha"] = sha

            try:
                req = urllib.request.Request(
                    api_url,
                    data=json.dumps(body).encode("utf-8"),
                    headers=headers,
                    method="PUT",
                )
                with urllib.request.urlopen(req, timeout=12) as resp:
                    if resp.status in (200, 201):
                        max_used = local_max
                        break
            except urllib.error.HTTPError as he:
                if he.code in (409, 422, 500, 502, 503, 504) and attempt < 5:
                    time.sleep(random.uniform(0.6, 1.8) * attempt)
                    continue
                break
            except Exception:
                if attempt < 5:
                    time.sleep(random.uniform(0.6, 1.5) * attempt)
                    continue
                break

        rem = max(0, self.limit - max_used)
        with self._lock:
            self.used = max_used
            self.remaining = rem
        return max_used, rem


QUOTA = WeeklyQuotaManager()
USER_CREDS_OVERRIDE: dict = {}


def parse_float_env(name: str, default: float) -> float:
    raw = (os.getenv(name) or "").strip().replace(",", ".")
    try:
        return max(0.0, float(raw))
    except ValueError:
        return default


MIN_THINK_SEC = parse_float_env("MIN_THINK_SEC", 1.5)
MAX_THINK_SEC = parse_float_env("MAX_THINK_SEC", 5.5)
if MAX_THINK_SEC < MIN_THINK_SEC:
    MIN_THINK_SEC, MAX_THINK_SEC = MAX_THINK_SEC, MIN_THINK_SEC

ACCURACY_CONFIGS = {
    "60-70": {"depth": 4, "multipv": 5, "max_cp_loss": 310, "temp": 140.0, "book_prob": 0.70},
    "70-80": {"depth": 6, "multipv": 4, "max_cp_loss": 195, "temp": 85.0,  "book_prob": 0.85},
    "80-90": {"depth": 8, "multipv": 3, "max_cp_loss": 115, "temp": 45.0,  "book_prob": 0.90},
    "90-95": {"depth": 11, "multipv": 2, "max_cp_loss": 55, "temp": 22.0,  "book_prob": 0.92},
}

OPENING_BOOK: dict[tuple[str, ...], list[str]] = {
    (): ["e2e4", "d2d4", "g1f3", "c2c4"],
    ("e2e4",): ["e7e5", "c7c5", "e7e6", "c7c6", "d7d5"],
    ("d2d4",): ["d7d5", "g8f6", "e7e6"],
    ("g1f3",): ["d7d5", "g8f6", "c7c5"],
    ("c2c4",): ["e7e5", "g8f6", "c7c5"],
    ("e2e4", "e7e5"): ["g1f3", "f1c4", "b1c3"],
    ("e2e4", "e7e5", "g1f3"): ["b8c6", "g8f6"],
    ("e2e4", "e7e5", "g1f3", "b8c6"): ["f1c4", "f1b5", "d2d4"],
    ("e2e4", "e7e5", "g1f3", "b8c6", "f1c4"): ["f8c5", "g8f6"],
    ("e2e4", "e7e5", "g1f3", "b8c6", "f1b5"): ["a7a6", "g8f6"],
    ("e2e4", "c7c5"): ["g1f3", "b1c3", "c2c3"],
    ("e2e4", "c7c5", "g1f3"): ["d7d6", "b8c6", "e7e6"],
    ("e2e4", "c7c5", "g1f3", "d7d6"): ["d2d4", "f1b5"],
    ("e2e4", "e7e6"): ["d2d4", "g1f3"],
    ("e2e4", "e7e6", "d2d4"): ["d7d5"],
    ("e2e4", "c7c6"): ["d2d4", "b1c3"],
    ("e2e4", "c7c6", "d2d4"): ["d7d5"],
    ("d2d4", "d7d5"): ["c2c4", "c1f4", "g1f3"],
    ("d2d4", "d7d5", "c2c4"): ["e7e6", "c7c6"],
    ("d2d4", "g8f6"): ["c2c4", "c1f4", "g1f3"],
    ("d2d4", "g8f6", "c2c4"): ["e7e6", "g7g6"],
}


# ===================== CANLI SATRANÇ PANELİ (SABİT LİNK DESTEKLİ) =====================

DASHBOARD_HTML = r"""<!doctype html>
<html lang="tr">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1,maximum-scale=1">
<title>Chess Bot • Canlı Panel</title>
<style>
  :root{
    --bg:#161512;--card:#21201d;--border:#32302b;--text:#eae7df;--muted:#9e9b93;
    --light:#eeeed2;--dark:#769656;--hl-light:#f6f669;--hl-dark:#baca2b;--accent:#81b64c;
  }
  *{box-sizing:border-box}
  html,body{margin:0;padding:0;background:var(--bg);color:var(--text);font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;-webkit-tap-highlight-color:transparent}
  .app{max-width:540px;margin:0 auto;padding:10px 12px 24px;display:flex;flex-direction:column;gap:9px}
  .topbar{display:flex;align-items:center;justify-content:space-between;gap:6px;background:var(--card);border:1px solid var(--border);border-radius:10px;padding:8px 10px}
  .brand{display:flex;align-items:center;gap:7px;font-weight:700;font-size:14px;min-width:0}
  .brand span:last-child{overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
  .dot{width:9px;height:9px;border-radius:50%;background:#f59e0b;flex:none}
  .dot.live{background:#7CFC00;box-shadow:0 0 8px #7CFC00}
  .dot.off{background:#6b7280}
  .pills{display:flex;gap:5px;flex-wrap:wrap;justify-content:flex-end;align-items:center}
  .pill{font-size:11px;padding:3px 7px;border-radius:6px;background:#2d2b27;color:var(--muted);border:1px solid var(--border);white-space:nowrap}
  .pill.score{color:#eae7df;font-weight:600}
  .icon-btn{display:inline-flex;align-items:center;justify-content:center;width:27px;height:25px;border-radius:6px;border:1px solid var(--border);background:#2d2b27;color:var(--text);font-size:13px;cursor:pointer;padding:0;line-height:1;transition:background .15s,border-color .15s}
  .icon-btn:hover{background:#3a3832}
  .icon-btn:active{transform:scale(0.94)}
  .icon-btn.active{border-color:var(--accent);background:#2e3d20;color:#d6f5b0}
  .icon-btn.muted{opacity:.55}
  .status-bar{background:var(--card);border:1px solid var(--border);border-radius:10px;padding:8px 12px;display:flex;justify-content:space-between;align-items:center;gap:8px;font-size:13px}
  .status-text{font-weight:600;color:#d6e8b8;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
  .status-text.win{color:#86efac}
  .status-text.loss{color:#fca5a5}
  .status-text.draw{color:#fcd34d}
  .status-actions{display:flex;align-items:center;gap:6px;flex:none}
  .move-meta{font-size:12px;color:var(--muted)}
  .btn-mini{font-size:11px;font-weight:600;padding:4px 8px;border-radius:6px;border:1px solid var(--border);background:#2d2b27;color:var(--text);cursor:pointer;text-decoration:none;display:inline-flex;align-items:center}
  .btn-mini:active{transform:scale(0.97)}
  .btn-mini.warn{border-color:#6b5c2a;color:#fcd34d}
  .auth-box{display:none;background:var(--card);border:1px solid #524c3a;border-radius:10px;padding:10px 12px;gap:8px;align-items:center}
  .auth-box.show{display:flex}
  .auth-box input{flex:1;background:#161512;border:1px solid var(--border);border-radius:7px;padding:7px 10px;color:var(--text);font-size:13px;outline:none}
  .auth-box button{background:var(--accent);color:#111;font-weight:700;border:none;border-radius:7px;padding:7px 12px;font-size:12px;cursor:pointer}
  .eval-wrap{display:flex;align-items:center;gap:8px;background:var(--card);border:1px solid var(--border);border-radius:10px;padding:7px 10px}
  .eval-track{position:relative;flex:1;height:14px;background:#2f2f2f;border-radius:7px;overflow:hidden;border:1px solid #444}
  .eval-fill{height:100%;width:50%;background:#f1f1f1;transition:width .35s ease}
  .eval-num{font-size:12px;font-weight:700;min-width:44px;text-align:right;font-variant-numeric:tabular-nums}
  .player-row{display:flex;align-items:center;justify-content:space-between;padding:3px 2px;font-size:13px;font-weight:600;gap:8px}
  .player-name{display:flex;align-items:center;gap:6px;min-width:0;overflow:hidden}
  .player-label{overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
  .rating-pill{font-size:11px;font-weight:700;padding:2px 6px;border-radius:5px;background:#2d2b27;color:#c9c5bc;border:1px solid var(--border);font-variant-numeric:tabular-nums;flex:none}
  .mat-diff{font-size:11px;font-weight:700;color:#9fd367;flex:none;font-variant-numeric:tabular-nums}
  .color-dot{width:11px;height:11px;border-radius:3px;border:1px solid #666;display:inline-block;flex:none}
  .color-dot.w{background:#fff}
  .color-dot.b{background:#1b1b1b}
  .clock{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:14px;padding:4px 9px;border-radius:6px;background:#2a2824;border:1px solid var(--border);min-width:62px;text-align:center;flex:none}
  .clock.active{background:#384d23;border-color:var(--accent);color:#fff}
  .board-wrap{position:relative;width:100%;aspect-ratio:1/1;border-radius:8px;overflow:hidden;box-shadow:0 8px 24px rgba(0,0,0,.45);border:2px solid #2e2c28;background:#2e2c28}
  .board-squares{width:100%;height:100%;display:grid;grid-template-columns:repeat(8,1fr);grid-template-rows:repeat(8,1fr);user-select:none}
  .sq{position:relative}
  .sq.light{background:var(--light)}
  .sq.dark{background:var(--dark)}
  .sq.last.light{background:var(--hl-light)}
  .sq.last.dark{background:var(--hl-dark)}
  .sq.check::after{content:"";position:absolute;inset:0;background:radial-gradient(circle,rgba(235,50,50,.85) 0%,rgba(235,50,50,.35) 55%,transparent 75%);pointer-events:none}
  .coord-rank{position:absolute;top:2px;left:3px;font-size:10px;font-weight:700;opacity:.75;pointer-events:none;z-index:1}
  .coord-file{position:absolute;bottom:1px;right:3px;font-size:10px;font-weight:700;opacity:.75;pointer-events:none;z-index:1}
  .sq.light .coord-rank,.sq.light .coord-file{color:#769656}
  .sq.dark .coord-rank,.sq.dark .coord-file{color:#eeeed2}
  .board-pieces{position:absolute;inset:0;pointer-events:none;z-index:3}
  .board-fx{position:absolute;inset:0;pointer-events:none;z-index:6;overflow:hidden}
  .piece-slot{position:absolute;left:0;top:0;width:12.5%;height:12.5%;display:flex;align-items:center;justify-content:center;will-change:transform}
  .piece-slot.moving{transition:transform 225ms cubic-bezier(0.22,1,0.36,1);z-index:12}
  .piece-slot.restoring .piece-svg{animation:pieceRestore 230ms ease-out forwards}
  .piece-slot.promo-pop .piece-svg{animation:promoPop 320ms cubic-bezier(0.22,1.4,0.36,1) forwards}
  .piece-svg{width:88%;height:88%;filter:drop-shadow(0 1.2px 1.4px rgba(0,0,0,.38))}
  @keyframes pieceRestore{0%{transform:scale(.45);opacity:0}100%{transform:scale(1);opacity:1}}
  @keyframes promoPop{0%{transform:scale(.6)}60%{transform:scale(1.18)}100%{transform:scale(1)}}
  .fx-captured-slot{position:absolute;width:12.5%;height:12.5%;display:flex;align-items:center;justify-content:center;pointer-events:none;z-index:9}
  .fx-captured-inner{width:100%;height:100%;display:flex;align-items:center;justify-content:center;animation:pieceFall 560ms cubic-bezier(0.55,0.06,0.68,0.19) 75ms forwards;will-change:transform,opacity}
  @keyframes pieceFall{
    0%{transform:translate3d(0,0,0) rotate(0deg) scale(1);opacity:1}
    18%{transform:translate3d(calc(var(--dx,14px) * 0.25),-20%,0) rotate(calc(var(--rot,38deg) * 0.32)) scale(1.1);opacity:1}
    100%{transform:translate3d(var(--dx,14px),145%,0) rotate(var(--rot,38deg)) scale(0.38);opacity:0}
  }
  .fx-capture-ring{position:absolute;width:12.5%;height:12.5%;display:flex;align-items:center;justify-content:center;pointer-events:none;z-index:8}
  .fx-capture-ring::after{content:"";width:76%;height:76%;border-radius:50%;border:3px solid rgba(255,196,61,.92);box-shadow:0 0 12px rgba(255,115,35,.65);opacity:0;animation:captureRing 380ms ease-out 75ms forwards}
  @keyframes captureRing{0%{transform:scale(.4);opacity:.95}100%{transform:scale(1.42);opacity:0}}
  .review-bar{display:flex;align-items:center;justify-content:space-between;gap:6px;background:var(--card);border:1px solid var(--border);border-radius:10px;padding:6px 8px}
  .nav-group{display:flex;gap:5px;align-items:center}
  .nav-btn{height:30px;min-width:36px;padding:0 9px;border-radius:7px;border:1px solid var(--border);background:#2a2824;color:var(--text);font-size:13px;font-weight:700;cursor:pointer;display:inline-flex;align-items:center;justify-content:center;transition:background .12s,opacity .12s}
  .nav-btn:hover:not(:disabled){background:#3a3832}
  .nav-btn:active:not(:disabled){transform:scale(0.95)}
  .nav-btn:disabled{opacity:.35;cursor:default}
  .review-badge{font-size:11px;font-weight:700;padding:4px 9px;border-radius:7px;background:#263419;color:#a9e36f;border:1px solid #446326;display:inline-flex;align-items:center;gap:5px;white-space:nowrap;cursor:default}
  .review-badge.reviewing{background:#3d3117;color:#fcd34d;border-color:#785c22;cursor:pointer}
  .review-badge.reviewing:hover{background:#4d3d1b}
  .card{background:var(--card);border:1px solid var(--border);border-radius:10px;padding:10px 12px}
  .card-title{font-size:11px;text-transform:uppercase;letter-spacing:.6px;color:var(--muted);margin-bottom:6px;display:flex;justify-content:space-between;align-items:center}
  .moves{font-size:13px;line-height:1.7;max-height:120px;overflow-y:auto;word-spacing:2px}
  .mnum{color:var(--muted);margin-right:2px;font-size:12px}
  .mply{display:inline-block;padding:1px 5px;border-radius:4px;cursor:pointer;transition:background .12s}
  .mply:hover{background:#34322d;color:#fff}
  .mply.viewing{background:#3a4a24;color:#fff;font-weight:700;box-shadow:inset 0 0 0 1px #81b64c}
  .mply.live-latest:not(.viewing){box-shadow:inset 0 -2px 0 #81b64c;color:#e4f2d0}
  .logs{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:11px;line-height:1.45;color:#bcb9b0;max-height:140px;overflow-y:auto;white-space:pre-wrap}
  a.game-link{color:#9fd367;text-decoration:none;font-size:11px}
  .ctrl-drawer{display:none;background:var(--card);border:1px solid #3f3d36;border-radius:10px;padding:11px 12px;flex-direction:column;gap:10px}
  .ctrl-drawer.open{display:flex}
  .ctrl-head{display:flex;align-items:center;justify-content:space-between;gap:8px;padding-bottom:6px;border-bottom:1px solid var(--border)}
  .ctrl-title{font-size:12px;font-weight:700;text-transform:uppercase;letter-spacing:.5px;color:#d6e8b8;display:flex;align-items:center;gap:6px}
  .ctrl-lock-view{display:flex;flex-direction:column;gap:8px}
  .ctrl-lock-hint{font-size:12px;color:var(--muted);line-height:1.45}
  .ctrl-lock-row{display:flex;gap:7px}
  .ctrl-input{width:100%;background:#161512;border:1px solid var(--border);border-radius:7px;padding:7px 9px;color:var(--text);font-size:13px;outline:none}
  .ctrl-input:focus{border-color:var(--accent)}
  .ctrl-select{width:100%;background:#161512;border:1px solid var(--border);border-radius:7px;padding:7px 8px;color:var(--text);font-size:13px;outline:none}
  .ctrl-select:focus{border-color:var(--accent)}
  .ctrl-grid{display:grid;grid-template-columns:1fr 1fr;gap:8px}
  .ctrl-field{display:flex;flex-direction:column;gap:4px}
  .ctrl-field.full{grid-column:1 / -1}
  .ctrl-label{font-size:11px;color:var(--muted);display:flex;justify-content:space-between;align-items:center}
  .ctrl-label b{color:var(--text);font-weight:600}
  .ctrl-stepper{display:flex;align-items:center;gap:6px}
  .ctrl-stepper .step-val{flex:1;text-align:center;font-weight:700;font-size:13px;padding:6px 8px;background:#161512;border:1px solid var(--border);border-radius:7px;font-variant-numeric:tabular-nums}
  .ctrl-btn{background:#2d2b27;color:var(--text);border:1px solid var(--border);border-radius:7px;padding:7px 11px;font-size:12px;font-weight:700;cursor:pointer;display:inline-flex;align-items:center;justify-content:center;gap:5px;transition:background .12s,border-color .12s,opacity .12s}
  .ctrl-btn:hover:not(:disabled){background:#3a3832}
  .ctrl-btn:active:not(:disabled){transform:scale(0.97)}
  .ctrl-btn:disabled{opacity:.45;cursor:default}
  .ctrl-btn.primary{background:var(--accent);color:#111;border-color:var(--accent)}
  .ctrl-btn.primary:hover:not(:disabled){background:#90c55b}
  .ctrl-btn.warn{background:#3d3117;color:#fcd34d;border-color:#785c22}
  .ctrl-btn.warn:hover:not(:disabled){background:#4d3e1d}
  .ctrl-btn.danger{background:#3f1d1d;color:#fca5a5;border-color:#7f2b2b}
  .ctrl-btn.danger:hover:not(:disabled){background:#552424}
  .ctrl-btn.danger.armed{background:#b91c1c;color:#fff;border-color:#ef4444}
  .ctrl-actions-row{display:grid;grid-template-columns:1fr 1fr;gap:7px;padding-top:4px;border-top:1px solid var(--border)}
  .ctrl-msg{font-size:11px;min-height:15px;color:var(--muted)}
  .ctrl-msg.ok{color:#86efac}
  .ctrl-msg.err{color:#fca5a5}

  /* ===== ESTETİK DETAYLAR & MAÇ SONU ANİMASYONLARI ===== */
  .board-wrap{transition:box-shadow .35s ease,border-color .35s ease}
  .board-wrap.fx-check-flash{animation:boardCheckFlash 550ms ease-out}
  .board-wrap.fx-win-glow{border-color:#74c947;box-shadow:0 0 0 2px rgba(129,182,76,.45),0 8px 30px rgba(116,201,71,.38)}
  .board-wrap.fx-loss-shake{animation:boardLossShake 520ms cubic-bezier(.36,.07,.19,.97);border-color:#c94a4a;box-shadow:0 0 0 2px rgba(239,68,68,.35),0 8px 28px rgba(220,38,38,.32)}
  .board-wrap.fx-draw-glow{border-color:#d4a748;box-shadow:0 0 0 2px rgba(245,194,76,.35),0 8px 28px rgba(245,194,76,.24)}
  @keyframes boardCheckFlash{
    0%{box-shadow:0 0 0 0 rgba(239,68,68,.8),0 8px 24px rgba(0,0,0,.45)}
    35%{box-shadow:0 0 0 5px rgba(239,68,68,.55),0 0 26px rgba(239,68,68,.5)}
    100%{box-shadow:0 8px 24px rgba(0,0,0,.45)}
  }
  @keyframes boardLossShake{
    0%,100%{transform:translate3d(0,0,0)}
    15%{transform:translate3d(-5px,1px,0)}
    30%{transform:translate3d(5px,-1px,0)}
    45%{transform:translate3d(-4px,1px,0)}
    60%{transform:translate3d(3px,0,0)}
    75%{transform:translate3d(-2px,0,0)}
  }
  .sq.check::after{animation:checkPulse 1.35s ease-in-out infinite}
  @keyframes checkPulse{
    0%,100%{opacity:.78;transform:scale(.96)}
    50%{opacity:1;transform:scale(1.03)}
  }
  .player-row{border-radius:8px;transition:background .25s ease,box-shadow .25s ease}
  .player-row.winner-row{background:rgba(129,182,76,.14);box-shadow:inset 0 0 0 1px rgba(129,182,76,.4);padding:4px 6px}
  .player-row.loser-row{opacity:.82}
  .clock.low{background:#472222;border-color:#9e3838;color:#fecaca}
  .clock.critical{background:#6b1d1d;border-color:#ef4444;color:#fff;animation:clockPulse .85s ease-in-out infinite}
  @keyframes clockPulse{
    0%,100%{box-shadow:0 0 0 0 rgba(239,68,68,.55)}
    50%{box-shadow:0 0 0 4px rgba(239,68,68,.22)}
  }
  .piece-slot.king-defeated .piece-svg{transform:rotate(64deg) translate(8%,12%);opacity:.85;transition:transform 480ms cubic-bezier(.34,1.3,.64,1),opacity 480ms ease}
  .piece-slot.king-victor .piece-svg{filter:drop-shadow(0 0 6px rgba(250,204,21,.75))}
  .king-badge{position:absolute;top:2px;right:2px;width:20px;height:20px;border-radius:50%;display:flex;align-items:center;justify-content:center;font-size:11px;font-weight:900;line-height:1;z-index:16;box-shadow:0 2px 6px rgba(0,0,0,.55);border:1.5px solid rgba(255,255,255,.85);animation:badgePop 360ms cubic-bezier(.22,1.5,.36,1) forwards}
  .king-badge.win{background:linear-gradient(135deg,#84cc16,#4d7c0f);color:#fff}
  .king-badge.loss{background:linear-gradient(135deg,#ef4444,#991b1b);color:#fff}
  .king-badge.draw{background:linear-gradient(135deg,#d4a748,#926c1d);color:#fff}
  @keyframes badgePop{0%{transform:scale(0) rotate(-25deg);opacity:0}100%{transform:scale(1) rotate(0deg);opacity:1}}

  /* Kıvılcım parçacıkları (taş yeme) */
  .fx-spark{position:absolute;width:6px;height:6px;border-radius:50%;pointer-events:none;z-index:10;background:radial-gradient(circle,#fff 0%,#fbbf24 55%,#f97316 100%);box-shadow:0 0 6px rgba(251,191,36,.85);animation:sparkFly 460ms cubic-bezier(.16,.84,.44,1) 65ms forwards;opacity:0}
  @keyframes sparkFly{
    0%{transform:translate3d(0,0,0) scale(1);opacity:1}
    100%{transform:translate3d(var(--sx,18px),var(--sy,-18px),0) scale(.15);opacity:0}
  }

  /* Şah çekme kısa bildirimi */
  .check-toast{position:absolute;top:12px;left:50%;transform:translateX(-50%) scale(.8);padding:5px 14px;border-radius:999px;background:rgba(185,28,28,.92);border:1px solid rgba(252,165,165,.65);color:#fff;font-size:12px;font-weight:800;letter-spacing:1.2px;text-transform:uppercase;box-shadow:0 4px 16px rgba(185,28,28,.55);pointer-events:none;z-index:18;animation:toastPop 1150ms cubic-bezier(.22,1,.36,1) forwards}
  @keyframes toastPop{
    0%{opacity:0;transform:translateX(-50%) translateY(-8px) scale(.8)}
    16%{opacity:1;transform:translateX(-50%) translateY(0) scale(1.06)}
    30%{opacity:1;transform:translateX(-50%) translateY(0) scale(1)}
    80%{opacity:1;transform:translateX(-50%) translateY(0) scale(1)}
    100%{opacity:0;transform:translateX(-50%) translateY(-10px) scale(.94)}
  }

  /* Konfeti & Denge Dalgası */
  .fx-confetti{position:absolute;top:-12px;width:9px;height:5px;border-radius:2px;pointer-events:none;z-index:19;opacity:0;animation:confettiDrop var(--dur,2.4s) cubic-bezier(.2,.5,.4,1) var(--delay,0s) forwards;will-change:transform,opacity}
  @keyframes confettiDrop{
    0%{transform:translate3d(0,0,0) rotate(0deg);opacity:1}
    15%{opacity:1}
    85%{opacity:.95}
    100%{transform:translate3d(var(--drift,24px),540px,0) rotate(var(--spin,520deg));opacity:0}
  }
  .fx-shockwave{position:absolute;left:50%;top:50%;width:44px;height:44px;margin:-22px 0 0 -22px;border-radius:50%;pointer-events:none;z-index:18;border:3px solid var(--sw-color,rgba(250,204,21,.8));animation:shockwaveExpand 950ms cubic-bezier(.16,.84,.44,1) var(--delay,0s) forwards;opacity:0}
  @keyframes shockwaveExpand{
    0%{transform:scale(.4);opacity:.9}
    100%{transform:scale(11);opacity:0}
  }
  .fx-loss-vignette{position:absolute;inset:0;pointer-events:none;z-index:17;background:radial-gradient(circle,transparent 35%,rgba(185,28,28,.55) 100%);animation:vignetteFade 1400ms ease-out forwards}
  @keyframes vignetteFade{0%{opacity:0}20%{opacity:1}100%{opacity:0}}

  /* Maç Sonu Sinematik Overlay */
  .result-overlay{position:absolute;inset:0;z-index:22;display:none;align-items:center;justify-content:center;padding:18px;background:rgba(15,14,12,.58);backdrop-filter:blur(4px);-webkit-backdrop-filter:blur(4px);opacity:0;transition:opacity 240ms ease}
  .result-overlay.show{display:flex;opacity:1}
  .result-card{position:relative;width:min(88%,310px);border-radius:16px;padding:18px 16px 15px;text-align:center;background:linear-gradient(180deg,rgba(36,34,30,.96) 0%,rgba(24,23,20,.98) 100%);border:1.5px solid #45423a;box-shadow:0 18px 42px rgba(0,0,0,.65);display:flex;flex-direction:column;align-items:center;gap:8px;animation:cardPopIn 380ms cubic-bezier(.22,1.35,.36,1) forwards}
  .result-card.win{border-color:rgba(132,204,22,.78);box-shadow:0 0 32px rgba(132,204,22,.28),0 18px 42px rgba(0,0,0,.65)}
  .result-card.loss{border-color:rgba(239,68,68,.72);box-shadow:0 0 32px rgba(239,68,68,.24),0 18px 42px rgba(0,0,0,.65)}
  .result-card.draw{border-color:rgba(245,194,76,.72);box-shadow:0 0 28px rgba(245,194,76,.22),0 18px 42px rgba(0,0,0,.65)}
  .result-card.abort{border-color:rgba(156,163,175,.6)}
  @keyframes cardPopIn{0%{transform:scale(.76) translateY(14px);opacity:0}100%{transform:scale(1) translateY(0);opacity:1}}
  .result-close{position:absolute;top:8px;right:8px;width:26px;height:26px;border-radius:50%;border:1px solid var(--border);background:rgba(255,255,255,.06);color:var(--muted);font-size:13px;cursor:pointer;display:flex;align-items:center;justify-content:center}
  .result-close:hover{background:rgba(255,255,255,.14);color:#fff}
  .result-icon-wrap{width:64px;height:64px;border-radius:50%;display:flex;align-items:center;justify-content:center;margin-bottom:2px;position:relative}
  .result-card.win .result-icon-wrap{background:radial-gradient(circle,rgba(132,204,22,.28) 0%,rgba(132,204,22,.06) 70%);border:1px solid rgba(132,204,22,.5)}
  .result-card.loss .result-icon-wrap{background:radial-gradient(circle,rgba(239,68,68,.26) 0%,rgba(239,68,68,.06) 70%);border:1px solid rgba(239,68,68,.45)}
  .result-card.draw .result-icon-wrap{background:radial-gradient(circle,rgba(245,194,76,.26) 0%,rgba(245,194,76,.06) 70%);border:1px solid rgba(245,194,76,.45)}
  .result-card.abort .result-icon-wrap{background:rgba(156,163,175,.14);border:1px solid rgba(156,163,175,.4)}
  .result-icon-svg{width:40px;height:40px}
  .anim-trophy{animation:trophyBounce 900ms cubic-bezier(.22,1.4,.36,1)}
  .anim-flag{transform-origin:12px 36px;animation:flagWave 1.4s ease-in-out infinite}
  .anim-clock{animation:clockRing 550ms ease-in-out 2}
  .anim-fall{transform-origin:24px 34px;animation:kingTip 650ms cubic-bezier(.34,1.3,.64,1) forwards}
  .anim-scale{animation:scaleSway 1.8s ease-in-out infinite}
  .anim-disconnect{animation:wifiBlink 1.1s ease-in-out infinite}
  @keyframes trophyBounce{0%{transform:scale(.4) translateY(10px)}55%{transform:scale(1.16) translateY(-4px)}100%{transform:scale(1) translateY(0)}}
  @keyframes flagWave{0%,100%{transform:rotate(-5deg)}50%{transform:rotate(8deg)}}
  @keyframes clockRing{0%,100%{transform:rotate(0deg)}20%{transform:rotate(-16deg)}40%{transform:rotate(16deg)}60%{transform:rotate(-12deg)}80%{transform:rotate(10deg)}}
  @keyframes kingTip{0%{transform:rotate(0deg)}100%{transform:rotate(58deg) translate(3px,4px)}}
  @keyframes scaleSway{0%,100%{transform:rotate(-6deg)}50%{transform:rotate(6deg)}}
  @keyframes wifiBlink{0%,100%{opacity:1}50%{opacity:.38}}
  .result-title{font-size:21px;font-weight:800;letter-spacing:.2px;line-height:1.15}
  .result-card.win .result-title{color:#a3e635}
  .result-card.loss .result-title{color:#f87171}
  .result-card.draw .result-title{color:#fcd34d}
  .result-card.abort .result-title{color:#d1d5db}
  .result-reason{font-size:13px;font-weight:600;color:#e5e2da;padding:4px 10px;border-radius:999px;background:rgba(255,255,255,.07);border:1px solid rgba(255,255,255,.1)}
  .result-score-pill{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:14px;font-weight:800;letter-spacing:1.5px;color:#fff;padding:3px 12px;border-radius:7px;background:rgba(0,0,0,.35);border:1px solid rgba(255,255,255,.12)}
  .result-btn{margin-top:4px;padding:7px 16px;border-radius:8px;border:1px solid var(--border);background:#2e2c27;color:#eae7df;font-size:12px;font-weight:700;cursor:pointer;transition:background .15s,transform .1s}
  .result-btn:hover{background:#3c3932}
  .result-btn:active{transform:scale(0.96)}
  .result-reopen-btn{display:none;font-size:11px;font-weight:700;padding:3px 8px;border-radius:6px;border:1px solid #4d6b2b;background:#273619;color:#b7ec7e;cursor:pointer}
  .result-reopen-btn.show{display:inline-flex;align-items:center;gap:4px}
  .result-reopen-btn.loss{border-color:#7f2b2b;background:#3b1b1b;color:#fca5a5}
  .result-reopen-btn.draw{border-color:#785c22;background:#3a2f15;color:#fcd34d}

  .pill.friendly{background:#233528;color:#86efac;border-color:#3c6e47;font-weight:700}
  .vol-row{display:flex;align-items:center;gap:8px;padding:6px 9px;border-radius:8px;background:#191815;border:1px solid var(--border)}
  .vol-label{font-size:11px;font-weight:600;color:var(--muted);white-space:nowrap}
  .vol-slider{flex:1;accent-color:var(--accent);height:5px;cursor:pointer}
  .vol-pct{font-size:11px;font-weight:700;color:var(--text);min-width:38px;text-align:right;font-variant-numeric:tabular-nums}
</style>
</head>
<body>
<div class="app">
  <div class="topbar">
    <div class="brand"><span id="dot" class="dot"></span><span id="siteName">Chess Bot</span></div>
    <div class="pills">
      <span id="scorePill" class="pill score">G:0 B:0 M:0</span>
      <span id="gamePill" class="pill">Maç 0/0</span>
      <span id="modePill" class="pill friendly" style="display:none">🤝 Dostluk</span>
      <span id="accPill" class="pill">%--</span>
      <button id="ctrlToggleBtn" class="icon-btn" type="button" title="Canlı kontrol ayarları">⚙️</button>
      <button id="wakeBtn" class="icon-btn active" type="button" title="Ekranı açık tut">☀️</button>
      <button id="soundBtn" class="icon-btn active" type="button" title="Sesler">🔊</button>
      <button id="flipBtn" class="icon-btn" type="button" title="Tahtayı çevir">⇅</button>
    </div>
  </div>

  <div class="status-bar">
    <span id="statusText" class="status-text">Bağlanıyor...</span>
    <div class="status-actions">
      <button id="resultReopenBtn" class="result-reopen-btn" type="button" title="Maç sonucunu tekrar göster">🏆 Sonuç</button>
      <span id="moveMeta" class="move-meta">--</span>
    </div>
  </div>

  <div id="ctrlDrawer" class="ctrl-drawer">
    <div class="ctrl-head">
      <span class="ctrl-title">⚙️ Canlı Bot Kontrolü</span>
      <button id="ctrlLockBtn" class="btn-mini" type="button" style="display:none" title="Şifreyi temizle ve kilitle">🔒 Kilitle</button>
    </div>

    <div class="vol-row">
      <span class="vol-label">🔊 Hamle Sesi</span>
      <input id="volSlider" class="vol-slider" type="range" min="25" max="200" step="5" value="125">
      <span id="volPct" class="vol-pct">%125</span>
      <button id="volTestBtn" class="btn-mini" type="button" title="Sesi test et">Test</button>
    </div>

    <div id="ctrlLockView" class="ctrl-lock-view">
      <div class="ctrl-lock-hint">Maçı herkes şifresiz izleyebilir. Ayarları değiştirmek için panel şifresini (<b>PANEL_TOKEN</b>) girin:</div>
      <div class="ctrl-lock-row">
        <input id="ctrlPwdInput" class="ctrl-input" type="password" placeholder="Panel şifresi">
        <button id="ctrlUnlockBtn" class="ctrl-btn primary" type="button">Kilidi Aç</button>
      </div>
    </div>

    <div id="ctrlFormView" style="display:none;flex-direction:column;gap:9px">
      <div class="ctrl-grid">
        <div class="ctrl-field">
          <label class="ctrl-label" for="ctrlAcc"><span>Doğruluk</span><b>anında</b></label>
          <select id="ctrlAcc" class="ctrl-select">
            <option value="60-70">%60-70</option>
            <option value="70-80">%70-80</option>
            <option value="80-90">%80-90</option>
            <option value="90-95">%90-95</option>
            <option value="99 (Tam Güç)">%99 (Tam Güç)</option>
          </select>
        </div>
        <div class="ctrl-field">
          <label class="ctrl-label" for="ctrlTc"><span>Maç Süresi</span><b>sonraki</b></label>
          <select id="ctrlTc" class="ctrl-select">
            <option value="10+0">10+0</option>
            <option value="10+5">10+5</option>
            <option value="5+0">5+0</option>
            <option value="5+3">5+3</option>
            <option value="3+0">3+0</option>
            <option value="3+2">3+2</option>
          </select>
        </div>
        <div class="ctrl-field">
          <label class="ctrl-label" for="ctrlMinThink"><span>Min Düşünme (sn)</span></label>
          <input id="ctrlMinThink" class="ctrl-input" type="number" step="0.1" min="0.2" max="30" value="1.5">
        </div>
        <div class="ctrl-field">
          <label class="ctrl-label" for="ctrlMaxThink"><span>Maks Düşünme (sn)</span></label>
          <input id="ctrlMaxThink" class="ctrl-input" type="number" step="0.1" min="0.2" max="30" value="5.5">
        </div>
        <div class="ctrl-field full">
          <button id="ctrlApplyBtn" class="ctrl-btn primary" type="button">✓ Ayarları Uygula</button>
        </div>
        <div class="ctrl-field full">
          <span class="ctrl-label"><span>Maç Sayısı Yönetimi</span><b>canlı</b></span>
          <div class="ctrl-stepper">
            <button id="ctrlGamesMinus" class="ctrl-btn" type="button">−1 Maç</button>
            <div id="ctrlGamesVal" class="step-val">0 / 1 maç</div>
            <button id="ctrlGamesPlus" class="ctrl-btn" type="button">+1 Maç</button>
            <button id="ctrlStopAfterBtn" class="ctrl-btn warn" type="button" title="Mevcut maç bitince dur">Son Maç</button>
          </div>
        </div>
      </div>

      <div class="ctrl-actions-row">
        <button id="ctrlPauseBtn" class="ctrl-btn warn" type="button">⏸ Duraklat</button>
        <button id="ctrlStopNowBtn" class="ctrl-btn danger" type="button">⏹ Botu Durdur</button>
      </div>
    </div>

    <div id="ctrlMsg" class="ctrl-msg"></div>
  </div>

  <div class="eval-wrap">
    <div class="eval-track"><div id="evalFill" class="eval-fill"></div></div>
    <div id="evalNum" class="eval-num">0.0</div>
  </div>

  <div id="topPlayerRow" class="player-row">
    <div class="player-name"><span id="topDot" class="color-dot b"></span><span id="topName" class="player-label">Rakip</span><span id="topRating" class="rating-pill" style="display:none"></span><span id="topMat" class="mat-diff"></span></div>
    <div id="topClock" class="clock">--:--</div>
  </div>

  <div id="boardWrap" class="board-wrap">
    <div id="boardSquares" class="board-squares"></div>
    <div id="boardPieces" class="board-pieces"></div>
    <div id="boardFx" class="board-fx"></div>
    <div id="resultOverlay" class="result-overlay">
      <div id="resultCard" class="result-card win">
        <button id="resultCloseBtn" class="result-close" type="button" title="Kapat">✕</button>
        <div id="resultIconWrap" class="result-icon-wrap"></div>
        <div id="resultTitle" class="result-title">Kazandın!</div>
        <div id="resultReason" class="result-reason">Şah mat</div>
        <div id="resultScorePill" class="result-score-pill">1 - 0</div>
        <button id="resultInspectBtn" class="result-btn" type="button">Tahtayı İncele</button>
      </div>
    </div>
  </div>

  <div id="botPlayerRow" class="player-row">
    <div class="player-name"><span id="botDot" class="color-dot w"></span><span id="botName" class="player-label">Bot</span><span id="botRating" class="rating-pill" style="display:none"></span><span id="botMat" class="mat-diff"></span></div>
    <div id="botClock" class="clock">--:--</div>
  </div>

  <div class="review-bar">
    <div class="nav-group">
      <button id="btnFirst" class="nav-btn" type="button" title="İlk pozisyon (Home)" disabled>⏮</button>
      <button id="btnPrev" class="nav-btn" type="button" title="Önceki hamle (←)" disabled>◀</button>
    </div>
    <div id="reviewBadge" class="review-badge">● CANLI (0)</div>
    <div class="nav-group">
      <button id="btnNext" class="nav-btn" type="button" title="Sonraki hamle (→)" disabled>▶</button>
      <button id="btnLast" class="nav-btn" type="button" title="Canlı maça dön (End)" disabled>⏭</button>
    </div>
  </div>

  <div class="card">
    <div class="card-title">
      <span>Hamleler (incelemek için dokun)</span>
      <a id="gameLink" class="game-link" href="#" target="_blank" style="display:none">Maçı aç ↗</a>
    </div>
    <div id="moves" class="moves">Henüz hamle yok.</div>
  </div>

  <div class="card">
    <div class="card-title"><span>Canlı Log</span><span id="turnInfo">--</span></div>
    <div id="logs" class="logs"></div>
  </div>
</div>
<script>
const FILES = ["a","b","c","d","e","f","g","h"];
const START_BOARD_FEN = "rnbqkbnr/pppppppp/8/8/8/8/PPPPPPPP/RNBQKBNR";
const PIECE_VALUES = { p: 1, n: 3, b: 3, r: 5, q: 9, k: 0 };


// ===================== EKRANI AÇIK TUTMA (SCREEN WAKE LOCK) =====================
const WakeLockMgr = (() => {
  const supported = Boolean(navigator.wakeLock && typeof navigator.wakeLock.request === "function");
  let enabled = true;
  try {
    if (localStorage.getItem("chess_panel_wakelock") === "0") enabled = false;
  } catch (e) {}
  let sentinel = null;
  let requesting = false;
  let onStateChange = null;

  function notify() {
    if (typeof onStateChange === "function") onStateChange();
  }

  async function acquire() {
    if (!supported || !enabled || sentinel || requesting || document.hidden) return false;
    requesting = true;
    try {
      const lock = await navigator.wakeLock.request("screen");
      sentinel = lock;
      lock.addEventListener("release", () => {
        if (sentinel === lock) sentinel = null;
        notify();
      });
      notify();
      return true;
    } catch (e) {
      return false;
    } finally {
      requesting = false;
    }
  }

  async function release() {
    if (!sentinel) return;
    const prev = sentinel;
    sentinel = null;
    try { await prev.release(); } catch (e) {}
    notify();
  }

  function isSupported() { return supported; }
  function isEnabled() { return supported && enabled; }
  function isActive() { return Boolean(sentinel); }

  async function toggle() {
    if (!supported) return false;
    enabled = !enabled;
    try { localStorage.setItem("chess_panel_wakelock", enabled ? "1" : "0"); } catch (e) {}
    if (enabled) await acquire();
    else await release();
    notify();
    return enabled;
  }

  function setListener(fn) { onStateChange = fn; }

  document.addEventListener("visibilitychange", () => {
    if (!document.hidden && enabled) acquire();
  });

  const gestureAcquire = () => {
    if (enabled && !sentinel && !document.hidden) acquire();
  };
  window.addEventListener("pointerdown", gestureAcquire, { passive: true });
  window.addEventListener("touchstart", gestureAcquire, { passive: true });
  window.addEventListener("keydown", gestureAcquire, { passive: true });

  return { acquire, release, toggle, isSupported, isEnabled, isActive, setListener };
})();

// ===================== SES MOTORU (WEB AUDIO API - GÜÇLENDİRİLMİŞ) =====================
const SoundFX = (() => {
  let ctx = null;
  let masterGain = null;
  let compressor = null;
  let enabled = true;
  let volume = 1.25; // Varsayılan %125 (mobil hoparlörlerde net ve tok duyulsun)
  try {
    const saved = localStorage.getItem("chess_panel_sound");
    if (saved === "0") enabled = false;
    const savedVol = parseFloat(localStorage.getItem("chess_panel_volume"));
    if (!Number.isNaN(savedVol) && savedVol >= 0.2 && savedVol <= 2.0) {
      volume = savedVol;
    }
  } catch (e) {}

  function ensureCtx() {
    if (!ctx) {
      const AC = window.AudioContext || window.webkitAudioContext;
      if (AC) {
        ctx = new AC();
        compressor = ctx.createDynamicsCompressor();
        compressor.threshold.setValueAtTime(-8, ctx.currentTime);
        compressor.knee.setValueAtTime(12, ctx.currentTime);
        compressor.ratio.setValueAtTime(8, ctx.currentTime);
        compressor.attack.setValueAtTime(0.002, ctx.currentTime);
        compressor.release.setValueAtTime(0.08, ctx.currentTime);

        masterGain = ctx.createGain();
        masterGain.gain.setValueAtTime(volume, ctx.currentTime);

        masterGain.connect(compressor);
        compressor.connect(ctx.destination);
      }
    }
    if (ctx && ctx.state === "suspended") {
      ctx.resume().catch(() => {});
    }
    return ctx;
  }

  function outNode(c) {
    return masterGain || c.destination;
  }

  function unlock() {
    if (!enabled) return;
    ensureCtx();
  }

  function noiseBurst(c, startTime, duration, freq, q, gainVal, filterType = "bandpass") {
    const len = Math.max(1, Math.floor(c.sampleRate * duration));
    const buf = c.createBuffer(1, len, c.sampleRate);
    const data = buf.getChannelData(0);
    for (let i = 0; i < len; i++) {
      data[i] = (Math.random() * 2 - 1) * Math.exp(-i / (len * 0.42));
    }
    const src = c.createBufferSource();
    src.buffer = buf;
    const filt = c.createBiquadFilter();
    filt.type = filterType;
    filt.frequency.setValueAtTime(freq, startTime);
    filt.Q.setValueAtTime(q, startTime);
    const g = c.createGain();
    g.gain.setValueAtTime(gainVal, startTime);
    g.gain.exponentialRampToValueAtTime(0.001, startTime + duration);
    src.connect(filt);
    filt.connect(g);
    g.connect(outNode(c));
    src.start(startTime);
    src.stop(startTime + duration + 0.015);
  }

  function tone(c, startTime, duration, fStart, fEnd, gainVal, type = "triangle") {
    const osc = c.createOscillator();
    const g = c.createGain();
    osc.type = type;
    osc.frequency.setValueAtTime(fStart, startTime);
    if (fEnd !== fStart) {
      osc.frequency.exponentialRampToValueAtTime(Math.max(30, fEnd), startTime + duration);
    }
    g.gain.setValueAtTime(gainVal, startTime);
    g.gain.exponentialRampToValueAtTime(0.001, startTime + duration);
    osc.connect(g);
    g.connect(outNode(c));
    osc.start(startTime);
    osc.stop(startTime + duration + 0.015);
  }

  function playWoodTap(vol = 1.0, offset = 0) {
    const c = ensureCtx();
    if (!c || c.state !== "running") return;
    const t = c.currentTime + offset;
    // 1) Keskin ahşap vuruş atağı (telefon hoparlöründe net duyulan orta-üst frekans)
    noiseBurst(c, t, 0.032, 1850, 0.85, 1.15 * vol, "bandpass");
    // 2) Tok tahta gövde tınısı
    noiseBurst(c, t, 0.068, 780, 1.0, 1.05 * vol, "lowpass");
    tone(c, t, 0.072, 320, 105, 0.95 * vol, "triangle");
    tone(c, t, 0.045, 640, 230, 0.55 * vol, "sine");
  }

  function playCapture(vol = 1.0) {
    const c = ensureCtx();
    if (!c || c.state !== "running") return;
    const t = c.currentTime;
    // 1) Taşların sert çarpışma şaklaması
    noiseBurst(c, t, 0.038, 2200, 0.8, 1.35 * vol, "bandpass");
    tone(c, t, 0.052, 460, 155, 0.92 * vol, "triangle");
    // 2) Tahtaya ağır oturuş
    noiseBurst(c, t + 0.038, 0.082, 720, 1.0, 1.30 * vol, "lowpass");
    tone(c, t + 0.038, 0.098, 235, 72, 1.05 * vol, "sine");
  }

  function playCheck(isCapture, vol = 1.0) {
    if (isCapture) playCapture(vol);
    else playWoodTap(vol);
    const c = ensureCtx();
    if (!c || c.state !== "running") return;
    const t = c.currentTime + 0.052;
    tone(c, t, 0.19, 987.77, 960, 0.55 * vol, "sine");
    tone(c, t + 0.016, 0.21, 1479.98, 1450, 0.38 * vol, "triangle");
  }

  function playCastle(vol = 1.0) {
    playWoodTap(vol * 1.0, 0);
    playWoodTap(vol * 0.92, 0.088);
  }

  function playPromote(isCapture, vol = 1.0) {
    if (isCapture) playCapture(vol);
    else playWoodTap(vol);
    const c = ensureCtx();
    if (!c || c.state !== "running") return;
    const t = c.currentTime + 0.055;
    tone(c, t, 0.12, 587.33, 587.33, 0.46 * vol, "sine");
    tone(c, t + 0.075, 0.14, 880.0, 880.0, 0.48 * vol, "sine");
    tone(c, t + 0.15, 0.20, 1174.66, 1174.66, 0.50 * vol, "sine");
  }

  function playGameOver(toneName, reasonCode = "") {
    if (!enabled) return;
    const c = ensureCtx();
    if (!c || c.state !== "running") return;
    let t = c.currentTime;
    if (reasonCode === "timeout") {
      tone(c, t, 0.09, 1046.5, 1046.5, 0.42, "square");
      tone(c, t + 0.12, 0.09, 1046.5, 1046.5, 0.42, "square");
      t += 0.24;
    } else if (reasonCode === "abandon") {
      tone(c, t, 0.11, 620, 410, 0.38, "sine");
      t += 0.14;
    }

    if (toneName === "win") {
      tone(c, t, 0.16, 523.25, 523.25, 0.45, "sine");
      tone(c, t + 0.10, 0.21, 659.25, 659.25, 0.46, "sine");
      tone(c, t + 0.20, 0.30, 783.99, 783.99, 0.48, "sine");
      if (reasonCode === "checkmate" || reasonCode === "resign") {
        tone(c, t + 0.30, 0.44, 1046.5, 1046.5, 0.52, "sine");
      }
    } else if (toneName === "loss") {
      tone(c, t, 0.19, 392.0, 370.0, 0.44, "triangle");
      tone(c, t + 0.15, 0.23, 329.63, 311.13, 0.44, "triangle");
      tone(c, t + 0.31, 0.42, 261.63, 240.0, 0.46, "triangle");
    } else {
      tone(c, t, 0.17, 440, 440, 0.38, "sine");
      tone(c, t + 0.14, 0.30, 523.25, 523.25, 0.40, "sine");
    }
  }

  function playForMove(entry, soft = false) {
    if (!enabled || !entry) return;
    const vol = soft ? 0.72 : 1.0;
    const isCap = Boolean(entry.cap);
    const isChk = Boolean(entry.check);
    const isCastle = Boolean(entry.castle);
    const isPromo = Boolean(entry.promo);
    if (isChk) playCheck(isCap, vol);
    else if (isPromo) playPromote(isCap, vol);
    else if (isCap) playCapture(vol);
    else if (isCastle) playCastle(vol);
    else playWoodTap(vol);
  }

  function isEnabled() { return enabled; }
  function getVolume() { return volume; }

  function setVolume(val, testTap = false) {
    const v = Math.max(0.2, Math.min(2.0, Number(val) || 1.25));
    volume = v;
    try { localStorage.setItem("chess_panel_volume", String(v)); } catch (e) {}
    const c = ensureCtx();
    if (masterGain && c) {
      masterGain.gain.setValueAtTime(v, c.currentTime);
    }
    if (testTap && enabled) {
      setTimeout(() => playWoodTap(0.9), 20);
    }
    return volume;
  }

  function toggle() {
    enabled = !enabled;
    try { localStorage.setItem("chess_panel_sound", enabled ? "1" : "0"); } catch (e) {}
    if (enabled) {
      ensureCtx();
      setTimeout(() => playWoodTap(0.8), 30);
    }
    return enabled;
  }

  window.addEventListener("pointerdown", unlock, { passive: true });
  window.addEventListener("touchstart", unlock, { passive: true });
  window.addEventListener("keydown", unlock, { passive: true });

  return { playForMove, playGameOver, playWoodTap, isEnabled, getVolume, setVolume, toggle, unlock };
})();

// ===================== TAHTA, ANİMASYON VE İNCELEME MOTORU =====================

function pieceSvg(ch) {
  const isW = ch === ch.toUpperCase();
  const type = ch.toLowerCase();
  const fill = isW ? "#ffffff" : "#1f1f1f";
  const stroke = isW ? "#1a1a1a" : "#111111";
  const detail = isW ? "#1a1a1a" : "#dcdcdc";

  const shapes = {
    p: `<circle cx="22.5" cy="13.5" r="5" fill="${fill}" stroke="${stroke}" stroke-width="1.8"/>
        <path d="M16 36 C16 27 19 23 19.5 19 L25.5 19 C26 23 29 27 29 36 Z" fill="${fill}" stroke="${stroke}" stroke-width="1.8" stroke-linejoin="round"/>
        <rect x="12" y="35.5" width="21" height="4.5" rx="2" fill="${fill}" stroke="${stroke}" stroke-width="1.8"/>`,
    r: `<path d="M11 39 L34 39 L34 35.5 L11 35.5 Z" fill="${fill}" stroke="${stroke}" stroke-width="1.8"/>
        <path d="M14 35.5 L14 19 L31 19 L31 35.5 Z" fill="${fill}" stroke="${stroke}" stroke-width="1.8"/>
        <path d="M11 19 L11 10 L16 10 L16 13.5 L20 13.5 L20 10 L25 10 L25 13.5 L29 13.5 L29 10 L34 10 L34 19 Z" fill="${fill}" stroke="${stroke}" stroke-width="1.8" stroke-linejoin="round"/>
        <line x1="14" y1="22.5" x2="31" y2="22.5" stroke="${detail}" stroke-width="1.2"/>
        <line x1="14" y1="32" x2="31" y2="32" stroke="${detail}" stroke-width="1.2"/>`,
    n: `<path d="M13 39 L33 39 L33 35.5 L13 35.5 Z" fill="${fill}" stroke="${stroke}" stroke-width="1.8"/>
        <path d="M15 35.5 C15.5 27 19.5 24 21 21.5 C18 22 14.5 23.5 12 22 C10.5 21 11 18.5 13 17 L18 12.5 C19 9.5 21 8.5 23 9 L24.5 11 C28.5 11.5 32.5 16 32.5 24 C32.5 29.5 31 33 30.5 35.5 Z" fill="${fill}" stroke="${stroke}" stroke-width="1.8" stroke-linejoin="round"/>
        <circle cx="19" cy="15.5" r="1.4" fill="${detail}"/>`,
    b: `<circle cx="22.5" cy="8.5" r="2.6" fill="${fill}" stroke="${stroke}" stroke-width="1.6"/>
        <path d="M15 32 C15 22 17.5 14 22.5 11.5 C27.5 14 30 22 30 32 Z" fill="${fill}" stroke="${stroke}" stroke-width="1.8" stroke-linejoin="round"/>
        <path d="M11 39 C15 36.5 30 36.5 34 39 L33 35.5 L12 35.5 Z" fill="${fill}" stroke="${stroke}" stroke-width="1.8" stroke-linejoin="round"/>
        <rect x="14.5" y="31.5" width="16" height="4" rx="1.5" fill="${fill}" stroke="${stroke}" stroke-width="1.8"/>
        <line x1="22.5" y1="16.5" x2="22.5" y2="23.5" stroke="${detail}" stroke-width="1.7" stroke-linecap="round"/>
        <line x1="19" y1="20" x2="26" y2="20" stroke="${detail}" stroke-width="1.7" stroke-linecap="round"/>`,
    q: `<circle cx="8" cy="14" r="2.3" fill="${fill}" stroke="${stroke}" stroke-width="1.5"/>
        <circle cx="15" cy="10.5" r="2.3" fill="${fill}" stroke="${stroke}" stroke-width="1.5"/>
        <circle cx="22.5" cy="9" r="2.3" fill="${fill}" stroke="${stroke}" stroke-width="1.5"/>
        <circle cx="30" cy="10.5" r="2.3" fill="${fill}" stroke="${stroke}" stroke-width="1.5"/>
        <circle cx="37" cy="14" r="2.3" fill="${fill}" stroke="${stroke}" stroke-width="1.5"/>
        <path d="M12 34 L9 16.5 L16 24 L15.5 13 L22.5 23 L29.5 13 L29 24 L36 16.5 L33 34 Z" fill="${fill}" stroke="${stroke}" stroke-width="1.8" stroke-linejoin="round"/>
        <rect x="11.5" y="34" width="22" height="5" rx="2" fill="${fill}" stroke="${stroke}" stroke-width="1.8"/>`,
    k: `<line x1="22.5" y1="6" x2="22.5" y2="14" stroke="${stroke}" stroke-width="2.4" stroke-linecap="round"/>
        <line x1="18.5" y1="9.5" x2="26.5" y2="9.5" stroke="${stroke}" stroke-width="2.4" stroke-linecap="round"/>
        <path d="M12.5 34 C9 25 10.5 16 17 16 C19.8 16 21.5 17.8 22.5 19.5 C23.5 17.8 25.2 16 28 16 C34.5 16 36 25 32.5 34 Z" fill="${fill}" stroke="${stroke}" stroke-width="1.8" stroke-linejoin="round"/>
        <line x1="22.5" y1="19.5" x2="22.5" y2="31" stroke="${detail}" stroke-width="1.3"/>
        <rect x="11.5" y="34" width="22" height="5" rx="2" fill="${fill}" stroke="${stroke}" stroke-width="1.8"/>`
  };
  return `<svg class="piece-svg" viewBox="0 0 45 45" xmlns="http://www.w3.org/2000/svg">${shapes[type] || ""}</svg>`;
}

function parseFenBoard(fen) {
  const map = {};
  if (!fen) return map;
  const rows = fen.split(" ")[0].split("/");
  for (let r = 0; r < 8; r++) {
    let f = 0;
    for (const ch of (rows[r] || "")) {
      if (ch >= "1" && ch <= "8") {
        f += parseInt(ch, 10);
      } else {
        const sq = FILES[f] + String(8 - r);
        map[sq] = ch;
        f++;
      }
    }
  }
  return map;
}

function sqToColRow(sq, isBlack) {
  const fIdx = FILES.indexOf(sq[0]);
  const rNum = parseInt(sq[1], 10);
  return {
    col: isBlack ? (7 - fIdx) : fIdx,
    row: isBlack ? (rNum - 1) : (8 - rNum)
  };
}

function calcMaterialDiff(pieces) {
  let w = 0, b = 0;
  for (const ch of Object.values(pieces)) {
    const v = PIECE_VALUES[ch.toLowerCase()] || 0;
    if (ch === ch.toUpperCase()) w += v;
    else b += v;
  }
  return w - b; // >0 Beyaz önde, <0 Siyah önde
}

function getCastleRookMove(uci) {
  const map = {
    e1g1: ["h1", "f1"],
    e1c1: ["a1", "d1"],
    e8g8: ["h8", "f8"],
    e8c8: ["a8", "d8"]
  };
  return map[(uci || "").slice(0, 4)] || null;
}

let boardGridOrientation = null;
let squareNodes = {};
let latestState = null;
let liveHistory = [{ fen: START_BOARD_FEN, uci: "", san: "", check: "", cap: "", cap_sq: "", castle: false, promo: false }];
let viewPly = null; // null = CANLI takip, sayı = inceleme modu (0..liveHistory.length-1)
let userFlipped = false;
let lastDisplayedKey = "";
let lastDisplayedPly = -1;
let lastDisplayedOrientation = null;
let lastLivePlySeen = -1;
let lastGameSig = "";
let lastGameOverPlayed = false;
let hasInitialized = false;

function ensureBoardSquares(isBlack) {
  const orient = isBlack ? "black" : "white";
  if (boardGridOrientation === orient) return;
  boardGridOrientation = orient;
  const grid = document.getElementById("boardSquares");
  grid.innerHTML = "";
  squareNodes = {};
  for (let row = 0; row < 8; row++) {
    for (let col = 0; col < 8; col++) {
      const fIdx = isBlack ? (7 - col) : col;
      const rNum = isBlack ? (row + 1) : (8 - row);
      const sq = FILES[fIdx] + String(rNum);
      const isLight = (fIdx + rNum) % 2 === 0;
      const div = document.createElement("div");
      div.className = "sq " + (isLight ? "light" : "dark");
      div.dataset.sq = sq;
      if (col === 0) {
        const rk = document.createElement("span");
        rk.className = "coord-rank";
        rk.textContent = String(rNum);
        div.appendChild(rk);
      }
      if (row === 7) {
        const fl = document.createElement("span");
        fl.className = "coord-file";
        fl.textContent = FILES[fIdx];
        div.appendChild(fl);
      }
      grid.appendChild(div);
      squareNodes[sq] = div;
    }
  }
}

function updateSquareHighlights(lastMoveUci, checkSq) {
  const fromSq = (lastMoveUci || "").slice(0, 2);
  const toSq = (lastMoveUci || "").slice(2, 4);
  for (const [sq, div] of Object.entries(squareNodes)) {
    div.classList.toggle("last", sq === fromSq || sq === toSq);
    div.classList.toggle("check", Boolean(checkSq) && sq === checkSq);
  }
}

function spawnCaptureFallFx(pieceSym, capSq, isBlack) {
  if (!pieceSym || !capSq) return;
  if (typeof spawnCaptureSparks === "function") spawnCaptureSparks(capSq, isBlack);
  const fxLayer = document.getElementById("boardFx");
  const { col, row } = sqToColRow(capSq, isBlack);

  // 1) Darbe halkası
  const ring = document.createElement("div");
  ring.className = "fx-capture-ring";
  ring.style.left = `${col * 12.5}%`;
  ring.style.top = `${row * 12.5}%`;
  fxLayer.appendChild(ring);

  // 2) Düşüp kaybolan taş
  const slot = document.createElement("div");
  slot.className = "fx-captured-slot";
  slot.style.left = `${col * 12.5}%`;
  slot.style.top = `${row * 12.5}%`;
  const dx = (Math.random() < 0.5 ? -1 : 1) * (10 + Math.round(Math.random() * 14));
  const rot = (dx > 0 ? 1 : -1) * (28 + Math.round(Math.random() * 24));
  const inner = document.createElement("div");
  inner.className = "fx-captured-inner";
  inner.style.setProperty("--dx", `${dx}px`);
  inner.style.setProperty("--rot", `${rot}deg`);
  inner.innerHTML = pieceSvg(pieceSym);
  slot.appendChild(inner);
  fxLayer.appendChild(slot);

  setTimeout(() => {
    ring.remove();
    slot.remove();
  }, 720);
}

function renderBoardPosition(entry, isBlack, animSpec) {
  ensureBoardSquares(isBlack);
  updateSquareHighlights(entry.uci || "", entry.check || "");

  const piecesLayer = document.getElementById("boardPieces");
  const fxLayer = document.getElementById("boardFx");
  if (!animSpec) {
    fxLayer.innerHTML = "";
  }

  const pieces = parseFenBoard(entry.fen || START_BOARD_FEN);
  piecesLayer.innerHTML = "";

  const animateMoves = [];
  const restoreSqs = new Set();
  let promoSq = "";

  if (animSpec && animSpec.dir === 1 && animSpec.move) {
    const uci = animSpec.move.uci || "";
    if (uci.length >= 4) {
      const fromSq = uci.slice(0, 2);
      const toSq = uci.slice(2, 4);
      animateMoves.push({ fromSq, toSq });
      if (animSpec.move.promo) promoSq = toSq;
      if (animSpec.move.castle) {
        const rm = getCastleRookMove(uci);
        if (rm) animateMoves.push({ fromSq: rm[0], toSq: rm[1] });
      }
    }
    if (animSpec.move.cap && animSpec.move.cap_sq) {
      spawnCaptureFallFx(animSpec.move.cap, animSpec.move.cap_sq, isBlack);
    }
  } else if (animSpec && animSpec.dir === -1 && animSpec.undone) {
    const uci = animSpec.undone.uci || "";
    if (uci.length >= 4) {
      const fromSq = uci.slice(0, 2);
      const toSq = uci.slice(2, 4);
      animateMoves.push({ fromSq: toSq, toSq: fromSq });
      if (animSpec.undone.castle) {
        const rm = getCastleRookMove(uci);
        if (rm) animateMoves.push({ fromSq: rm[1], toSq: rm[0] });
      }
    }
    if (animSpec.undone.cap && animSpec.undone.cap_sq) {
      restoreSqs.add(animSpec.undone.cap_sq);
    }
  }

  const animByTarget = {};
  for (const am of animateMoves) {
    animByTarget[am.toSq] = am.fromSq;
  }

  const toSlide = [];
  for (const [sq, sym] of Object.entries(pieces)) {
    const slot = document.createElement("div");
    slot.className = "piece-slot";
    if (restoreSqs.has(sq)) slot.classList.add("restoring");
    if (sq === promoSq) slot.classList.add("promo-pop");

    const targetPos = sqToColRow(sq, isBlack);
    const startSq = animByTarget[sq];
    if (startSq) {
      const startPos = sqToColRow(startSq, isBlack);
      slot.style.transform = `translate3d(${startPos.col * 100}%, ${startPos.row * 100}%, 0)`;
      toSlide.push({ slot, targetPos });
    } else {
      slot.style.transform = `translate3d(${targetPos.col * 100}%, ${targetPos.row * 100}%, 0)`;
    }

    slot.dataset.piece = sym;
    slot.innerHTML = pieceSvg(sym);
    piecesLayer.appendChild(slot);
  }

  if (toSlide.length > 0) {
    // Başlangıç konumunu tarayıcıya işle, ardından akıcı kaydırmayı başlat
    void piecesLayer.offsetWidth;
    requestAnimationFrame(() => {
      for (const item of toSlide) {
        item.slot.classList.add("moving");
        item.slot.style.transform = `translate3d(${item.targetPos.col * 100}%, ${item.targetPos.row * 100}%, 0)`;
      }
    });
  }

  // Materyal farkı göstergesini güncelle
  const matDiff = calcMaterialDiff(pieces);
  const topIsWhite = isBlack;
  const topAdv = topIsWhite ? matDiff : -matDiff;
  const botAdv = -topAdv;
  const topMatEl = document.getElementById("topMat");
  const botMatEl = document.getElementById("botMat");
  if (topMatEl) topMatEl.textContent = topAdv > 0 ? `+${topAdv}` : "";
  if (botMatEl) botMatEl.textContent = botAdv > 0 ? `+${botAdv}` : "";

  const maxPlyNow = Math.max(0, liveHistory.length - 1);
  const showingFinal = (viewPly === null) || (viewPly >= maxPlyNow);
  if (typeof applyKingOutcomeDecorations === "function") {
    applyKingOutcomeDecorations(piecesLayer, pieces, showingFinal, latestState);
  }
}

function getEffectiveHistory(s) {
  if (s && Array.isArray(s.history) && s.history.length > 0) {
    return s.history;
  }
  const fen = (s && s.fen) ? s.fen.split(" ")[0] : START_BOARD_FEN;
  return [{
    fen,
    uci: (s && s.last_move) || "",
    san: "",
    check: (s && s.in_check_sq) || "",
    cap: "",
    cap_sq: "",
    castle: false,
    promo: false
  }];
}

function updateReviewControls(displayPly, maxPly) {
  const isLive = (viewPly === null) || (displayPly >= maxPly);
  document.getElementById("btnFirst").disabled = displayPly <= 0;
  document.getElementById("btnPrev").disabled = displayPly <= 0;
  document.getElementById("btnNext").disabled = displayPly >= maxPly;
  document.getElementById("btnLast").disabled = isLive;

  const badge = document.getElementById("reviewBadge");
  if (isLive) {
    badge.className = "review-badge";
    badge.textContent = `● CANLI (${maxPly})`;
    badge.title = "Canlı takip aktif";
  } else {
    badge.className = "review-badge reviewing";
    badge.textContent = `İnceleniyor ${displayPly}/${maxPly} • Canlı`;
    badge.title = "Canlı maça dönmek için dokunun";
  }
}

let lastMovesRenderKey = "";
let lastLogsText = "";

function renderMoveList(s, displayPly, maxPly) {
  const moves = (s && Array.isArray(s.moves_san)) ? s.moves_san : [];
  const canJump = liveHistory.length > 1;
  const movesKey = `${moves.length}|${moves[moves.length - 1] || ""}|${displayPly}|${maxPly}|${canJump ? 1 : 0}`;
  if (movesKey === lastMovesRenderKey) return;
  lastMovesRenderKey = movesKey;

  const movesEl = document.getElementById("moves");
  if (!moves.length) {
    movesEl.textContent = "Henüz hamle yok.";
    return;
  }
  let mHtml = "";
  for (let i = 0; i < moves.length; i++) {
    const plyNum = i + 1;
    if (i % 2 === 0) mHtml += `<span class="mnum">${Math.floor(i / 2) + 1}.</span>`;
    let cls = "mply";
    if (plyNum === displayPly) cls += " viewing";
    if (plyNum === maxPly) cls += " live-latest";
    mHtml += `<span class="${cls}" data-ply="${canJump ? Math.min(plyNum, maxPly) : ""}">${moves[i]}</span> `;
  }
  movesEl.innerHTML = mHtml;

  // Yalnızca #moves kutusunun içini kaydır (ana sayfa scroll konumuna asla dokunma)
  const activeNode = movesEl.querySelector(".mply.viewing");
  if (activeNode) {
    const boxRect = movesEl.getBoundingClientRect();
    const nodeRect = activeNode.getBoundingClientRect();
    const relTop = nodeRect.top - boxRect.top + movesEl.scrollTop;
    const relBottom = relTop + nodeRect.height;
    if (relTop < movesEl.scrollTop) {
      movesEl.scrollTop = Math.max(0, relTop - 6);
    } else if (relBottom > movesEl.scrollTop + movesEl.clientHeight) {
      movesEl.scrollTop = relBottom - movesEl.clientHeight + 6;
    }
  } else {
    movesEl.scrollTop = movesEl.scrollHeight;
  }
}

function updatePlayerRows(s, effectiveBlack) {
  const serverBlack = (s && s.orientation === "black");
  const swapped = effectiveBlack !== serverBlack;

  const myName = (s && s.my_name) ? s.my_name : (serverBlack ? "Bot (Siyah)" : "Bot (Beyaz)");
  const oppName = (s && s.opp_name) ? s.opp_name : (serverBlack ? "Rakip (Beyaz)" : "Rakip (Siyah)");
  const myRating = (s && s.my_rating) || "";
  const oppRating = (s && s.opp_rating) || "";
  const myClock = (s && s.my_clock) || "--:--";
  const oppClock = (s && s.opp_clock) || "--:--";
  const turn = (s && s.turn) || "white";
  const myTurn = (serverBlack && turn === "black") || (!serverBlack && turn === "white");

  const topInfo = swapped
    ? { name: myName, rating: myRating, clock: myClock, active: myTurn, isWhite: !serverBlack }
    : { name: oppName, rating: oppRating, clock: oppClock, active: !myTurn, isWhite: serverBlack };
  const botInfo = swapped
    ? { name: oppName, rating: oppRating, clock: oppClock, active: !myTurn, isWhite: serverBlack }
    : { name: myName, rating: myRating, clock: myClock, active: myTurn, isWhite: !serverBlack };

  document.getElementById("topDot").className = "color-dot " + (topInfo.isWhite ? "w" : "b");
  document.getElementById("botDot").className = "color-dot " + (botInfo.isWhite ? "w" : "b");
  document.getElementById("topName").textContent = topInfo.name;
  document.getElementById("botName").textContent = botInfo.name;

  const topRatingEl = document.getElementById("topRating");
  if (topInfo.rating) {
    topRatingEl.textContent = topInfo.rating;
    topRatingEl.style.display = "inline-block";
  } else {
    topRatingEl.style.display = "none";
  }

  const botRatingEl = document.getElementById("botRating");
  if (botInfo.rating) {
    botRatingEl.textContent = botInfo.rating;
    botRatingEl.style.display = "inline-block";
  } else {
    botRatingEl.style.display = "none";
  }

  const topClockEl = document.getElementById("topClock");
  const botClockEl = document.getElementById("botClock");
  topClockEl.textContent = topInfo.clock;
  botClockEl.textContent = botInfo.clock;
  const isOverNow = Boolean(s && s.game_over);
  topClockEl.classList.toggle("active", !isOverNow && topInfo.active);
  botClockEl.classList.toggle("active", !isOverNow && botInfo.active);

  const topSec = parseClockSeconds(topInfo.clock);
  const botSec = parseClockSeconds(botInfo.clock);
  topClockEl.classList.toggle("low", !isOverNow && topSec !== null && topSec < 30 && topSec >= 15);
  topClockEl.classList.toggle("critical", !isOverNow && topSec !== null && topSec < 15 && topInfo.active);
  botClockEl.classList.toggle("low", !isOverNow && botSec !== null && botSec < 30 && botSec >= 15);
  botClockEl.classList.toggle("critical", !isOverNow && botSec !== null && botSec < 15 && botInfo.active);

  const topRow = document.getElementById("topPlayerRow");
  const botRow = document.getElementById("botPlayerRow");
  if (topRow && botRow) {
    const winTone = (isOverNow && currentGameOverMeta) ? currentGameOverMeta.tone : "";
    const botIsMe = !swapped;
    const botWon = (winTone === "win" && botIsMe) || (winTone === "loss" && !botIsMe);
    const topWon = (winTone === "win" && !botIsMe) || (winTone === "loss" && botIsMe);
    topRow.classList.toggle("winner-row", topWon);
    topRow.classList.toggle("loser-row", botWon);
    botRow.classList.toggle("winner-row", botWon);
    botRow.classList.toggle("loser-row", topWon);
  }
  document.getElementById("turnInfo").textContent = isOverNow ? "Maç Bitti" : (myTurn ? "Sıra: Bot" : "Sıra: Rakip");
  if (typeof SmoothClock !== "undefined") SmoothClock.paint();
}

function redrawCurrentView(animSpec = null) {
  const s = latestState || { orientation: "white", moves_san: [], turn: "white" };
  const maxPly = Math.max(0, liveHistory.length - 1);
  if (viewPly !== null && viewPly >= maxPly) {
    viewPly = null;
  }
  const displayPly = (viewPly === null) ? maxPly : Math.max(0, Math.min(viewPly, maxPly));
  const entry = liveHistory[displayPly] || liveHistory[maxPly];
  const serverBlack = (s.orientation === "black");
  const effectiveBlack = userFlipped ? !serverBlack : serverBlack;
  const orientStr = effectiveBlack ? "black" : "white";

  updatePlayerRows(s, effectiveBlack);
  updateReviewControls(displayPly, maxPly);
  renderMoveList(s, displayPly, maxPly);

  const goKey = (s.game_over && currentGameOverMeta) ? `${currentGameOverMeta.tone}:${currentGameOverMeta.code}:${currentGameOverMeta.id}` : "0";
  const renderKey = `${displayPly}|${entry.fen}|${orientStr}|${entry.uci}|${entry.check}|${goKey}`;
  if (renderKey !== lastDisplayedKey) {
    const orientChanged = (lastDisplayedOrientation !== null && lastDisplayedOrientation !== orientStr);
    renderBoardPosition(entry, effectiveBlack, orientChanged ? null : animSpec);
    lastDisplayedKey = renderKey;
    lastDisplayedPly = displayPly;
    lastDisplayedOrientation = orientStr;
  }
}

function jumpToPly(targetPly, playStepSound = true) {
  const maxPly = Math.max(0, liveHistory.length - 1);
  const clamped = Math.max(0, Math.min(targetPly, maxPly));
  const prevPly = (lastDisplayedPly >= 0) ? lastDisplayedPly : maxPly;
  if (clamped === prevPly) {
    if (clamped === maxPly) viewPly = null;
    updateReviewControls(clamped, maxPly);
    return;
  }

  viewPly = (clamped >= maxPly) ? null : clamped;

  let animSpec = null;
  if (clamped === prevPly + 1) {
    const moveEntry = liveHistory[clamped];
    animSpec = { dir: 1, move: moveEntry };
    if (playStepSound) SoundFX.playForMove(moveEntry, true);
  } else if (clamped === prevPly - 1) {
    const undoneEntry = liveHistory[prevPly];
    animSpec = { dir: -1, undone: undoneEntry };
    if (playStepSound) SoundFX.playForMove({ uci: undoneEntry.uci }, true);
  }

  redrawCurrentView(animSpec);
}

function render(s) {
  latestState = s;
  if (typeof SmoothClock !== "undefined") SmoothClock.syncFromState(s);
  const dot = document.getElementById("dot");
  dot.className = "dot live";
  if (typeof updateDirectTunnelButton === "function") updateDirectTunnelButton(false);

  document.getElementById("siteName").textContent = s.site || "Chess Bot";
  document.getElementById("scorePill").textContent = `G:${s.wins || 0} B:${s.draws || 0} M:${s.losses || 0}`;
  document.getElementById("gamePill").textContent = `Maç ${s.game_idx}/${s.max_games}`;
  document.getElementById("accPill").textContent = `%${s.accuracy_profile}`;
  const modePill = document.getElementById("modePill");
  if (modePill) {
    const isFr = s.game_mode && s.game_mode !== "normal";
    modePill.style.display = isFr ? "inline-block" : "none";
  }

  const statusEl = document.getElementById("statusText");
  statusEl.textContent = s.status || "Hazır";
  statusEl.className = "status-text" + (s.status_tone ? (" " + s.status_tone) : "");
  document.getElementById("moveMeta").textContent = s.last_move_meta || "--";

  const pct = typeof s.eval_white_pct === "number" ? s.eval_white_pct : 50;
  document.getElementById("evalFill").style.width = `${Math.max(4, Math.min(96, pct))}%`;
  document.getElementById("evalNum").textContent = s.eval_text || "0.0";

  const linkEl = document.getElementById("gameLink");
  if (s.game_url && s.game_url.startsWith("http")) {
    linkEl.href = s.game_url;
    linkEl.style.display = "inline";
  } else {
    linkEl.style.display = "none";
  }

  const nextHist = getEffectiveHistory(s);
  const newMaxPly = Math.max(0, nextHist.length - 1);
  const gameSig = `${s.game_idx || 0}|${s.game_url || ""}`;
  const isNewGame = (lastGameSig && gameSig !== lastGameSig && s.game_url) || (hasInitialized && newMaxPly < lastLivePlySeen);

  if (isNewGame) {
    viewPly = null;
    lastDisplayedPly = -1;
    lastDisplayedKey = "";
    lastLivePlySeen = 0;
    lastGameOverPlayed = false;
    lastCheckToastKey = "";
    clearGameOverVisuals();
  }
  lastGameSig = gameSig;
  liveHistory = nextHist;

  let animSpec = null;
  let shouldTriggerCheckToast = false;
  let shouldTriggerGameOverFx = false;

  if (s.game_over) {
    currentGameOverMeta = getGameOverMeta(s);
  } else if (currentGameOverMeta) {
    clearGameOverVisuals();
  }

  if (!hasInitialized) {
    hasInitialized = true;
    lastLivePlySeen = newMaxPly;
    if (s.game_over && currentGameOverMeta) {
      lastGameOverPlayed = true;
      lastGameOverFxKey = `${gameSig}|${currentGameOverMeta.id}|${currentGameOverMeta.outcome}|${currentGameOverMeta.code}`;
      showResultOverlay(currentGameOverMeta);
    }
  } else {
    if (newMaxPly > lastLivePlySeen) {
      const latestEntry = liveHistory[newMaxPly];
      if (viewPly === null) {
        animSpec = { dir: 1, move: latestEntry };
        SoundFX.playForMove(latestEntry, false);
        if (latestEntry && latestEntry.check && !s.game_over) {
          const chkKey = `${gameSig}|${newMaxPly}|${latestEntry.check}`;
          if (chkKey !== lastCheckToastKey) {
            lastCheckToastKey = chkKey;
            shouldTriggerCheckToast = true;
          }
        }
      }
      lastLivePlySeen = newMaxPly;
    }
    if (s.game_over && currentGameOverMeta) {
      const fxKey = `${gameSig}|${currentGameOverMeta.id}|${currentGameOverMeta.outcome}|${currentGameOverMeta.code}`;
      if (!lastGameOverPlayed || fxKey !== lastGameOverFxKey) {
        lastGameOverPlayed = true;
        lastGameOverFxKey = fxKey;
        shouldTriggerGameOverFx = true;
        SoundFX.playGameOver(currentGameOverMeta.tone, currentGameOverMeta.code);
      }
    } else if (!s.game_over) {
      lastGameOverPlayed = false;
    }
  }

  redrawCurrentView(animSpec);
  if (shouldTriggerCheckToast) {
    spawnCheckToast();
  }
  if (shouldTriggerGameOverFx && currentGameOverMeta) {
    spawnGameOverParticles(currentGameOverMeta.tone, currentGameOverMeta.code);
    showResultOverlay(currentGameOverMeta);
  }
  if (typeof syncControlPanelFromState === "function") {
    syncControlPanelFromState(s);
  }

  const logsEl = document.getElementById("logs");
  const nextLogs = (s.logs || []).join("\n");
  if (nextLogs !== lastLogsText) {
    const nearBottom = (logsEl.scrollHeight - logsEl.scrollTop - logsEl.clientHeight) < 28;
    lastLogsText = nextLogs;
    logsEl.textContent = nextLogs;
    if (nearBottom) {
      logsEl.scrollTop = logsEl.scrollHeight;
    }
  }
}

function initControls() {
  const wakeBtn = document.getElementById("wakeBtn");
  const syncWakeBtn = () => {
    if (!wakeBtn) return;
    if (!WakeLockMgr.isSupported()) {
      wakeBtn.classList.remove("active");
      wakeBtn.classList.add("muted");
      wakeBtn.title = "Bu tarayıcı ekranı açık tutmayı (Wake Lock) desteklemiyor";
      return;
    }
    const on = WakeLockMgr.isEnabled();
    const active = WakeLockMgr.isActive();
    wakeBtn.classList.toggle("active", on);
    wakeBtn.classList.toggle("muted", !on);
    wakeBtn.title = on
      ? (active ? "Ekran açık tutuluyor (kapatmak için dokun)" : "Ekranı açık tutma açık — aktifleşmek için ekrana dokunun")
      : "Ekranı açık tutma kapalı (açmak için dokun)";
  };
  WakeLockMgr.setListener(syncWakeBtn);
  syncWakeBtn();
  if (wakeBtn) {
    wakeBtn.addEventListener("click", async () => {
      await WakeLockMgr.toggle();
      syncWakeBtn();
    });
  }
  WakeLockMgr.acquire();

  const volSlider = document.getElementById("volSlider");
  const volPct = document.getElementById("volPct");
  const volTestBtn = document.getElementById("volTestBtn");
  const syncVolUI = () => {
    const pct = Math.round(SoundFX.getVolume() * 100);
    if (volSlider) volSlider.value = String(pct);
    if (volPct) volPct.textContent = `%${pct}`;
  };
  syncVolUI();
  if (volSlider) {
    volSlider.addEventListener("input", () => {
      const pct = parseInt(volSlider.value, 10) || 125;
      if (volPct) volPct.textContent = `%${pct}`;
      SoundFX.setVolume(pct / 100, false);
    });
    volSlider.addEventListener("change", () => {
      const pct = parseInt(volSlider.value, 10) || 125;
      SoundFX.setVolume(pct / 100, true);
    });
  }
  if (volTestBtn) {
    volTestBtn.addEventListener("click", () => {
      SoundFX.unlock();
      SoundFX.playWoodTap(1.0);
    });
  }

  const soundBtn = document.getElementById("soundBtn");
  const syncSoundBtn = () => {
    const on = SoundFX.isEnabled();
    soundBtn.textContent = on ? "🔊" : "🔇";
    soundBtn.classList.toggle("active", on);
    soundBtn.classList.toggle("muted", !on);
    soundBtn.title = on ? "Sesler açık (kapatmak için dokun)" : "Sesler kapalı (açmak için dokun)";
  };
  syncSoundBtn();
  soundBtn.addEventListener("click", () => {
    SoundFX.toggle();
    syncSoundBtn();
  });

  const flipBtn = document.getElementById("flipBtn");
  flipBtn.addEventListener("click", () => {
    userFlipped = !userFlipped;
    flipBtn.classList.toggle("active", userFlipped);
    redrawCurrentView(null);
  });

  document.getElementById("btnFirst").addEventListener("click", () => jumpToPly(0, false));
  document.getElementById("btnPrev").addEventListener("click", () => {
    const cur = (viewPly === null) ? Math.max(0, liveHistory.length - 1) : viewPly;
    jumpToPly(cur - 1, true);
  });
  document.getElementById("btnNext").addEventListener("click", () => {
    const cur = (viewPly === null) ? Math.max(0, liveHistory.length - 1) : viewPly;
    jumpToPly(cur + 1, true);
  });
  document.getElementById("btnLast").addEventListener("click", () => {
    jumpToPly(Math.max(0, liveHistory.length - 1), false);
  });
  document.getElementById("reviewBadge").addEventListener("click", () => {
    if (viewPly !== null) jumpToPly(Math.max(0, liveHistory.length - 1), false);
  });

  document.getElementById("moves").addEventListener("click", (ev) => {
    const target = ev.target.closest(".mply");
    if (!target || !target.dataset.ply) return;
    const ply = parseInt(target.dataset.ply, 10);
    if (!Number.isNaN(ply)) jumpToPly(ply, true);
  });

  document.addEventListener("keydown", (ev) => {
    if (ev.target && (ev.target.tagName === "INPUT" || ev.target.tagName === "TEXTAREA")) return;
    const maxPly = Math.max(0, liveHistory.length - 1);
    const cur = (viewPly === null) ? maxPly : viewPly;
    if (ev.key === "ArrowLeft") {
      ev.preventDefault();
      jumpToPly(cur - 1, true);
    } else if (ev.key === "ArrowRight") {
      ev.preventDefault();
      jumpToPly(cur + 1, true);
    } else if (ev.key === "Home") {
      ev.preventDefault();
      jumpToPly(0, false);
    } else if (ev.key === "End") {
      ev.preventDefault();
      jumpToPly(maxPly, false);
    }
  });

  const resClose = document.getElementById("resultCloseBtn");
  const resInspect = document.getElementById("resultInspectBtn");
  const resOverlay = document.getElementById("resultOverlay");
  const resReopen = document.getElementById("resultReopenBtn");
  if (resClose) resClose.addEventListener("click", () => hideResultOverlay(true));
  if (resInspect) resInspect.addEventListener("click", () => hideResultOverlay(true));
  if (resOverlay) {
    resOverlay.addEventListener("click", (ev) => {
      if (ev.target === resOverlay) hideResultOverlay(true);
    });
  }
  if (resReopen) {
    resReopen.addEventListener("click", () => {
      if (currentGameOverMeta) {
        showResultOverlay(currentGameOverMeta);
        spawnGameOverParticles(currentGameOverMeta.tone, currentGameOverMeta.code);
      }
    });
  }

  ensureBoardSquares(false);
  renderBoardPosition(liveHistory[0], false, null);
  updateReviewControls(0, 0);
}



// ===================== ESTETİK & MAÇ SONU ANİMASYON MOTORU =====================

let lastCheckToastKey = "";
let lastGameOverFxKey = "";
let currentGameOverMeta = null;
let resultOverlayDismissed = false;

function parseClockSeconds(txt) {
  if (!txt || txt.includes("--")) return null;
  const m = String(txt).match(/(\d+):(\d+(?:\.\d+)?)/);
  if (!m) return null;
  return parseInt(m[1], 10) * 60 + parseFloat(m[2]);
}

function inferReasonCode(reasonText, outcomeText) {
  const s = ((reasonText || "") + " " + (outcomeText || "")).toLowerCase()
    .replace(/ı/g, "i").replace(/ş/g, "s").replace(/ğ/g, "g").replace(/ü/g, "u").replace(/ö/g, "o").replace(/ç/g, "c");
  if (s.includes("iptal") || s.includes("abort")) return "abort";
  if (s.includes("baglanti") || s.includes("birakti") || s.includes("abandon") || s.includes("ayrildi")) return "abandon";
  if (s.includes("terk") || s.includes("cekil") || s.includes("resign")) return "resign";
  if (s.includes("sure") || s.includes("zaman") || s.includes("time")) return "timeout";
  if (s.includes("mat") || s.includes("checkmate")) return "checkmate";
  if (s.includes("pat") || s.includes("stalemate")) return "stalemate";
  if (s.includes("tekrar") || s.includes("repetition")) return "repetition";
  if (s.includes("yetersiz") || s.includes("insufficient")) return "insufficient";
  if (s.includes("anlasma") || s.includes("agreement")) return "agreement";
  if (s.includes("beraber") || s.includes("draw")) return "draw";
  return "other";
}

function getGameOverMeta(s) {
  if (!s || !s.game_over) return null;
  let outcome = s.game_over_outcome || "";
  let reason = s.game_over_reason || "";
  if (!outcome && s.status) {
    const parts = String(s.status).split("•");
    outcome = (parts[0] || "").trim();
    reason = (parts[1] || "").trim();
  }
  let tone = s.game_over_tone || s.status_tone || "draw";
  let code = s.game_over_reason_code || inferReasonCode(reason || s.status, outcome);
  if (code === "abort") tone = "abort";
  const serverBlack = s.orientation === "black";
  let scoreStr = "½ - ½";
  if (tone === "win") scoreStr = serverBlack ? "0 - 1" : "1 - 0";
  else if (tone === "loss") scoreStr = serverBlack ? "1 - 0" : "0 - 1";
  else if (code === "abort") scoreStr = "× - ×";
  return {
    outcome: outcome || (tone === "win" ? "Kazandın" : (tone === "loss" ? "Kaybettin" : "Berabere")),
    reason: reason || "Maç tamamlandı",
    tone,
    code,
    scoreStr,
    id: s.game_over_id || 0
  };
}

function resultIconSvg(tone, code) {
  if (code === "resign") {
    const col = tone === "win" ? "#a3e635" : "#f87171";
    return `<svg class="result-icon-svg anim-flag" viewBox="0 0 48 48" fill="none" xmlns="http://www.w3.org/2000/svg">
      <line x1="12" y1="8" x2="12" y2="41" stroke="#e5e7eb" stroke-width="3.2" stroke-linecap="round"/>
      <path d="M14 10 C22 7 28 14 38 11 L38 27 C28 30 22 23 14 26 Z" fill="${col}" stroke="#111" stroke-width="1.6" stroke-linejoin="round"/>
      <circle cx="12" cy="8" r="2.6" fill="#fbbf24"/>
    </svg>`;
  }
  if (code === "timeout") {
    const col = tone === "win" ? "#a3e635" : "#ef4444";
    return `<svg class="result-icon-svg anim-clock" viewBox="0 0 48 48" fill="none" xmlns="http://www.w3.org/2000/svg">
      <circle cx="24" cy="26" r="15" stroke="${col}" stroke-width="3.4" fill="rgba(0,0,0,0.28)"/>
      <line x1="20" y1="7" x2="28" y2="7" stroke="${col}" stroke-width="3.4" stroke-linecap="round"/>
      <line x1="24" y1="7" x2="24" y2="11" stroke="${col}" stroke-width="3"/>
      <line x1="24" y1="26" x2="24" y2="17" stroke="#fff" stroke-width="3" stroke-linecap="round"/>
      <line x1="24" y1="26" x2="32" y2="26" stroke="#fbbf24" stroke-width="2.8" stroke-linecap="round"/>
      <circle cx="24" cy="26" r="2.2" fill="#fff"/>
    </svg>`;
  }
  if (code === "abandon") {
    const col = tone === "win" ? "#a3e635" : "#f87171";
    return `<svg class="result-icon-svg anim-disconnect" viewBox="0 0 48 48" fill="none" xmlns="http://www.w3.org/2000/svg">
      <path d="M8 19 C17 11 31 11 40 19" stroke="${col}" stroke-width="3.2" stroke-linecap="round"/>
      <path d="M14 26 C20 21 28 21 34 26" stroke="${col}" stroke-width="3.2" stroke-linecap="round"/>
      <circle cx="24" cy="34" r="3.2" fill="${col}"/>
      <line x1="10" y1="38" x2="38" y2="10" stroke="#ef4444" stroke-width="3.4" stroke-linecap="round"/>
    </svg>`;
  }
  if (tone === "win") {
    return `<svg class="result-icon-svg anim-trophy" viewBox="0 0 48 48" fill="none" xmlns="http://www.w3.org/2000/svg">
      <path d="M14 10 H34 V20 C34 26.5 29.8 31 24 31 C18.2 31 14 26.5 14 20 Z" fill="#facc15" stroke="#854d0e" stroke-width="2"/>
      <path d="M14 14 H8 C8 21 11 24 15 24" stroke="#facc15" stroke-width="3" stroke-linecap="round"/>
      <path d="M34 14 H40 C40 21 37 24 33 24" stroke="#facc15" stroke-width="3" stroke-linecap="round"/>
      <rect x="21" y="31" width="6" height="6" fill="#eab308"/>
      <rect x="15" y="37" width="18" height="4" rx="2" fill="#facc15" stroke="#854d0e" stroke-width="1.5"/>
      <path d="M24 15 L25.6 18.6 L29.5 19 L26.5 21.5 L27.4 25.3 L24 23.3 L20.6 25.3 L21.5 21.5 L18.5 19 L22.4 18.6 Z" fill="#fff7cc"/>
    </svg>`;
  }
  if (tone === "loss") {
    return `<svg class="result-icon-svg anim-fall" viewBox="0 0 48 48" fill="none" xmlns="http://www.w3.org/2000/svg">
      <line x1="24" y1="7" x2="24" y2="15" stroke="#fca5a5" stroke-width="3" stroke-linecap="round"/>
      <line x1="19.5" y1="11" x2="28.5" y2="11" stroke="#fca5a5" stroke-width="3" stroke-linecap="round"/>
      <path d="M14 35 C10.5 26 12 17 18.5 17 C21.2 17 23 18.8 24 20.5 C25 18.8 26.8 17 29.5 17 C36 17 37.5 26 34 35 Z" fill="#ef4444" stroke="#7f1d1d" stroke-width="2" stroke-linejoin="round"/>
      <rect x="13" y="35" width="22" height="5" rx="2.5" fill="#f87171" stroke="#7f1d1d" stroke-width="1.8"/>
    </svg>`;
  }
  if (code === "abort") {
    return `<svg class="result-icon-svg" viewBox="0 0 48 48" fill="none" xmlns="http://www.w3.org/2000/svg">
      <circle cx="24" cy="24" r="16" stroke="#9ca3af" stroke-width="3.2"/>
      <line x1="16" y1="16" x2="32" y2="32" stroke="#d1d5db" stroke-width="3.2" stroke-linecap="round"/>
      <line x1="32" y1="16" x2="16" y2="32" stroke="#d1d5db" stroke-width="3.2" stroke-linecap="round"/>
    </svg>`;
  }
  // Beraberlik / Pat
  return `<svg class="result-icon-svg anim-scale" viewBox="0 0 48 48" fill="none" xmlns="http://www.w3.org/2000/svg">
    <circle cx="24" cy="24" r="17" stroke="#fcd34d" stroke-width="3" fill="rgba(245,194,76,0.12)"/>
    <text x="24" y="31" text-anchor="middle" fill="#fde68a" font-size="22" font-weight="900" font-family="sans-serif">½</text>
  </svg>`;
}

function spawnCaptureSparks(capSq, isBlack) {
  const fxLayer = document.getElementById("boardFx");
  if (!fxLayer || !capSq) return;
  const { col, row } = sqToColRow(capSq, isBlack);
  const cx = (col + 0.5) * 12.5;
  const cy = (row + 0.5) * 12.5;
  for (let i = 0; i < 8; i++) {
    const sp = document.createElement("div");
    sp.className = "fx-spark";
    sp.style.left = `calc(${cx}% - 3px)`;
    sp.style.top = `calc(${cy}% - 3px)`;
    const angle = (Math.PI * 2 * i) / 8 + (Math.random() * 0.45 - 0.22);
    const dist = 20 + Math.random() * 24;
    sp.style.setProperty("--sx", `${Math.round(Math.cos(angle) * dist)}px`);
    sp.style.setProperty("--sy", `${Math.round(Math.sin(angle) * dist)}px`);
    fxLayer.appendChild(sp);
    setTimeout(() => sp.remove(), 580);
  }
}

function spawnCheckToast() {
  const wrap = document.getElementById("boardWrap");
  const fxLayer = document.getElementById("boardFx");
  if (!wrap || !fxLayer) return;
  wrap.classList.remove("fx-check-flash");
  void wrap.offsetWidth;
  wrap.classList.add("fx-check-flash");
  setTimeout(() => wrap.classList.remove("fx-check-flash"), 600);

  const toast = document.createElement("div");
  toast.className = "check-toast";
  toast.textContent = "ŞAH!";
  fxLayer.appendChild(toast);
  setTimeout(() => toast.remove(), 1200);
}

function spawnGameOverParticles(tone, code) {
  const fxLayer = document.getElementById("boardFx");
  const wrap = document.getElementById("boardWrap");
  if (!fxLayer || !wrap) return;

  wrap.classList.remove("fx-win-glow", "fx-loss-shake", "fx-draw-glow");
  void wrap.offsetWidth;

  if (tone === "win") {
    wrap.classList.add("fx-win-glow");
    const colors = ["#a3e635", "#facc15", "#34d399", "#fef08a", "#ffffff", "#60a5fa"];
    for (let i = 0; i < 34; i++) {
      const cf = document.createElement("div");
      cf.className = "fx-confetti";
      cf.style.left = `${4 + Math.random() * 92}%`;
      cf.style.background = colors[i % colors.length];
      cf.style.width = `${6 + Math.round(Math.random() * 6)}px`;
      cf.style.height = `${4 + Math.round(Math.random() * 5)}px`;
      cf.style.setProperty("--dur", `${(1.8 + Math.random() * 1.4).toFixed(2)}s`);
      cf.style.setProperty("--delay", `${(Math.random() * 0.45).toFixed(2)}s`);
      cf.style.setProperty("--drift", `${Math.round((Math.random() - 0.5) * 90)}px`);
      cf.style.setProperty("--spin", `${Math.round((Math.random() < 0.5 ? -1 : 1) * (340 + Math.random() * 380))}deg`);
      fxLayer.appendChild(cf);
      setTimeout(() => cf.remove(), 3800);
    }
    // Zafer dalgası
    const sw = document.createElement("div");
    sw.className = "fx-shockwave";
    sw.style.setProperty("--sw-color", "rgba(163,230,53,.75)");
    fxLayer.appendChild(sw);
    setTimeout(() => sw.remove(), 1050);
  } else if (tone === "loss") {
    wrap.classList.add("fx-loss-shake");
    const vig = document.createElement("div");
    vig.className = "fx-loss-vignette";
    fxLayer.appendChild(vig);
    setTimeout(() => vig.remove(), 1500);
  } else {
    wrap.classList.add("fx-draw-glow");
    const swColor = code === "abort" ? "rgba(156,163,175,.65)" : "rgba(252,211,77,.75)";
    for (let i = 0; i < 2; i++) {
      const sw = document.createElement("div");
      sw.className = "fx-shockwave";
      sw.style.setProperty("--sw-color", swColor);
      sw.style.setProperty("--delay", `${i * 0.22}s`);
      fxLayer.appendChild(sw);
      setTimeout(() => sw.remove(), 1300);
    }
  }
}

function showResultOverlay(meta) {
  const overlay = document.getElementById("resultOverlay");
  const card = document.getElementById("resultCard");
  if (!overlay || !card || !meta) return;

  const cardTone = meta.code === "abort" ? "abort" : meta.tone;
  card.className = "result-card " + cardTone;
  document.getElementById("resultIconWrap").innerHTML = resultIconSvg(meta.tone, meta.code);
  document.getElementById("resultTitle").textContent =
    meta.tone === "win" ? "Kazandın!" :
    meta.tone === "loss" ? "Kaybettin" :
    meta.code === "abort" ? "Oyun İptal" : meta.outcome;
  document.getElementById("resultReason").textContent = meta.reason;
  document.getElementById("resultScorePill").textContent = meta.scoreStr;

  overlay.classList.add("show");
  resultOverlayDismissed = false;
  updateResultReopenButton();
}

function hideResultOverlay(markDismissed = true) {
  const overlay = document.getElementById("resultOverlay");
  if (overlay) overlay.classList.remove("show");
  if (markDismissed) resultOverlayDismissed = true;
  updateResultReopenButton();
}

function clearGameOverVisuals() {
  currentGameOverMeta = null;
  resultOverlayDismissed = false;
  lastGameOverFxKey = "";
  hideResultOverlay(false);
  const wrap = document.getElementById("boardWrap");
  if (wrap) wrap.classList.remove("fx-win-glow", "fx-loss-shake", "fx-draw-glow");
  const topRow = document.getElementById("topPlayerRow");
  const botRow = document.getElementById("botPlayerRow");
  if (topRow) topRow.classList.remove("winner-row", "loser-row");
  if (botRow) botRow.classList.remove("winner-row", "loser-row");
  updateResultReopenButton();
}

function updateResultReopenButton() {
  const btn = document.getElementById("resultReopenBtn");
  if (!btn) return;
  if (currentGameOverMeta && resultOverlayDismissed) {
    btn.className = "result-reopen-btn show " + (currentGameOverMeta.tone || "draw");
    btn.textContent = currentGameOverMeta.tone === "win" ? "🏆 Sonuç" : (currentGameOverMeta.tone === "loss" ? "✖ Sonuç" : "½ Sonuç");
  } else {
    btn.className = "result-reopen-btn";
  }
}

function applyKingOutcomeDecorations(piecesLayer, pieces, isFinalPly, s) {
  if (!isFinalPly || !currentGameOverMeta || !s || !s.game_over) return;
  const meta = currentGameOverMeta;
  const serverBlack = s.orientation === "black";
  const myKingSym = serverBlack ? "k" : "K";
  const oppKingSym = serverBlack ? "K" : "k";

  let winKingSym = "";
  let loseKingSym = "";
  if (meta.tone === "win") {
    winKingSym = myKingSym;
    loseKingSym = oppKingSym;
  } else if (meta.tone === "loss") {
    winKingSym = oppKingSym;
    loseKingSym = myKingSym;
  }

  const loseBadgeMap = {
    checkmate: "#",
    resign: "🏳",
    timeout: "⏱",
    abandon: "⚡"
  };
  const loseBadgeTxt = loseBadgeMap[meta.code] || "✕";

  for (const slot of piecesLayer.querySelectorAll(".piece-slot")) {
    const sym = slot.dataset.piece || "";
    if (sym !== "K" && sym !== "k") continue;

    if (meta.tone === "win" || meta.tone === "loss") {
      if (sym === winKingSym) {
        slot.classList.add("king-victor");
        const b = document.createElement("span");
        b.className = "king-badge win";
        b.textContent = "👑";
        slot.appendChild(b);
      } else if (sym === loseKingSym) {
        if (meta.code === "checkmate" || meta.code === "resign") {
          slot.classList.add("king-defeated");
        }
        const b = document.createElement("span");
        b.className = "king-badge loss";
        b.textContent = loseBadgeTxt;
        slot.appendChild(b);
      }
    } else if (meta.code !== "abort") {
      const b = document.createElement("span");
      b.className = "king-badge draw";
      b.textContent = "½";
      slot.appendChild(b);
    }
  }
}


// ===================== CANLI KONTROL MENÜSÜ (ŞİFRE KORUMALI) =====================

let controlToken = "";
try {
  controlToken = localStorage.getItem("chess_panel_control_token") || localStorage.getItem("chess_panel_token") || "";
} catch (e) {}
const _urlK = new URLSearchParams(window.location.search).get("k");
if (_urlK) {
  controlToken = _urlK;
  try { localStorage.setItem("chess_panel_control_token", _urlK); } catch (e) {}
}

let controlDrawerOpen = false;
let controlUnlocked = false;
let controlRequirePwd = true;
let lastSyncedConfigVer = -1;
let stopArmedUntil = 0;
let stopArmTimer = null;

function getApiBase() {
  if (typeof activeTunnelUrl === "string") {
    return activeTunnelUrl;
  }
  return "";
}

function setCtrlMsg(text, tone = "") {
  const el = document.getElementById("ctrlMsg");
  if (!el) return;
  el.textContent = text || "";
  el.className = "ctrl-msg" + (tone ? (" " + tone) : "");
}

function updateControlLockUI() {
  const lockView = document.getElementById("ctrlLockView");
  const formView = document.getElementById("ctrlFormView");
  const lockBtn = document.getElementById("ctrlLockBtn");
  if (!lockView || !formView) return;

  const canShowForm = !controlRequirePwd || controlUnlocked;
  lockView.style.display = canShowForm ? "none" : "flex";
  formView.style.display = canShowForm ? "flex" : "none";
  if (lockBtn) {
    lockBtn.style.display = (controlRequirePwd && controlUnlocked) ? "inline-flex" : "none";
  }
}

function populateControlFields(s, force = false) {
  if (!s) return;
  const ver = Number(s.config_version || 0);
  const accEl = document.getElementById("ctrlAcc");
  const tcEl = document.getElementById("ctrlTc");
  const minEl = document.getElementById("ctrlMinThink");
  const maxEl = document.getElementById("ctrlMaxThink");
  const gamesValEl = document.getElementById("ctrlGamesVal");
  const pauseBtn = document.getElementById("ctrlPauseBtn");
  const stopAfterBtn = document.getElementById("ctrlStopAfterBtn");

  if (gamesValEl) {
    const curG = s.game_idx || 0;
    const maxG = s.max_games || 1;
    gamesValEl.textContent = `${curG} / ${maxG} maç`;
  }
  if (stopAfterBtn) {
    const curG = Math.max(1, s.game_idx || 1);
    const maxG = s.max_games || 1;
    stopAfterBtn.disabled = (maxG <= curG);
  }
  if (pauseBtn) {
    const isPaused = Boolean(s.paused);
    pauseBtn.textContent = isPaused ? "▶ Devam Et" : "⏸ Duraklat";
    pauseBtn.className = isPaused ? "ctrl-btn primary" : "ctrl-btn warn";
  }

  if (!force && ver === lastSyncedConfigVer) return;
  lastSyncedConfigVer = ver;

  const activeEl = document.activeElement;
  if (accEl && activeEl !== accEl && s.accuracy_profile) {
    accEl.value = s.accuracy_profile;
  }
  if (tcEl && activeEl !== tcEl && s.time_control) {
    tcEl.value = s.time_control;
  }
  if (minEl && activeEl !== minEl && typeof s.min_think_sec === "number") {
    minEl.value = s.min_think_sec.toFixed(1);
  }
  if (maxEl && activeEl !== maxEl && typeof s.max_think_sec === "number") {
    maxEl.value = s.max_think_sec.toFixed(1);
  }
}

function syncControlPanelFromState(s) {
  if (!s) return;
  if (typeof s.controls_require_password === "boolean") {
    controlRequirePwd = s.controls_require_password;
  }
  updateControlLockUI();
  populateControlFields(s, false);
}

async function sendControlRequest(payload) {
  const base = getApiBase();
  if (typeof activeTunnelUrl === "string" && !base) {
    setCtrlMsg("Bot çevrimdışı — bağlantı kurulunca ayar yapılabilir.", "err");
    return null;
  }

  const headers = { "Content-Type": "application/json" };
  if (controlToken) headers["X-Panel-Token"] = controlToken;
  if (base && base.includes("pinggy")) headers["X-Pinggy-No-Screen"] = "1";

  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), 7000);
  try {
    const res = await fetch(base + "/control", {
      method: "POST",
      headers,
      body: JSON.stringify(payload),
      cache: "no-store",
      signal: ctrl.signal
    });
    clearTimeout(timer);
    let data = {};
    try { data = await res.json(); } catch (e) {}

    if (res.status === 401 || res.status === 403) {
      controlUnlocked = false;
      updateControlLockUI();
      setCtrlMsg(data.error || "Panel şifresi hatalı!", "err");
      return null;
    }
    if (!res.ok || data.ok === false) {
      setCtrlMsg(data.error || ("İstek başarısız (HTTP " + res.status + ")"), "err");
      return null;
    }
    return data;
  } catch (e) {
    clearTimeout(timer);
    setCtrlMsg("Sunucuya ulaşılamadı, tekrar deneyin.", "err");
    return null;
  }
}

async function tryUnlockWithToken(tok, silent = false) {
  const clean = (tok || "").trim();
  if (!clean) {
    if (!silent) setCtrlMsg("Lütfen şifreyi girin.", "err");
    return false;
  }
  controlToken = clean;
  if (!silent) setCtrlMsg("Şifre doğrulanıyor...");
  const resp = await sendControlRequest({ action: "auth" });
  if (resp && resp.ok) {
    controlUnlocked = true;
    try { localStorage.setItem("chess_panel_control_token", clean); } catch (e) {}
    const inp = document.getElementById("ctrlPwdInput");
    if (inp) inp.value = "";
    updateControlLockUI();
    populateControlFields(latestState, true);
    setCtrlMsg(silent ? "" : "Kontrol kilidi açıldı.", silent ? "" : "ok");
    return true;
  }
  if (silent) {
    setCtrlMsg("");
  }
  return false;
}

function initControlMenu() {
  const toggleBtn = document.getElementById("ctrlToggleBtn");
  const drawer = document.getElementById("ctrlDrawer");
  if (!toggleBtn || !drawer) return;

  toggleBtn.addEventListener("click", async () => {
    controlDrawerOpen = !controlDrawerOpen;
    drawer.classList.toggle("open", controlDrawerOpen);
    toggleBtn.classList.toggle("active", controlDrawerOpen);
    if (controlDrawerOpen) {
      updateControlLockUI();
      populateControlFields(latestState, true);
      if (controlRequirePwd && !controlUnlocked && controlToken && (! (typeof activeTunnelUrl === "string") || activeTunnelUrl)) {
        await tryUnlockWithToken(controlToken, true);
      }
    }
  });

  const unlockBtn = document.getElementById("ctrlUnlockBtn");
  const pwdInput = document.getElementById("ctrlPwdInput");
  if (unlockBtn && pwdInput) {
    unlockBtn.addEventListener("click", () => tryUnlockWithToken(pwdInput.value, false));
    pwdInput.addEventListener("keydown", (ev) => {
      if (ev.key === "Enter") {
        ev.preventDefault();
        tryUnlockWithToken(pwdInput.value, false);
      }
    });
  }

  const lockBtn = document.getElementById("ctrlLockBtn");
  if (lockBtn) {
    lockBtn.addEventListener("click", () => {
      controlUnlocked = false;
      controlToken = "";
      try {
        localStorage.removeItem("chess_panel_control_token");
        localStorage.removeItem("chess_panel_token");
      } catch (e) {}
      updateControlLockUI();
      setCtrlMsg("Kontroller kilitlendi.");
    });
  }

  const applyBtn = document.getElementById("ctrlApplyBtn");
  if (applyBtn) {
    applyBtn.addEventListener("click", async () => {
      const acc = document.getElementById("ctrlAcc").value;
      const tc = document.getElementById("ctrlTc").value;
      const minT = parseFloat(document.getElementById("ctrlMinThink").value.replace(",", "."));
      const maxT = parseFloat(document.getElementById("ctrlMaxThink").value.replace(",", "."));
      if (Number.isNaN(minT) || Number.isNaN(maxT) || minT < 0 || maxT < 0) {
        setCtrlMsg("Geçerli düşünme süresi girin.", "err");
        return;
      }
      setCtrlMsg("Ayarlar gönderiliyor...");
      const resp = await sendControlRequest({
        action: "update",
        accuracy_profile: acc,
        time_control: tc,
        min_think_sec: minT,
        max_think_sec: maxT
      });
      if (resp && resp.ok) {
        setCtrlMsg("✓ Ayarlar güncellendi (bir sonraki hamlede geçerli).", "ok");
        if (resp.state) render(resp.state);
      }
    });
  }

  const minusBtn = document.getElementById("ctrlGamesMinus");
  const plusBtn = document.getElementById("ctrlGamesPlus");
  const stopAfterBtn = document.getElementById("ctrlStopAfterBtn");
  if (minusBtn) {
    minusBtn.addEventListener("click", async () => {
      const resp = await sendControlRequest({ action: "update", delta_games: -1 });
      if (resp && resp.ok) {
        setCtrlMsg(`✓ Toplam maç hedefi: ${resp.max_games}`, "ok");
        if (resp.state) render(resp.state);
      }
    });
  }
  if (plusBtn) {
    plusBtn.addEventListener("click", async () => {
      const resp = await sendControlRequest({ action: "update", delta_games: 1 });
      if (resp && resp.ok) {
        setCtrlMsg(`✓ Toplam maç hedefi: ${resp.max_games}`, "ok");
        if (resp.state) render(resp.state);
      }
    });
  }
  if (stopAfterBtn) {
    stopAfterBtn.addEventListener("click", async () => {
      const resp = await sendControlRequest({ action: "update", stop_after_game: true });
      if (resp && resp.ok) {
        setCtrlMsg("✓ Bu maç bitince bot duracak.", "ok");
        if (resp.state) render(resp.state);
      }
    });
  }

  const pauseBtn = document.getElementById("ctrlPauseBtn");
  if (pauseBtn) {
    pauseBtn.addEventListener("click", async () => {
      const nextPaused = !(latestState && latestState.paused);
      const resp = await sendControlRequest({ action: "update", paused: nextPaused });
      if (resp && resp.ok) {
        setCtrlMsg(nextPaused ? "⏸ Bot duraklatıldı." : "▶ Bot devam ediyor.", "ok");
        if (resp.state) render(resp.state);
      }
    });
  }

  const stopNowBtn = document.getElementById("ctrlStopNowBtn");
  if (stopNowBtn) {
    stopNowBtn.addEventListener("click", async () => {
      const now = Date.now();
      if (now > stopArmedUntil) {
        stopArmedUntil = now + 4500;
        stopNowBtn.classList.add("armed");
        stopNowBtn.textContent = "Emin misin? Tekrar bas";
        if (stopArmTimer) clearTimeout(stopArmTimer);
        stopArmTimer = setTimeout(() => {
          stopArmedUntil = 0;
          stopNowBtn.classList.remove("armed");
          stopNowBtn.textContent = "⏹ Botu Durdur";
        }, 4600);
        return;
      }
      stopArmedUntil = 0;
      if (stopArmTimer) clearTimeout(stopArmTimer);
      stopNowBtn.classList.remove("armed");
      stopNowBtn.textContent = "⏹ Durduruluyor...";
      const resp = await sendControlRequest({ action: "update", stop_now: true });
      if (resp && resp.ok) {
        setCtrlMsg("✓ Durdurma komutu gönderildi, bot kapanıyor...", "ok");
      }
      stopNowBtn.textContent = "⏹ Botu Durdur";
    });
  }

  updateControlLockUI();
}


let lastStateRev = 0;
async function poll() {
  try {
    const res = await fetch(`/state.json?since=${lastStateRev}&t=${Date.now()}`, { cache: "no-store" });
    if (!res.ok) throw new Error("HTTP " + res.status);
    const data = await res.json();
    if (data && data.unchanged) {
      if (typeof data.rev === "number") lastStateRev = data.rev;
      document.getElementById("dot").className = "dot live";
    } else if (data) {
      if (typeof data.rev === "number") lastStateRev = data.rev;
      render(data);
    }
    setTimeout(poll, document.hidden ? 1800 : 750);
  } catch (e) {
    lastStateRev = 0;
    document.getElementById("dot").className = "dot off";
    document.getElementById("statusText").textContent = "Bağlantı bekleniyor...";
    setTimeout(poll, 1500);
  }
}

// ===================== AKICI YEREL SAAT İNTERPOLASYONU =====================
const SmoothClock = (() => {
  const st = {
    mySec: null, oppSec: null,
    myMs: 0, oppMs: 0,
    myTenths: false, oppTenths: false,
    started: false, initMy: null, initOpp: null,
    lastTurn: "", lastGameSig: ""
  };

  function syncFromState(s) {
    if (!s) return;
    const now = Date.now();
    const gSig = `${s.game_idx || 0}|${s.game_url || ""}`;
    const isNew = Boolean(st.lastGameSig && gSig !== st.lastGameSig);
    st.lastGameSig = gSig;
    if (isNew) {
      st.mySec = null; st.oppSec = null; st.myMs = 0; st.oppMs = 0;
      st.started = false; st.initMy = null; st.initOpp = null; st.lastTurn = "";
    }
    const myStr = s.my_clock || "--:--";
    const oppStr = s.opp_clock || "--:--";
    const srvMy = (typeof s.my_clock_sec === "number") ? s.my_clock_sec : parseClockSeconds(myStr);
    const srvOpp = (typeof s.opp_clock_sec === "number") ? s.opp_clock_sec : parseClockSeconds(oppStr);
    st.myTenths = String(myStr).includes(".");
    st.oppTenths = String(oppStr).includes(".");

    if (srvMy !== null && st.initMy === null) st.initMy = srvMy;
    if (srvOpp !== null && st.initOpp === null) st.initOpp = srvOpp;
    if (s.clock_running || (Array.isArray(s.moves_san) && s.moves_san.length >= 2) ||
        (srvMy !== null && st.initMy !== null && srvMy < st.initMy - 0.05) ||
        (srvOpp !== null && st.initOpp !== null && srvOpp < st.initOpp - 0.05)) {
      st.started = true;
    }

    const serverBlack = s.orientation === "black";
    const turn = s.turn || "white";
    const myTurn = (serverBlack && turn === "black") || (!serverBlack && turn === "white");
    const turnChanged = Boolean(st.lastTurn && st.lastTurn !== turn);
    st.lastTurn = turn;

    const liveTicking = !s.game_over && !s.paused && st.started;

    function syncOne(isMine, srv) {
      const prev = isMine ? st.mySec : st.oppSec;
      const prevMs = isMine ? st.myMs : st.oppMs;
      const running = liveTicking && (isMine ? myTurn : !myTurn);
      let nextSec = srv;
      let nextMs = now;
      if (srv === null) {
        nextSec = null;
      } else if (prev !== null && !isNew && !turnChanged && running) {
        const local = Math.max(0, prev - (now - prevMs) / 1000.0);
        if (srv < local - 0.15 || srv > local + 2.0) {
          nextSec = srv; nextMs = now;
        } else {
          nextSec = prev; nextMs = prevMs;
        }
      }
      if (isMine) { st.mySec = nextSec; st.myMs = nextMs; }
      else { st.oppSec = nextSec; st.oppMs = nextMs; }
    }
    syncOne(true, srvMy);
    syncOne(false, srvOpp);
  }

  function currentSec(isMine, s) {
    const base = isMine ? st.mySec : st.oppSec;
    if (base === null) return null;
    if (!s || s.game_over || s.paused || !st.started) return base;
    const serverBlack = s.orientation === "black";
    const turn = s.turn || "white";
    const myTurn = (serverBlack && turn === "black") || (!serverBlack && turn === "white");
    const running = isMine ? myTurn : !myTurn;
    if (!running) return base;
    const anchorMs = isMine ? st.myMs : st.oppMs;
    return Math.max(0, base - (Date.now() - anchorMs) / 1000.0);
  }

  function fmt(sec, fallback, showTenths) {
    if (sec === null || Number.isNaN(sec)) return fallback || "--:--";
    if (sec <= 0) return showTenths ? "0:00.0" : "0:00";
    if (sec < 10 || (showTenths && sec < 20)) {
      const whole = Math.floor(sec);
      const tenths = Math.floor((sec - whole) * 10);
      const m = Math.floor(whole / 60);
      const s = whole % 60;
      return `${m}:${String(s).padStart(2, "0")}.${tenths}`;
    }
    const ceiled = Math.ceil(sec);
    const m = Math.floor(ceiled / 60);
    const s = ceiled % 60;
    return `${m}:${String(s).padStart(2, "0")}`;
  }

  function paint() {
    const s = latestState;
    if (!s) return;
    const serverBlack = s.orientation === "black";
    const effectiveBlack = userFlipped ? !serverBlack : serverBlack;
    const swapped = effectiveBlack !== serverBlack;
    const isOver = Boolean(s.game_over);
    const turn = s.turn || "white";
    const myTurn = (serverBlack && turn === "black") || (!serverBlack && turn === "white");

    const myS = currentSec(true, s);
    const oppS = currentSec(false, s);
    const topSec = swapped ? myS : oppS;
    const botSec = swapped ? oppS : myS;
    const topStr = fmt(topSec, swapped ? s.my_clock : s.opp_clock, swapped ? st.myTenths : st.oppTenths);
    const botStr = fmt(botSec, swapped ? s.opp_clock : s.my_clock, swapped ? st.oppTenths : st.myTenths);
    const topActive = !isOver && (swapped ? myTurn : !myTurn);
    const botActive = !isOver && (swapped ? !myTurn : myTurn);

    const topEl = document.getElementById("topClock");
    const botEl = document.getElementById("botClock");
    if (topEl) {
      topEl.textContent = topStr;
      topEl.classList.toggle("low", !isOver && topSec !== null && topSec < 30 && topSec >= 15);
      topEl.classList.toggle("critical", !isOver && topSec !== null && topSec < 15 && topActive);
    }
    if (botEl) {
      botEl.textContent = botStr;
      botEl.classList.toggle("low", !isOver && botSec !== null && botSec < 30 && botSec >= 15);
      botEl.classList.toggle("critical", !isOver && botSec !== null && botSec < 15 && botActive);
    }
  }

  setInterval(paint, 200);
  return { syncFromState, paint };
})();

initControls();
initControlMenu();
poll();

</script>
</body>
</html>
"""


class LiveDashboard:
    """Botun durumunu bellekte tutar; otomatik yeniden bağlanan (watchdog) tünel ile yayınlar."""

    VALID_ACCURACY_PROFILES = ("60-70", "70-80", "80-90", "90-95", "99 (Tam Güç)")
    VALID_TIME_CONTROLS = ("10+0", "10+5", "5+0", "5+3", "3+0", "3+2")

    def __init__(self, port: int = 6080):
        self.port = port
        # İzleme herkese açıktır; şifre yalnızca kontrol menüsünden ayar değiştirmek için istenir.
        self._ephemeral_control_token = False
        if PANEL_TOKEN_ENV.lower() in ("none", "off", "0", "false"):
            self.control_token = ""
        elif PANEL_TOKEN_ENV:
            self.control_token = PANEL_TOKEN_ENV
        else:
            self.control_token = "".join(secrets.choice(string.ascii_letters + string.digits) for _ in range(10))
            self._ephemeral_control_token = True

        self.lock = threading.Lock()
        self._rev_cond = threading.Condition(self.lock)
        self._tunnel_lock = threading.Lock()
        self._stop_event = threading.Event()
        self.server: ThreadingHTTPServer | None = None
        self.tunnel_proc: subprocess.Popen | None = None
        self.backup_tunnel_proc: subprocess.Popen | None = None
        self.active_url: str = ""
        self.backup_url: str = ""
        self.state_rev: int = 1
        self._cached_rev: int = -1
        self._cached_json: bytes = b"{}"
        self._cached_gzip: bytes = b""
        self._watchdog_thread: threading.Thread | None = None
        self.state = {
            "rev": 1,
            "site": SITE,
            "game_mode": GAME_MODE,
            "friend_target": FRIEND_TARGET,
            "friendly_rated": FRIENDLY_RATED,
            "status": "Başlatılıyor...",
            "status_tone": "",
            "game_idx": 0,
            "max_games": MAX_GAMES,
            "wins": 0,
            "draws": 0,
            "losses": 0,
            "accuracy_profile": ACCURACY_PROFILE,
            "time_control": TIME_CONTROL,
            "min_think_sec": round(MIN_THINK_SEC, 2),
            "max_think_sec": round(MAX_THINK_SEC, 2),
            "paused": False,
            "stop_requested": False,
            "controls_require_password": bool(self.control_token),
            "fcm_enabled": bool(FCM_SERVICE_ACCOUNT_JSON),
            "account_id": ACCOUNT_ID or "default",
            "last_error": None,
            "private_view": bool(PRIVATE_VIEW and self.control_token),
            "quota_used": 0,
            "quota_limit": WEEKLY_GAME_LIMIT,
            "config_version": 1,
            "game_url": "",
            "fen": chess.STARTING_FEN,
            "orientation": "white",
            "turn": "white",
            "last_move": "",
            "in_check_sq": "",
            "moves_san": [],
            "history": [{
                "fen": chess.STARTING_BOARD_FEN,
                "uci": "",
                "san": "",
                "check": "",
                "cap": "",
                "cap_sq": "",
                "castle": False,
                "promo": False,
            }],
            "game_over": False,
            "game_over_outcome": "",
            "game_over_reason": "",
            "game_over_reason_code": "",
            "game_over_tone": "",
            "game_over_id": 0,
            "last_result": None,
            "eval_white_pct": 50.0,
            "eval_text": "0.0",
            "my_name": "",
            "my_rating": "",
            "opp_name": "",
            "opp_rating": "",
            "my_clock": "--:--",
            "opp_clock": "--:--",
            "my_clock_sec": None,
            "opp_clock_sec": None,
            "clock_running": False,
            "last_move_meta": "--",
            "logs": [],
        }

    def get_config(self, key: str, default=None):
        with self.lock:
            return self.state.get(key, default)

    def is_paused(self) -> bool:
        with self.lock:
            return bool(self.state.get("paused", False))

    def is_stop_requested(self) -> bool:
        with self.lock:
            return bool(self.state.get("stop_requested", False))

    def apply_control_update(self, body: dict) -> dict:
        changes: list[str] = []
        with self.lock:
            if "accuracy_profile" in body:
                acc = str(body.get("accuracy_profile") or "").strip()
                if acc in self.VALID_ACCURACY_PROFILES:
                    if acc != self.state["accuracy_profile"]:
                        self.state["accuracy_profile"] = acc
                        changes.append(f"Doğruluk=%{acc}")

            if "time_control" in body:
                tc = str(body.get("time_control") or "").strip()
                if tc in self.VALID_TIME_CONTROLS:
                    if tc != self.state["time_control"]:
                        self.state["time_control"] = tc
                        changes.append(f"Süre={tc}")

            if "min_think_sec" in body or "max_think_sec" in body:
                cur_min = float(self.state["min_think_sec"])
                cur_max = float(self.state["max_think_sec"])
                try:
                    if "min_think_sec" in body:
                        cur_min = max(0.2, min(30.0, float(body["min_think_sec"])))
                    if "max_think_sec" in body:
                        cur_max = max(0.2, min(30.0, float(body["max_think_sec"])))
                except (TypeError, ValueError):
                    pass
                if cur_max < cur_min:
                    cur_min, cur_max = cur_max, cur_min
                cur_min = round(cur_min, 2)
                cur_max = round(cur_max, 2)
                if cur_min != self.state["min_think_sec"] or cur_max != self.state["max_think_sec"]:
                    self.state["min_think_sec"] = cur_min
                    self.state["max_think_sec"] = cur_max
                    changes.append(f"Düşünme={cur_min:.1f}-{cur_max:.1f}s")

            cur_game = max(1, int(self.state.get("game_idx") or 1))
            if body.get("stop_after_game"):
                if self.state["max_games"] != cur_game:
                    self.state["max_games"] = cur_game
                    changes.append(f"Son maç ({cur_game})")
            elif "delta_games" in body or "max_games" in body:
                quota_cap = 50
                if not QUOTA.exempt and QUOTA.limit > 0:
                    # Mevcut maç dahil toplam oynanabilecek üst sınır
                    quota_cap = max(cur_game, cur_game + max(0, QUOTA.remaining - 1))
                try:
                    if "delta_games" in body:
                        delta = int(body["delta_games"])
                        target_max = int(self.state["max_games"]) + delta
                    else:
                        target_max = int(body["max_games"])
                    new_max = max(cur_game, min(quota_cap, target_max))
                    if new_max != self.state["max_games"]:
                        self.state["max_games"] = new_max
                        changes.append(f"Maç={new_max}")
                except (TypeError, ValueError):
                    pass

            if "paused" in body:
                new_paused = bool(body["paused"])
                if new_paused != self.state["paused"]:
                    self.state["paused"] = new_paused
                    changes.append("Duraklatıldı" if new_paused else "Devam ettirildi")

            if body.get("stop_now"):
                self.state["stop_requested"] = True
                self.state["paused"] = False
                self.state["status"] = "Panelden durdurma istendi..."
                self.state["status_tone"] = "draw"
                changes.append("Acil durdurma")

            self.state["config_version"] = int(self.state.get("config_version", 1)) + 1
            self.state_rev += 1
            self.state["rev"] = self.state_rev
            self._rev_cond.notify_all()
            snapshot = dict(self.state)
            max_g = self.state["max_games"]

        if changes:
            msg = "[*] Panel komutu: " + ", ".join(changes)
            print(msg, flush=True)
            self.add_log(msg)
            snapshot["logs"] = list(self.state["logs"])

        return {"ok": True, "max_games": max_g, "changes": changes, "state": snapshot}

    def add_log(self, msg: str):
        ts = time.strftime("%H:%M:%S")
        with self.lock:
            logs = self.state["logs"]
            logs.append(f"[{ts}] {msg}")
            if len(logs) > 30:
                del logs[:-30]
            self.state_rev += 1
            self.state["rev"] = self.state_rev
            self._rev_cond.notify_all()

    def update(self, **kwargs):
        with self.lock:
            changed = False
            for k, v in kwargs.items():
                if self.state.get(k) != v:
                    self.state[k] = v
                    changed = True
            if changed:
                self.state_rev += 1
                self.state["rev"] = self.state_rev
                self._rev_cond.notify_all()

    def record_outcome(self, outcome: str):
        with self.lock:
            if outcome == "Kazandın":
                self.state["wins"] += 1
            elif outcome == "Kaybettin":
                self.state["losses"] += 1
            elif outcome == "Berabere":
                self.state["draws"] += 1
            self.state_rev += 1
            self.state["rev"] = self.state_rev
            self._rev_cond.notify_all()

    def wait_for_change(self, since_rev: int, timeout_sec: float = 3.0) -> int:
        timeout_sec = max(0.0, min(6.0, float(timeout_sec)))
        deadline = time.monotonic() + timeout_sec
        with self._rev_cond:
            while self.state_rev == since_rev and not self._stop_event.is_set():
                rem = deadline - time.monotonic()
                if rem <= 0:
                    break
                self._rev_cond.wait(timeout=min(rem, 0.5))
            return self.state_rev

    def _get_state_bytes(self, want_gzip: bool = False) -> tuple[int, bytes, bool]:
        with self.lock:
            rev = self.state_rev
            if rev != self._cached_rev:
                raw = json.dumps(self.state, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
                self._cached_json = raw
                self._cached_gzip = gzip.compress(raw, compresslevel=5) if len(raw) > 256 else b""
                self._cached_rev = rev
            if want_gzip and self._cached_gzip:
                return rev, self._cached_gzip, True
            return rev, self._cached_json, False

    def _replay_moves_to_history(self, start_board: chess.Board, moves: list[chess.Move]) -> tuple[list[str], list[dict]]:
        tmp = start_board.copy(stack=False)
        k_sq0 = tmp.king(tmp.turn)
        chk0 = chess.square_name(k_sq0) if (tmp.is_check() and k_sq0 is not None) else ""
        hist = [{
            "fen": tmp.board_fen(),
            "uci": "",
            "san": "",
            "check": chk0,
            "cap": "",
            "cap_sq": "",
            "castle": False,
            "promo": False,
        }]
        san_out: list[str] = []
        for m in moves:
            try:
                san_clean = tmp.san(m)
                cap_sym = ""
                cap_sq_name = ""
                if tmp.is_capture(m):
                    if tmp.is_en_passant(m):
                        ep_sq = chess.square(chess.square_file(m.to_square), chess.square_rank(m.from_square))
                        cap_p = tmp.piece_at(ep_sq)
                        cap_sym = cap_p.symbol() if cap_p else ("p" if tmp.turn == chess.WHITE else "P")
                        cap_sq_name = chess.square_name(ep_sq)
                    else:
                        cap_p = tmp.piece_at(m.to_square)
                        cap_sym = cap_p.symbol() if cap_p else ""
                        cap_sq_name = chess.square_name(m.to_square)
                is_castle = tmp.is_castling(m)
                is_promo = m.promotion is not None
                tmp.push(m)
                k_sq = tmp.king(tmp.turn)
                chk = chess.square_name(k_sq) if (tmp.is_check() and k_sq is not None) else ""
                san_out.append(san_clean)
                hist.append({
                    "fen": tmp.board_fen(),
                    "uci": m.uci(),
                    "san": san_clean,
                    "check": chk,
                    "cap": cap_sym,
                    "cap_sq": cap_sq_name,
                    "castle": is_castle,
                    "promo": is_promo,
                })
            except Exception:
                break
        return san_out, hist

    def _build_history_from_board(
        self, board: chess.Board, override_san_list: list[str] | None = None
    ) -> tuple[list[str], list[dict]]:
        # 1) Öncelik: siteden gelen tam SAN listesi mevcut tahtayla eşleşiyorsa baştan sona eksiksiz geçmiş üret
        if override_san_list:
            tmp = chess.Board()
            parsed_moves: list[chess.Move] = []
            ok = True
            for raw in override_san_list:
                s = (raw or "").strip()
                if not s:
                    continue
                s = s.replace("0-0-0", "O-O-O").replace("0-0", "O-O")
                s = re.sub(r"[!?†‡]+$", "", s)
                try:
                    m = tmp.parse_san(s)
                    parsed_moves.append(m)
                    tmp.push(m)
                except Exception:
                    ok = False
                    break
            if ok and tmp.board_fen() == board.board_fen():
                return self._replay_moves_to_history(chess.Board(), parsed_moves)

        # 2) board.root() + board.move_stack üzerinden tam geçmiş üret
        san_out, hist = self._replay_moves_to_history(board.root(), list(board.move_stack))
        if override_san_list and len(override_san_list) > len(san_out):
            return list(override_san_list), hist
        return san_out, hist

    def reset_board_history(self):
        with self.lock:
            self.state["fen"] = chess.STARTING_FEN
            self.state["last_move"] = ""
            self.state["in_check_sq"] = ""
            self.state["moves_san"] = []
            self.state["game_over"] = False
            self.state["game_over_outcome"] = ""
            self.state["game_over_reason"] = ""
            self.state["game_over_reason_code"] = ""
            self.state["game_over_tone"] = ""
            self.state["my_clock_sec"] = None
            self.state["opp_clock_sec"] = None
            self.state["clock_running"] = False
            self.state["history"] = [{
                "fen": chess.STARTING_BOARD_FEN,
                "uci": "",
                "san": "",
                "check": "",
                "cap": "",
                "cap_sq": "",
                "castle": False,
                "promo": False,
            }]
            self.state_rev += 1
            self.state["rev"] = self.state_rev
            self._rev_cond.notify_all()

    def update_board(
        self,
        board: chess.Board,
        orientation: str,
        eval_cp_white: int | None = None,
        mate_white: int | None = None,
        override_san_list: list[str] | None = None,
    ):
        san_list, hist = self._build_history_from_board(board, override_san_list)

        # DOM kurtarma sonrası move_stack sıfırlandıysa önceki hamle geçmişini kaybetmeden yeni konumu ekle
        if len(hist) == 1 and hist[0]["fen"] != chess.STARTING_BOARD_FEN:
            with self.lock:
                prev_hist = list(self.state.get("history") or [])
            if len(prev_hist) > 1:
                if prev_hist[-1].get("fen") != hist[0]["fen"]:
                    prev_hist.append(hist[0])
                hist = prev_hist

        last_move = board.peek().uci() if board.move_stack else (hist[-1].get("uci", "") if hist else "")
        king_sq = board.king(board.turn)
        check_sq = chess.square_name(king_sq) if (board.is_check() and king_sq is not None) else ""

        updates = {
            "fen": board.fen(),
            "orientation": orientation,
            "turn": "white" if board.turn == chess.WHITE else "black",
            "last_move": last_move,
            "in_check_sq": check_sq,
            "moves_san": san_list,
            "history": hist,
        }

        if mate_white is not None:
            sign = "+" if mate_white > 0 else "-"
            updates["eval_text"] = f"{sign}M{abs(mate_white)}"
            updates["eval_white_pct"] = 98.0 if mate_white > 0 else 2.0
        elif eval_cp_white is not None:
            updates["eval_text"] = f"{eval_cp_white / 100.0:+.1f}"
            updates["eval_white_pct"] = 50.0 + 50.0 * math.tanh(eval_cp_white / 450.0)

        self.update(**updates)

    def _format_public_link(self, base_url: str) -> str:
        return f"{base_url.rstrip('/')}/"

    def _check_control_token(self, provided: str) -> bool:
        if not self.control_token:
            return True
        if not provided:
            return False
        return secrets.compare_digest(str(provided).strip(), self.control_token)

    def _start_http_server(self):
        dash = self
        html_bytes = DASHBOARD_HTML.encode("utf-8")
        html_gzip = gzip.compress(html_bytes, compresslevel=5)

        class ReusableThreadingHTTPServer(ThreadingHTTPServer):
            allow_reuse_address = True
            daemon_threads = True

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def setup(self):
                super().setup()
                try:
                    self.request.settimeout(12.0)
                except Exception:
                    pass

            def log_message(self, fmt, *args):
                return

            def _send(self, code: int, content_type: str, body: bytes, is_gzip: bool = False):
                try:
                    self.send_response(code)
                    self.send_header("Content-Type", content_type)
                    self.send_header("Access-Control-Allow-Origin", "*")
                    self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
                    self.send_header("Access-Control-Allow-Headers", "Content-Type, X-Panel-Token, X-Pinggy-No-Screen")
                    self.send_header("Access-Control-Max-Age", "86400")
                    self.send_header("Cache-Control", "no-store, no-cache, must-revalidate, max-age=0")
                    if is_gzip:
                        self.send_header("Content-Encoding", "gzip")
                        self.send_header("Vary", "Accept-Encoding")
                    self.send_header("Content-Length", str(len(body)))
                    self.send_header("Connection", "close")
                    self.end_headers()
                    if body:
                        self.wfile.write(body)
                except (BrokenPipeError, ConnectionResetError, TimeoutError, OSError):
                    pass

            def _send_json(self, code: int, obj: dict):
                self._send(code, "application/json; charset=utf-8", json.dumps(obj, ensure_ascii=False).encode("utf-8"))

            def do_OPTIONS(self):
                self._send(204, "text/plain", b"")

            def do_GET(self):
                parsed = urlparse(self.path)
                ae = (self.headers.get("Accept-Encoding") or "").lower()
                want_gzip = "gzip" in ae

                if parsed.path == "/health":
                    self._send(200, "text/plain", b"ok")
                    return

                if parsed.path == "/state.json":
                    qs = parse_qs(parsed.query)
                    if PRIVATE_VIEW and dash.control_token:
                        provided = (self.headers.get("X-Panel-Token") or (qs.get("token") or qs.get("k") or [""])[0] or "").strip()
                        if not dash._check_control_token(provided):
                            self._send_json(401, {"ok": False, "error": "Canlı yayını izlemek için erişim kodu gerekli."})
                            return
                    since_raw = (qs.get("since") or [""])[0].strip()
                    wait_raw = (qs.get("wait") or [""])[0].strip()
                    wait_sec = 0.0
                    if wait_raw:
                        try:
                            wait_sec = max(0.0, min(5.0, float(wait_raw)))
                        except ValueError:
                            wait_sec = 0.0
                    if since_raw.isdigit():
                        since_val = int(since_raw)
                        with dash.lock:
                            cur_rev = dash.state_rev
                        if since_val == cur_rev and wait_sec > 0.0:
                            cur_rev = dash.wait_for_change(since_val, wait_sec)
                        if since_val == cur_rev:
                            tiny = f'{{"unchanged":true,"rev":{cur_rev}}}'.encode("utf-8")
                            self._send(200, "application/json; charset=utf-8", tiny, is_gzip=False)
                            return

                    _, payload, is_gz = dash._get_state_bytes(want_gzip=want_gzip)
                    self._send(200, "application/json; charset=utf-8", payload, is_gzip=is_gz)
                    return

                if want_gzip:
                    self._send(200, "text/html; charset=utf-8", html_gzip, is_gzip=True)
                else:
                    self._send(200, "text/html; charset=utf-8", html_bytes, is_gzip=False)

            def do_POST(self):
                parsed = urlparse(self.path)
                if parsed.path not in ("/control", "/config"):
                    self._send_json(404, {"ok": False, "error": "Not found"})
                    return

                try:
                    length = int(self.headers.get("Content-Length") or "0")
                except ValueError:
                    length = 0
                if length < 0 or length > 16384:
                    self._send_json(413, {"ok": False, "error": "Payload too large"})
                    return

                raw_body = self.rfile.read(length) if length > 0 else b"{}"
                try:
                    body = json.loads(raw_body.decode("utf-8"))
                    if not isinstance(body, dict):
                        body = {}
                except Exception:
                    self._send_json(400, {"ok": False, "error": "Geçersiz JSON"})
                    return

                provided_token = (self.headers.get("X-Panel-Token") or body.get("token") or "").strip()
                if not dash._check_control_token(provided_token):
                    self._send_json(403, {"ok": False, "error": "Panel şifresi hatalı!"})
                    return

                if body.get("action") == "auth":
                    self._send_json(200, {"ok": True, "authenticated": True})
                    return

                result = dash.apply_control_update(body)
                self._send_json(200, result)

        self.server = ReusableThreadingHTTPServer(("127.0.0.1", self.port), Handler)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def _is_local_server_alive(self) -> bool:
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{self.port}/health", timeout=3) as resp:
                return b"ok" in resp.read()
        except Exception:
            return False

    def _check_health_once(self, url: str, timeout_sec: int = 5) -> bool:
        req_headers = {"User-Agent": "Mozilla/5.0"}
        if "pinggy" in url:
            req_headers["X-Pinggy-No-Screen"] = "1"
        try:
            req = urllib.request.Request(
                f"{url.rstrip('/')}/health",
                headers=req_headers,
            )
            with urllib.request.urlopen(req, timeout=timeout_sec) as resp:
                return resp.status == 200 and (b"ok" in resp.read())
        except Exception:
            return False

    def _verify_tunnel(self, url: str, attempts: int = 8) -> bool:
        ok_streak = 0
        for _ in range(attempts):
            if self._stop_event.is_set():
                return False
            if self._check_health_once(url, timeout_sec=5):
                ok_streak += 1
                if ok_streak >= 2:
                    return True
                time.sleep(1.5)
                continue
            ok_streak = 0
            time.sleep(1.5)
        return False

    def _terminate_proc(self, proc: subprocess.Popen | None):
        if proc is None:
            return
        try:
            proc.terminate()
            proc.wait(timeout=3)
        except Exception:
            try:
                proc.kill()
            except Exception:
                pass

    def _kill_tunnel_proc(self):
        p1 = self.tunnel_proc
        p2 = self.backup_tunnel_proc
        self.tunnel_proc = None
        self.backup_tunnel_proc = None
        self._terminate_proc(p1)
        self._terminate_proc(p2)

    def _start_cloudflare_named_tunnel(self) -> str:
        if not CF_TUNNEL_TOKEN or not os.path.exists(CLOUDFLARED_PATH):
            return ""
        log_path = "/tmp/cf_named.log"
        try:
            with open(log_path, "w", encoding="utf-8") as log_file:
                proc = subprocess.Popen(
                    [
                        CLOUDFLARED_PATH, "tunnel",
                        "--no-autoupdate",
                        "--protocol", "http2",
                        "run", "--token", CF_TUNNEL_TOKEN,
                    ],
                    stdin=subprocess.DEVNULL,
                    stdout=log_file,
                    stderr=subprocess.STDOUT,
                )
        except Exception as e:
            print(f"[!] Cloudflare sabit tünel başlatılamadı: {e}", flush=True)
            return ""

        ready = False
        for _ in range(14):
            if proc.poll() is not None or self._stop_event.is_set():
                break
            try:
                with open(log_path, "r", encoding="utf-8", errors="ignore") as f:
                    content = f.read()
                if "Registered tunnel connection" in content or "Connection registered" in content:
                    ready = True
                    break
            except Exception:
                pass
            time.sleep(1.0)

        if ready or proc.poll() is None:
            self.tunnel_proc = proc
            if CF_TUNNEL_URL:
                return CF_TUNNEL_URL
            return "CLOUDFLARE_NAMED_ACTIVE"

        self._terminate_proc(proc)
        print("[!] Cloudflare sabit tünel bağlanamadı, yedek tünele geçiliyor...", flush=True)
        return ""

    def _start_serveo_static_tunnel(self) -> str:
        if not SERVEO_SUBDOMAIN:
            return ""
        clean_sub = re.sub(r"^https?://", "", SERVEO_SUBDOMAIN).split("/")[0].strip().lower()
        clean_sub = re.sub(r"\.(serveo\.net|serveousercontent\.com)$", "", clean_sub)
        clean_sub = re.sub(r"[^a-z0-9-]", "", clean_sub).strip("-")
        if not clean_sub:
            return ""

        print(f"[*] Serveo sabit alt alan adı bağlanıyor ({clean_sub})...", flush=True)
        cmd = [
            "ssh", "-T",
            "-o", "StrictHostKeyChecking=no",
            "-o", "UserKnownHostsFile=/dev/null",
            "-o", "ServerAliveInterval=20",
            "-o", "ServerAliveCountMax=3",
            "-o", "ExitOnForwardFailure=yes",
            "-o", "ConnectTimeout=10",
            "-R", f"{clean_sub}:80:127.0.0.1:{self.port}",
            "serveo.net",
        ]
        url, proc = self._try_tunnel_cmd_ex(
            cmd,
            "/tmp/serveo_panel.log",
            r"https://[a-zA-Z0-9.-]+\.(?:serveo\.net|serveousercontent\.com)",
            wait_sec=14,
            verify=True,
        )
        if url:
            self.tunnel_proc = proc
            return url
        print("[!] Serveo sabit link yanıt vermedi, yedek tünele geçiliyor...", flush=True)
        return ""

    def _try_tunnel_cmd_ex(
        self, cmd: list[str], log_path: str, url_pattern: str, wait_sec: int, verify: bool = True
    ) -> tuple[str, subprocess.Popen | None]:
        try:
            with open(log_path, "w", encoding="utf-8") as log_file:
                proc = subprocess.Popen(
                    cmd,
                    stdin=subprocess.PIPE,
                    stdout=log_file,
                    stderr=subprocess.STDOUT,
                )
        except Exception:
            return "", None

        url = ""
        for _ in range(wait_sec):
            if proc.poll() is not None or self._stop_event.is_set():
                break
            try:
                with open(log_path, "r", encoding="utf-8", errors="ignore") as f:
                    clean_log = re.sub(r"\x1b\[[0-9;]*[A-Za-z]", "", f.read())
                    m = re.search(url_pattern, clean_log)
                if m:
                    cand = m.group(0)
                    if not verify or self._verify_tunnel(cand):
                        url = cand
                    break
            except Exception:
                pass
            time.sleep(1.0)

        if url:
            return url, proc

        self._terminate_proc(proc)
        return "", None

    def _open_best_tunnel(self) -> tuple[str, str]:
        """Mobil operatör kesintilerine karşı ana (Cloudflare) + yedek (localhost.run) tüneli paralel açar."""
        self._kill_tunnel_proc()

        # 1) Öncelik: Cloudflare Sabit Tünel (kendi alan adınız varsa)
        url = self._start_cloudflare_named_tunnel()
        if url:
            return url, ""

        # 2) Öncelik: Serveo (yalnızca GitHub Pages sabit paneli tanımlı değilse)
        if not (PANEL_REPO and PANEL_PAT):
            url = self._start_serveo_static_tunnel()
            if url:
                return url, ""

        # 3) Paralel başlat: Cloudflare Quick Tunnel + localhost.run (yedek)
        results: dict[str, tuple[str, subprocess.Popen | None]] = {}

        def _run_cf():
            if not os.path.exists(CLOUDFLARED_PATH) or self._stop_event.is_set():
                return
            for proto in ("http2", "quic"):
                if self._stop_event.is_set():
                    return
                u, p = self._try_tunnel_cmd_ex(
                    [
                        CLOUDFLARED_PATH, "tunnel",
                        "--protocol", proto,
                        "--url", f"http://127.0.0.1:{self.port}",
                        "--no-autoupdate",
                    ],
                    f"/tmp/cf_panel_{proto}.log",
                    r"https://[a-zA-Z0-9-]+\.trycloudflare\.com",
                    wait_sec=14,
                    verify=True,
                )
                if u:
                    results["cf"] = (u, p)
                    return

        def _run_lhr():
            if self._stop_event.is_set():
                return
            u, p = self._try_tunnel_cmd_ex(
                [
                    "ssh", "-T",
                    "-o", "StrictHostKeyChecking=no",
                    "-o", "UserKnownHostsFile=/dev/null",
                    "-o", "ServerAliveInterval=20",
                    "-o", "ServerAliveCountMax=3",
                    "-o", "ExitOnForwardFailure=yes",
                    "-o", "ConnectTimeout=10",
                    "-R", f"80:127.0.0.1:{self.port}",
                    "nokey@localhost.run",
                ],
                "/tmp/lhr_panel.log",
                r"https://[a-zA-Z0-9.-]+\.lhr\.life",
                wait_sec=13,
                verify=True,
            )
            if u:
                results["lhr"] = (u, p)

        t_cf = threading.Thread(target=_run_cf, daemon=True)
        t_lhr = threading.Thread(target=_run_lhr, daemon=True)
        t_cf.start()
        t_lhr.start()

        # Her ikisinin de hazır olmasını bekle (toplamda en fazla ~18 sn)
        t_cf.join(timeout=18.0)
        t_lhr.join(timeout=4.0)

        cf_res = results.get("cf")
        lhr_res = results.get("lhr")

        primary_url = ""
        backup_url = ""

        if cf_res and cf_res[0]:
            primary_url, self.tunnel_proc = cf_res
            if lhr_res and lhr_res[0]:
                backup_url, self.backup_tunnel_proc = lhr_res
        elif lhr_res and lhr_res[0]:
            primary_url, self.tunnel_proc = lhr_res

        # Hiçbiri açılmadıysa Pinggy dene
        if not primary_url and not self._stop_event.is_set():
            print("[*] Ana tüneller yanıt vermedi, Pinggy deneniyor...", flush=True)
            u, p = self._try_tunnel_cmd_ex(
                [
                    "ssh", "-T", "-p", "443",
                    "-o", "StrictHostKeyChecking=no",
                    "-o", "UserKnownHostsFile=/dev/null",
                    "-o", "ServerAliveInterval=20",
                    "-o", "ServerAliveCountMax=3",
                    "-o", "ExitOnForwardFailure=yes",
                    "-o", "ConnectTimeout=10",
                    "-R", f"0:127.0.0.1:{self.port}",
                    "a.pinggy.io",
                ],
                "/tmp/pinggy_panel.log",
                r"https://[a-zA-Z0-9.-]+\.pinggy\.link",
                wait_sec=14,
                verify=True,
            )
            if u:
                primary_url, self.tunnel_proc = u, p

        # Yeni alt alan adlarının mobil DNS'lerde yayılması için 2 sn nefes payı
        if primary_url and not self._stop_event.is_set():
            time.sleep(2.0)

        return primary_url, backup_url

    def _tunnel_watchdog_loop(self):
        """Maç boyunca tüneli 15 saniyede bir denetler; koparsa yeni tünel açıp live.json'u günceller."""
        unhealthy_streak = 0
        while not self._stop_event.wait(15.0):
            if self._stop_event.is_set():
                break

            if not self._is_local_server_alive():
                try:
                    self._start_http_server()
                    print("[*] Yerel panel sunucusu yeniden başlatıldı.", flush=True)
                except Exception:
                    pass

            with self._tunnel_lock:
                proc = self.tunnel_proc
                cur_url = self.active_url
                b_proc = self.backup_tunnel_proc
                if b_proc is not None and b_proc.poll() is not None:
                    self.backup_tunnel_proc = None
                    self.backup_url = ""

            proc_dead = (proc is None) or (proc.poll() is not None)
            if proc_dead:
                unhealthy_streak = 2
            elif cur_url and cur_url != "CLOUDFLARE_NAMED_ACTIVE":
                if self._check_health_once(cur_url, timeout_sec=6):
                    unhealthy_streak = 0
                else:
                    unhealthy_streak += 1
                    print(f"[!] Tünel sağlık kontrolü başarısız ({unhealthy_streak}/2)...", flush=True)
            else:
                unhealthy_streak = 0

            if unhealthy_streak >= 2 and not self._stop_event.is_set():
                unhealthy_streak = 0
                reason = "tünel işlemi kapandı" if proc_dead else "tünel yanıt vermiyor"
                print(f"[!] Yayın kesintisi algılandı ({reason}), yeni tünel açılıyor...", flush=True)
                self.add_log(f"[!] Yayın kesildi ({reason}), yeni tünel açılıyor...")
                with self._tunnel_lock:
                    new_url, new_backup = self._open_best_tunnel()
                    if new_url:
                        self.active_url = new_url
                        self.backup_url = new_backup
                        if new_url != "CLOUDFLARE_NAMED_ACTIVE":
                            pages_url = self._publish_to_github_pages(new_url, online=True, backup_url=new_backup)
                            if PUBLIC_SAFE_MODE:
                                print("[+] Yeni tünel açıldı (Public Güvenli Mod — linkler gizlendi).", flush=True)
                            else:
                                print("================================================================", flush=True)
                                print(f"YENI TUNEL ACILDI   : {self._format_public_link(new_url)}", flush=True)
                                if new_backup:
                                    print(f"YEDEK TUNEL         : {self._format_public_link(new_backup)}", flush=True)
                                if pages_url:
                                    print(f"SABIT PANEL GUNCELLENDI: {self._format_public_link(pages_url)}", flush=True)
                                print("================================================================", flush=True)
                            self.add_log("[+] Yeni tünel açıldı ve sabit panel güncellendi.")
                    else:
                        print("[!] Yeni tünel açılamadı, 15 sn sonra tekrar denenecek.", flush=True)

    def start(self):
        if not LIVE_VIEW:
            return
        self._stop_event.clear()
        try:
            self._start_http_server()
        except Exception as e:
            print(f"[!] Canlı panel başlatılamadı: {e}", flush=True)
            return

        with self._tunnel_lock:
            url, backup_url = self._open_best_tunnel()
            self.active_url = url
            self.backup_url = backup_url

        if url == "CLOUDFLARE_NAMED_ACTIVE":
            print("================================================================", flush=True)
            print("SABIT CLOUDFLARE TUNELI AKTIF", flush=True)
            print("================================================================", flush=True)
        elif url:
            pages_url = self._publish_to_github_pages(url, online=True, backup_url=backup_url)
            if PUBLIC_SAFE_MODE:
                print("[+] Canlı yayın tüneli başlatıldı (Public Güvenli Mod aktif — linkler gizlendi).", flush=True)
            else:
                print("================================================================", flush=True)
                if pages_url:
                    print(f"SABIT CANLI PANEL   : {self._format_public_link(pages_url)}", flush=True)
                print(f"GECICI TUNEL LINKI  : {self._format_public_link(url)}", flush=True)
                if backup_url:
                    print(f"YEDEK TUNEL LINKI   : {self._format_public_link(backup_url)}", flush=True)
                if self._ephemeral_control_token and self.control_token:
                    print(f"GECICI KONTROL SIFRESI: {self.control_token} (Kalici sifre icin PANEL_TOKEN secret ekleyin)", flush=True)
                elif self.control_token:
                    print("KONTROL MENUSU      : PANEL_TOKEN sifresi ile korumali", flush=True)
                else:
                    print("KONTROL MENUSU      : Sifresiz (PANEL_TOKEN=none)", flush=True)
                print("================================================================", flush=True)
        else:
            print("[!] Canlı panel linki oluşturulamadı, arka planda tekrar denenecek...", flush=True)

        self._watchdog_thread = threading.Thread(target=self._tunnel_watchdog_loop, daemon=True)
        self._watchdog_thread.start()

    def _publish_to_worker(self, tunnel_url: str, online: bool = True, backup_url: str = "") -> bool:
        """Aktif tünel adresini ve son durumu Cloudflare Worker KV'ye doğrudan yazar (409 çakışması yok, herkese gizli)."""
        if not WORKER_URL or not PANEL_TOKEN_ENV:
            return False
        with self.lock:
            last_res = dict(self.state["last_result"]) if isinstance(self.state.get("last_result"), dict) else None
            last_err = dict(self.state["last_error"]) if isinstance(self.state.get("last_error"), dict) else None
        clean_main = tunnel_url.rstrip("/") if (online and tunnel_url) else ""
        clean_backup = backup_url.rstrip("/") if (online and backup_url) else ""
        urls_list = [u for u in (clean_main, clean_backup) if u]
        payload = {
            "online": online,
            "account_id": ACCOUNT_ID or "default",
            "url": clean_main,
            "backup_url": clean_backup,
            "urls": urls_list,
            "site": SITE,
            "fcm_enabled": FCM.enabled,
            "last_result": last_res,
            "last_error": last_err,
            "updated_at": int(time.time()),
        }
        for attempt in range(1, 4):
            try:
                req = urllib.request.Request(
                    f"{WORKER_URL}/internal/live",
                    data=json.dumps(payload, ensure_ascii=False).encode("utf-8"),
                    headers={
                        "Content-Type": "application/json",
                        "X-Internal-Secret": PANEL_TOKEN_ENV,
                        "User-Agent": "chess-bot-worker-client",
                    },
                    method="POST",
                )
                with urllib.request.urlopen(req, timeout=10) as resp:
                    if 200 <= resp.status < 300:
                        return True
            except Exception as e:
                if attempt < 3:
                    time.sleep(0.8 * attempt)
                    continue
                print(f"[!] Cloudflare Worker canlı durum güncellenemedi: {e}", flush=True)
        return False

    def _publish_to_github_pages(self, tunnel_url: str, online: bool = True, backup_url: str = "") -> str:
        """Aktif tünel adresini Cloudflare Worker'a (tanımlıysa) veya GitHub Pages'e yazar."""
        if WORKER_URL and PANEL_TOKEN_ENV:
            self._publish_to_worker(tunnel_url, online=online, backup_url=backup_url)
            return WORKER_URL
        if not PANEL_REPO or not PANEL_PAT or "/" not in PANEL_REPO:
            return ""

        clean_repo = PANEL_REPO.strip().strip("/")
        owner, repo_name = clean_repo.split("/", 1)
        api_url = f"https://api.github.com/repos/{owner}/{repo_name}/contents/{LIVE_JSON_FILENAME}"
        headers = {
            "Authorization": f"Bearer {PANEL_PAT}",
            "Accept": "application/vnd.github+json",
            "User-Agent": "chess-bot-panel-updater",
            "Content-Type": "application/json",
        }

        with self.lock:
            last_res = dict(self.state["last_result"]) if isinstance(self.state.get("last_result"), dict) else None
            last_err = dict(self.state["last_error"]) if isinstance(self.state.get("last_error"), dict) else None
        clean_main = tunnel_url.rstrip("/") if (online and tunnel_url) else ""
        clean_backup = backup_url.rstrip("/") if (online and backup_url) else ""
        urls_list = [u for u in (clean_main, clean_backup) if u]
        payload_data = {
            "online": online,
            "account_id": ACCOUNT_ID or "default",
            "url": clean_main,
            "backup_url": clean_backup,
            "urls": urls_list,
            "site": SITE,
            "requires_token": bool(PRIVATE_VIEW and self.control_token),
            "private_view": bool(PRIVATE_VIEW and self.control_token),
            "controls_require_password": bool(self.control_token),
            "fcm_enabled": FCM.enabled,
            "updated_at": int(time.time()),
        }
        if last_res:
            payload_data["last_result"] = last_res
        if last_err:
            payload_data["last_error"] = last_err
        encoded = base64.b64encode(
            (json.dumps(payload_data, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
        ).decode("ascii")

        # Eşzamanlı çoklu hesap yazmalarında HTTP 409 Conflict / geçici sunucu hatası için otomatik tekrar deneme
        published = False
        for attempt in range(1, 6):
            sha = None
            try:
                req_get = urllib.request.Request(f"{api_url}?ref={PANEL_BRANCH}", headers=headers, method="GET")
                with urllib.request.urlopen(req_get, timeout=10) as resp:
                    existing = json.loads(resp.read().decode("utf-8"))
                    sha = existing.get("sha")
            except urllib.error.HTTPError as he:
                if he.code != 404:
                    if he.code in (409, 500, 502, 503, 504) and attempt < 5:
                        time.sleep(random.uniform(0.6, 1.8) * attempt)
                        continue
                    print(f"[!] GitHub Pages {LIVE_JSON_FILENAME} okunamadı (HTTP {he.code}).", flush=True)
                    return ""
            except Exception as e:
                if attempt < 5:
                    time.sleep(random.uniform(0.6, 1.5) * attempt)
                    continue
                print(f"[!] GitHub Pages bağlantı hatası: {e}", flush=True)
                return ""

            body = {
                "message": f"chore: {LIVE_JSON_FILENAME} güncelle" if online else f"chore: {LIVE_JSON_FILENAME} çevrimdışı",
                "content": encoded,
                "branch": PANEL_BRANCH,
            }
            if sha:
                body["sha"] = sha

            try:
                req_put = urllib.request.Request(
                    api_url,
                    data=json.dumps(body).encode("utf-8"),
                    headers=headers,
                    method="PUT",
                )
                with urllib.request.urlopen(req_put, timeout=12) as resp:
                    if resp.status in (200, 201):
                        published = True
                        break
                    print(f"[!] {LIVE_JSON_FILENAME} güncellenemedi (HTTP {resp.status}).", flush=True)
                    return ""
            except urllib.error.HTTPError as he:
                if he.code in (409, 422, 500, 502, 503, 504) and attempt < 5:
                    wait_s = random.uniform(0.7, 2.0) * attempt
                    print(f"[*] GitHub Pages eşzamanlı yazma çakışması (HTTP {he.code}), {wait_s:.1f}s sonra tekrar deneniyor ({attempt}/5)...", flush=True)
                    time.sleep(wait_s)
                    continue
                print(f"[!] GitHub Pages {LIVE_JSON_FILENAME} güncellenemedi (HTTP {he.code}).", flush=True)
                return ""
            except Exception as e:
                if attempt < 5:
                    time.sleep(random.uniform(0.7, 1.8) * attempt)
                    continue
                print(f"[!] GitHub Pages {LIVE_JSON_FILENAME} güncellenemedi: {e}", flush=True)
                return ""

        if not published:
            return ""

        if repo_name.lower() == f"{owner.lower()}.github.io":
            return f"https://{owner}.github.io"
        return f"https://{owner}.github.io/{repo_name}"

    def publish_live_state_async(self):
        """Maç bittiğinde live.json içine son maç sonucunu arka planda yazar."""
        if not ((WORKER_URL and PANEL_TOKEN_ENV) or (PANEL_REPO and PANEL_PAT)):
            return
        with self._tunnel_lock:
            url = self.active_url
            b_url = self.backup_url
        if not url or url == "CLOUDFLARE_NAMED_ACTIVE":
            return

        def _worker():
            try:
                self._publish_to_github_pages(url, online=True, backup_url=b_url)
            except Exception:
                pass

        threading.Thread(target=_worker, daemon=True).start()

    def stop(self):
        self._stop_event.set()
        with self._rev_cond:
            self._rev_cond.notify_all()
        if (WORKER_URL and PANEL_TOKEN_ENV) or (PANEL_REPO and PANEL_PAT):
            try:
                self._publish_to_github_pages("", online=False)
            except Exception:
                pass
        with self._tunnel_lock:
            self._kill_tunnel_proc()
            self.active_url = ""
            self.backup_url = ""
        if self.server is not None:
            try:
                self.server.shutdown()
                self.server.server_close()
            except Exception:
                pass

DASHBOARD = LiveDashboard()


class FcmNotifier:
    """Firebase Cloud Messaging (HTTP v1 API) ile uygulama kapaliyken bile Android push bildirimi gonderir."""

    def __init__(self, raw_sa: str, topic: str = "chess_bot_results"):
        self.topic = (topic or "chess_bot_results").strip()
        self.sa: dict | None = self._parse_sa(raw_sa)
        self._token: str = ""
        self._token_exp: float = 0.0
        self._lock = threading.Lock()
        self._pending_threads: list[threading.Thread] = []

    @staticmethod
    def _parse_sa(raw: str) -> dict | None:
        s = (raw or "").strip()
        if not s:
            return None
        try:
            data = json.loads(s)
            if isinstance(data, dict) and data.get("private_key") and data.get("client_email") and data.get("project_id"):
                return data
        except Exception:
            pass
        try:
            decoded = base64.b64decode("".join(s.split())).decode("utf-8")
            data = json.loads(decoded)
            if isinstance(data, dict) and data.get("private_key") and data.get("client_email") and data.get("project_id"):
                return data
        except Exception:
            pass
        return None

    @property
    def enabled(self) -> bool:
        return self.sa is not None

    @staticmethod
    def _b64url(data: bytes) -> str:
        return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")

    def _sign_rs256(self, signing_input: bytes, private_key_pem: str) -> bytes:
        import tempfile
        fd, key_path = tempfile.mkstemp(prefix="fcm_key_", suffix=".pem")
        try:
            os.chmod(key_path, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as kf:
                kf.write(private_key_pem)
            proc = subprocess.run(
                ["openssl", "dgst", "-sha256", "-sign", key_path],
                input=signing_input,
                capture_output=True,
                timeout=10,
                check=True,
            )
            return proc.stdout
        finally:
            try:
                os.remove(key_path)
            except OSError:
                pass

    def _get_access_token(self) -> str:
        if not self.sa:
            return ""
        now = time.time()
        with self._lock:
            if self._token and now < (self._token_exp - 120):
                return self._token

        iat = int(now)
        header_b64 = self._b64url(json.dumps({"alg": "RS256", "typ": "JWT"}, separators=(",", ":")).encode("utf-8"))
        claims_b64 = self._b64url(json.dumps({
            "iss": self.sa["client_email"],
            "scope": "https://www.googleapis.com/auth/firebase.messaging",
            "aud": "https://oauth2.googleapis.com/token",
            "iat": iat,
            "exp": iat + 3600,
        }, separators=(",", ":")).encode("utf-8"))
        signing_input = f"{header_b64}.{claims_b64}".encode("ascii")
        sig = self._sign_rs256(signing_input, str(self.sa["private_key"]).replace("\\n", "\n"))
        assertion = f"{header_b64}.{claims_b64}.{self._b64url(sig)}"

        body = f"grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Ajwt-bearer&assertion={assertion}".encode("ascii")
        req = urllib.request.Request(
            "https://oauth2.googleapis.com/token",
            data=body,
            headers={"Content-Type": "application/x-www-form-urlencoded"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=12) as resp:
            tok_data = json.loads(resp.read().decode("utf-8"))
        token = str(tok_data.get("access_token") or "")
        expires_in = int(tok_data.get("expires_in") or 3600)
        if token:
            with self._lock:
                self._token = token
                self._token_exp = now + expires_in
        return token

    def send_result_sync(self, res: dict) -> bool:
        if not self.sa or not isinstance(res, dict):
            return False
        try:
            token = self._get_access_token()
            if not token:
                return False

            g_idx = int(res.get("game_idx") or 1)
            g_max = int(res.get("max_games") or g_idx)
            tone = str(res.get("tone") or "draw")
            code = str(res.get("reason_code") or "")
            if tone == "win":
                verdict = "Kazanıldı 🏆"
            elif tone == "loss":
                verdict = "Kaybedildi"
            elif code == "abort":
                verdict = "İptal Edildi"
            else:
                verdict = "Berabere"

            title = f"Maç {g_idx}/{g_max} {verdict}"
            parts: list[str] = []
            reason = str(res.get("reason") or "").strip()
            if reason:
                parts.append(reason)
            opp = str(res.get("opp_name") or "").strip()
            opp_r = str(res.get("opp_rating") or "").strip()
            if opp:
                parts.append(f"vs {opp}" + (f" ({opp_r})" if opp_r else ""))
            parts.append(f"Skor: G:{res.get('wins', 0)} B:{res.get('draws', 0)} M:{res.get('losses', 0)}")
            body = " • ".join(parts)

            project_id = str(self.sa["project_id"]).strip()
            url = f"https://fcm.googleapis.com/v1/projects/{project_id}/messages:send"
            payload = {
                "message": {
                    "topic": self.topic,
                    "notification": {
                        "title": title,
                        "body": body,
                    },
                    "android": {
                        "priority": "HIGH",
                        "notification": {
                            "channel_id": "chess_bot_results",
                            "icon": "ic_stat_chess",
                            "color": "#81B64C",
                            "sound": "default",
                            "tag": f"chess-go-{g_idx}-{res.get('finished_at', 0)}",
                        },
                    },
                    "data": {
                        "game_idx": str(g_idx),
                        "max_games": str(g_max),
                        "finished_at": str(res.get("finished_at") or int(time.time())),
                        "tone": tone,
                        "reason_code": code,
                    },
                }
            }

            req = urllib.request.Request(
                url,
                data=json.dumps(payload, ensure_ascii=False).encode("utf-8"),
                headers={
                    "Authorization": f"Bearer {token}",
                    "Content-Type": "application/json; charset=utf-8",
                },
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=12) as resp:
                ok = 200 <= resp.status < 300
                if ok:
                    print(f"[+] FCM push bildirimi gönderildi ({self.topic}): {title}", flush=True)
                return ok
        except urllib.error.HTTPError as he:
            err_txt = ""
            try:
                err_txt = he.read().decode("utf-8", errors="ignore")[:220]
            except Exception:
                pass
            print(f"[!] FCM push HTTP hatası ({he.code}): {err_txt}", flush=True)
            return False
        except Exception as e:
            print(f"[!] FCM push gönderilemedi: {e}", flush=True)
            return False

    def send_error_sync(self, err: dict) -> bool:
        if not self.sa or not isinstance(err, dict):
            return False
        try:
            token = self._get_access_token()
            if not token:
                return False
            site_lbl = str(err.get("site") or SITE).strip()
            err_t = str(err.get("type") or "")
            if err_t == "quota":
                title = "⛔ Haftalık Oyun Limiti Doldu"
            elif err_t == "auth":
                title = f"⚠️ Giriş Hatası ({site_lbl})"
            else:
                title = f"⚠️ Bot Hatası ({site_lbl})"
            body = str(err.get("message") or "Hesap bilgilerinizi kontrol edin.").strip()[:220]
            project_id = str(self.sa["project_id"]).strip()
            url = f"https://fcm.googleapis.com/v1/projects/{project_id}/messages:send"
            at_ts = str(err.get("at") or int(time.time()))
            payload = {
                "message": {
                    "topic": self.topic,
                    "notification": {"title": title, "body": body},
                    "android": {
                        "priority": "HIGH",
                        "notification": {
                            "channel_id": "chess_bot_results",
                            "icon": "ic_stat_chess",
                            "color": "#EF4444",
                            "sound": "default",
                            "tag": f"chess-err-{at_ts}",
                        },
                    },
                    "data": {
                        "type": "error",
                        "error_type": str(err.get("type") or "runtime"),
                        "error_code": str(err.get("code") or "ERROR"),
                        "finished_at": at_ts,
                        "game_idx": "0",
                    },
                }
            }
            req = urllib.request.Request(
                url,
                data=json.dumps(payload, ensure_ascii=False).encode("utf-8"),
                headers={
                    "Authorization": f"Bearer {token}",
                    "Content-Type": "application/json; charset=utf-8",
                },
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=12) as resp:
                ok = 200 <= resp.status < 300
                if ok:
                    print(f"[+] FCM hata bildirimi gönderildi ({self.topic}): {title}", flush=True)
                return ok
        except Exception as e:
            print(f"[!] FCM hata bildirimi gönderilemedi: {e}", flush=True)
            return False

    def send_result_async(self, res: dict):
        if not self.enabled:
            return
        payload = dict(res)
        t = threading.Thread(target=self.send_result_sync, args=(payload,), daemon=True)
        t.start()
        with self._lock:
            self._pending_threads = [th for th in self._pending_threads if th.is_alive()]
            self._pending_threads.append(t)

    def flush(self, timeout_sec: float = 4.0):
        with self._lock:
            threads = list(self._pending_threads)
        for th in threads:
            try:
                th.join(timeout=timeout_sec)
            except Exception:
                pass


FCM = FcmNotifier(FCM_SERVICE_ACCOUNT_JSON, FCM_TOPIC)
DASHBOARD.update(fcm_enabled=FCM.enabled)



def _sanitize_for_public_stdout(msg: str) -> str:
    s = str(msg or "")
    if not PUBLIC_SAFE_MODE:
        return s
    if "Oyuncular:" in s or "Oyuncular güncellendi:" in s:
        return "[*] Oyuncu bilgileri güncellendi."
    if "Hamle [" in s or "Hamle algılandı" in s:
        return ""
    s = re.sub(r"https?://\S+", "[gizli-url]", s)
    s = re.sub(r"Hesap:\s*[A-Za-z0-9_-]+", "Hesap: [gizli]", s)
    s = re.sub(r"Mod:\s*[^\s|]+\s*\([^)]+\)", "Mod: dostluk", s)
    return s


def log(msg: str):
    DASHBOARD.add_log(msg)
    out = _sanitize_for_public_stdout(msg)
    if out:
        print(out, flush=True)


# ===================== OYUN SONU ANALİZİ (TERK / SÜRE / İPTAL / MAT) =====================

def normalize_tr(text: str) -> str:
    return (
        (text or "")
        .replace("İ", "i")
        .replace("I", "i")
        .replace("ı", "i")
        .lower()
    )


def parse_game_over_details(
    raw_info: dict, my_color: chess.Color | None, board: chess.Board | None = None
) -> dict:
    title = raw_info.get("title", "")
    subtitle = raw_info.get("subtitle", "")
    result = raw_info.get("result", "")
    modal_text = raw_info.get("modalText", "")
    combined = normalize_tr(" ".join([title, subtitle, result, modal_text]))

    outcome = "Bitti"
    winner_color: chess.Color | None = None

    if any(k in combined for k in (
        "abort", "iptal", "abgebrochen", "annul", "cancelad", "отменен",
        "didn't move", "did not move", "hamle yapmad"
    )):
        outcome = "İptal"
    elif (
        "½-½" in combined
        or "1/2-1/2" in combined
        or "0.5-0.5" in combined
        or any(k in combined for k in ("draw", "beraber", "stalemate", "pat", "remis", "nulle", "tablas", "ничья"))
    ):
        outcome = "Berabere"
    else:
        if raw_info.get("botWinner"):
            outcome = "Kazandın"
        elif raw_info.get("topWinner"):
            outcome = "Kaybettin"
        elif "1-0" in combined:
            winner_color = chess.WHITE
        elif "0-1" in combined:
            winner_color = chess.BLACK
        elif any(k in combined for k in (
            "white won", "white is victorious", "beyaz kazand", "blancs gagnent", "weiß gewinnt", "белые победили",
            "black resigned", "siyah terk", "black time out", "siyahin suresi", "black abandoned", "siyah oyunu birakti"
        )):
            winner_color = chess.WHITE
        elif any(k in combined for k in (
            "black won", "black is victorious", "siyah kazand", "noirs gagnent", "schwarz gewinnt", "черные победили",
            "white resigned", "beyaz terk", "white time out", "beyazin suresi", "white abandoned", "beyaz oyunu birakti"
        )):
            winner_color = chess.BLACK
        elif any(k in combined for k in ("you won", "kazandiniz", "kazandin", "galibiyet")):
            outcome = "Kazandın"
        elif any(k in combined for k in ("you lost", "kaybettiniz", "kaybettin", "maglubiyet")):
            outcome = "Kaybettin"

        if winner_color is not None and my_color is not None:
            outcome = "Kazandın" if winner_color == my_color else "Kaybettin"

    if outcome == "Bitti" and board is not None and board.is_game_over():
        if board.is_checkmate() and my_color is not None:
            outcome = "Kazandın" if board.turn != my_color else "Kaybettin"
        else:
            outcome = "Berabere"

    reason_code = "other"
    if outcome == "İptal":
        reason = "Oyun iptal edildi"
        reason_code = "abort"
    elif any(k in combined for k in ("abandon", "left the game", "oyunu birakt", "ayrildi", "baglanti", "verlassen", "quitte", "desconect", "покинул")):
        reason = "Rakip oyunu bıraktı / bağlantısı koptu" if outcome == "Kazandın" else "Bağlantı koptu / oyun bırakıldı"
        reason_code = "abandon"
    elif any(k in combined for k in ("resign", "terk", "cekildi", "aufgegeben", "rendid", "сдал")):
        reason = "Rakip terk etti" if outcome == "Kazandın" else ("Terk ettik" if outcome == "Kaybettin" else "Terk")
        reason_code = "resign"
    elif any(k in combined for k in ("timeout", "time out", "on time", "flagged", "sure", "zaman", "zeit", "temps", "tiempo", "время")):
        reason = "Rakibin süresi bitti" if outcome == "Kazandın" else ("Süremiz bitti" if outcome == "Kaybettin" else "Süre bitti")
        reason_code = "timeout"
    elif any(k in combined for k in ("checkmate", "sah mat", "schachmatt", "echec et mat", "jaque mate")) or (board is not None and board.is_checkmate()):
        reason = "Şah mat"
        reason_code = "checkmate"
    elif any(k in combined for k in ("stalemate", "pat", "ahogado", "пат")) or (board is not None and board.is_stalemate()):
        reason = "Pat"
        reason_code = "stalemate"
    elif any(k in combined for k in ("repetition", "tekrar", "wiederholung", "повторен")) or (board is not None and board.is_fivefold_repetition()):
        reason = "Üç kez tekrar"
        reason_code = "repetition"
    elif any(k in combined for k in ("insufficient", "yetersiz", "ungenugend", "insuffisant", "недостаточ")) or (board is not None and board.is_insufficient_material()):
        reason = "Yetersiz taş"
        reason_code = "insufficient"
    elif any(k in combined for k in ("agreement", "anlasma", "50-move", "50 hamle")):
        reason = "Anlaşmalı / kural beraberliği"
        reason_code = "agreement"
    elif outcome == "Berabere":
        reason = "Beraberlik"
        reason_code = "draw"
    else:
        fallback_txt = (subtitle or title).strip()
        reason = fallback_txt[:48] if fallback_txt else "Maç tamamlandı"

    tone = "win" if outcome == "Kazandın" else ("loss" if outcome == "Kaybettin" else "draw")
    return {"outcome": outcome, "reason": reason, "reason_code": reason_code, "tone": tone}


# ===================== İNSANSI FARE VE ZAMANLAMA =====================

class HumanMouse:
    """Kübik Bézier eğrisi, değişken hız ve kare içi doğal sapma ile fareyi yönetir."""

    def __init__(self, page):
        self.page = page
        self.x = random.uniform(420.0, 860.0)
        self.y = random.uniform(260.0, 560.0)

    def move_to(self, tx: float, ty: float):
        x0, y0 = self.x, self.y
        dist = math.hypot(tx - x0, ty - y0)
        if dist < 2:
            return

        steps = max(12, min(42, int(dist / random.uniform(14.0, 22.0))))
        dx, dy = tx - x0, ty - y0
        perp_x, perp_y = -dy, dx
        norm = max(1.0, math.hypot(perp_x, perp_y))
        perp_x /= norm
        perp_y /= norm

        curve = min(65.0, dist * random.uniform(0.06, 0.22)) * random.choice([-1.0, 1.0])
        cx1 = x0 + dx * random.uniform(0.22, 0.38) + perp_x * curve
        cy1 = y0 + dy * random.uniform(0.22, 0.38) + perp_y * curve
        cx2 = x0 + dx * random.uniform(0.62, 0.80) + perp_x * (curve * random.uniform(0.4, 0.9))
        cy2 = y0 + dy * random.uniform(0.62, 0.80) + perp_y * (curve * random.uniform(0.4, 0.9))

        for i in range(1, steps + 1):
            t = i / steps
            u = t * t * (3.0 - 2.0 * t)
            inv = 1.0 - u
            px = (inv**3) * x0 + 3 * (inv**2) * u * cx1 + 3 * inv * (u**2) * cx2 + (u**3) * tx
            py = (inv**3) * y0 + 3 * (inv**2) * u * cy1 + 3 * inv * (u**2) * cy2 + (u**3) * ty

            if i < steps:
                px += random.gauss(0.0, 0.8)
                py += random.gauss(0.0, 0.8)

            self.page.mouse.move(px, py)
            step_sleep = random.uniform(0.004, 0.014) * (1.4 if (t < 0.2 or t > 0.8) else 0.75)
            time.sleep(step_sleep)

        self.x, self.y = tx, ty

    def click_at(self, tx: float, ty: float):
        self.move_to(tx, ty)
        time.sleep(random.uniform(0.03, 0.09))
        self.page.mouse.down()
        time.sleep(random.uniform(0.035, 0.095))
        self.page.mouse.up()

    def drag_to(self, x1: float, y1: float, x2: float, y2: float):
        self.move_to(x1, y1)
        time.sleep(random.uniform(0.04, 0.11))
        self.page.mouse.down()
        time.sleep(random.uniform(0.05, 0.12))
        self.move_to(x2, y2)
        time.sleep(random.uniform(0.03, 0.09))
        self.page.mouse.up()

    def os_click_at(self, tx: float, ty: float) -> bool:
        """Xvfb üzerinde gerçek X11 (OS seviyesi) fare hareketi ve tıklaması yapar (Turnstile için)."""
        if not os.getenv("DISPLAY") or not shutil.which("xdotool"):
            return False
        try:
            metrics = safe_evaluate(self.page, """
            () => ({
                sx: window.screenX || window.screenLeft || 0,
                sy: window.screenY || window.screenTop || 0,
                ow: window.outerWidth || window.innerWidth || 1280,
                oh: window.outerHeight || window.innerHeight || 800,
                iw: window.innerWidth || 1280,
                ih: window.innerHeight || 800
            })
            """, default=None)
            if not isinstance(metrics, dict):
                return False
            border_x = max(0.0, (float(metrics["ow"]) - float(metrics["iw"])) / 2.0)
            chrome_top = max(0.0, float(metrics["oh"]) - float(metrics["ih"]) - border_x)
            sx = int(round(float(metrics["sx"]) + border_x + tx))
            sy = int(round(float(metrics["sy"]) + chrome_top + ty))
            if sx < 0 or sy < 0:
                return False
            # Kısa insanî yaklaşma adımlarıyla X11 imlecini hedefe taşı ve tıkla
            start_x = max(5, sx - random.randint(45, 95))
            start_y = max(5, sy + random.randint(-35, 35))
            steps = 7
            for i in range(1, steps + 1):
                u = i / steps
                ix = int(round(start_x + (sx - start_x) * u + (random.uniform(-2, 2) if i < steps else 0)))
                iy = int(round(start_y + (sy - start_y) * u + (random.uniform(-2, 2) if i < steps else 0)))
                subprocess.run(["xdotool", "mousemove", "--sync", str(ix), str(iy)], timeout=3, check=False)
                time.sleep(random.uniform(0.012, 0.028))
            time.sleep(random.uniform(0.04, 0.10))
            subprocess.run(["xdotool", "mousedown", "1"], timeout=3, check=False)
            time.sleep(random.uniform(0.045, 0.105))
            subprocess.run(["xdotool", "mouseup", "1"], timeout=3, check=False)
            self.x, self.y = tx, ty
            return True
        except Exception:
            return False

    def idle_drift(self, board_box: dict | None):
        if not board_box or random.random() > 0.25:
            return
        tx = board_box["x"] + board_box["width"] * random.uniform(0.15, 0.85)
        ty = board_box["y"] + board_box["height"] * random.uniform(0.15, 0.85)
        self.move_to(tx, ty)


def square_to_human_coords(square_name: str, board_box: dict, is_black: bool) -> tuple[float, float]:
    file_idx = ord(square_name[0]) - ord('a')
    rank_idx = int(square_name[1]) - 1

    if is_black:
        col = 7 - file_idx
        row = rank_idx
    else:
        col = file_idx
        row = 7 - rank_idx

    sq_w = board_box["width"] / 8.0
    sq_h = board_box["height"] / 8.0

    ox = min(0.76, max(0.24, random.gauss(0.5, 0.11)))
    oy = min(0.76, max(0.24, random.gauss(0.5, 0.11)))

    x = board_box["x"] + (col + ox) * sq_w
    y = board_box["y"] + (row + oy) * sq_h
    return x, y


def choose_human_move(
    engine, board: chess.Board, form_factor: float
) -> tuple[chess.Move, str, int | None, int | None]:
    legal_moves = list(board.legal_moves)
    if len(legal_moves) == 1:
        return legal_moves[0], "forced", None, None

    cfg = ACCURACY_CONFIGS.get(DASHBOARD.get_config("accuracy_profile", ACCURACY_PROFILE))
    if not cfg:
        info = engine.analyse(board, chess.engine.Limit(time=0.45))
        pv = info.get("pv")
        move = pv[0] if pv else engine.play(board, chess.engine.Limit(time=0.3)).move
        score_obj = info.get("score")
        w_cp = score_obj.white().score(mate_score=10000) if score_obj else None
        w_mate = score_obj.white().mate() if score_obj else None
        return move, "normal", w_cp, w_mate

    if board.root().fen().split(" ")[0] == chess.STARTING_BOARD_FEN:
        history_key = tuple(m.uci() for m in board.move_stack)
        if history_key in OPENING_BOOK and random.random() < cfg["book_prob"]:
            book_moves = [chess.Move.from_uci(u) for u in OPENING_BOOK[history_key]]
            valid_book = [m for m in book_moves if m in legal_moves]
            if valid_book:
                return random.choice(valid_book), "book", 0, None

    multipv = min(cfg["multipv"], len(legal_moves))
    infos = engine.analyse(board, chess.engine.Limit(depth=cfg["depth"]), multipv=multipv)
    if not isinstance(infos, list):
        infos = [infos]

    candidates: list[tuple[chess.Move, int, int | None, int | None]] = []
    for info in infos:
        pv = info.get("pv")
        if not pv:
            continue
        score_obj = info.get("score")
        cp_pov = score_obj.pov(board.turn).score(mate_score=10000) if score_obj else 0
        w_cp = score_obj.white().score(mate_score=10000) if score_obj else None
        w_mate = score_obj.white().mate() if score_obj else None
        candidates.append((pv[0], cp_pov, w_cp, w_mate))

    if not candidates:
        return engine.play(board, chess.engine.Limit(time=0.25)).move, "normal", None, None

    candidates.sort(key=lambda item: item[1], reverse=True)
    best_move, best_cp, best_w_cp, best_w_mate = candidates[0]

    if best_cp >= 9998:
        return best_move, "mate", best_w_cp, best_w_mate

    if board.move_stack:
        last_move = board.move_stack[-1]
        for cand_move, cand_cp, cand_w_cp, cand_w_mate in candidates:
            if cand_move.to_square == last_move.to_square and board.is_capture(cand_move):
                if (best_cp - cand_cp) <= 45 and random.random() < 0.85:
                    return cand_move, "recapture", cand_w_cp, cand_w_mate

    eff_temp = max(12.0, cfg["temp"] * form_factor)
    eff_max_loss = int(cfg["max_cp_loss"] * form_factor)

    filtered = [c for c in candidates if (best_cp - c[1]) <= eff_max_loss]
    if not filtered:
        filtered = [candidates[0]]

    weights = [math.exp(-max(0, best_cp - c[1]) / eff_temp) for c in filtered]
    chosen = random.choices(filtered, weights=weights, k=1)[0]
    return chosen[0], "normal", chosen[2], chosen[3]


def compute_think_time(board: chess.Board, tag: str, remaining_sec: float | None) -> float:
    ply = len(board.move_stack)
    min_t = float(DASHBOARD.get_config("min_think_sec", MIN_THINK_SEC))
    max_t = float(DASHBOARD.get_config("max_think_sec", MAX_THINK_SEC))
    if max_t < min_t:
        min_t, max_t = max_t, min_t

    if tag == "forced":
        delay = random.uniform(0.35, 1.05)
    elif tag == "book":
        delay = random.uniform(0.55, min(2.1, max(1.2, min_t)))
    elif tag == "recapture":
        delay = random.uniform(0.5, min(1.85, max(1.1, min_t)))
    elif tag == "mate":
        delay = random.uniform(0.45, 1.35)
    else:
        mode = min_t + (max_t - min_t) * 0.35
        delay = random.triangular(min_t, max_t, mode)

        legal_cnt = len(list(board.legal_moves))
        if ply >= 12 and legal_cnt >= 22 and random.random() < 0.14:
            delay *= random.uniform(1.6, 2.6)
            delay = min(delay, max_t * 2.8)

    if remaining_sec is not None:
        if remaining_sec < 25:
            delay = min(delay, random.uniform(0.25, 0.75))
        elif remaining_sec < 60:
            delay = min(delay, random.uniform(0.5, 1.6))
        elif remaining_sec < 120:
            delay = min(delay, random.uniform(1.0, 2.8))

    return max(0.25, delay)


# ===================== TAHTA SENKRONİZASYON VE KURTARMA =====================

def board_to_piece_map(board: chess.Board) -> dict[int, str]:
    return {sq: piece.symbol() for sq, piece in board.piece_map().items()}


def build_board_from_san_list(san_moves: list[str]) -> chess.Board | None:
    b = chess.Board()
    for raw in san_moves:
        s = (raw or "").strip()
        if not s:
            continue
        s = s.replace("0-0-0", "O-O-O").replace("0-0", "O-O")
        s = re.sub(r"[!?†‡]+$", "", s)
        try:
            b.push_san(s)
        except Exception:
            return None
    return b


def sync_board_with_dom(dom_pieces: dict[int, str], board: chess.Board) -> bool:
    if not dom_pieces:
        return False
    if dom_pieces == board_to_piece_map(board):
        return True

    for move in board.legal_moves:
        board.push(move)
        if board_to_piece_map(board) == dom_pieces:
            return True
        board.pop()

    for m1 in list(board.legal_moves):
        board.push(m1)
        for m2 in board.legal_moves:
            board.push(m2)
            if board_to_piece_map(board) == dom_pieces:
                return True
            board.pop()
        board.pop()

    return False


def rebuild_board_from_dom(dom_pieces: dict[int, str], turn: chess.Color) -> chess.Board | None:
    if not dom_pieces:
        return None
    b = chess.Board(None)
    for sq, sym in dom_pieces.items():
        b.set_piece_at(sq, chess.Piece.from_symbol(sym))
    b.turn = turn

    castling = chess.BB_EMPTY
    if b.piece_at(chess.E1) == chess.Piece(chess.KING, chess.WHITE):
        if b.piece_at(chess.H1) == chess.Piece(chess.ROOK, chess.WHITE):
            castling |= chess.BB_H1
        if b.piece_at(chess.A1) == chess.Piece(chess.ROOK, chess.WHITE):
            castling |= chess.BB_A1
    if b.piece_at(chess.E8) == chess.Piece(chess.KING, chess.BLACK):
        if b.piece_at(chess.H8) == chess.Piece(chess.ROOK, chess.BLACK):
            castling |= chess.BB_H8
        if b.piece_at(chess.A8) == chess.Piece(chess.ROOK, chess.BLACK):
            castling |= chess.BB_A8
    b.castling_rights = castling

    if b.is_valid():
        return b
    return None


# ===================== POP-UP VE YARDIMCI FONKSİYONLAR =====================

def is_upsell_or_promo_text(text: str) -> bool:
    """Modal metninin abonelik / ücretsiz deneme / kilitli özellik reklamı olup olmadığını kontrol eder."""
    t = normalize_tr(text)
    if not t:
        return False
    keywords = (
        "vererek deneyin", "ucretsiz dene", "free trial", "try free",
        "erisimi acin", "unlock all", "unlock full", "bot kilitli", "kilitli",
        "uyeligini yukselt", "upgrade", "premium", "diamond", "elmas",
        "platinum", "platin", "gold", "altin uyelik", "abone ol", "subscribe",
        "satin al", "buy now", "membership", "uyelik", "$0,00", "$0.00", "0,00",
        "7 gun ucretsiz", "7-day free", "14-day free", "start your free",
    )
    return any(k in t for k in keywords)


def dismiss_popups_and_banners(page, is_game_over_fn=None) -> bool:
    """Reklam, çerez, abonelik/deneme teklifi ($0,00 vererek deneyin vb.) ve bildirim pencerelerini X butonuyla kapatır."""
    if is_game_over_fn is not None:
        try:
            if is_game_over_fn():
                return False
        except Exception:
            pass

    closed_any = False
    selectors = [
        ".header-banner-close",
        "[data-cy='header-banner-close']",
        ".notification-banner button[aria-label='Close']",
        ".banner-component button[aria-label='Close']",
        ".cc-banner-close",
        "#onetrust-accept-btn-handler",
        "button[data-testid='cookie-policy-manage-dialog-accept-button']",
        ".cookie-banner button.cc-button-primary",
        ".modal-seo-close",
        "[data-cy='modal-close']",
        "[data-cy='close-button']",
        "[data-cy*='modal-close']",
        "button[data-test-element='modal-close']",
        ".cc-modal-close",
        ".cc-close-button-component",
        ".ui_outside-close-component",
        "button[class*='modal-close']",
        "button[class*='close-button']",
        "[role='dialog']:not(.game-over-modal-content) button[aria-label*='Close' i]",
        "[role='dialog']:not(.game-over-modal-content) button[aria-label*='Kapat' i]",
        ".cc-modal-component:not(.game-over-modal-content) button[aria-label*='Close' i]",
        ".cc-modal-component:not(.game-over-modal-content) button[aria-label*='Kapat' i]",
        ".modal-container-component:not(.game-over-modal-content) button[aria-label*='Close' i]",
        ".modal-container-component:not(.game-over-modal-content) button[aria-label*='Kapat' i]",
    ]

    for sel in selectors:
        try:
            loc = page.locator(sel).first
            if loc.is_visible(timeout=120):
                loc.click(timeout=1500)
                closed_any = True
                time.sleep(0.25)
        except Exception:
            pass

    # Shadow DOM ve etiketsiz sağ-üst 'X' ikonlu reklam/kilitli/deneme pencerelerini kapat
    allow_challenge_modal = (GAME_MODE != "normal")
    js_res = safe_evaluate(page, f"""
    () => {{
        const allowChallenge = {json.dumps(allow_challenge_modal)};
        const norm = (s) => (s || '').replace(/İ/g,'i').replace(/I/g,'i').replace(/ı/g,'i').toLowerCase().trim();
        const vis = (el) => {{
            if (!el) return false;
            const st = getComputedStyle(el);
            if (st.display === 'none' || st.visibility === 'hidden' || parseFloat(st.opacity || '1') < 0.1) return false;
            const r = el.getBoundingClientRect();
            return r.width > 120 && r.height > 80 && r.bottom > 0 && r.top < window.innerHeight;
        }};
        const visBtn = (el) => {{
            if (!el) return false;
            const st = getComputedStyle(el);
            if (st.display === 'none' || st.visibility === 'hidden' || parseFloat(st.opacity || '1') < 0.1) return false;
            const r = el.getBoundingClientRect();
            return r.width >= 14 && r.height >= 14 && r.bottom > 0 && r.top < window.innerHeight;
        }};

        const allNodes = [];
        const walk = (root) => {{
            if (!root) return;
            const stack = [root];
            while (stack.length) {{
                const n = stack.pop();
                if (!n || n.nodeType !== 1) continue;
                allNodes.push(n);
                if (n.shadowRoot) {{
                    for (let i = n.shadowRoot.children.length - 1; i >= 0; i--) stack.push(n.shadowRoot.children[i]);
                }}
                for (let i = n.children.length - 1; i >= 0; i--) stack.push(n.children[i]);
            }}
        }};
        walk(document.body);

        const modalSels = [
            '[role="dialog"]',
            '[aria-modal="true"]',
            '.cc-modal-component',
            '.cc-modal-body',
            '.modal-container-component',
            '[class*="modal-content"]',
            '[class*="upsell"]',
            '[class*="paywall"]',
            '[class*="trial-modal"]'
        ];

        const modals = [];
        for (const n of allNodes) {{
            if (!vis(n)) continue;
            let matched = false;
            for (const s of modalSels) {{
                try {{ if (n.matches && n.matches(s)) {{ matched = true; break; }} }} catch (e) {{}}
            }}
            if (!matched) continue;
            const cls = (typeof n.className === 'string' ? n.className : '').toLowerCase();
            if (cls.includes('game-over')) continue;
            const txt = norm(n.innerText || '');
            // Maç sonu, Cloudflare doğrulama veya dostluk daveti pencerelerine dokunma
            if (
                txt.includes('kutuyu isaretleyin') || txt.includes('check the box') ||
                txt.includes('verify you are human') || txt.includes('cloudflare')
            ) continue;
            if (
                /(1-0|0-1|½-½|1\\/2-1\\/2)/.test(txt) &&
                (txt.includes('rematch') || txt.includes('rovans') || txt.includes('rövanş') || txt.includes('game review') || txt.includes('oyun incelemesi'))
            ) continue;
            if (allowChallenge && (txt.includes('challenge') || txt.includes('meydan okuma') || txt.includes('kabul et'))) continue;
            modals.push(n);
        }}

        let closed = false;
        let hasPromoStill = false;

        for (const m of modals) {{
            const mr = m.getBoundingClientRect();
            const mTxt = norm(m.innerText || '');
            const isPromo = (
                mTxt.includes('vererek deneyin') || mTxt.includes('ucretsiz dene') || mTxt.includes('free trial') ||
                mTxt.includes('erisimi acin') || mTxt.includes('kilitli') || mTxt.includes('unlock') ||
                mTxt.includes('premium') || mTxt.includes('diamond') || mTxt.includes('elmas') ||
                mTxt.includes('platinum') || mTxt.includes('upgrade') || mTxt.includes('uyeligini yukselt') ||
                mTxt.includes('abone') || mTxt.includes('subscribe') || mTxt.includes('$0') || mTxt.includes('0,00')
            );

            // Modal içindeki (Shadow DOM dahil) tüm tıklanabilir elemanları tara
            const inner = [];
            const walkInner = (root) => {{
                const st = [root];
                while (st.length) {{
                    const x = st.pop();
                    if (!x || x.nodeType !== 1) continue;
                    inner.push(x);
                    if (x.shadowRoot) {{
                        for (let i = x.shadowRoot.children.length - 1; i >= 0; i--) st.push(x.shadowRoot.children[i]);
                    }}
                    for (let i = x.children.length - 1; i >= 0; i--) st.push(x.children[i]);
                }}
            }};
            walkInner(m);

            let closeEl = null;

            // 1) Açık kapatma etiketi / sınıfı / metni
            for (const el of inner) {{
                const tag = (el.tagName || '').toLowerCase();
                const role = (el.getAttribute('role') || '').toLowerCase();
                const cls = (typeof el.className === 'string' ? el.className : '').toLowerCase();
                if (tag !== 'button' && tag !== 'a' && role !== 'button' && !cls.includes('close') && !cls.includes('icon-font-chess')) continue;
                if (!visBtn(el) || el.disabled) continue;

                const aria = norm(el.getAttribute('aria-label') || el.getAttribute('title') || '');
                const cy = norm(el.getAttribute('data-cy') || el.getAttribute('data-test-element') || '');
                const txt = norm(el.innerText || el.textContent || '');

                if (
                    aria.includes('close') || aria.includes('kapat') || aria.includes('dismiss') ||
                    cy.includes('close') || cls.includes('modal-close') || cls.includes('close-button') || cls.includes('outside-close') ||
                    txt === 'x' || txt === '×' || txt === '✕' || txt === '✖' ||
                    txt === 'kapat' || txt === 'close' || txt === 'no thanks' || txt === 'hayir, tesekkurler' ||
                    txt === 'belki sonra' || txt === 'maybe later' || txt === 'simdi degil' || txt === 'not now' || txt === 'atla' || txt === 'skip'
                ) {{
                    closeEl = el;
                    break;
                }}
            }}

            // 2) Modal kartının sağ-üst köşesindeki küçük X ikonu (etiketsiz SVG / font-icon butonlar)
            if (!closeEl) {{
                let bestCorner = null;
                let bestDist = 1e9;
                for (const el of inner) {{
                    const tag = (el.tagName || '').toLowerCase();
                    const role = (el.getAttribute('role') || '').toLowerCase();
                    const cls = (typeof el.className === 'string' ? el.className : '').toLowerCase();
                    if (tag !== 'button' && role !== 'button' && !cls.includes('close') && !cls.includes('icon')) continue;
                    if (!visBtn(el) || el.disabled) continue;
                    const r = el.getBoundingClientRect();
                    if (r.width > 72 || r.height > 72) continue;
                    // Sağ-üst köşeye yakınlık kontrolü
                    const dx = Math.abs(mr.right - r.right);
                    const dy = Math.abs(r.top - mr.top);
                    if (dx <= 75 && dy <= 75) {{
                        const dist = dx + dy;
                        if (dist < bestDist) {{
                            bestDist = dist;
                            bestCorner = el;
                        }}
                    }}
                }}
                closeEl = bestCorner;
            }}

            if (closeEl) {{
                try {{
                    const r = closeEl.getBoundingClientRect();
                    const opts = {{ bubbles: true, cancelable: true, composed: true, view: window, clientX: r.left + r.width / 2, clientY: r.top + r.height / 2, button: 0 }};
                    try {{ closeEl.dispatchEvent(new PointerEvent('pointerdown', opts)); }} catch (e) {{}}
                    try {{ closeEl.dispatchEvent(new MouseEvent('mousedown', opts)); }} catch (e) {{}}
                    try {{ closeEl.dispatchEvent(new PointerEvent('pointerup', opts)); }} catch (e) {{}}
                    try {{ closeEl.dispatchEvent(new MouseEvent('mouseup', opts)); }} catch (e) {{}}
                    closeEl.click();
                    closed = true;
                }} catch (e) {{}}
            }} else if (isPromo) {{
                hasPromoStill = true;
            }}
        }}
        return {{ closed, hasPromoStill }};
    }}
    """, default={"closed": False, "hasPromoStill": False})

    if isinstance(js_res, dict):
        if js_res.get("closed"):
            closed_any = True
            log("[*] Açılır reklam/bilgi penceresi (X) kapatıldı.")
            time.sleep(0.4)
        if js_res.get("hasPromoStill"):
            # X butonu bulunamadıysa Escape tuşu ve karartılmış arka plana tıklayarak kapatmayı dene
            try:
                page.keyboard.press("Escape")
                time.sleep(0.35)
                page.mouse.click(14, 14)
                closed_any = True
                log("[*] Açılır reklam/deneme penceresi Escape/dış tıklama ile kapatıldı.")
                time.sleep(0.35)
            except Exception:
                pass

    return closed_any


def safe_evaluate(page, script: str, default=None):
    for _ in range(3):
        try:
            return page.evaluate(script)
        except Exception as exc:
            if "Execution context was destroyed" in str(exc) or "navigation" in str(exc).lower():
                time.sleep(1.0)
                continue
            return default
    return default


def find_first_visible(page, selectors: list[str], timeout_ms: int = 15000):
    deadline = time.time() + (timeout_ms / 1000.0)
    while time.time() < deadline:
        for sel in selectors:
            try:
                loc = page.locator(sel).first
                if loc.is_visible(timeout=300):
                    return loc
            except Exception:
                pass
        time.sleep(0.3)
    raise RuntimeError(f"Element bulunamadı: {selectors}")


def parse_clock_text(text: str | None) -> tuple[float | None, str]:
    if not text:
        return None, "--:--"
    cleaned = re.sub(r"\s+", "", text)
    m = re.search(r"(\d+):(\d+(?:\.\d+)?)", cleaned)
    if not m:
        return None, "--:--"
    sec = int(m.group(1)) * 60.0 + float(m.group(2))
    return sec, f"{m.group(1)}:{m.group(2)}"


def build_playwright_proxy(raw_proxy: str) -> dict | None:
    """PROXY_URL değerini (http://user:pass@host:port, socks5://..., host:port:user:pass) Playwright formatına çevirir."""
    s = (raw_proxy or "").strip()
    if not s:
        return None
    if "://" not in s:
        parts = s.split(":")
        if len(parts) == 4:
            host, port, user, pwd = parts
            cfg = {"server": f"http://{host}:{port}"}
            if user:
                cfg["username"] = user
            if pwd:
                cfg["password"] = pwd
            return cfg
        s = "http://" + s

    parsed = urlparse(s)
    if not parsed.hostname:
        return None
    scheme = (parsed.scheme or "http").lower()
    if scheme not in ("http", "https", "socks5", "socks4"):
        scheme = "http"
    server = f"{scheme}://{parsed.hostname}"
    if parsed.port:
        server += f":{parsed.port}"
    cfg = {"server": server}
    if parsed.username is not None:
        cfg["username"] = unquote(parsed.username)
    if parsed.password is not None:
        cfg["password"] = unquote(parsed.password)
    return cfg


CF_BOUND_COOKIE_NAMES = frozenset({
    "cf_clearance", "__cf_bm", "_cfuvid", "__cflb", "cf_use_ob", "__cfruid",
})


def is_cloudflare_bound_cookie(name: str) -> bool:
    low = (name or "").strip().lower()
    return low in CF_BOUND_COOKIE_NAMES or low.startswith("cf_chl")


def strip_cloudflare_cookies(raw_cookies: list) -> tuple[list, int]:
    """Başka IP/cihaza kilitli Cloudflare çerezlerini ayıklar (IP uyuşmazlığından doğan Turnstile döngüsünü önler)."""
    kept = []
    removed = 0
    for c in raw_cookies or []:
        if not isinstance(c, dict):
            continue
        if is_cloudflare_bound_cookie(str(c.get("name") or "")):
            removed += 1
            continue
        kept.append(c)
    return kept, removed


def apply_raw_cookies(context, raw_cookies: list, default_domain: str) -> bool:
    raw_cookies, removed_cf = strip_cloudflare_cookies(raw_cookies)
    if removed_cf > 0:
        log(f"[*] Eski IP/cihaza kilitli {removed_cf} Cloudflare çerezi temizlendi.")
    cleaned = []
    base_host = f"www.{default_domain.lstrip('.')}" if "chess.com" in default_domain else default_domain.lstrip(".")
    for c in raw_cookies:
        if not isinstance(c, dict) or "name" not in c or "value" not in c:
            continue
        name = str(c["name"]).strip()
        value = str(c["value"])
        if not name:
            continue
        if name.startswith("__Host-"):
            cookie = {
                "name": name,
                "value": value,
                "url": f"https://{base_host}/",
                "httpOnly": bool(c.get("httpOnly", False)),
                "secure": True,
            }
        else:
            cookie = {
                "name": name,
                "value": value,
                "domain": c.get("domain", default_domain) or default_domain,
                "path": c.get("path", "/") or "/",
                "httpOnly": bool(c.get("httpOnly", False)),
                "secure": bool(c.get("secure", True)),
            }
        exp = c.get("expires")
        if isinstance(exp, (int, float)) and exp > 0:
            cookie["expires"] = exp
        if "sameSite" in c and str(c["sameSite"]).lower() in ("strict", "lax", "none"):
            ss = str(c["sameSite"]).lower()
            cookie["sameSite"] = "None" if ss == "none" else ss.capitalize()
        cleaned.append(cookie)

    if not cleaned:
        return False
    try:
        context.add_cookies(cleaned)
        return True
    except Exception:
        added = 0
        for item in cleaned:
            try:
                context.add_cookies([item])
                added += 1
            except Exception:
                pass
        return added > 0


# ===================== SİTE ADAPTÖRLERİ (ORTAK CLOUDFLARE DESTEKLİ) =====================

class BaseSiteAdapter:
    site_name = "base"
    base_url = ""
    cookie_domain = ""
    session_file = ""

    def __init__(self, context, page, mouse: HumanMouse):
        self.context = context
        self.page = page
        self.mouse = mouse

    def is_cf_interstitial(self) -> bool:
        return bool(safe_evaluate(self.page, """
        () => {
            if (document.querySelector('#challenge-running, #challenge-stage, .cf-browser-verification, #cf-wrapper')) {
                return true;
            }
            const t = (document.title || '').toLowerCase();
            if (t.includes('just a moment') || t.includes('attention required') || t.includes('security verification')) {
                return true;
            }
            const body = (document.body ? document.body.innerText : '').toLowerCase();
            return body.includes('performing security verification') ||
                   (body.includes('verify you are human') && body.includes('cloudflare'));
        }
        """, default=False))

    def is_turnstile_solved(self) -> bool:
        return bool(safe_evaluate(self.page, """
        () => {
            const inputs = document.querySelectorAll('input[name="cf-turnstile-response"], input[name="g-recaptcha-response"]');
            for (const inp of inputs) {
                if (inp.value && inp.value.trim().length > 10) return true;
            }
            return false;
        }
        """, default=False))

    def has_turnstile_widget(self) -> bool:
        if self.is_cf_interstitial():
            return True
        # 1) Child frames kontrolü (Shadow DOM içindeki Cloudflare iframe'lerini bile yakalar)
        try:
            for fr in self.page.frames:
                u = (fr.url or "").lower()
                if "challenges.cloudflare.com" in u or "turnstile" in u:
                    try:
                        b = fr.frame_element().bounding_box()
                        if b and b["width"] > 40 and b["height"] > 20:
                            return True
                    except Exception:
                        return True
        except Exception:
            pass

        # 2) Doğrudan seçiciler
        for sel in [
            "iframe[src*='challenges.cloudflare.com']",
            "iframe[src*='turnstile']",
            "iframe[title*='Cloudflare' i]",
            "iframe[title*='human' i]",
            ".cf-turnstile",
            "[id*='turnstile']",
            "#challenge-stage"
        ]:
            try:
                if self.page.locator(sel).first.is_visible(timeout=250):
                    return True
            except Exception:
                pass

        # 3) Oyun içi doğrulama penceresi metin kontrolü (TR/EN: "İlerlemek için kutuyu işaretleyin." / "Check the box")
        return bool(safe_evaluate(self.page, """
        () => {
            const norm = (s) => (s || '').replace(/İ/g,'i').replace(/I/g,'i').replace(/ı/g,'i').toLowerCase();
            const vis = (el) => {
                if (!el) return false;
                const r = el.getBoundingClientRect();
                return r.width > 120 && r.height > 40;
            };
            const modals = document.querySelectorAll(
                '[role="dialog"], .cc-modal-component, .cc-modal-body, .modal-container-component, [class*="captcha"], [class*="turnstile"], [class*="challenge"]'
            );
            for (const m of modals) {
                if (!vis(m)) continue;
                const t = norm(m.innerText || '');
                if (
                    t.includes('kutuyu isaretleyin') ||
                    t.includes('check the box') ||
                    t.includes('verify you are human') ||
                    t.includes('insan oldugunuzu dogrulayin') ||
                    t.includes('verifies you are not a bot')
                ) {
                    return true;
                }
            }
            return false;
        }
        """, default=False))

    def has_connection_timeout_banner(self) -> bool:
        """Chess.com 'Bağlantı zaman aşımına uğradı. Lütfen sayfayı yeniden yükleyin.' uyarısını algılar."""
        return bool(safe_evaluate(self.page, """
        () => {
            const norm = (s) => (s || '').replace(/İ/g,'i').replace(/I/g,'i').replace(/ı/g,'i').toLowerCase();
            const bodyTxt = norm(document.body ? document.body.innerText : '');
            if (!bodyTxt) return false;
            const patterns = [
                'baglanti zaman asimina ugradi',
                'lutfen sayfayi yeniden yukleyin',
                'connection timed out',
                'please reload the page',
                'please refresh the page',
                'lost connection to the server',
                'sunucuyla baglanti kesildi',
                'cannot connect to live chess'
            ];
            return patterns.some(p => bodyTxt.includes(p));
        }
        """, default=False))

    def _is_point_unobscured_for_turnstile(self, cx: float, cy: float) -> bool:
        """Verilen (cx, cy) koordinatının başka bir boş modal veya hata çubuğu altında kalmadığını doğrular."""
        return bool(safe_evaluate(self.page, f"""
        () => {{
            const els = document.elementsFromPoint({cx:.1f}, {cy:.1f});
            if (!els || !els.length) return true;
            const top = els[0];
            if (!top) return true;
            const norm = (s) => (s || '').replace(/İ/g,'i').replace(/I/g,'i').replace(/ı/g,'i').toLowerCase();
            const topTxt = norm(top.innerText || '');
            if (topTxt.includes('baglanti zaman asimina ugradi') || topTxt.includes('connection timed out')) {{
                return false;
            }}
            const tag = (top.tagName || '').toLowerCase();
            if (tag === 'iframe') return true;
            const idCls = ((top.id || '') + ' ' + (typeof top.className === 'string' ? top.className : '')).toLowerCase();
            if (idCls.includes('turnstile') || idCls.includes('challenge') || idCls.includes('cf-') || idCls.includes('captcha')) {{
                return true;
            }}
            // Eğer en üstteki öğe başka bir modal arka planıysa ve altında iframe varsa engellenmiş demektir
            const hasIframeBelow = els.slice(1, 5).some(e => (e.tagName || '').toLowerCase() === 'iframe');
            if (hasIframeBelow && (idCls.includes('backdrop') || idCls.includes('overlay') || idCls.includes('modal'))) {{
                return false;
            }}
            return true;
        }}
        """, default=True))

    def find_turnstile_box(self) -> dict | None:
        # 1) Öncelik: görünür ve başka modal altında kalmamış Cloudflare iframe'ini seç (birden fazla üst üste açıldıysa!)
        frame_boxes: list[dict] = []
        try:
            for fr in self.page.frames:
                u = (fr.url or "").lower()
                if "challenges.cloudflare.com" in u or "turnstile" in u:
                    try:
                        b = fr.frame_element().bounding_box()
                        if b and 40 < b["width"] < 650 and 20 < b["height"] < 220 and b["y"] >= 0:
                            frame_boxes.append(b)
                    except Exception:
                        pass
        except Exception:
            pass

        if frame_boxes:
            # En son eklenen (genelde üstteki) çerçeveden başlayarak engellenmemiş olanı seç
            for b in reversed(frame_boxes):
                cx = b["x"] + 28.0
                cy = b["y"] + (b["height"] / 2.0)
                if self._is_point_unobscured_for_turnstile(cx, cy):
                    return b
            return frame_boxes[-1]

        # 2) Standart seçiciler
        for sel in [
            "iframe[src*='challenges.cloudflare.com']",
            "iframe[src*='turnstile']",
            "iframe[title*='Cloudflare' i]",
            "iframe[title*='human' i]",
            ".cf-turnstile",
            "[id*='turnstile']",
            "[data-sitekey]",
            "#challenge-stage"
        ]:
            try:
                loc = self.page.locator(sel)
                cnt = min(loc.count(), 4)
                for idx in range(cnt - 1, -1, -1):
                    el = loc.nth(idx)
                    if el.is_visible(timeout=250):
                        b = el.bounding_box()
                        if b and 40 < b["width"] < 650 and 20 < b["height"] < 220 and b["y"] >= 0:
                            return b
            except Exception:
                pass

        # 3) Deep DOM + Shadow DOM taraması ve modal metin bazlı konum tahmini
        return safe_evaluate(self.page, """
        () => {
            const norm = (s) => (s || '').replace(/İ/g,'i').replace(/I/g,'i').replace(/ı/g,'i').toLowerCase();
            const allNodes = [];
            const walk = (root) => {
                if (!root) return;
                const stack = [root];
                while (stack.length) {
                    const n = stack.pop();
                    if (!n || n.nodeType !== 1) continue;
                    allNodes.push(n);
                    if (n.shadowRoot) {
                        for (let i = n.shadowRoot.children.length - 1; i >= 0; i--) stack.push(n.shadowRoot.children[i]);
                    }
                    for (let i = n.children.length - 1; i >= 0; i--) stack.push(n.children[i]);
                }
            };
            walk(document.body);

            // Önce görünür Cloudflare / Turnstile iframe'i ara
            const iframeHits = [];
            for (const el of allNodes) {
                if (el.tagName === 'IFRAME') {
                    const src = (el.getAttribute('src') || '').toLowerCase();
                    const title = (el.getAttribute('title') || '').toLowerCase();
                    const r = el.getBoundingClientRect();
                    if (r.width >= 200 && r.width <= 480 && r.height >= 45 && r.height <= 140 && r.top >= 0) {
                        if (src.includes('cloudflare') || src.includes('turnstile') || title.includes('cloudflare') || title.includes('human') || r.top > 40) {
                            iframeHits.push({ x: r.left, y: r.top, width: r.width, height: r.height });
                        }
                    }
                }
            }
            if (iframeHits.length) return iframeHits[iframeHits.length - 1];

            // cf-turnstile-response input'unun kapsayıcısı
            const inp = document.querySelector('input[name="cf-turnstile-response"], input[name="g-recaptcha-response"]');
            if (inp) {
                let el = inp.parentElement;
                for (let i = 0; i < 5 && el; i++) {
                    const r = el.getBoundingClientRect();
                    if (r.width >= 200 && r.width <= 460 && r.height >= 45 && r.height <= 120 && r.top >= 0) {
                        return { x: r.left, y: r.top, width: r.width, height: r.height };
                    }
                    el = el.parentElement;
                }
            }

            // Turnstile / challenge div kapsayıcısı
            for (const el of allNodes) {
                const r = el.getBoundingClientRect();
                if (r.width >= 240 && r.width <= 380 && r.height >= 55 && r.height <= 100 && r.top > 40) {
                    const idCls = ((el.id || '') + ' ' + (typeof el.className === 'string' ? el.className : '')).toLowerCase();
                    if (el.shadowRoot || idCls.includes('turnstile') || idCls.includes('challenge') || idCls.includes('cf-')) {
                        return { x: r.left, y: r.top, width: r.width, height: r.height };
                    }
                }
            }

            // "İlerlemek için kutuyu işaretleyin." / "Check the box" başlığının hemen altındaki kutuyu hesapla
            for (const el of allNodes) {
                if (el.children.length > 2) continue;
                const txt = norm((el.innerText || '').trim());
                if (!txt || txt.length > 90) continue;
                if (
                    txt.includes('kutuyu isaretleyin') ||
                    txt.includes('check the box') ||
                    txt.includes('verifies you are not a bot') ||
                    txt.includes('insan oldugunuzu dogrulayin')
                ) {
                    const r = el.getBoundingClientRect();
                    if (r.width > 100 && r.height > 10 && r.height < 90 && r.top >= 0 && r.top < 500) {
                        const modal = el.closest('[role="dialog"], .cc-modal-component, .cc-modal-body, .modal-container-component') || el.parentElement;
                        const mr = modal ? modal.getBoundingClientRect() : r;
                        const w = 300;
                        const x = mr.left + Math.max(12, (mr.width - w) / 2);
                        return { x, y: r.bottom + 30, width: w, height: 65 };
                    }
                }
            }
            return null;
        }
        """, default=None)

    def clear_cf_cookies_in_context(self):
        """Tarayıcıdaki yalnızca Cloudflare doğrulama çerezlerini temizler; site oturumunu korur."""
        try:
            all_c = self.context.cookies([self.base_url])
            kept, removed = strip_cloudflare_cookies(all_c)
            if removed > 0:
                self.context.clear_cookies()
                if kept:
                    apply_raw_cookies(self.context, kept, self.cookie_domain)
                log(f"[*] Takılan doğrulama için {removed} Cloudflare çerezi sıfırlandı (oturum korundu).")
        except Exception:
            pass

    def _extract_turnstile_params(self) -> dict:
        res = safe_evaluate(self.page, """
        () => {
            if (Array.isArray(window.__cbTsList) && window.__cbTsList.length > 0) {
                const last = window.__cbTsList[window.__cbTsList.length - 1];
                if (last && last.sitekey) {
                    return {
                        sitekey: String(last.sitekey),
                        action: String(last.action || ''),
                        cdata: String(last.cData || ''),
                        pagedata: String(last.chlPageData || '')
                    };
                }
            }
            const el = document.querySelector('[data-sitekey]');
            if (el) {
                return {
                    sitekey: el.getAttribute('data-sitekey') || '',
                    action: el.getAttribute('data-action') || '',
                    cdata: el.getAttribute('data-cdata') || '',
                    pagedata: ''
                };
            }
            return {};
        }
        """, default={})
        if isinstance(res, dict) and res.get("sitekey"):
            return res
        try:
            for fr in self.page.frames:
                u = fr.url or ""
                if "challenges.cloudflare.com" in u or "turnstile" in u:
                    m = re.search(r"/(0x[0-9A-Za-z_-]{16,})/", u)
                    if m:
                        return {"sitekey": m.group(1), "action": "", "cdata": "", "pagedata": ""}
        except Exception:
            pass
        return {}

    def _inject_turnstile_token(self, token: str) -> bool:
        return bool(safe_evaluate(self.page, f"""
        () => {{
            const tok = {json.dumps(token)};
            let applied = false;
            const inputs = document.querySelectorAll('input[name="cf-turnstile-response"], input[name="g-recaptcha-response"], textarea[name="cf-turnstile-response"]');
            for (const inp of inputs) {{
                inp.value = tok;
                inp.dispatchEvent(new Event('input', {{ bubbles: true }}));
                inp.dispatchEvent(new Event('change', {{ bubbles: true }}));
                applied = true;
            }}
            if (Array.isArray(window.__cbTsList)) {{
                for (let i = window.__cbTsList.length - 1; i >= 0; i--) {{
                    const item = window.__cbTsList[i];
                    if (item && typeof item.callback === 'function') {{
                        try {{ item.callback(tok); applied = true; }} catch (e) {{}}
                    }}
                }}
            }}
            return applied;
        }}
        """, default=False))

    def solve_turnstile_via_api(self) -> bool:
        """CAPTCHA_API_KEY tanımlıysa 2Captcha veya CapSolver API üzerinden Turnstile token'ını çözer."""
        if not CAPTCHA_API_KEY:
            return False
        params = self._extract_turnstile_params()
        sitekey = str(params.get("sitekey") or "").strip()
        if not sitekey:
            return False
        page_url = self.page.url or self.base_url
        provider = CAPTCHA_PROVIDER or "2captcha"
        log(f"[*] Turnstile API çözücü ({provider}) devreye alınıyor...")
        DASHBOARD.update(status="Doğrulama API ile çözülüyor...", status_tone="")

        def _post_json(u: str, body: dict) -> dict:
            req = urllib.request.Request(
                u,
                data=json.dumps(body).encode("utf-8"),
                headers={"Content-Type": "application/json", "User-Agent": "chess-bot-solver"},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=20) as resp:
                return json.loads(resp.read().decode("utf-8"))

        try:
            if provider == "capsolver":
                task = {
                    "type": "AntiTurnstileTaskProxyLess",
                    "websiteURL": page_url,
                    "websiteKey": sitekey,
                }
                meta = {}
                if params.get("action"):
                    meta["action"] = params["action"]
                if params.get("cdata"):
                    meta["cdata"] = params["cdata"]
                if meta:
                    task["metadata"] = meta
                cr = _post_json("https://api.capsolver.com/createTask", {"clientKey": CAPTCHA_API_KEY, "task": task})
                tid = cr.get("taskId")
                if not tid:
                    log(f"[!] CapSolver görev oluşturulamadı: {cr.get('errorDescription') or cr}")
                    return False
                token = ""
                for _ in range(30):
                    time.sleep(2.5)
                    rr = _post_json("https://api.capsolver.com/getTaskResult", {"clientKey": CAPTCHA_API_KEY, "taskId": tid})
                    if rr.get("status") == "ready":
                        token = str((rr.get("solution") or {}).get("token") or "")
                        break
                    if rr.get("errorId", 0) != 0:
                        log(f"[!] CapSolver hatası: {rr.get('errorDescription')}")
                        return False
            else:
                task = {
                    "type": "TurnstileTaskProxyless",
                    "websiteURL": page_url,
                    "websiteKey": sitekey,
                }
                if params.get("action"):
                    task["action"] = params["action"]
                if params.get("cdata"):
                    task["data"] = params["cdata"]
                if params.get("pagedata"):
                    task["pagedata"] = params["pagedata"]
                cr = _post_json("https://api.2captcha.com/createTask", {"clientKey": CAPTCHA_API_KEY, "task": task})
                tid = cr.get("taskId")
                if not tid:
                    log(f"[!] 2Captcha görev oluşturulamadı: {cr.get('errorDescription') or cr}")
                    return False
                token = ""
                for _ in range(30):
                    time.sleep(3.0)
                    rr = _post_json("https://api.2captcha.com/getTaskResult", {"clientKey": CAPTCHA_API_KEY, "taskId": tid})
                    if rr.get("status") == "ready":
                        token = str((rr.get("solution") or {}).get("token") or "")
                        break
                    if rr.get("errorId", 0) != 0:
                        log(f"[!] 2Captcha hatası: {rr.get('errorDescription')}")
                        return False

            if not token:
                log("[!] Turnstile API çözücü zaman aşımına uğradı.")
                return False
            if self._inject_turnstile_token(token):
                log("[+] Turnstile doğrulaması API üzerinden başarıyla geçildi!")
                time.sleep(1.5)
                return True
            log("[!] Turnstile token alındı ancak sayfa callback'ine enjekte edilemedi.")
            return False
        except Exception as e:
            log(f"[!] Turnstile API çözücü hatası: {e}")
            return False

    def click_turnstile(self, login_btn=None, allow_already_solved: bool = False) -> bool:
        if not allow_already_solved and not self.is_cf_interstitial() and self.is_turnstile_solved():
            if not self.has_turnstile_widget():
                return True
        if not self.has_turnstile_widget():
            return False

        # Cloudflare managed/non-interactive doğrulamasının kendi kendine tamamlanması için kısa bekleme
        # (erken tıklamak dönen doğrulamayı sıfırlayabilir)
        for _ in range(5):
            time.sleep(0.5)
            if self.has_connection_timeout_banner():
                return False
            if not self.is_cf_interstitial() and (not self.has_turnstile_widget() or (not allow_already_solved and self.is_turnstile_solved())):
                log("[+] Cloudflare doğrulaması otomatik tamamlandı!")
                time.sleep(0.6)
                return True

        # CAPTCHA_API_KEY tanımlıysa doğrudan API çözücüyü çalıştır
        if CAPTCHA_API_KEY and self.solve_turnstile_via_api():
            return True

        x_offsets = (28.0, 34.0, 44.0, 26.0)

        for attempt in range(4):
            if self.has_connection_timeout_banner():
                log("[!] Doğrulama sırasında 'Bağlantı zaman aşımına uğradı' uyarısı algılandı!")
                return False
            if not self.has_turnstile_widget():
                return True

            box = self.find_turnstile_box()
            if box:
                cx = box["x"] + x_offsets[attempt % len(x_offsets)] + random.uniform(-1.5, 1.5)
                cy = box["y"] + (box["height"] / 2.0) + random.uniform(-2.5, 2.5)
            elif login_btn is not None:
                try:
                    bb = login_btn.bounding_box()
                except Exception:
                    bb = None
                if not bb:
                    return False
                cx = bb["x"] + random.uniform(26, 36)
                cy = bb["y"] + bb["height"] + random.uniform(44, 52)
            else:
                time.sleep(1.2)
                continue

            # İlk 2 denemede X11 OS-level tıklama (xdotool varsa), diğerlerinde CDP HumanMouse kullan
            use_os = (attempt in (1, 3))
            mode_lbl = "X11" if use_os else "CDP"
            log(f"[*] Cloudflare kutucuğu tıklanıyor ({attempt + 1}/4 | {mode_lbl} | x={cx:.0f}, y={cy:.0f})...")
            try:
                clicked_ok = self.mouse.os_click_at(cx, cy) if use_os else False
                if not clicked_ok:
                    self.mouse.click_at(cx, cy)
            except Exception:
                time.sleep(1.5)
                continue

            for _ in range(8):
                time.sleep(0.85)
                if self.has_connection_timeout_banner():
                    log("[!] Doğrulama beklerken bağlantı zaman aşımı çıktı, sayfa yenilenecek...")
                    return False
                if not self.is_cf_interstitial() and (not self.has_turnstile_widget() or self.is_turnstile_solved()):
                    log("[+] Cloudflare doğrulama kutucuğu geçildi!")
                    time.sleep(0.8)
                    return True

        return (not self.is_cf_interstitial()) and (not self.has_turnstile_widget() or self.is_turnstile_solved())

    def handle_turnstile_modal(self) -> bool:
        """Oyun başlatırken açılan 'İlerlemek için kutuyu işaretleyin' / Cloudflare Turnstile pencerelerini çözer."""
        if not self.has_turnstile_widget():
            return False
        if self.has_connection_timeout_banner():
            return False
        DASHBOARD.update(status="Cloudflare doğrulaması geçiliyor...", status_tone="")
        log("[*] Oyun içi Cloudflare doğrulama penceresi algılandı, kutucuk işaretleniyor...")
        solved = self.click_turnstile(allow_already_solved=True)
        # Bazen iki doğrulama penceresi üst üste gelebilir; bağlantı kopmadıysa kalanını da çöz
        if self.has_turnstile_widget() and not self.has_connection_timeout_banner():
            time.sleep(1.0)
            solved = self.click_turnstile(allow_already_solved=True) or solved
        if solved:
            DASHBOARD.update(status="Doğrulama geçildi, maç başlatılıyor...", status_tone="")
        return solved

    def pass_cf_if_needed(self):
        for attempt in range(6):
            if not self.is_cf_interstitial():
                return
            DASHBOARD.update(status=f"{self.site_name} güvenlik doğrulaması geçiliyor...", status_tone="")
            log(f"[*] Tam sayfa Cloudflare algılandı ({attempt + 1}/6)...")
            time.sleep(2.5)
            if not self.is_cf_interstitial():
                return
            self.click_turnstile()
            for _ in range(8):
                time.sleep(1.0)
                if not self.is_cf_interstitial():
                    log("[+] Cloudflare doğrulaması geçildi.")
                    time.sleep(1.5)
                    return

    def detect_logged_in_username(self) -> str:
        return ""

    def _sync_cookies_to_worker(self, cookies: list):
        """Tazelenmiş oturum çerezlerini kullanıcının şifreli Cloudflare bulut kaydına geri yazar."""
        if not WORKER_URL or not PANEL_TOKEN_ENV or not ACCOUNT_ID or not cookies:
            return
        try:
            payload = {
                "account_id": ACCOUNT_ID,
                "site": self.site_name.lower(),
                "cookies": json.dumps(cookies, ensure_ascii=False, separators=(",", ":")),
            }
            req = urllib.request.Request(
                f"{WORKER_URL}/internal/cookies",
                data=json.dumps(payload, ensure_ascii=False).encode("utf-8"),
                headers={
                    "Content-Type": "application/json",
                    "X-Internal-Secret": PANEL_TOKEN_ENV,
                    "User-Agent": "chess-bot-worker-client",
                },
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=10) as resp:
                if 200 <= resp.status < 300:
                    log(f"[+] {self.site_name} çerezleri bulut hesabına otomatik senkronize edildi.")
        except Exception as e:
            log(f"[*] Bulut çerez senkronizasyonu atlandı: {e}")

    def save_session(self):
        try:
            raw_cookies = self.context.cookies([self.base_url])
            cookies, _ = strip_cloudflare_cookies(raw_cookies)
            if cookies:
                if PANEL_TOKEN_ENV:
                    blob = encrypt_json_blob(cookies, PANEL_TOKEN_ENV)
                    with open(self.session_file, "w", encoding="utf-8") as f:
                        json.dump({"encrypted": True, "v": 1, "blob": blob}, f)
                    log(f"[+] {self.site_name} oturumu şifreli (AES-256) olarak kaydedildi ({len(cookies)} çerez).")
                else:
                    with open(self.session_file, "w", encoding="utf-8") as f:
                        json.dump(cookies, f)
                    log(f"[+] {self.site_name} oturumu kaydedildi ({len(cookies)} çerez).")
                self._sync_cookies_to_worker(cookies)
        except Exception as e:
            log(f"[!] Oturum kaydetme hatası: {e}")

    def load_cached_cookies(self, env_cookies: str) -> bool:
        sources = []
        # 1) Öncelik: kullanıcının bulutta (uygulama içi WebView veya manuel) kaydettiği en güncel çerezler
        if env_cookies:
            try:
                data = json.loads(env_cookies)
                if isinstance(data, list) and data:
                    sources.append(("bulut oturum çerezleri", data))
            except Exception:
                pass
        # 2) Yedek: önceki çalışmadan kalan şifreli oturum önbelleği
        if os.path.exists(self.session_file):
            try:
                with open(self.session_file, "r", encoding="utf-8") as f:
                    data = json.load(f)
                if isinstance(data, dict) and data.get("encrypted") and data.get("blob"):
                    if PANEL_TOKEN_ENV:
                        try:
                            dec = decrypt_creds_blob(str(data["blob"]), PANEL_TOKEN_ENV)
                            if isinstance(dec, list) and dec:
                                sources.append(("şifreli oturum (cache)", dec))
                        except Exception:
                            log("[*] Şifreli oturum önbelleği çözülemedi, yeni giriş yapılacak.")
                elif isinstance(data, list) and data:
                    sources.append(("kayıtlı oturum (cache)", data))
            except Exception:
                pass

        for src_name, raw in sources:
            try:
                self.context.clear_cookies()
                if not apply_raw_cookies(self.context, raw, self.cookie_domain):
                    continue
                log(f"[*] {self.site_name} - {src_name} doğrulanıyor...")
                if self.verify_cookie_session():
                    log(f"[+] {self.site_name} - {src_name} ile doğrudan oturum açıldı!")
                    self.save_session()
                    return True
                log(f"[!] {src_name} geçersiz veya süresi dolmuş.")
            except Exception as e:
                log(f"[!] Çerez yükleme hatası: {e}")

        self.context.clear_cookies()
        return False

    def verify_cookie_session(self) -> bool:
        raise NotImplementedError

    def login(self):
        raise NotImplementedError

    def start_new_game(self, prev_game_url: str = "", game_idx: int = 1) -> str:
        raise NotImplementedError

    def detect_player_color(self) -> chess.Color:
        raise NotImplementedError

    def get_board_box(self) -> dict | None:
        raise NotImplementedError

    def get_pieces_with_status(self) -> tuple[dict[int, str], bool]:
        raise NotImplementedError

    def get_pieces(self) -> dict[int, str]:
        return self.get_pieces_with_status()[0]

    def get_move_list_san(self) -> list[str]:
        return []

    def get_turn_from_dom(self, my_color: chess.Color) -> chess.Color | None:
        return None

    def get_clocks(self) -> tuple[float | None, float | None, str, str]:
        return None, None, "--:--", "--:--"

    def get_players_info(self, is_black: bool | None = None) -> dict[str, str]:
        return {"my_name": "", "my_rating": "", "opp_name": "", "opp_rating": ""}

    def get_raw_game_over(self) -> dict:
        raise NotImplementedError

    def get_game_over_info(self, my_color: chess.Color | None = None, board: chess.Board | None = None) -> dict | None:
        raw = self.get_raw_game_over()
        if raw and raw.get("isOver"):
            return parse_game_over_details(raw, my_color, board)
        return None

    def is_game_over(self) -> bool:
        raw = self.get_raw_game_over()
        return bool(raw and raw.get("isOver"))

    def check_claim_victory(self):
        return

    def handle_promotion(self, promotion: str | None, is_black: bool, x2: float, y2: float):
        raise NotImplementedError

    def make_move(self, move: chess.Move, is_black: bool) -> bool:
        board_box = self.get_board_box()
        if not board_box:
            log("[!] Tahta koordinatları alınamadı.")
            return False

        uci = move.uci()
        from_sq, to_sq = uci[:2], uci[2:4]
        promotion = uci[4] if len(uci) == 5 else None

        x1, y1 = square_to_human_coords(from_sq, board_box, is_black)
        x2, y2 = square_to_human_coords(to_sq, board_box, is_black)

        before = self.get_pieces()

        use_drag = random.random() < 0.25
        if use_drag:
            self.mouse.drag_to(x1, y1, x2, y2)
        else:
            self.mouse.click_at(x1, y1)
            time.sleep(random.uniform(0.08, 0.20))
            self.mouse.click_at(x2, y2)

        self.handle_promotion(promotion, is_black, x2, y2)

        for _ in range(4):
            time.sleep(0.18)
            after, anim = self.get_pieces_with_status()
            if anim or (before and after and after != before):
                return True

        if self.is_game_over():
            return True

        if use_drag:
            self.mouse.click_at(x1, y1)
            time.sleep(random.uniform(0.09, 0.18))
            self.mouse.click_at(x2, y2)
        else:
            self.mouse.drag_to(x1, y1, x2, y2)
        self.handle_promotion(promotion, is_black, x2, y2)

        for _ in range(4):
            time.sleep(0.18)
            after, anim = self.get_pieces_with_status()
            if anim or (before and after and after != before):
                return True

        return False


class ChessComAdapter(BaseSiteAdapter):
    site_name = "Chess.com"
    base_url = "https://www.chess.com"
    cookie_domain = ".chess.com"
    session_file = "session_cookies_chesscom.json"

    def __init__(self, context, page, mouse: HumanMouse):
        super().__init__(context, page, mouse)
        if ACCOUNT_ID:
            self.session_file = f"session_cookies_chesscom_{ACCOUNT_ID}.json"
        ov_u = str(USER_CREDS_OVERRIDE.get("cu") or "").strip()
        ov_p = str(USER_CREDS_OVERRIDE.get("cp") or "")
        ov_c = str(USER_CREDS_OVERRIDE.get("cc") or "").strip()
        self._using_user_creds = bool(ov_u or ov_p or ov_c)
        if self._using_user_creds:
            self.username = ov_u
            self.password = ov_p
            self.env_cookies = ov_c
        else:
            self.username = (os.getenv("CHESS_USERNAME") or "").strip()
            self.password = os.getenv("CHESS_PASSWORD") or ""
            self.env_cookies = (os.getenv("CHESS_COOKIES") or "").strip()
        self._api_rating_cache: dict[tuple[str, str], tuple[str, float]] = {}
        self._ws_games_by_id: dict[str, dict[str, str]] = {}
        self._callback_cache: dict[str, dict[str, str]] = {}
        self._detected_time_class: str = ""
        self._failed_asset_count: int = 0
        self._attach_network_sniffer()

    def _reset_game_player_caches(self):
        self._ws_games_by_id = {}
        self._callback_cache = {}
        self._api_rating_cache = {}
        self._detected_time_class = ""

    @staticmethod
    def _normalize_elo(val) -> str:
        if val is None or isinstance(val, bool):
            return ""
        s = str(val).strip()
        m = re.match(r"^\(?\s*(\d{3,4}\??)\s*\)?$", s)
        if not m:
            return ""
        num_str = m.group(1)
        try:
            num = int(num_str.rstrip("?"))
        except ValueError:
            return ""
        return num_str if (100 <= num <= 4000) else ""

    @staticmethod
    def _extract_game_id_from_url(url: str) -> str:
        if not url:
            return ""
        m = re.search(r"/(?:game/(?:live/|daily/)?|service/battle/games/)(\d{5,})", url)
        return m.group(1) if m else ""

    @staticmethod
    def _infer_time_class(raw_tc: str = "", base_sec: float | None = None, inc_sec: float = 0.0) -> str:
        tc = str(raw_tc or "").strip().lower()
        if tc in ("bullet", "blitz", "rapid", "daily"):
            return tc
        if "/" in tc:
            return "daily"
        m_plus = re.match(r"^(\d+)(?:\+(\d+))?$", tc)
        if m_plus:
            b = int(m_plus.group(1))
            inc = int(m_plus.group(2) or 0)
            b_sec = b if b >= 60 else (b * 60)
            est = b_sec + 40 * inc
            if est < 180:
                return "bullet"
            if est < 600:
                return "blitz"
            return "rapid"
        if base_sec is not None and base_sec > 0:
            est = float(base_sec) + 40.0 * float(inc_sec or 0.0)
            if est < 165:
                return "bullet"
            if est < 540:
                return "blitz"
            return "rapid"
        return ""

    def _merge_game_bucket(self, game_id: str, updates: dict[str, str]):
        if not game_id or not updates:
            return
        bucket = self._ws_games_by_id.setdefault(game_id, {})
        for k, v in updates.items():
            if v:
                bucket[k] = v
        if len(self._ws_games_by_id) > 25:
            for old_k in list(self._ws_games_by_id.keys())[:-20]:
                if old_k != game_id:
                    self._ws_games_by_id.pop(old_k, None)

    def _extract_players_from_payload(self, obj, game_id_hint: str = "", depth: int = 0):
        """Yalnızca belirli bir game_id'ye ait WebSocket/HTTP JSON paketlerinden renk-doğrulamalı oyuncu/Elo ayıklar."""
        if depth > 6 or obj is None:
            return
        if isinstance(obj, list):
            for item in obj[:15]:
                self._extract_players_from_payload(item, game_id_hint=game_id_hint, depth=depth + 1)
            return
        if not isinstance(obj, dict):
            return

        gid = game_id_hint
        if not gid:
            looks_like_game = any(
                k in obj for k in ("pgnHeaders", "moveList", "moves", "plyCount", "players", "timeClass", "baseTime1", "fen")
            )
            if looks_like_game:
                raw_id = obj.get("id") or obj.get("gameId") or obj.get("game_id")
                if raw_id is not None and re.match(r"^\d{6,}$", str(raw_id).strip()):
                    gid = str(raw_id).strip()
            if not gid and isinstance(obj.get("game"), dict):
                raw_id = obj["game"].get("id") or obj["game"].get("gameId")
                if raw_id is not None and re.match(r"^\d{6,}$", str(raw_id).strip()):
                    gid = str(raw_id).strip()

        extracted: dict[str, str] = {}

        tc_raw = obj.get("timeClass") or obj.get("time_class")
        if tc_raw:
            tc_norm = self._infer_time_class(str(tc_raw))
            if tc_norm:
                extracted["time_class"] = tc_norm
        elif obj.get("baseTime1") is not None:
            try:
                bt = float(obj.get("baseTime1"))
                b_sec = bt / 10.0 if bt >= 600 and (bt % 10 == 0) and bt > 3600 else bt
                inc_raw = float(obj.get("timeIncrement1") or 0)
                inc_sec = inc_raw / 10.0 if bt > 3600 else inc_raw
                tc_norm = self._infer_time_class(base_sec=b_sec, inc_sec=inc_sec)
                if tc_norm:
                    extracted["time_class"] = tc_norm
            except Exception:
                pass

        # 1) pgnHeaders biçimi (White, Black, WhiteElo, BlackElo, TimeControl)
        hdr = obj.get("pgnHeaders") if isinstance(obj.get("pgnHeaders"), dict) else obj
        if isinstance(hdr, dict) and ("WhiteElo" in hdr or "BlackElo" in hdr):
            w_name = self._clean_username(str(hdr.get("White") or ""))
            b_name = self._clean_username(str(hdr.get("Black") or ""))
            w_elo = self._normalize_elo(hdr.get("WhiteElo"))
            b_elo = self._normalize_elo(hdr.get("BlackElo"))
            if w_name and w_name != "?":
                extracted["white_name"] = w_name
            if b_name and b_name != "?":
                extracted["black_name"] = b_name
            if w_elo:
                extracted["white_rating"] = w_elo
            if b_elo:
                extracted["black_rating"] = b_elo
            if hdr.get("TimeControl") and "time_class" not in extracted:
                tc_norm = self._infer_time_class(str(hdr.get("TimeControl")))
                if tc_norm:
                    extracted["time_class"] = tc_norm

        # 2) players listesi veya dict — HER ZAMAN pl.get("color") alanını kontrol et!
        #    (Chess.com callback'te players.top=black, players.bottom=white döner; renk kontrolü şarttır!)
        players = obj.get("players")
        if isinstance(players, list) and len(players) == 2 and all(isinstance(x, dict) for x in players):
            has_live_marker = any(k in obj for k in ("moveList", "moves", "plyCount", "seq", "pgnHeaders", "timeClass"))
            for idx, pl in enumerate(players):
                uname = self._clean_username(str(pl.get("uid") or pl.get("username") or ""))
                raw_r = pl.get("rating") if pl.get("rating") is not None else pl.get("elo")
                r_str = self._normalize_elo(raw_r)
                color_raw = str(pl.get("color") or "").strip().lower()
                side = ""
                if color_raw in ("white", "w", "1"):
                    side = "white"
                elif color_raw in ("black", "b", "2"):
                    side = "black"
                elif not color_raw and has_live_marker:
                    side = "white" if idx == 0 else "black"
                if side:
                    if uname:
                        extracted[f"{side}_name"] = uname
                    if r_str:
                        extracted[f"{side}_rating"] = r_str
        elif isinstance(players, dict):
            for key in ("white", "black", "top", "bottom"):
                pl = players.get(key)
                if not isinstance(pl, dict):
                    continue
                uname = self._clean_username(str(pl.get("username") or pl.get("uid") or ""))
                raw_r = pl.get("rating") if pl.get("rating") is not None else pl.get("elo")
                r_str = self._normalize_elo(raw_r)
                color_raw = str(pl.get("color") or "").strip().lower()
                side = ""
                if color_raw in ("white", "w", "1"):
                    side = "white"
                elif color_raw in ("black", "b", "2"):
                    side = "black"
                elif key in ("white", "black"):
                    side = key
                if side:
                    if uname:
                        extracted[f"{side}_name"] = uname
                    if r_str:
                        extracted[f"{side}_rating"] = r_str

        if gid and extracted:
            self._merge_game_bucket(gid, extracted)

        for k in ("data", "game", "body", "message"):
            if k in obj and isinstance(obj[k], (dict, list)):
                self._extract_players_from_payload(obj[k], game_id_hint=gid, depth=depth + 1)

    def _attach_network_sniffer(self):
        """Chess.com canlı WebSocket ve callback JSON yanıtlarından yalnızca game_id eşleşen oyuncu/Elo bilgisini yakalar."""
        def on_ws(ws):
            def on_frame(payload):
                try:
                    txt = payload if isinstance(payload, str) else ""
                    if not txt or len(txt) > 250000:
                        return
                    if ("rating" not in txt) and ("WhiteElo" not in txt) and ("players" not in txt):
                        return
                    data = json.loads(txt)
                    self._extract_players_from_payload(data)
                except Exception:
                    pass
            try:
                ws.on("framereceived", on_frame)
            except Exception:
                pass

        def on_response(resp):
            try:
                url = resp.url or ""
                if ("/callback/live/game/" in url or "/callback/daily/game/" in url or "/service/battle/games/" in url):
                    if resp.status == 200:
                        gid = self._extract_game_id_from_url(url)
                        if gid:
                            data = resp.json()
                            self._extract_players_from_payload(data, game_id_hint=gid)
            except Exception:
                pass

        def on_req_failed(req):
            try:
                rtype = getattr(req, "resource_type", "") or ""
                if rtype in ("stylesheet", "script"):
                    self._failed_asset_count += 1
            except Exception:
                pass

        try:
            self.page.on("websocket", on_ws)
            self.page.on("response", on_response)
            self.page.on("requestfailed", on_req_failed)
        except Exception:
            pass

    def is_logged_in_dom(self) -> bool:
        return bool(safe_evaluate(self.page, """
        () => {
            const url = window.location.href.toLowerCase();
            if (!url.includes('chess.com') || url.includes('/login')) return false;
            const authLinks = document.querySelectorAll('a[href*="/login"], a[href*="/register"]');
            for (const a of authLinks) {
                const r = a.getBoundingClientRect();
                if (r.width > 0 && r.height > 0) return false;
            }
            const sels = [
                'a[href*="/member/"]', '[data-nav-link="home"]', '[data-cy="nav-link-play"]',
                '.nav-user-popover', '.home-user-info', '.create-game-component',
                'button[data-cy="new-game-index-play"]', 'wc-chess-board', 'chess-board'
            ];
            return sels.some(s => !!document.querySelector(s));
        }
        """, default=False))

    def wait_login(self, timeout_sec: int = 20) -> bool:
        deadline = time.time() + timeout_sec
        while time.time() < deadline:
            if not self.is_cf_interstitial() and self.is_logged_in_dom():
                return True
            time.sleep(0.6)
        return False

    def detect_logged_in_username(self) -> str:
        res = safe_evaluate(self.page, """
        () => {
            const sels = [
                '.nav-user-popover a[href*="/member/"]',
                '.home-user-info a[href*="/member/"]',
                '#sb a[href*="/member/"]',
                'a[data-cy="nav-link-profile"]',
                'a[href*="/member/"]'
            ];
            for (const s of sels) {
                const el = document.querySelector(s);
                if (!el) continue;
                const href = el.getAttribute('href') || '';
                const m = href.match(/\/member\/([A-Za-z0-9_-]{2,40})/);
                if (m) return m[1];
            }
            if (window.context && window.context.user && window.context.user.username) {
                return String(window.context.user.username);
            }
            return '';
        }
        """, default="")
        u = str(res or "").strip()
        if not u and self.username and "@" not in self.username:
            u = self.username.strip()
        return u

    def verify_cookie_session(self) -> bool:
        self.page.goto("https://www.chess.com/home", wait_until="domcontentloaded", timeout=35000)
        time.sleep(2.5)
        self.pass_cf_if_needed()
        return self.wait_login(timeout_sec=8)

    def ensure_credentials(self):
        user_inp = find_first_visible(self.page, [
            "#login-username", "#username", "input[name='username']",
            "input[name='_username']", "input[autocomplete='username']", "input[type='email']"
        ])
        if not (user_inp.input_value(timeout=2000) or "").strip():
            user_inp.click()
            user_inp.fill("")
            user_inp.type(self.username, delay=random.randint(45, 95))

        pass_inp = find_first_visible(self.page, [
            "#login-password", "#password", "input[name='password']",
            "input[name='_password']", "input[type='password']"
        ])
        if not (pass_inp.input_value(timeout=2000) or ""):
            pass_inp.click()
            pass_inp.fill("")
            pass_inp.type(self.password, delay=random.randint(45, 95))

    def _read_login_error_dom(self) -> tuple[str, str]:
        """Chess.com giriş sayfasındaki hata mesajını okur ve kullanıcıya anlaşılır Türkçe sebep döndürür."""
        raw_err = safe_evaluate(self.page, """
        () => {
            const sels = [
                '.authentication-login-error',
                '.login-error',
                '.form-error-message',
                '.cc-alert-banner-component',
                '.cc-input-error-message',
                '[data-cy*="error"]',
                '[role="alert"]',
                '.alert-banner-message',
                'p[class*="error"]',
                'div[class*="error"]'
            ];
            const out = [];
            for (const s of sels) {
                for (const el of document.querySelectorAll(s)) {
                    const r = el.getBoundingClientRect();
                    if (r.width <= 0 || r.height <= 0) continue;
                    const t = (el.innerText || el.textContent || '').trim();
                    if (t && t.length >= 4 && t.length <= 260 && !out.includes(t)) out.push(t);
                }
            }
            const url = window.location.href.toLowerCase();
            const body = (document.body ? document.body.innerText : '').slice(0, 1800);
            return { errs: out, url, body };
        }
        """, default={})
        if not isinstance(raw_err, dict):
            return "", ""
        errs_txt = " | ".join(raw_err.get("errs") or [])
        body_txt = str(raw_err.get("body") or "")
        url_txt = str(raw_err.get("url") or "")
        low = normalize_tr(errs_txt + " " + body_txt + " " + url_txt)

        if any(k in low for k in ("two-factor", "2fa", "verification code", "dogrulama kodu", "authenticator", "otp")):
            return "TWO_FACTOR_REQUIRED", "Chess.com iki adımlı doğrulama (2FA) kodu istiyor. Hesap sekmesine tarayıcı çerezlerini (Cookies) girin veya 2FA'yı kontrol edin."
        if any(k in low for k in (
            "invalid username", "invalid password", "wrong password", "incorrect",
            "hatali", "yanlis", "gecersiz kullanici", "does not match", "not recognized",
            "eslesmiyor", "bulunamadi", "could not find", "please check your username"
        )):
            return "INVALID_CREDENTIALS", "Chess.com kullanıcı adı veya şifre hatalı! Hesap sekmesinden bilgilerinizi kontrol edip tekrar kaydedin."
        if any(k in low for k in ("account closed", "banned", "suspended", "locked", "hesabiniz kapatildi", "askiya alindi")):
            return "ACCOUNT_LOCKED", "Chess.com hesabı kilitli veya askıya alınmış görünüyor."
        if any(k in low for k in ("too many", "rate limit", "cok fazla", "try again later", "daha sonra tekrar")):
            return "RATE_LIMITED", "Çok fazla hatalı giriş denemesi nedeniyle Chess.com geçici olarak engelledi. Bir süre sonra tekrar deneyin."
        if errs_txt:
            return "LOGIN_FAILED", f"Chess.com giriş hatası: {errs_txt[:150]}"
        return "", ""

    def login(self):
        DASHBOARD.update(status="Chess.com oturumu açılıyor...", status_tone="")
        if self.env_cookies:
            try:
                parsed_c = json.loads(self.env_cookies)
                if not isinstance(parsed_c, list) or not parsed_c:
                    raise ValueError("Liste değil")
            except Exception:
                raise AccountAuthError(
                    "INVALID_COOKIES",
                    "Chess.com çerez (Cookie) verisi geçerli JSON formatında değil! Hesap sekmesinden düzeltin.",
                    "Chess.com",
                )

        if not self.env_cookies and (not self.username or not self.password):
            raise AccountAuthError(
                "MISSING_CREDENTIALS",
                "Chess.com kullanıcı adı ve şifre (veya çerez) eksik! Hesap sekmesinden bilgilerinizi girip kaydedin.",
                "Chess.com",
            )
        if self.load_cached_cookies(self.env_cookies):
            DASHBOARD.update(last_error=None)
            dismiss_popups_and_banners(self.page, self.is_game_over)
            return

        if not self.username or not self.password:
            raise AccountAuthError(
                "COOKIES_EXPIRED",
                "Chess.com çerezlerinin süresi dolmuş veya geçersiz! Hesap sekmesinden yeni çerez veya kullanıcı adı/şifre girin.",
                "Chess.com",
            )

        log("[*] Chess.com giriş sayfasına gidiliyor...")
        self.page.goto("https://www.chess.com/login", wait_until="domcontentloaded", timeout=40000)
        time.sleep(3)
        self.pass_cf_if_needed()
        dismiss_popups_and_banners(self.page, self.is_game_over)
        if self.wait_login(timeout_sec=3):
            DASHBOARD.update(last_error=None)
            self.save_session()
            return

        last_err_code, last_err_msg = "", ""
        for attempt in range(1, 4):
            log(f"[*] Chess.com giriş denemesi {attempt}/3...")
            self.pass_cf_if_needed()
            self.ensure_credentials()
            login_btn = find_first_visible(self.page, [
                "#login", "button[type='submit']", "button[data-cy='login']", "form button[class*='primary']"
            ])
            time.sleep(1.2)
            if self.has_turnstile_widget() and not self.is_turnstile_solved():
                self.click_turnstile(login_btn=login_btn)
            self.ensure_credentials()
            time.sleep(random.uniform(0.4, 0.8))
            login_btn.click()

            if self.wait_login(timeout_sec=12):
                log(f"[+] Chess.com girişi başarılı: {self.page.url}")
                DASHBOARD.update(last_error=None)
                self.save_session()
                dismiss_popups_and_banners(self.page, self.is_game_over)
                return

            err_code, err_msg = self._read_login_error_dom()
            if err_code:
                last_err_code, last_err_msg = err_code, err_msg
                log(f"[!] Chess.com giriş uyarısı: {err_msg}")
                if err_code in ("INVALID_CREDENTIALS", "TWO_FACTOR_REQUIRED", "ACCOUNT_LOCKED", "RATE_LIMITED"):
                    save_debug_screenshot(self.page, "debug_login_error.png")
                    raise AccountAuthError(err_code, err_msg, "Chess.com")
            time.sleep(2)

        save_debug_screenshot(self.page, "debug_login_error.png")
        raise AccountAuthError(
            last_err_code or "LOGIN_FAILED",
            last_err_msg or "Chess.com girişi tamamlanamadı! Kullanıcı adı/şifrenizi kontrol edin (gerekirse çerez kullanın).",
            "Chess.com",
        )

    def find_green_sidebar_button_box(self) -> dict | None:
        return safe_evaluate(self.page, """
        () => {
            const norm = (s) => (s || '').replace(/İ/g,'i').replace(/I/g,'i').replace(/ı/g,'i').toLowerCase().trim();
            const board = document.querySelector('wc-chess-board, chess-board');
            const minLeft = board ? (board.getBoundingClientRect().right - 30) : 450;

            const isGreenBg = (el) => {
                if (!el) return false;
                const st = getComputedStyle(el);
                if (st.display === 'none' || st.visibility === 'hidden' || parseFloat(st.opacity || '1') < 0.25) return false;
                const bg = st.backgroundColor || '';
                // Hem klasik rgb(R, G, B) hem CSS Color 4 rgb(R G B) desteği
                const m = bg.match(/rgba?\(\s*(\d+(?:\.\d+)?)[,\s]+(\d+(?:\.\d+)?)[,\s]+(\d+(?:\.\d+)?)/i);
                if (m) {
                    const R = parseFloat(m[1]);
                    const G = parseFloat(m[2]);
                    const B = parseFloat(m[3]);
                    if (G > R + 15 && G > B + 20 && G >= 105) return true;
                }
                const cls = (typeof el.className === 'string' ? el.className : '').toLowerCase();
                if (cls.includes('cc-button-primary') || cls.includes('ui_v5-button-primary')) return true;
                return false;
            };

            // Shadow DOM dahil tüm etkileşimli buton adaylarını topla
            const allButtons = [];
            const walk = (root) => {
                if (!root) return;
                const stack = [root];
                while (stack.length) {
                    const n = stack.pop();
                    if (!n || n.nodeType !== 1) continue;
                    const tag = (n.tagName || '').toLowerCase();
                    if (tag === 'button' || tag === 'a' || n.getAttribute('role') === 'button') {
                        allButtons.push(n);
                    }
                    if (n.shadowRoot) {
                        for (let i = n.shadowRoot.children.length - 1; i >= 0; i--) stack.push(n.shadowRoot.children[i]);
                    }
                    for (let i = n.children.length - 1; i >= 0; i--) stack.push(n.children[i]);
                }
            };
            walk(document.body);

            let best = null;
            for (const b of allButtons) {
                if (b.disabled || b.getAttribute('aria-disabled') === 'true') continue;
                const r = b.getBoundingClientRect();
                if (r.width < 120 || r.height < 34 || r.left < minLeft) continue;
                if (r.bottom <= 0 || r.top > window.innerHeight + 20) continue;

                const txt = (b.innerText || b.textContent || '').replace(/\s+/g, ' ').trim();
                const tNorm = norm(txt);
                if (tNorm.includes('secenek') || tNorm.includes('option') || tNorm.includes('botlarla oyna') || tNorm.includes('play bots')) {
                    continue;
                }

                let green = isGreenBg(b);
                if (!green && b.firstElementChild) {
                    green = isGreenBg(b.firstElementChild);
                }
                if (!green) {
                    const cls = (typeof b.className === 'string' ? b.className : '').toLowerCase();
                    if (
                        (tNorm === 'oyna' || tNorm === 'play' || tNorm === 'oyunu baslatin' || tNorm === 'start game' || tNorm === 'choose' || tNorm === 'sec') &&
                        (cls.includes('primary') || cls.includes('play') || r.width >= 200)
                    ) {
                        green = true;
                    }
                }
                if (!green) continue;

                const score = r.width + (r.top * 0.25) + ((tNorm === 'oyna' || tNorm === 'play' || tNorm === 'oyunu baslatin' || tNorm === 'start game') ? 500 : 0);
                if (!best || score > best.score) {
                    best = { x: r.left, y: r.top, width: r.width, height: r.height, text: txt, score };
                }
            }
            if (best) {
                return { x: best.x, y: best.y, width: best.width, height: best.height, text: best.text };
            }
            return null;
        }
        """, default=None)

    def is_play_ui_rendered(self) -> dict:
        """Sayfanın CSS/JS, satranç tahtası ve yerleşimiyle gerçekten düzgün yüklenip yüklenmediğini denetler."""
        res = safe_evaluate(self.page, """
        () => {
            const board = document.querySelector('wc-chess-board, chess-board');
            const br = board ? board.getBoundingClientRect() : null;
            const hasBoard = !!(br && br.width >= 200 && br.height >= 200);
            const boardTop = br ? Math.round(br.top) : -1;

            const sbEl = document.querySelector(
                '#board-layout-sidebar, .board-layout-sidebar, .create-game-component, .new-game-index-component, .quick-play-component'
            );
            const sbr = sbEl ? sbEl.getBoundingClientRect() : null;
            const hasSidebar = !!(sbr && sbr.width >= 160 && sbr.height >= 160);
            const sidebarTop = sbr ? Math.round(sbr.top) : -1;

            // CSS yüklenmediğinde sol menü tüm sayfa genişliğine yayılır ve "İçeriğe geçiş yapın / Skip to content" görünür olur
            const navEl = document.querySelector('#sb, .nav-panel-component, nav[data-cy="nav"]');
            const navRect = navEl ? navEl.getBoundingClientRect() : null;
            const navBroken = !!(navRect && navRect.width > 420);

            let skipLinkBroken = false;
            for (const el of document.querySelectorAll('a, button')) {
                const t = (el.innerText || '').trim().toLowerCase();
                if (t === 'içeriğe geçiş yapın' || t === 'skip to content') {
                    const r = el.getBoundingClientRect();
                    if (r.width > 80 && r.height > 20 && r.top >= 0 && r.top < 500 && r.left >= 0) {
                        skipLinkBroken = true;
                        break;
                    }
                }
            }

            let brokenImgs = 0;
            for (const img of document.querySelectorAll('img')) {
                if (img.complete && img.naturalWidth === 0) brokenImgs++;
            }

            let loadedSheets = 0;
            for (const s of document.styleSheets) {
                try {
                    if (s.cssRules && s.cssRules.length > 0) loadedSheets++;
                } catch (e) {
                    // Cross-origin stylesheet yüklendiyse cssRules SecurityError fırlatır; yüklü sayılır
                    loadedSheets++;
                }
            }

            // Gerçekten düzgün render: tahta görünür ve üst alanda olmalı, CSS kırık olmamalı
            const layoutOk = !navBroken && !skipLinkBroken && hasBoard && boardTop >= -40 && boardTop < 420;
            const hasActiveGameOrSidebar = hasSidebar || !!document.querySelector(
                '.clock-component, .resign-button-component, button[data-cy="new-game-index-play"]'
            );
            const ready = layoutOk && hasActiveGameOrSidebar;

            return {
                ready,
                hasBoard,
                boardTop,
                hasSidebar,
                sidebarTop,
                navBroken,
                skipLinkBroken,
                brokenImgs,
                loadedSheets,
                title: document.title || '',
                url: window.location.href || ''
            };
        }
        """, default={})
        return res if isinstance(res, dict) else {"ready": False}

    def clear_browser_cache(self, disable_cache: bool = False):
        try:
            safe_evaluate(self.page, """
            async () => {
                if ('serviceWorker' in navigator) {
                    const regs = await navigator.serviceWorker.getRegistrations();
                    for (const r of regs) { try { await r.unregister(); } catch (e) {} }
                }
                if ('caches' in window) {
                    const keys = await caches.keys();
                    for (const k of keys) { try { await caches.delete(k); } catch (e) {} }
                }
            }
            """, default=None)
        except Exception:
            pass
        try:
            cdp = self.context.new_cdp_session(self.page)
            cdp.send("Network.enable")
            cdp.send("Network.clearBrowserCache")
            if disable_cache:
                cdp.send("Network.setCacheDisabled", {"cacheDisabled": True})
            cdp.detach()
        except Exception:
            pass

    def load_play_page_reliably(self, url: str = "https://www.chess.com/play/online") -> bool:
        """CDN/CSS kesintisinde bozuk yüklenen Chess.com sayfasını algılayıp önbelleği sıfırlayarak yeniler."""
        for attempt in range(1, 6):
            self._failed_asset_count = 0
            try:
                if attempt == 1:
                    self.page.goto(url, wait_until="load", timeout=35000)
                else:
                    log(f"[*] Sayfa eksik/CSS'siz yüklendi, önbellek temizlenip yeniden deneniyor ({attempt}/5)...")
                    self.clear_browser_cache(disable_cache=True)
                    # 4. denemede CDN oturumunu tazelemek için önce ana sayfaya uğra
                    if attempt == 4 and "/play/" in url:
                        try:
                            self.page.goto("https://www.chess.com/home", wait_until="domcontentloaded", timeout=25000)
                            time.sleep(2.5)
                            self.pass_cf_if_needed()
                        except Exception:
                            pass
                    else:
                        try:
                            self.page.goto("about:blank", timeout=10000)
                        except Exception:
                            pass
                        time.sleep(min(6.0, 1.5 * attempt))
                    self.page.goto(url, wait_until="load", timeout=40000)
            except Exception as e:
                log(f"[*] Sayfa yükleme zaman aşımı ({attempt}/5), DOM kontrol ediliyor: {str(e)[:80]}")

            self.pass_cf_if_needed()

            # JS ve CSS bileşenlerinin (tahta + yan panel) düzgün yerleşmesi için bekle
            deadline = time.time() + 10.0
            while time.time() < deadline:
                state = self.is_play_ui_rendered()
                if state.get("ready"):
                    return True
                time.sleep(0.5)

            state = self.is_play_ui_rendered()
            log(
                f"[!] Play arayüzü eksik/bozuk yüklendi (deneme {attempt}/5 | "
                f"board={state.get('hasBoard')} top={state.get('boardTop')} "
                f"sidebar={state.get('hasSidebar')} navBroken={state.get('navBroken')} "
                f"skipLink={state.get('skipLinkBroken')} css={state.get('loadedSheets')} "
                f"failedAssets={self._failed_asset_count} url={state.get('url')})"
            )
            time.sleep(2.0)

        return bool(self.is_play_ui_rendered().get("ready"))

    def click_start_play_button(self, timeout_sec: float = 10.0) -> bool:
        sels = [
            "button[data-cy='new-game-index-play']",
            ".create-game-component button[class*='primary']",
            ".new-game-index-component button[class*='primary']",
            ".quick-play-component button[class*='primary']",
            "#board-layout-sidebar button[class*='primary']",
            ".board-layout-sidebar button[class*='primary']",
            "#board-layout-sidebar button:has-text('Oyna')",
            ".board-layout-sidebar button:has-text('Oyna')",
            "#board-layout-sidebar button:has-text('Play')",
            ".board-layout-sidebar button:has-text('Play')",
            "button:has-text('Oyunu Başlatın')",
            "button:has-text('Start Game')",
            "button.ui_v5-button-primary",
            "button.cc-button-primary",
        ]
        deadline = time.time() + timeout_sec
        while time.time() < deadline:
            green_box = self.find_green_sidebar_button_box()
            if green_box:
                log(f"[*] Yeşil başlat butonu bulundu: '{green_box.get('text', '')}'")
                tx = green_box["x"] + green_box["width"] * random.uniform(0.32, 0.68)
                ty = green_box["y"] + green_box["height"] * random.uniform(0.32, 0.68)
                self.mouse.click_at(tx, ty)
                return True

            for sel in sels:
                try:
                    loc = self.page.locator(sel).first
                    if loc.count() > 0:
                        try:
                            loc.scroll_into_view_if_needed(timeout=600)
                        except Exception:
                            pass
                    if loc.is_visible(timeout=200):
                        box = loc.bounding_box()
                        if box and box["width"] >= 100 and box["height"] >= 28:
                            log(f"[*] Başlat butonu seçiciyle bulundu: {sel}")
                            tx = box["x"] + box["width"] * random.uniform(0.32, 0.68)
                            ty = box["y"] + box["height"] * random.uniform(0.32, 0.68)
                            self.mouse.click_at(tx, ty)
                            return True
                except Exception:
                    pass
            time.sleep(0.35)
        return False

    def handle_blocking_modal(self) -> bool:
        if self.is_game_over():
            return False
        # 1) Öncelik: Cloudflare Turnstile doğrulama penceresi ("İlerlemek için kutuyu işaretleyin.")
        if self.handle_turnstile_modal():
            time.sleep(1.2)
            return True

        # 2) Önce abonelik / ücretsiz deneme / kilitli özellik reklamlarını X butonuyla kapat
        if dismiss_popups_and_banners(self.page, self.is_game_over):
            time.sleep(0.8)
            return True

        # 3) Yalnızca gerçek onay/bilgi pencerelerinde (ör. Fair Play sözleşmesi) birincil butona tıkla;
        #    ücret/deneme/üyelik teklif pencerelerinin CTA butonuna ASLA basma!
        for sel in [
            "[role='dialog'] button[class*='primary']",
            ".cc-modal-body button[class*='primary']",
            ".cc-modal-component button[class*='primary']",
            ".modal-container-component button[class*='primary']",
        ]:
            try:
                btn = self.page.locator(sel).first
                if btn.count() > 0:
                    btn.scroll_into_view_if_needed(timeout=2000)
                    if btn.is_visible(timeout=500):
                        modal_text = ""
                        try:
                            modal_text = btn.locator(
                                "xpath=ancestor::*[self::div or self::section][@role='dialog' or contains(@class,'modal')][1]"
                            ).first.inner_text(timeout=500)
                        except Exception:
                            try:
                                modal_text = btn.inner_text(timeout=400)
                            except Exception:
                                modal_text = ""
                        if is_upsell_or_promo_text(modal_text):
                            log("[*] Abonelik/deneme teklifi algılandı — birincil buton yerine kapatılıyor...")
                            dismiss_popups_and_banners(self.page, self.is_game_over)
                            try:
                                self.page.keyboard.press("Escape")
                            except Exception:
                                pass
                            time.sleep(0.8)
                            return True

                        time.sleep(0.4)
                        btn.click(timeout=3000)
                        log(f"[+] Açılır onay penceresi kabul edildi ({sel}).")
                        time.sleep(2)
                        return True
            except Exception:
                pass
        return False

    def wait_game_start(self, prev_game_url: str, timeout_sec: int = 60) -> bool:
        deadline = time.time() + timeout_sec
        reclick_after_cf_count = 0
        cf_fail_streak = 0
        while time.time() < deadline:
            if DASHBOARD.is_stop_requested():
                return False
            cur = self.page.url
            if ("/game/live/" in cur or re.search(r"/game/\d+", cur)) and cur != prev_game_url and not self.is_game_over():
                return True

            # "Bağlantı zaman aşımına uğradı. Lütfen sayfayı yeniden yükleyin." algılanırsa derhal çıkıp sayfayı yenilet
            if self.has_connection_timeout_banner():
                log("[!] Eşleşme ekranında 'Bağlantı zaman aşımına uğradı' uyarısı algılandı!")
                return False

            # Eşleşme beklenirken Cloudflare doğrulama kutusu çıkarsa işaretle; çözülmezse yenilemeye bırak
            if self.has_turnstile_widget():
                solved = self.handle_turnstile_modal()
                if self.has_connection_timeout_banner():
                    return False
                if not solved and self.has_turnstile_widget():
                    cf_fail_streak += 1
                    if cf_fail_streak >= 2:
                        log("[!] Cloudflare doğrulama penceresi takılı kaldı, sayfa yenilenip tekrar denenecek...")
                        return False
                else:
                    cf_fail_streak = 0
                time.sleep(1.5)
                if (
                    not self.has_turnstile_widget()
                    and not self.has_connection_timeout_banner()
                    and self.find_green_sidebar_button_box()
                    and reclick_after_cf_count < 2
                ):
                    reclick_after_cf_count += 1
                    log("[*] Doğrulama sonrası 'Oyunu Başlatın' butonuna tekrar basılıyor...")
                    self.click_start_play_button(timeout_sec=4.0)
                    time.sleep(1.2)
                continue

            if dismiss_popups_and_banners(self.page, self.is_game_over):
                time.sleep(0.6)
                continue

            if self.find_green_sidebar_button_box():
                time.sleep(0.4)
                continue

            started = safe_evaluate(self.page, """
            () => {
                if (document.querySelector('.game-over-modal-content, .game-over-header-component')) return false;
                return !!document.querySelector(
                    '.clock-player-turn, .clock-running, .resign-button-component, ' +
                    '[data-cy="resign-button"], .abort-button-component'
                );
            }
            """, default=False)
            if started and (not prev_game_url or cur != prev_game_url or "/play/online" in cur):
                return True
            time.sleep(0.4)
        return False

    def try_accept_incoming_challenge(self, target_user: str = "") -> bool:
        target_clean = extract_friend_username(target_user).lower()
        clicked = safe_evaluate(self.page, f"""
        () => {{
            const target = {json.dumps(target_clean)};
            const vis = (el) => {{
                if (!el) return false;
                const r = el.getBoundingClientRect();
                return r.width > 12 && r.height > 12;
            }};
            const norm = (s) => (s || '').replace(/İ/g,'i').replace(/I/g,'i').replace(/ı/g,'i').toLowerCase();

            // 1) Doğrudan meydan okuma kabul butonları
            const directSels = [
                '[data-cy="accept-challenge"]',
                '[data-cy="challenge-accept-button"]',
                '.challenge-accept-button',
                '.challenge-notification button[class*="primary"]',
                '.incoming-challenge button[class*="primary"]',
                '.challenge-item button[class*="primary"]',
                '.challenge-card button[class*="primary"]',
                '.toaster-component button[class*="primary"]'
            ];
            for (const sel of directSels) {{
                for (const btn of document.querySelectorAll(sel)) {{
                    if (!vis(btn) || btn.disabled) continue;
                    const box = btn.closest('.challenge-notification, .incoming-challenge, .challenge-item, .challenge-card, .toaster-component, [class*="challenge"], [role="dialog"]') || btn.parentElement;
                    const ctxTxt = norm(box ? box.innerText : btn.innerText);
                    if (target && !ctxTxt.includes(target)) continue;
                    btn.click();
                    return true;
                }}
            }}

            // 2) Genel challenge konteynerleri içinde Accept / Kabul Et butonu ara
            const containers = document.querySelectorAll(
                '[class*="challenge"], [data-cy*="challenge"], .toaster-component, .notification-component, [role="dialog"]'
            );
            for (const c of containers) {{
                if (!vis(c)) continue;
                const cTxt = norm(c.innerText);
                if (!cTxt) continue;
                if (cTxt.includes('cookie') || cTxt.includes('cerez') || cTxt.includes('privacy')) continue;
                if (target && !cTxt.includes(target)) continue;
                for (const btn of c.querySelectorAll('button, a')) {{
                    if (!vis(btn) || btn.disabled) continue;
                    const bTxt = norm(btn.innerText || btn.getAttribute('aria-label') || '');
                    if (
                        bTxt === 'accept' || bTxt.includes('accept') ||
                        bTxt === 'kabul et' || bTxt.includes('kabul') ||
                        bTxt === 'oyna' || bTxt === 'play'
                    ) {{
                        btn.click();
                        return true;
                    }}
                }}
            }}
            return false;
        }}
        """, default=False)
        if clicked:
            log("[+] Chess.com dostluk maçı daveti kabul edildi!")
            time.sleep(1.2)
            return True
        return False

    def try_rematch_friendly(self, prev_game_url: str, timeout_sec: float = 28.0) -> str:
        log("[*] Dostluk maçı rövanşı kontrol ediliyor...")
        DASHBOARD.update(status="🤝 Rövanş bekleniyor...", status_tone="")
        offered = False
        deadline = time.time() + timeout_sec
        while time.time() < deadline:
            if DASHBOARD.is_stop_requested():
                return ""
            cur = self.page.url
            if ("/game/live/" in cur or re.search(r"/game/\d+", cur)) and cur != prev_game_url and not self.is_game_over():
                log(f"[+] Rövanş maçı başladı: {cur}")
                return cur

            # Rakip rövanş teklif ettiyse veya rövanş butonu varsa tıkla
            if self.try_accept_incoming_challenge(FRIEND_TARGET):
                if self.wait_game_start(prev_game_url, timeout_sec=12):
                    return self.page.url

            if not offered:
                for sel in [
                    "[data-cy='game-over-rematch-button']",
                    "button:has-text('Rematch')",
                    "button:has-text('Rövanş')",
                    "button:has-text('Tekrar Oyna')",
                ]:
                    try:
                        loc = self.page.locator(sel).first
                        if loc.is_visible(timeout=200):
                            loc.click(timeout=2000)
                            offered = True
                            log("[*] Rövanş teklifi gönderildi, rakip bekleniyor...")
                            break
                    except Exception:
                        pass
            time.sleep(0.8)
        return ""

    def _configure_chesscom_friendly_options(self):
        cur_tc = str(DASHBOARD.get_config("time_control", TIME_CONTROL))
        tc_map = {
            "10+0": ("10 min", "10 dk", "10|0", "10 | 0"),
            "10+5": ("10 | 5", "10|5", "10+5"),
            "5+0": ("5 min", "5 dk", "5|0", "5 | 0"),
            "5+3": ("5 | 3", "5|3", "5+3"),
            "3+0": ("3 min", "3 dk", "3|0", "3 | 0"),
            "3+2": ("3 | 2", "3|2", "3+2"),
        }
        labels = tc_map.get(cur_tc, (cur_tc,))
        # Süre seçiciyi açıp eşleşen süreyi seçmeyi dene
        try:
            selector_btn = self.page.locator(
                ".time-selector-button-button, [data-cy='time-selector-button'], button[class*='time-selector']"
            ).first
            if selector_btn.is_visible(timeout=1200):
                btn_txt = (selector_btn.inner_text() or "").strip().lower()
                if not any(lbl.lower() in btn_txt for lbl in labels):
                    selector_btn.click(timeout=2000)
                    time.sleep(0.5)
                    for lbl in labels:
                        opt = self.page.locator(f"button:has-text('{lbl}')").first
                        if opt.is_visible(timeout=400):
                            opt.click(timeout=1500)
                            time.sleep(0.4)
                            break
        except Exception:
            pass

        # Puansız / Puanlı anahtarını ayarla
        want_rated = (FRIENDLY_RATED == "rated")
        safe_evaluate(self.page, f"""
        () => {{
            const wantRated = {json.dumps(want_rated)};
            const norm = (s) => (s || '').replace(/İ/g,'i').replace(/I/g,'i').replace(/ı/g,'i').toLowerCase();
            for (const row of document.querySelectorAll('label, .cc-switch-component, [class*="rated"], .custom-game-options div')) {{
                const txt = norm(row.innerText || '');
                if (!txt || txt.length > 45) continue;
                if (txt.includes('rated') || txt.includes('puanli') || txt.includes('dereceli')) {{
                    const inp = row.querySelector('input[type="checkbox"]') || (row.tagName === 'INPUT' ? row : null);
                    if (inp && Boolean(inp.checked) !== wantRated) {{
                        inp.click();
                        return true;
                    }}
                }}
            }}
            return false;
        }}
        """, default=False)

    def _start_chesscom_friendly(self, mode: str, target: str, prev_game_url: str, game_idx: int) -> str:
        self._reset_game_player_caches()
        DASHBOARD.update(
            game_over=False, game_over_outcome="", game_over_reason="", game_over_reason_code="",
            game_url="", last_move_meta="--", my_name="", my_rating="", opp_name="", opp_rating=""
        )

        # Çoklu dostluk maçında önce rövanş dene
        if game_idx > 1 and prev_game_url:
            rematch_url = self.try_rematch_friendly(prev_game_url, timeout_sec=28.0)
            if rematch_url:
                self.page.locator("wc-chess-board, chess-board").first.wait_for(state="visible", timeout=15000)
                time.sleep(0.8)
                return rematch_url
            if mode == "friend_link":
                log("[*] Rövanş başlamadı, yeni dostluk daveti kabul moduna geçiliyor...")
                mode = "friend_accept"
                target = ""

        if mode == "friend_link":
            if not target or not target.startswith("http"):
                raise RuntimeError("Dostluk maçı davet linki geçersiz.")
            DASHBOARD.update(status="🤝 Davet linkine bağlanılıyor...", status_tone="")
            log(f"[*] Chess.com davet linki açılıyor: {target}")
            self.load_play_page_reliably(target)
            time.sleep(1.5)
            dismiss_popups_and_banners(self.page, self.is_game_over)

            deadline = time.time() + 120.0
            while time.time() < deadline:
                if DASHBOARD.is_stop_requested():
                    return ""
                if self.wait_game_start(prev_game_url, timeout_sec=2):
                    break
                if self.try_accept_incoming_challenge(""):
                    continue
                if self.click_start_play_button(timeout_sec=1.5):
                    time.sleep(1.0)
                time.sleep(0.8)
            else:
                save_debug_screenshot(self.page, "debug_friendly_link_timeout.png")
                raise RuntimeError("Chess.com davet linki ile maç başlatılamadı (zaman aşımı).")

        elif mode == "friend_challenge":
            friend_user = extract_friend_username(target)
            if not friend_user:
                raise RuntimeError("Meydan okunacak arkadaş kullanıcı adı boş.")
            DASHBOARD.update(status=f"🤝 {friend_user} kullanıcısına meydan okunuyor...", status_tone="")
            log(f"[*] Chess.com dostluk meydan okuması hazırlanıyor: {friend_user}")

            sent = False
            # Yöntem 1: Doğrudan kullanıcı profilinden Challenge butonu
            try:
                self.page.goto(f"https://www.chess.com/member/{friend_user}", wait_until="domcontentloaded", timeout=30000)
                time.sleep(2.0)
                self.pass_cf_if_needed()
                dismiss_popups_and_banners(self.page, self.is_game_over)
                for sel in [
                    "[data-cy='profile-challenge-button']",
                    "a[href*='/play/online/new']",
                    "button:has-text('Challenge')",
                    "button:has-text('Meydan Oku')",
                    "a:has-text('Challenge')",
                    "a:has-text('Meydan Oku')",
                ]:
                    loc = self.page.locator(sel).first
                    if loc.is_visible(timeout=800):
                        loc.click(timeout=2500)
                        time.sleep(2.0)
                        self._configure_chesscom_friendly_options()
                        time.sleep(0.6)
                        if self.click_start_play_button(timeout_sec=6.0):
                            sent = True
                            log(f"[+] {friend_user} kullanıcısına meydan okuma gönderildi!")
                        break
            except Exception as e:
                log(f"[*] Profil üzerinden meydan okuma denenirken uyarı: {e}")

            # Yöntem 2: /play/online/friend sayfasından arama
            if not sent:
                self.load_play_page_reliably("https://www.chess.com/play/online/friend")
                time.sleep(1.8)
                dismiss_popups_and_banners(self.page, self.is_game_over)
                try:
                    search_inp = find_first_visible(self.page, [
                        "input[type='search']",
                        "input[placeholder*='Search' i]",
                        "input[placeholder*='Ara' i]",
                        "input[placeholder*='username' i]",
                        "input[placeholder*='kullanıcı' i]",
                        ".create-game-component input",
                        "#board-layout-sidebar input",
                    ], timeout_ms=7000)
                    search_inp.click()
                    search_inp.fill("")
                    search_inp.type(friend_user, delay=55)
                    time.sleep(1.8)
                    row = self.page.locator(
                        f"a:has-text('{friend_user}'), button:has-text('{friend_user}'), div[class*='friend']:has-text('{friend_user}')"
                    ).first
                    if row.is_visible(timeout=3500):
                        row.click(timeout=2500)
                        time.sleep(1.5)
                        self._configure_chesscom_friendly_options()
                        time.sleep(0.5)
                        if self.click_start_play_button(timeout_sec=6.0):
                            sent = True
                            log(f"[+] {friend_user} kullanıcısına dostluk daveti gönderildi!")
                except Exception as e:
                    log(f"[!] Arkadaş arama ekranında uyarı: {e}")

            DASHBOARD.update(status=f"🤝 {friend_user} daveti kabul etmesi bekleniyor...", status_tone="")
            log(f"[*] {friend_user} kullanıcısının kabul etmesi (veya davet atması) bekleniyor...")
            deadline = time.time() + 240.0
            while time.time() < deadline:
                if DASHBOARD.is_stop_requested():
                    return ""
                if self.wait_game_start(prev_game_url, timeout_sec=2):
                    break
                self.try_accept_incoming_challenge(friend_user)
                time.sleep(0.8)
            else:
                save_debug_screenshot(self.page, "debug_friendly_challenge_timeout.png")
                raise RuntimeError(f"{friend_user} meydan okumayı 4 dakika içinde kabul etmedi.")

        else:
            # friend_accept: Gelen dostluk davetini bekle ve otomatik kabul et
            filter_user = extract_friend_username(target)
            wait_label = f"🤝 {filter_user} daveti bekleniyor..." if filter_user else "🤝 Dostluk daveti bekleniyor..."
            DASHBOARD.update(status=wait_label, status_tone="")
            log(f"[*] Chess.com {wait_label} (5 dk zaman aşımı)")
            self.load_play_page_reliably("https://www.chess.com/play/online")
            time.sleep(1.5)
            dismiss_popups_and_banners(self.page, self.is_game_over)

            deadline = time.time() + 300.0
            last_tab_poke = 0.0
            while time.time() < deadline:
                if DASHBOARD.is_stop_requested():
                    return ""
                if self.wait_game_start(prev_game_url, timeout_sec=2):
                    break
                if self.try_accept_incoming_challenge(filter_user):
                    time.sleep(1.5)
                    continue
                now = time.time()
                if now - last_tab_poke >= 12.0:
                    last_tab_poke = now
                    try:
                        ch_tab = self.page.locator("[data-tab='challenges'], button[data-cy='challenges-tab']").first
                        if ch_tab.is_visible(timeout=250):
                            ch_tab.click(timeout=1000)
                    except Exception:
                        pass
                time.sleep(0.8)
            else:
                save_debug_screenshot(self.page, "debug_friendly_accept_timeout.png")
                raise RuntimeError("5 dakika içinde gelen dostluk daveti alınamadı.")

        self.page.locator("wc-chess-board, chess-board").first.wait_for(state="visible", timeout=15000)
        time.sleep(1.0)
        dismiss_popups_and_banners(self.page, self.is_game_over)
        log(f"[+] Dostluk maçı başladı: {self.page.url}")
        return self.page.url

    def start_new_game(self, prev_game_url: str = "", game_idx: int = 1) -> str:
        if GAME_MODE != "normal":
            return self._start_chesscom_friendly(GAME_MODE, FRIEND_TARGET, prev_game_url, game_idx)
        self._reset_game_player_caches()
        DASHBOARD.update(status="Rakip aranıyor...", status_tone="", game_over=False, game_over_outcome="", game_over_reason="", game_over_reason_code="", game_url="", last_move_meta="--", my_name="", my_rating="", opp_name="", opp_rating="")

        for cycle in range(1, 4):
            if DASHBOARD.is_stop_requested():
                return ""
            log(f"[*] Chess.com yeni maç başlatılıyor (deneme {cycle}/3)...")
            self.load_play_page_reliably("https://www.chess.com/play/online")
            time.sleep(1.5)

            if self.has_connection_timeout_banner():
                log("[!] Sayfa açılışında bağlantı zaman aşımı çıktı, sayfa yenileniyor...")
                self.clear_browser_cache(disable_cache=False)
                time.sleep(2.0)
                continue

            if self.has_turnstile_widget():
                self.handle_turnstile_modal()
                if self.has_connection_timeout_banner():
                    log("[!] Doğrulama sonrası bağlantı koptu, sayfa yenileniyor...")
                    time.sleep(2.0)
                    continue

            dismiss_popups_and_banners(self.page, self.is_game_over)

            if not self.has_turnstile_widget() and not self.click_start_play_button(timeout_sec=10.0):
                log("[*] Başlat butonu görünmüyor, 'Yeni Oyun' sekmesi açılıyor...")
                try:
                    find_first_visible(self.page, ["[data-tab='newGame']", "a[href*='/play/online/new']"], timeout_ms=4000).click()
                    time.sleep(1.5)
                except Exception:
                    self.load_play_page_reliably("https://www.chess.com/play/online/new")
                    time.sleep(1.5)

                if not self.has_turnstile_widget() and not self.click_start_play_button(timeout_sec=12.0):
                    st = self.is_play_ui_rendered()
                    log(
                        f"[!] Hata anı durum -> board={st.get('hasBoard')} top={st.get('boardTop')} "
                        f"sidebar={st.get('hasSidebar')} navBroken={st.get('navBroken')} "
                        f"skipLink={st.get('skipLinkBroken')} css={st.get('loadedSheets')} "
                        f"failedAssets={self._failed_asset_count} url={st.get('url')}"
                    )
                    if cycle < 3:
                        time.sleep(2.0)
                        continue
                    save_debug_screenshot(self.page, "debug_no_play_button.png")
                    raise RuntimeError("Chess.com başlatma butonu bulunamadı.")

            time.sleep(1.8)
            need_reload = False
            for _ in range(2):
                if self.has_connection_timeout_banner():
                    need_reload = True
                    break
                if self.handle_blocking_modal():
                    time.sleep(1.5)
                    if self.has_connection_timeout_banner():
                        need_reload = True
                        break
                    # Turnstile veya modal hâlâ açıksa ASLA ikinci kez Oyna'ya basma (üst üste çift pencere açılmasını önler!)
                    if not self.has_turnstile_widget() and self.find_green_sidebar_button_box():
                        self.click_start_play_button(timeout_sec=4.0)
                        time.sleep(1.5)
                else:
                    break

            if need_reload:
                log("[!] Bağlantı zaman aşımı nedeniyle sayfa temizlenip yeniden yükleniyor...")
                DASHBOARD.update(status="Bağlantı yenileniyor...", status_tone="")
                time.sleep(2.0)
                continue

            log("[*] Rakip bekleniyor...")
            if self.wait_game_start(prev_game_url, timeout_sec=50):
                self.page.locator("wc-chess-board, chess-board").first.wait_for(state="visible", timeout=15000)
                time.sleep(1.0)
                dismiss_popups_and_banners(self.page, self.is_game_over)
                log(f"[+] Maç başladı: {self.page.url}")
                return self.page.url

            if cycle < 3:
                log("[!] Eşleşme/doğrulama zaman aşımına uğradı, Cloudflare çerezleri sıfırlanıp tekrar deneniyor...")
                DASHBOARD.update(status="Doğrulama yenileniyor, tekrar deneniyor...", status_tone="")
                self.clear_cf_cookies_in_context()
                time.sleep(2.5)
                continue

        save_debug_screenshot(self.page, "debug_after_play_click.png")
        raise RuntimeError(f"Eşleşme zaman aşımı (Bağlantı/Cloudflare doğrulaması geçilemedi): {self.page.url}")

    def detect_player_color(self) -> chess.Color:
        is_flipped = safe_evaluate(self.page, """
        () => {
            const b = document.querySelector('wc-chess-board, chess-board');
            if (!b) return false;
            if (b.classList.contains('flipped') || b.hasAttribute('flipped')) return true;
            const root = b.shadowRoot || b;
            let y1 = null, y8 = null;
            for (const t of root.querySelectorAll('svg.coordinates text')) {
                const v = (t.textContent || '').trim();
                if (v === '1') y1 = t.getBoundingClientRect().top;
                if (v === '8') y8 = t.getBoundingClientRect().top;
            }
            return (y1 !== null && y8 !== null) ? (y1 < y8) : false;
        }
        """, default=False)
        return chess.BLACK if is_flipped else chess.WHITE

    def get_board_box(self) -> dict | None:
        return self.page.locator("wc-chess-board, chess-board").first.bounding_box()

    def get_pieces_with_status(self) -> tuple[dict[int, str], bool]:
        raw = safe_evaluate(self.page, """
        () => {
            const b = document.querySelector('wc-chess-board, chess-board');
            if (!b) return { pieces: [], animating: false };
            const root = b.shadowRoot || b;
            const els = Array.from(root.querySelectorAll('.piece'));
            const anim = els.some(el => el.classList.contains('dragging'));
            return { pieces: els.map(el => el.className), animating: anim };
        }
        """, default={"pieces": [], "animating": False})
        pm: dict[int, str] = {}
        if not isinstance(raw, dict):
            return pm, False
        for cls_str in raw.get("pieces", []):
            piece_code, sq_code = None, None
            for p in str(cls_str).split():
                if len(p) == 2 and p[0] in ("w", "b") and p[1] in ("p", "n", "b", "r", "q", "k"):
                    piece_code = p
                elif p.startswith("square-") and len(p) == 9 and p[7:].isdigit():
                    sq_code = p[7:]
            if piece_code and sq_code:
                fi, ri = int(sq_code[0]) - 1, int(sq_code[1]) - 1
                if 0 <= fi <= 7 and 0 <= ri <= 7:
                    sym = piece_code[1].upper() if piece_code[0] == "w" else piece_code[1].lower()
                    pm[chess.square(fi, ri)] = sym
        return pm, bool(raw.get("animating", False))

    def get_turn_from_dom(self, my_color: chess.Color) -> chess.Color | None:
        res = safe_evaluate(self.page, """
        () => {
            if (document.querySelector('.clock-bottom.clock-player-turn, .player-bottom .clock-player-turn')) return 'me';
            if (document.querySelector('.clock-top.clock-player-turn, .player-top .clock-player-turn')) return 'opp';

            const b = document.querySelector('wc-chess-board, chess-board');
            if (!b) return null;
            const root = b.shadowRoot || b;
            const hlSquares = new Set();
            for (const h of root.querySelectorAll('.highlight')) {
                for (const p of (h.className || '').split(' ')) {
                    if (p.startsWith('square-') && p.length === 9) hlSquares.add(p);
                }
            }
            if (hlSquares.size === 0) return 'white';
            for (const el of root.querySelectorAll('.piece')) {
                const parts = (el.className || '').split(' ');
                const sq = parts.find(p => hlSquares.has(p));
                if (sq) {
                    const pc = parts.find(p => p.length === 2 && (p[0] === 'w' || p[0] === 'b'));
                    if (pc) return pc[0] === 'w' ? 'black' : 'white';
                }
            }
            return null;
        }
        """, default=None)
        if res == "me":
            return my_color
        if res == "opp":
            return not my_color
        if res == "white":
            return chess.WHITE
        if res == "black":
            return chess.BLACK
        return None

    def get_clocks(self) -> tuple[float | None, float | None, str, str]:
        res = safe_evaluate(self.page, """
        () => {
            const bot = document.querySelector('.clock-bottom .clock-time-monospace, .player-bottom .clock-component, .clock-bottom');
            const top = document.querySelector('.clock-top .clock-time-monospace, .player-top .clock-component, .clock-top');
            return [bot ? bot.innerText : '', top ? top.innerText : ''];
        }
        """, default=["", ""])
        if not isinstance(res, list) or len(res) < 2:
            return None, None, "--:--", "--:--"
        my_sec, my_str = parse_clock_text(res[0])
        opp_sec, opp_str = parse_clock_text(res[1])
        return my_sec, opp_sec, my_str, opp_str

    def _clean_username(self, raw: str) -> str:
        s = (raw or "").strip()
        if not s:
            return ""
        # Parantez içi elo, ülke kodu veya yeni satır varsa temizle
        s = s.splitlines()[0].strip()
        s = re.sub(r"\(\s*\d{3,4}\??\s*\)", "", s).strip()
        # Geçerli Chess.com kullanıcı adı karakterlerini al
        tokens = [t for t in s.split() if t.upper() not in ("GM", "IM", "FM", "CM", "NM", "WGM", "WIM", "WFM", "WCM", "WNM", "BOT")]
        return tokens[0].strip() if tokens else s

    def _fetch_chesscom_game_callback(self) -> dict[str, str]:
        """Tarayıcı oturumu içinden mevcut maçın /callback/live/game/<id> JSON uç noktasını renk-doğrulamalı okur."""
        cur_url = ""
        try:
            cur_url = self.page.url or ""
        except Exception:
            return {}

        game_id = self._extract_game_id_from_url(cur_url)
        if not game_id:
            return {}
        if game_id in self._callback_cache:
            return self._callback_cache[game_id]

        raw = safe_evaluate(self.page, f"""
        async () => {{
            const urls = [
                '/callback/live/game/{game_id}',
                '/callback/daily/game/{game_id}'
            ];
            for (const u of urls) {{
                try {{
                    const res = await fetch(u, {{ credentials: 'include' }});
                    if (!res.ok) continue;
                    const data = await res.json();
                    if (data && (data.players || data.game)) return data;
                }} catch (e) {{}}
            }}
            return null;
        }}
        """, default=None)

        out: dict[str, str] = {}
        if isinstance(raw, dict):
            self._extract_players_from_payload(raw, game_id_hint=game_id)
            bucket = self._ws_games_by_id.get(game_id)
            if isinstance(bucket, dict):
                out.update(bucket)

            if out.get("white_rating") and out.get("black_rating"):
                self._callback_cache[game_id] = dict(out)
        return out

    def _detect_live_time_class(self, hint_tc: str = "") -> str:
        """Aktif maçın gerçek zaman kategorisini (bullet/blitz/rapid/daily) tespit eder."""
        if hint_tc:
            tc = self._infer_time_class(hint_tc)
            if tc:
                self._detected_time_class = tc
                return tc
        if self._detected_time_class:
            return self._detected_time_class

        try:
            my_sec, opp_sec, _, _ = self.get_clocks()
            secs = [s for s in (my_sec, opp_sec) if s is not None and s > 0]
            if secs:
                tc = self._infer_time_class(base_sec=max(secs))
                if tc:
                    self._detected_time_class = tc
                    return tc
        except Exception:
            pass

        cfg_tc = str(DASHBOARD.get_config("time_control", TIME_CONTROL))
        return self._infer_time_class(cfg_tc) or "rapid"

    def _fetch_chesscom_api_rating(self, username: str, time_class: str = "") -> str:
        """Son çare: Chess.com istatistik API'sinden yalnızca mevcut maçın zaman kategorisindeki Elo'yu çeker."""
        uname = self._clean_username(username).lower()
        if not uname or not re.match(r"^[a-z0-9_-]{2,35}$", uname) or uname in ("opponent", "rakip", "guest", "anonymous"):
            return ""

        tc = self._detect_live_time_class(time_class)
        stat_key = f"chess_{tc}"
        cache_key = (uname, stat_key)

        now = time.time()
        cached = self._api_rating_cache.get(cache_key)
        if cached:
            val, ts = cached
            ttl = 120.0 if val else 15.0
            if (now - ts) < ttl:
                return val

        data = None
        try:
            url = f"https://api.chess.com/pub/player/{uname}/stats"
            req = urllib.request.Request(
                url,
                headers={
                    "User-Agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36",
                    "Accept": "application/json",
                },
            )
            with urllib.request.urlopen(req, timeout=5) as resp:
                data = json.loads(resp.read().decode("utf-8"))
        except Exception:
            data = None

        if not isinstance(data, dict):
            data = safe_evaluate(self.page, f"""
            async () => {{
                try {{
                    const r = await fetch('https://api.chess.com/pub/player/{uname}/stats');
                    if (!r.ok) return null;
                    return await r.json();
                }} catch (e) {{
                    return null;
                }}
            }}
            """, default=None)

        if isinstance(data, dict):
            rating_val = ((data.get(stat_key) or {}).get("last") or {}).get("rating")
            elo_str = self._normalize_elo(rating_val)
            if elo_str:
                self._api_rating_cache[cache_key] = (elo_str, now)
                return elo_str

        self._api_rating_cache[cache_key] = ("", now)
        return ""

    def _resolve_wb_to_me_opp(
        self,
        w_name: str,
        w_rating: str,
        b_name: str,
        b_rating: str,
        is_black: bool | None,
        known_my_name: str = "",
        known_opp_name: str = "",
    ) -> tuple[str, str, str, str]:
        """White/Black çiftini hem renk (is_black) hem kullanıcı adı doğrulamasıyla (my_*, opp_*) olarak eşleştirir."""
        wn = self._clean_username(w_name)
        bn = self._clean_username(b_name)
        wr = self._normalize_elo(w_rating)
        br = self._normalize_elo(b_rating)

        km = known_my_name.lower().strip()
        ko = known_opp_name.lower().strip()
        wn_l = wn.lower()
        bn_l = bn.lower()

        if km and wn_l and bn_l and wn_l != bn_l:
            if km == wn_l:
                return wn, wr, bn, br
            if km == bn_l:
                return bn, br, wn, wr
        if ko and wn_l and bn_l and wn_l != bn_l:
            if ko == wn_l:
                return bn, br, wn, wr
            if ko == bn_l:
                return wn, wr, bn, br

        if is_black is True:
            return bn, br, wn, wr
        if is_black is False:
            return wn, wr, bn, br
        return "", "", "", ""

    def get_players_info(self, is_black: bool | None = None) -> dict[str, str]:
        res = safe_evaluate(self.page, r"""
        () => {
            const isVisible = (el) => {
                if (!el || el.nodeType !== 1) return false;
                try {
                    const st = getComputedStyle(el);
                    if (st.display === 'none' || st.visibility === 'hidden' || parseFloat(st.opacity || '1') < 0.05) return false;
                    const r = el.getBoundingClientRect();
                    return r.width > 0 && r.height > 0;
                } catch (e) {
                    return false;
                }
            };

            const cleanEloStrict = (val) => {
                if (val === null || val === undefined) return '';
                const s = String(val).trim();
                const m = s.match(/^\(?\s*(\d{3,4}\??)\s*\)?$/);
                if (!m) return '';
                const num = parseInt(m[1], 10);
                return (num >= 100 && num <= 4000) ? m[1] : '';
            };

            const stripUserCI = (txt, username) => {
                if (!txt) return '';
                if (!username) return txt;
                const esc = username.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
                return txt.replace(new RegExp(esc, 'gi'), ' ');
            };

            const extractParenElo = (txt, username) => {
                if (!txt) return '';
                const cleaned = stripUserCI(txt, username);
                const m = cleaned.match(/\(\s*(\d{3,4}\??)\s*\)/);
                if (m) {
                    const n = parseInt(m[1], 10);
                    if (n >= 100 && n <= 4000) return m[1];
                }
                return '';
            };

            const collectAll = (root) => {
                const out = [];
                if (!root) return out;
                const stack = [root];
                while (stack.length) {
                    const node = stack.pop();
                    if (!node || node.nodeType !== 1) continue;
                    out.push(node);
                    if (node.shadowRoot) {
                        const kids = node.shadowRoot.children;
                        for (let i = kids.length - 1; i >= 0; i--) stack.push(kids[i]);
                    }
                    const kids = node.children;
                    for (let i = kids.length - 1; i >= 0; i--) stack.push(kids[i]);
                }
                return out;
            };

            const isNoiseRatingClass = (cls) => {
                const c = (cls || '').toLowerCase();
                return (
                    c.includes('diff') ||
                    c.includes('change') ||
                    c.includes('delta') ||
                    c.includes('gain') ||
                    c.includes('loss') ||
                    c.includes('history') ||
                    c.includes('chart') ||
                    c.includes('icon') ||
                    c.includes('badge') ||
                    c.includes('flair')
                );
            };

            const textExcludingNoise = (root) => {
                if (!root) return '';
                const parts = [];
                const walk = (node) => {
                    if (!node) return;
                    if (node.nodeType === 3) {
                        const t = (node.nodeValue || '').trim();
                        if (t) parts.push(t);
                        return;
                    }
                    if (node.nodeType !== 1) return;
                    if (!isVisible(node)) return;
                    const cls = (typeof node.className === 'string' ? node.className : '').toLowerCase();
                    if (
                        cls.includes('clock') ||
                        cls.includes('timer') ||
                        cls.includes('time-') ||
                        cls.includes('captured') ||
                        cls.includes('material') ||
                        cls.includes('score') ||
                        cls.includes('diff') ||
                        cls.includes('change') ||
                        cls.includes('delta') ||
                        cls.includes('flair') ||
                        cls.includes('badge') ||
                        cls.includes('streak') ||
                        cls.includes('trophy') ||
                        cls.includes('accuracy')
                    ) return;
                    if (node.shadowRoot) {
                        for (const ch of node.shadowRoot.childNodes) walk(ch);
                    }
                    for (const ch of node.childNodes) walk(ch);
                };
                walk(root);
                return parts.join(' ');
            };

            const extractFromVue = (root, expectedName) => {
                const found = { name: '', rating: '' };
                if (!root) return found;
                const expLow = (expectedName || '').toLowerCase().trim();
                const nodes = collectAll(root).slice(0, 60);
                for (const el of nodes) {
                    try {
                        const inst = el.__vueParentComponent;
                        const p = inst && inst.props ? inst.props : null;
                        if (!p || typeof p !== 'object') continue;
                        const cands = [p];
                        if (p.user && typeof p.user === 'object') cands.push(p.user);
                        if (p.player && typeof p.player === 'object') cands.push(p.player);
                        for (const obj of cands) {
                            const u = typeof obj.username === 'string' ? obj.username.trim() : '';
                            const r = cleanEloStrict(obj.rating !== undefined ? obj.rating : obj.elo);
                            if (expLow) {
                                if (u && u.toLowerCase() === expLow) {
                                    if (!found.name) found.name = u;
                                    if (r && !found.rating) found.rating = r;
                                }
                            } else if (u && r) {
                                const cls = (typeof el.className === 'string' ? el.className : '').toLowerCase();
                                if (cls.includes('tagline') || cls.includes('user-block') || cls.includes('player-row')) {
                                    found.name = u;
                                    found.rating = r;
                                }
                            }
                        }
                    } catch (e) {}
                    if (found.name && found.rating) break;
                }
                return found;
            };

            const readPlayer = (root) => {
                if (!root) return { name: '', rating: '' };
                const nodes = collectAll(root);
                let name = '';

                for (const el of nodes) {
                    if (el.tagName === 'A' && el.getAttribute && isVisible(el)) {
                        const href = el.getAttribute('href') || '';
                        const mm = href.match(/\/member\/([A-Za-z0-9_-]{2,40})/);
                        if (mm) {
                            name = mm[1];
                            break;
                        }
                    }
                }

                const nameSels = [
                    '[data-test-element="user-tagline-username"]',
                    '[data-cy="user-tagline-username"]',
                    '.cc-user-username-component',
                    '.user-username-component',
                    '.user-tagline-username',
                    'a.user-username-link',
                    'a[href*="/member/"]'
                ];
                let nameEl = null;
                for (const sel of nameSels) {
                    for (const el of nodes) {
                        try {
                            if (el.matches && el.matches(sel) && isVisible(el)) {
                                const txt = (el.innerText || el.textContent || '').trim();
                                if (txt) {
                                    nameEl = el;
                                    if (!name) name = txt.split('\n')[0].trim();
                                    break;
                                }
                            }
                        } catch (e) {}
                    }
                    if (nameEl) break;
                }

                let rating = '';
                const ratingSels = [
                    '[data-test-element="user-tagline-rating"]',
                    '[data-cy="user-tagline-rating"]',
                    '.user-tagline-rating',
                    'cc-user-rating',
                    '.cc-user-rating-component',
                    '.cc-user-rating-default',
                    '.cc-user-rating-white',
                    '.cc-user-rating-black',
                    '.cc-user-rating-grey',
                    '[class*="tagline-rating"]',
                    '[class*="user-rating"]'
                ];
                for (const sel of ratingSels) {
                    for (const el of nodes) {
                        try {
                            if (!el.matches || !el.matches(sel) || !isVisible(el)) continue;
                            const cls = typeof el.className === 'string' ? el.className : '';
                            if (isNoiseRatingClass(cls)) continue;
                            const rawTxt = (el.innerText || el.textContent || '').trim();
                            if (!rawTxt) continue;
                            let cand = cleanEloStrict(rawTxt);
                            if (!cand) {
                                cand = extractParenElo(rawTxt, name);
                            }
                            if (cand) {
                                rating = cand;
                                break;
                            }
                        } catch (e) {}
                    }
                    if (rating) break;
                }

                if (!rating) {
                    const tagline = root.querySelector(
                        '.user-tagline-component, .player-tagline, .cc-user-block-component, .player-row-username'
                    );
                    if (tagline && isVisible(tagline)) {
                        rating = extractParenElo(textExcludingNoise(tagline), name);
                    }
                }
                if (!rating && nameEl && nameEl.parentElement) {
                    rating = extractParenElo(textExcludingNoise(nameEl.parentElement), name);
                }

                if (!name || !rating) {
                    const vueInfo = extractFromVue(root, name);
                    if (!name && vueInfo.name) name = vueInfo.name;
                    if (!rating && vueInfo.rating) rating = vueInfo.rating;
                }

                if (rating && name) {
                    name = name.replace(new RegExp('\\(\\s*' + rating.replace('?', '\\?') + '\\s*\\)', 'g'), '').trim();
                }
                return { name, rating };
            };

            const pickVisible = (sels) => {
                for (const s of sels) {
                    const el = document.querySelector(s);
                    if (el && isVisible(el)) {
                        const r = el.getBoundingClientRect();
                        if (r.width > 40 && r.height > 10 && (el.innerText || el.textContent || '').trim()) {
                            return el;
                        }
                    }
                }
                return null;
            };

            let botRoot = pickVisible([
                '#board-layout-player-bottom',
                '.board-layout-player-bottom',
                '[data-test-element="player-bottom"]',
                '.player-bottom',
                '[data-cy="player-bottom"]',
                '.board-layout-bottom'
            ]);
            let topRoot = pickVisible([
                '#board-layout-player-top',
                '.board-layout-player-top',
                '[data-test-element="player-top"]',
                '.player-top',
                '[data-cy="player-top"]',
                '.board-layout-top'
            ]);

            if (!botRoot || !topRoot) {
                const board = document.querySelector('wc-chess-board, chess-board');
                if (board) {
                    const br = board.getBoundingClientRect();
                    const midY = br.top + br.height / 2.0;
                    const cands = Array.from(document.querySelectorAll(
                        '.player-component, .player-row-wrapper, .player-tagline, .cc-user-block-component, [class*="player-top"], [class*="player-bottom"]'
                    )).filter(el => {
                        if (!isVisible(el)) return false;
                        const r = el.getBoundingClientRect();
                        return r.width > 80 && r.height > 15 && r.height < 140 && r.left < br.right + 40;
                    });
                    for (const el of cands) {
                        const r = el.getBoundingClientRect();
                        const cy = r.top + r.height / 2.0;
                        if (cy < midY && !topRoot) topRoot = el;
                        if (cy >= midY && !botRoot) botRoot = el;
                    }
                }
            }

            let me = readPlayer(botRoot);
            let opp = readPlayer(topRoot);

            let hdr = null;
            try {
                const b = document.querySelector('wc-chess-board, chess-board');
                if (b && b.game && typeof b.game.getHeaders === 'function') {
                    hdr = b.game.getHeaders();
                }
            } catch (e) {}

            let chatMatch = null;
            try {
                const chatArea = document.querySelector('.chat-room-component, .game-chat-component, .chat-scroll-area-component, [class*="chat"]');
                if (chatArea) {
                    const ctxt = (chatArea.innerText || '').slice(-2500);
                    const reAll = /([A-Za-z0-9_-]{2,30})\s*\((\d{3,4}\??)\)\s*vs\.?\s*([A-Za-z0-9_-]{2,30})\s*\((\d{3,4}\??)\)/gi;
                    let m;
                    while ((m = reAll.exec(ctxt)) !== null) {
                        chatMatch = { p1: m[1], r1: m[2], p2: m[3], r2: m[4] };
                    }
                }
            } catch (e) {}

            return {
                my_name: me.name,
                my_rating: me.rating,
                opp_name: opp.name,
                opp_rating: opp.rating,
                headers: hdr && typeof hdr === 'object' ? {
                    White: hdr.White || '',
                    Black: hdr.Black || '',
                    WhiteElo: hdr.WhiteElo || '',
                    BlackElo: hdr.BlackElo || '',
                    TimeControl: hdr.TimeControl || ''
                } : null,
                chatMatch
            };
        }
        """, default=None)

        dom_my_name = ""
        dom_my_rating = ""
        dom_opp_name = ""
        dom_opp_rating = ""
        hdr = None
        cm = None

        if isinstance(res, dict):
            dom_my_name = self._clean_username(str(res.get("my_name") or ""))
            dom_my_rating = self._normalize_elo(res.get("my_rating"))
            dom_opp_name = self._clean_username(str(res.get("opp_name") or ""))
            dom_opp_rating = self._normalize_elo(res.get("opp_rating"))
            hdr = res.get("headers") if isinstance(res.get("headers"), dict) else None
            cm = res.get("chatMatch") if isinstance(res.get("chatMatch"), dict) else None

        hint_my_name = dom_my_name or (self.username.strip() if (self.username and "@" not in self.username) else "")
        hint_opp_name = dom_opp_name

        my_name = ""
        my_rating = ""
        opp_name = ""
        opp_rating = ""
        detected_tc = ""

        def apply_pair(mn: str, mr: str, on: str, or_: str):
            nonlocal my_name, my_rating, opp_name, opp_rating
            if not my_name and mn:
                my_name = mn
            if not my_rating and mr:
                my_rating = mr
            if not opp_name and on:
                opp_name = on
            if not opp_rating and or_:
                opp_rating = or_

        # Katman 1 (En Güvenilir): Canlı tahta bileşeni PGN başlıkları (board.game.getHeaders())
        if hdr:
            if hdr.get("TimeControl"):
                detected_tc = self._infer_time_class(str(hdr.get("TimeControl"))) or detected_tc
            mn, mr, on, or_ = self._resolve_wb_to_me_opp(
                str(hdr.get("White") or ""),
                str(hdr.get("WhiteElo") or ""),
                str(hdr.get("Black") or ""),
                str(hdr.get("BlackElo") or ""),
                is_black,
                hint_my_name,
                hint_opp_name,
            )
            apply_pair(mn, mr, on, or_)

        # Katman 2 (Çok Güvenilir): Aktif game_id'ye ait WebSocket veya /callback/live/game/<id> verisi
        cur_game_id = ""
        try:
            cur_game_id = self._extract_game_id_from_url(self.page.url or "")
        except Exception:
            cur_game_id = ""

        if cur_game_id:
            ws_bucket = self._ws_games_by_id.get(cur_game_id)
            if isinstance(ws_bucket, dict):
                if ws_bucket.get("time_class"):
                    detected_tc = ws_bucket["time_class"]
                mn, mr, on, or_ = self._resolve_wb_to_me_opp(
                    ws_bucket.get("white_name", ""),
                    ws_bucket.get("white_rating", ""),
                    ws_bucket.get("black_name", ""),
                    ws_bucket.get("black_rating", ""),
                    is_black,
                    my_name or hint_my_name,
                    opp_name or hint_opp_name,
                )
                apply_pair(mn, mr, on, or_)

            if not (my_name and my_rating and opp_name and opp_rating):
                cb = self._fetch_chesscom_game_callback()
                if cb:
                    if cb.get("time_class"):
                        detected_tc = cb["time_class"]
                    mn, mr, on, or_ = self._resolve_wb_to_me_opp(
                        cb.get("white_name", ""),
                        cb.get("white_rating", ""),
                        cb.get("black_name", ""),
                        cb.get("black_rating", ""),
                        is_black,
                        my_name or hint_my_name,
                        opp_name or hint_opp_name,
                    )
                    apply_pair(mn, mr, on, or_)

        # Katman 3: Doğrudan görünür DOM oyuncu çubukları (#board-layout-player-bottom / top)
        apply_pair(dom_my_name, dom_my_rating, dom_opp_name, dom_opp_rating)

        # Katman 4: Sohbet sistem mesajı (en son "White (Elo) vs Black (Elo)" satırı)
        if cm and not (my_rating and opp_rating):
            mn, mr, on, or_ = self._resolve_wb_to_me_opp(
                str(cm.get("p1") or ""),
                str(cm.get("r1") or ""),
                str(cm.get("p2") or ""),
                str(cm.get("r2") or ""),
                is_black,
                my_name or hint_my_name,
                opp_name or hint_opp_name,
            )
            apply_pair(mn, mr, on, or_)

        if not my_name and self.username and "@" not in self.username:
            my_name = self.username.strip()

        if detected_tc:
            self._detected_time_class = detected_tc

        # Katman 5 (Son Çare): Hâlâ Elo boşsa yalnızca mevcut maçın zaman kategorisi için Chess.com Stats API'sine sor
        if my_name and not my_rating:
            my_rating = self._fetch_chesscom_api_rating(my_name, detected_tc)
        if opp_name and not opp_rating:
            opp_rating = self._fetch_chesscom_api_rating(opp_name, detected_tc)

        return {
            "my_name": my_name,
            "my_rating": my_rating,
            "opp_name": opp_name,
            "opp_rating": opp_rating,
        }

    def get_raw_game_over(self) -> dict:
        res = safe_evaluate(self.page, """
        () => {
            const vis = (el) => {
                if (!el) return false;
                const r = el.getBoundingClientRect();
                return r.width > 0 && r.height > 0;
            };

            let modalEl = null;
            for (const s of [
                '.game-over-modal-content',
                '.game-over-header-component',
                '[data-cy="game-over-modal"]',
                '.board-modal-container .game-over-modal-content'
            ]) {
                const el = document.querySelector(s);
                if (vis(el)) { modalEl = el; break; }
            }

            const titleEl = document.querySelector(
                '.game-over-header-title, .header-title-component, .game-over-modal-content h3, .game-over-header-component h3'
            );
            const subEl = document.querySelector(
                '.game-over-header-subtitle, .header-subtitle-component, .game-over-message-component, .game-over-modal-subtitle'
            );
            const resultEl = document.querySelector(
                '.game-result-component, .result-row, .vertical-move-list .result, .move-list-wrapper .result'
            );

            const overBtns = document.querySelector(
                '.game-over-buttons-component, .game-review-buttons-component, ' +
                '[data-cy="game-over-rematch-button"], [data-cy="game-over-new-game-button"], .game-over-modal-buttons'
            );
            const liveActions = document.querySelector(
                '.resign-button-component, [data-cy="resign-button"], .abort-button-component, [data-cy="abort-button"]'
            );
            const reviewBtn = document.querySelector(
                'a[href*="/analysis/game/"], button[data-cy="game-review-button"], .game-review-button-component'
            );

            const title = titleEl ? (titleEl.innerText || '').trim() : '';
            const subtitle = subEl ? (subEl.innerText || '').trim() : '';
            const result = resultEl ? (resultEl.innerText || '').trim() : '';
            const modalText = modalEl ? (modalEl.innerText || '').trim().slice(0, 400) : '';

            const hasScore = /(1-0|0-1|½-½|1\\/2-1\\/2)/.test(result);
            const isOver = !!(
                modalEl ||
                vis(overBtns) ||
                hasScore ||
                (vis(reviewBtn) && !vis(liveActions))
            );

            const botWinner = !!document.querySelector('.player-bottom .winner, .board-layout-bottom .winner');
            const topWinner = !!document.querySelector('.player-top .winner, .board-layout-top .winner');

            return { isOver, title, subtitle, result, modalText, botWinner, topWinner };
        }
        """, default={})
        return res if isinstance(res, dict) else {}

    def handle_promotion(self, promotion: str | None, is_black: bool, x2: float, y2: float):
        if not promotion:
            return
        time.sleep(0.25)
        prefix = "b" if is_black else "w"
        try:
            self.page.locator(f".promotion-piece.{prefix}{promotion}").first.click(timeout=2000)
        except Exception:
            self.mouse.click_at(x2, y2)


class LichessAdapter(BaseSiteAdapter):
    site_name = "Lichess.org"
    base_url = "https://lichess.org"
    cookie_domain = ".lichess.org"
    session_file = "session_cookies_lichess.json"

    ROLE_MAP = {"pawn": "p", "knight": "n", "bishop": "b", "rook": "r", "queen": "q", "king": "k"}
    PROMO_ROLE = {"q": "queen", "r": "rook", "b": "bishop", "n": "knight"}

    def __init__(self, context, page, mouse: HumanMouse):
        super().__init__(context, page, mouse)
        if ACCOUNT_ID:
            self.session_file = f"session_cookies_lichess_{ACCOUNT_ID}.json"
        ov_u = str(USER_CREDS_OVERRIDE.get("lu") or "").strip()
        ov_p = str(USER_CREDS_OVERRIDE.get("lp") or "")
        ov_c = str(USER_CREDS_OVERRIDE.get("lc") or "").strip()
        self._using_user_creds = bool(ov_u or ov_p or ov_c)
        if self._using_user_creds:
            self.username = ov_u
            self.password = ov_p
            self.env_cookies = ov_c
        else:
            self.username = (os.getenv("LICHESS_USERNAME") or os.getenv("CHESS_USERNAME") or "").strip()
            self.password = os.getenv("LICHESS_PASSWORD") or os.getenv("CHESS_PASSWORD") or ""
            self.env_cookies = (os.getenv("LICHESS_COOKIES") or "").strip()

    def is_logged_in_dom(self) -> bool:
        return bool(safe_evaluate(self.page, """
        () => {
            const url = window.location.href.toLowerCase();
            if (url.includes('/login')) return false;
            const authBtns = document.querySelectorAll(
                'a.signin, .site-buttons a[href*="/login"], a[href*="/signup"]'
            );
            for (const el of authBtns) {
                const r = el.getBoundingClientRect();
                if (r.width > 0 && r.height > 0) return false;
            }
            const userTag = document.querySelector('#user_tag');
            if (!userTag) return false;
            const r = userTag.getBoundingClientRect();
            return r.width > 0 && r.height > 0;
        }
        """, default=False))

    def detect_logged_in_username(self) -> str:
        res = safe_evaluate(self.page, """
        () => {
            const tag = document.querySelector('#user_tag');
            if (tag && (tag.innerText || tag.textContent || '').trim()) {
                return (tag.innerText || tag.textContent).trim();
            }
            const a = document.querySelector('.dasher a[href*="/@/"], header a[href*="/@/"]');
            if (a) {
                const m = (a.getAttribute('href') || '').match(/\/@\/([A-Za-z0-9_-]{2,40})/);
                if (m) return m[1];
            }
            return '';
        }
        """, default="")
        u = str(res or "").strip()
        if not u and self.username:
            u = self.username.strip()
        return u

    def verify_cookie_session(self) -> bool:
        self.page.goto("https://lichess.org/", wait_until="domcontentloaded", timeout=35000)
        time.sleep(2.5)
        self.pass_cf_if_needed()
        return self.is_logged_in_dom()

    def ensure_credentials(self):
        user_inp = find_first_visible(self.page, ["input[name='username']", "#form3-username"])
        if not (user_inp.input_value(timeout=2000) or "").strip():
            user_inp.click()
            user_inp.fill("")
            user_inp.type(self.username, delay=random.randint(45, 95))

        pass_inp = find_first_visible(self.page, ["input[name='password']", "#form3-password"])
        if not (pass_inp.input_value(timeout=2000) or ""):
            pass_inp.click()
            pass_inp.fill("")
            pass_inp.type(self.password, delay=random.randint(45, 95))

    def _read_lichess_login_error(self) -> tuple[str, str]:
        raw = safe_evaluate(self.page, """
        () => {
            const sels = ['.error', '.form-error', '.flash-error', 'p.error', '[role="alert"]'];
            const out = [];
            for (const s of sels) {
                for (const el of document.querySelectorAll(s)) {
                    const r = el.getBoundingClientRect();
                    if (r.width <= 0 || r.height <= 0) continue;
                    const t = (el.innerText || el.textContent || '').trim();
                    if (t && t.length >= 3 && t.length <= 240 && !out.includes(t)) out.push(t);
                }
            }
            const body = (document.body ? document.body.innerText : '').slice(0, 1500);
            return { errs: out, body };
        }
        """, default={})
        if not isinstance(raw, dict):
            return "", ""
        errs_txt = " | ".join(raw.get("errs") or [])
        low = normalize_tr(errs_txt + " " + str(raw.get("body") or ""))
        if any(k in low for k in ("invalid username or password", "gecersiz kullanici", "yanlis sifre", "hatali")):
            return "INVALID_CREDENTIALS", "Lichess kullanıcı adı veya şifre hatalı! Hesap sekmesinden bilgilerinizi kontrol edin."
        if any(k in low for k in ("totp", "two-factor", "2fa", "authentication code", "dogrulama kodu")):
            return "TWO_FACTOR_REQUIRED", "Lichess iki adımlı doğrulama (2FA) istiyor. Hesap sekmesine Lichess çerezlerini (Cookies) girin."
        if any(k in low for k in ("closed", "kapatildi", "banned")):
            return "ACCOUNT_LOCKED", "Lichess hesabı kapatılmış veya kilitli görünüyor."
        if errs_txt:
            return "LOGIN_FAILED", f"Lichess giriş hatası: {errs_txt[:150]}"
        return "", ""

    def login(self):
        DASHBOARD.update(status="Lichess oturumu açılıyor...", status_tone="")
        if self.env_cookies:
            try:
                parsed_c = json.loads(self.env_cookies)
                if not isinstance(parsed_c, list) or not parsed_c:
                    raise ValueError("Liste değil")
            except Exception:
                raise AccountAuthError(
                    "INVALID_COOKIES",
                    "Lichess çerez (Cookie) verisi geçerli JSON formatında değil! Hesap sekmesinden düzeltin.",
                    "Lichess.org",
                )

        if not self.env_cookies and (not self.username or not self.password):
            raise AccountAuthError(
                "MISSING_CREDENTIALS",
                "Lichess kullanıcı adı ve şifre (veya çerez) eksik! Hesap sekmesinden bilgilerinizi girip kaydedin.",
                "Lichess.org",
            )
        if self.load_cached_cookies(self.env_cookies):
            DASHBOARD.update(last_error=None)
            dismiss_popups_and_banners(self.page, self.is_game_over)
            return

        if not self.username or not self.password:
            raise AccountAuthError(
                "COOKIES_EXPIRED",
                "Lichess çerezlerinin süresi dolmuş veya geçersiz! Hesap sekmesinden yeni çerez veya kullanıcı adı/şifre girin.",
                "Lichess.org",
            )

        log("[*] Lichess.org giriş sayfasına gidiliyor...")
        self.page.goto("https://lichess.org/login", wait_until="domcontentloaded", timeout=40000)
        time.sleep(2.5)
        self.pass_cf_if_needed()
        dismiss_popups_and_banners(self.page, self.is_game_over)
        if self.is_logged_in_dom():
            DASHBOARD.update(last_error=None)
            self.save_session()
            return

        last_err_code, last_err_msg = "", ""
        for attempt in range(1, 4):
            log(f"[*] Lichess giriş denemesi {attempt}/3...")
            self.pass_cf_if_needed()
            if self.is_logged_in_dom():
                DASHBOARD.update(last_error=None)
                self.save_session()
                return

            self.ensure_credentials()
            submit_btn = find_first_visible(self.page, ["button.submit", "button[type='submit']"])
            time.sleep(1.0)
            if self.has_turnstile_widget() and not self.is_turnstile_solved():
                self.click_turnstile(login_btn=submit_btn)

            self.ensure_credentials()
            time.sleep(random.uniform(0.4, 0.8))
            submit_btn.click()

            deadline = time.time() + 15
            while time.time() < deadline:
                if self.is_cf_interstitial():
                    self.pass_cf_if_needed()
                if "/login" not in self.page.url and self.is_logged_in_dom():
                    log(f"[+] Lichess girişi başarılı: {self.page.url}")
                    DASHBOARD.update(last_error=None)
                    self.save_session()
                    dismiss_popups_and_banners(self.page, self.is_game_over)
                    return
                err_code, err_msg = self._read_lichess_login_error()
                if err_code in ("INVALID_CREDENTIALS", "TWO_FACTOR_REQUIRED", "ACCOUNT_LOCKED"):
                    save_debug_screenshot(self.page, "debug_login_error.png")
                    raise AccountAuthError(err_code, err_msg, "Lichess.org")
                time.sleep(0.5)

            err_code, err_msg = self._read_lichess_login_error()
            if err_code:
                last_err_code, last_err_msg = err_code, err_msg
            time.sleep(2.0)

        save_debug_screenshot(self.page, "debug_login_error.png")
        raise AccountAuthError(
            last_err_code or "LOGIN_FAILED",
            last_err_msg or "Lichess girişi tamamlanamadı! Kullanıcı adı/şifrenizi kontrol edin (gerekirse çerez kullanın).",
            "Lichess.org",
        )

    def is_in_active_round_dom(self) -> bool:
        return bool(safe_evaluate(self.page, """
        () => {
            const path = (window.location.pathname || '/').replace(/^\\/+|\\/+$/g, '');
            if (!path || path === 'login' || path === 'signup' || path.startsWith('lobby')) {
                return false;
            }
            const board =
                document.querySelector('.round__app cg-board') ||
                document.querySelector('.main-board cg-board') ||
                document.querySelector('cg-board');
            if (!board) return false;
            const r = board.getBoundingClientRect();
            if (r.width < 150 || r.height < 150) return false;
            return !!document.querySelector('.round__app, .rclock-bottom, .rcontrols, rm6');
        }
        """, default=False))

    def try_accept_incoming_challenge(self, target_user: str = "") -> bool:
        target_clean = extract_friend_username(target_user).lower()
        # 1) Üst bardaki meydan okuma (kılıçlar) rozeti varsa menüyü aç
        try:
            toggle = self.page.locator("#challenge-toggle").first
            if toggle.is_visible(timeout=250):
                has_badge = safe_evaluate(self.page, """
                () => {
                    const t = document.querySelector('#challenge-toggle');
                    if (!t) return false;
                    const cnt = parseInt(t.getAttribute('data-count') || '0', 10);
                    if (cnt > 0) return true;
                    const badge = t.querySelector('.data-count');
                    if (badge && parseInt(badge.getAttribute('data-count') || badge.innerText || '0', 10) > 0) return true;
                    return false;
                }
                """, default=False)
                app_open = safe_evaluate(self.page, """
                () => {
                    const a = document.querySelector('#challenge-app');
                    if (!a) return false;
                    const r = a.getBoundingClientRect();
                    return r.width > 50 && r.height > 30;
                }
                """, default=False)
                if has_badge and not app_open:
                    toggle.click(timeout=1500)
                    time.sleep(0.5)
        except Exception:
            pass

        # 2) Açık davet kutusundan veya davet sayfasından Accept butonuna tıkla
        clicked = safe_evaluate(self.page, f"""
        () => {{
            const target = {json.dumps(target_clean)};
            const vis = (el) => {{
                if (!el) return false;
                const r = el.getBoundingClientRect();
                return r.width > 10 && r.height > 10;
            }};
            const norm = (s) => (s || '').replace(/İ/g,'i').replace(/I/g,'i').replace(/ı/g,'i').toLowerCase();

            // Challenge app listesindeki gelen davetler
            for (const ch of document.querySelectorAll('#challenge-app .challenge, .challenge-app .challenge, .challenges .challenge')) {{
                if (!vis(ch)) continue;
                const txt = norm(ch.innerText);
                if (target && !txt.includes(target)) continue;
                const btn = ch.querySelector('button.accept, button.button-green, .accept');
                if (btn && vis(btn)) {{
                    btn.click();
                    return true;
                }}
            }}

            // Doğrudan davet linki sayfası (.challenge-page / .challenge-open)
            const pageBtns = document.querySelectorAll(
                '.challenge-page button.accept, .challenge-open button.accept, ' +
                '.challenge-page button.button-green, .challenge-open button.button-green, ' +
                'main.challenge button.button, button.accept'
            );
            for (const btn of pageBtns) {{
                if (!vis(btn) || btn.disabled) continue;
                const txt = norm(btn.innerText || btn.getAttribute('title') || '');
                if (txt.includes('decline') || txt.includes('reddet') || txt.includes('cancel') || txt.includes('iptal')) continue;
                btn.click();
                return true;
            }}
            return false;
        }}
        """, default=False)
        if clicked:
            log("[+] Lichess dostluk daveti kabul edildi!")
            time.sleep(1.0)
            return True
        return False

    def try_rematch_friendly(self, prev_game_url: str, timeout_sec: float = 28.0) -> str:
        log("[*] Lichess dostluk rövanşı kontrol ediliyor...")
        DASHBOARD.update(status="🤝 Rövanş bekleniyor...", status_tone="")
        offered = False
        deadline = time.time() + timeout_sec
        while time.time() < deadline:
            if DASHBOARD.is_stop_requested():
                return ""
            cur = self.page.url
            if cur != prev_game_url and self.is_in_active_round_dom():
                log(f"[+] Lichess rövanş maçı başladı: {cur}")
                return cur

            # Rakip rövanş teklif ettiyse anında kabul et, etmediyse bir kez teklif et
            try:
                glow = self.page.locator(".rcontrols .rematch.glowing, .rcontrols button.rematch-accept, .follow-up .rematch.glowing").first
                if glow.is_visible(timeout=200):
                    glow.click(timeout=2000)
                    offered = True
                    log("[+] Rakibin rövanş teklifi kabul edildi!")
                    time.sleep(1.0)
                    continue
            except Exception:
                pass

            if not offered:
                try:
                    rm = self.page.locator(".rcontrols button.rematch, .follow-up button.rematch").first
                    if rm.is_visible(timeout=200):
                        rm.click(timeout=2000)
                        offered = True
                        log("[*] Lichess rövanş teklifi gönderildi, rakip bekleniyor...")
                except Exception:
                    pass

            self.try_accept_incoming_challenge(FRIEND_TARGET)
            time.sleep(0.7)
        return ""

    def _start_lichess_friendly(self, mode: str, target: str, prev_game_url: str, game_idx: int) -> str:
        cur_tc = str(DASHBOARD.get_config("time_control", TIME_CONTROL))
        DASHBOARD.update(
            game_over=False, game_over_outcome="", game_over_reason="", game_over_reason_code="",
            game_url="", last_move_meta="--", my_name="", my_rating="", opp_name="", opp_rating=""
        )

        # Çoklu dostluk maçında önce rövanş dene
        if game_idx > 1 and prev_game_url:
            rematch_url = self.try_rematch_friendly(prev_game_url, timeout_sec=28.0)
            if rematch_url:
                time.sleep(0.8)
                dismiss_popups_and_banners(self.page, self.is_game_over)
                return rematch_url
            if mode == "friend_link":
                log("[*] Rövanş başlamadı, yeni dostluk daveti kabul moduna geçiliyor...")
                mode = "friend_accept"
                target = ""

        if mode == "friend_link":
            if not target or not target.startswith("http"):
                raise RuntimeError("Lichess davet linki geçersiz.")
            DASHBOARD.update(status="🤝 Lichess davet linkine katılınıyor...", status_tone="")
            log(f"[*] Lichess davet linki açılıyor: {target}")
            self.page.goto(target, wait_until="domcontentloaded", timeout=35000)
            time.sleep(1.8)
            self.pass_cf_if_needed()
            dismiss_popups_and_banners(self.page, self.is_game_over)

            deadline = time.time() + 120.0
            while time.time() < deadline:
                if DASHBOARD.is_stop_requested():
                    return ""
                if self.is_cf_interstitial():
                    self.pass_cf_if_needed()
                if self.is_in_active_round_dom() and not self.is_game_over():
                    break
                self.try_accept_incoming_challenge("")
                time.sleep(0.7)
            else:
                save_debug_screenshot(self.page, "debug_friendly_link_timeout.png")
                raise RuntimeError("Lichess davet linki ile maç başlatılamadı (zaman aşımı).")

        elif mode == "friend_challenge":
            friend_user = extract_friend_username(target)
            if not friend_user:
                raise RuntimeError("Meydan okunacak Lichess kullanıcı adı boş.")
            DASHBOARD.update(status=f"🤝 {friend_user} kullanıcısına meydan okunuyor ({cur_tc})...", status_tone="")
            log(f"[*] Lichess dostluk meydan okuması açılıyor: {friend_user} ({cur_tc} | {FRIENDLY_RATED})")
            self.page.goto(f"https://lichess.org/?user={friend_user}#friend", wait_until="domcontentloaded", timeout=35000)
            time.sleep(2.2)
            self.pass_cf_if_needed()
            dismiss_popups_and_banners(self.page, self.is_game_over)

            # Süre ve Puansız/Puanlı ayarlarını modal içinde uygula
            m_tc = re.match(r"^\s*(\d+)\s*\+\s*(\d+)", cur_tc)
            tc_min = int(m_tc.group(1)) if m_tc else 10
            tc_inc = int(m_tc.group(2)) if m_tc else 0
            want_rated = (FRIENDLY_RATED == "rated")

            safe_evaluate(self.page, f"""
            () => {{
                const tcMin = {tc_min};
                const tcInc = {tc_inc};
                const wantRated = {json.dumps(want_rated)};

                const setSliderNearest = (inp, targetVal) => {{
                    if (!inp) return;
                    const min = parseFloat(inp.min || '0');
                    const max = parseFloat(inp.max || '38');
                    const nativeSetter = Object.getOwnPropertyDescriptor(window.HTMLInputElement.prototype, 'value').set;
                    // Lichess slider indeksleri lineer olmayabilir; etiketi okuyarak en yakın adımı bul
                    const parent = inp.closest('.time-choice, .increment-choice, .range, div');
                    let bestIdx = null;
                    let bestDiff = 99999;
                    for (let i = min; i <= max; i++) {{
                        nativeSetter.call(inp, String(i));
                        inp.dispatchEvent(new Event('input', {{ bubbles: true }}));
                        const txt = parent ? (parent.innerText || '') : '';
                        const nums = txt.match(/\\d+(?:\\.\\d+)?/g);
                        if (nums && nums.length > 0) {{
                            const parsed = parseFloat(nums[nums.length - 1]);
                            const diff = Math.abs(parsed - targetVal);
                            if (diff < bestDiff) {{
                                bestDiff = diff;
                                bestIdx = i;
                            }}
                            if (diff === 0) break;
                        }}
                    }}
                    if (bestIdx !== null) {{
                        nativeSetter.call(inp, String(bestIdx));
                        inp.dispatchEvent(new Event('input', {{ bubbles: true }}));
                        inp.dispatchEvent(new Event('change', {{ bubbles: true }}));
                    }}
                }};

                const modal = document.querySelector('#modal-wrap, .lobby__box, .challenge-setup') || document;
                const timeInp = modal.querySelector('.time-choice input[type="range"], input[name="time"]');
                const incInp = modal.querySelector('.increment-choice input[type="range"], input[name="increment"]');
                setSliderNearest(timeInp, tcMin);
                setSliderNearest(incInp, tcInc);

                // Casual (0) vs Rated (1)
                const modeVal = wantRated ? '1' : '0';
                const modeRadio = modal.querySelector(`input[name="mode"][value="${{modeVal}}"]`);
                if (modeRadio) {{
                    modeRadio.click();
                }} else {{
                    const modeLabel = modal.querySelector(`label[for*="mode"][for*="${{wantRated ? 'rated' : 'casual'}}"]`);
                    if (modeLabel) modeLabel.click();
                }}
            }}
            """, default=None)

            time.sleep(0.8)
            try:
                send_btn = find_first_visible(self.page, [
                    "button.color-submits__button.random",
                    ".color-submits button[value='random']",
                    ".color-submits button:nth-child(2)",
                    ".color-submits button",
                    "#modal-wrap button[type='submit']",
                ], timeout_ms=8000)
                send_btn.click(timeout=2500)
                log(f"[+] {friend_user} kullanıcısına Lichess meydan okuması gönderildi!")
            except Exception as e:
                log(f"[!] Lichess meydan okuma butonu uyarısı: {e}")

            DASHBOARD.update(status=f"🤝 {friend_user} kabul etmesi bekleniyor...", status_tone="")
            deadline = time.time() + 240.0
            while time.time() < deadline:
                if DASHBOARD.is_stop_requested():
                    return ""
                if self.is_cf_interstitial():
                    self.pass_cf_if_needed()
                cur = self.page.url
                if cur != prev_game_url and self.is_in_active_round_dom() and not self.is_game_over():
                    break
                self.try_accept_incoming_challenge(friend_user)
                time.sleep(0.7)
            else:
                save_debug_screenshot(self.page, "debug_friendly_challenge_timeout.png")
                raise RuntimeError(f"{friend_user} Lichess davetini 4 dakika içinde kabul etmedi.")

        else:
            # friend_accept
            filter_user = extract_friend_username(target)
            wait_label = f"🤝 Lichess {filter_user} daveti bekleniyor..." if filter_user else "🤝 Lichess dostluk daveti bekleniyor..."
            DASHBOARD.update(status=wait_label, status_tone="")
            log(f"[*] {wait_label} (5 dk zaman aşımı)")
            self.page.goto("https://lichess.org/", wait_until="domcontentloaded", timeout=35000)
            time.sleep(2.0)
            self.pass_cf_if_needed()
            dismiss_popups_and_banners(self.page, self.is_game_over)

            deadline = time.time() + 300.0
            while time.time() < deadline:
                if DASHBOARD.is_stop_requested():
                    return ""
                if self.is_cf_interstitial():
                    self.pass_cf_if_needed()
                cur = self.page.url
                if cur != prev_game_url and self.is_in_active_round_dom() and not self.is_game_over():
                    break
                self.try_accept_incoming_challenge(filter_user)
                time.sleep(0.8)
            else:
                save_debug_screenshot(self.page, "debug_friendly_accept_timeout.png")
                raise RuntimeError("5 dakika içinde Lichess dostluk daveti alınamadı.")

        time.sleep(0.8)
        dismiss_popups_and_banners(self.page, self.is_game_over)
        log(f"[+] Lichess dostluk maçı başladı: {self.page.url}")
        return self.page.url

    def start_new_game(self, prev_game_url: str = "", game_idx: int = 1) -> str:
        if GAME_MODE != "normal":
            return self._start_lichess_friendly(GAME_MODE, FRIEND_TARGET, prev_game_url, game_idx)
        cur_tc = str(DASHBOARD.get_config("time_control", TIME_CONTROL))
        DASHBOARD.update(status=f"Lichess rakip aranıyor ({cur_tc})...", status_tone="", game_over=False, game_over_outcome="", game_over_reason="", game_over_reason_code="", game_url="", last_move_meta="--", my_name="", my_rating="", opp_name="", opp_rating="")
        log(f"[*] Lichess yeni maç başlatılıyor ({cur_tc})...")
        self.page.goto("https://lichess.org/", wait_until="domcontentloaded", timeout=35000)
        time.sleep(2.0)
        self.pass_cf_if_needed()
        dismiss_popups_and_banners(self.page, self.is_game_over)

        pool_btn = find_first_visible(self.page, [
            f".lpools div[data-id='{cur_tc}']",
            ".lpools div[data-id='10+0']",
            ".lpools > div"
        ], timeout_ms=12000)
        pool_btn.click()

        log("[*] Rakip bekleniyor...")
        deadline = time.time() + 60
        while time.time() < deadline:
            if self.is_cf_interstitial():
                self.pass_cf_if_needed()
            cur = self.page.url
            if cur != prev_game_url and self.is_in_active_round_dom():
                time.sleep(0.8)
                dismiss_popups_and_banners(self.page, self.is_game_over)
                log(f"[+] Lichess maçı başladı: {cur}")
                return cur
            time.sleep(0.35)

        save_debug_screenshot(self.page, "debug_after_play_click.png")
        raise RuntimeError(f"Lichess eşleşme zaman aşımı: {self.page.url}")

    def detect_player_color(self) -> chess.Color:
        is_black = safe_evaluate(self.page, """
        () => {
            const pick = (...sels) => {
                for (const s of sels) {
                    const el = document.querySelector(s);
                    if (el) return el;
                }
                return null;
            };
            const wrap = pick('.round__app .cg-wrap', '.main-board .cg-wrap', '.cg-wrap');
            if (wrap) {
                if (wrap.classList.contains('orientation-black')) return true;
                if (wrap.classList.contains('orientation-white')) return false;
            }
            const ranks = pick('.round__app coords.ranks', 'coords.ranks');
            if (ranks && ranks.classList.contains('black')) return true;
            return false;
        }
        """, default=False)
        return chess.BLACK if is_black else chess.WHITE

    def get_board_box(self) -> dict | None:
        for sel in (".round__app cg-board", ".main-board cg-board", "cg-board"):
            try:
                loc = self.page.locator(sel).first
                if loc.is_visible(timeout=200):
                    box = loc.bounding_box()
                    if box and box["width"] >= 150 and box["height"] >= 150:
                        return box
            except Exception:
                pass
        return None

    def get_move_list_san(self) -> list[str]:
        res = safe_evaluate(self.page, """
        () => {
            const box = document.querySelector('.round__app rm6 l4x') ||
                        document.querySelector('rm6 l4x') ||
                        document.querySelector('l4x');
            if (!box) return [];
            return Array.from(box.querySelectorAll('kwdb'))
                .map(el => (el.innerText || el.textContent || '').trim())
                .filter(Boolean);
        }
        """, default=[])
        return res if isinstance(res, list) else []

    def get_pieces_with_status(self) -> tuple[dict[int, str], bool]:
        raw = safe_evaluate(self.page, """
        () => {
            const pick = (...sels) => {
                for (const s of sels) {
                    const el = document.querySelector(s);
                    if (el) return el;
                }
                return null;
            };
            const wrap = pick('.round__app .cg-wrap', '.main-board .cg-wrap', '.cg-wrap');
            const board = pick('.round__app cg-board', '.main-board cg-board', 'cg-board');
            if (!wrap || !board) return { pieces: [], animating: false };
            const isBlack = wrap.classList.contains('orientation-black');
            const rect = board.getBoundingClientRect();
            if (!rect.width || !rect.height) return { pieces: [], animating: false };
            const sqW = rect.width / 8.0;
            const sqH = rect.height / 8.0;
            const out = [];
            let animating = false;
            for (const p of board.querySelectorAll('piece')) {
                if (p.classList.contains('ghost') || p.classList.contains('fading')) continue;
                if (p.classList.contains('anim') || p.classList.contains('dragging')) {
                    animating = true;
                    continue;
                }
                const st = getComputedStyle(p);
                if (st.visibility === 'hidden' || parseFloat(st.opacity || '1') < 0.5) continue;
                const r = p.getBoundingClientRect();
                if (!r.width || !r.height) continue;
                const col = Math.floor((r.left + r.width / 2.0 - rect.left) / sqW);
                const row = Math.floor((r.top + r.height / 2.0 - rect.top) / sqH);
                if (col < 0 || col > 7 || row < 0 || row > 7) continue;
                out.push({
                    cls: p.className,
                    file: isBlack ? (7 - col) : col,
                    rank: isBlack ? row : (7 - row)
                });
            }
            return { pieces: out, animating };
        }
        """, default={"pieces": [], "animating": False})

        pm: dict[int, str] = {}
        if not isinstance(raw, dict):
            return pm, False
        for item in raw.get("pieces", []):
            tokens = str(item.get("cls", "")).split()
            color = "w" if "white" in tokens else ("b" if "black" in tokens else None)
            role = next((self.ROLE_MAP[t] for t in tokens if t in self.ROLE_MAP), None)
            if color and role:
                sym = role.upper() if color == "w" else role
                pm[chess.square(int(item["file"]), int(item["rank"]))] = sym
        return pm, bool(raw.get("animating", False))

    def get_turn_from_dom(self, my_color: chess.Color) -> chess.Color | None:
        res = safe_evaluate(self.page, """
        () => {
            const botClock = document.querySelector('.rclock-bottom');
            const topClock = document.querySelector('.rclock-top');
            if (botClock && botClock.classList.contains('running')) return 'me';
            if (topClock && topClock.classList.contains('running')) return 'opp';

            const board =
                document.querySelector('.round__app cg-board') ||
                document.querySelector('.main-board cg-board') ||
                document.querySelector('cg-board');
            if (!board) return null;
            const rect = board.getBoundingClientRect();
            if (!rect.width || !rect.height) return null;
            const sqW = rect.width / 8.0;
            const sqH = rect.height / 8.0;

            const lastSqs = Array.from(board.querySelectorAll('square.last-move')).map(s => {
                const r = s.getBoundingClientRect();
                return [
                    Math.floor((r.left + r.width / 2.0 - rect.left) / sqW),
                    Math.floor((r.top + r.height / 2.0 - rect.top) / sqH)
                ];
            });
            if (lastSqs.length === 0) return 'white';

            for (const p of board.querySelectorAll('piece')) {
                if (p.classList.contains('ghost') || p.classList.contains('fading') || p.classList.contains('anim')) continue;
                const r = p.getBoundingClientRect();
                const c = Math.floor((r.left + r.width / 2.0 - rect.left) / sqW);
                const rw = Math.floor((r.top + r.height / 2.0 - rect.top) / sqH);
                for (const [lc, lr] of lastSqs) {
                    if (c === lc && rw === lr) {
                        if (p.classList.contains('white')) return 'black';
                        if (p.classList.contains('black')) return 'white';
                    }
                }
            }
            return null;
        }
        """, default=None)
        if res == "me":
            return my_color
        if res == "opp":
            return not my_color
        if res == "white":
            return chess.WHITE
        if res == "black":
            return chess.BLACK
        return None

    def get_clocks(self) -> tuple[float | None, float | None, str, str]:
        res = safe_evaluate(self.page, """
        () => {
            const bot = document.querySelector('.rclock-bottom .time');
            const top = document.querySelector('.rclock-top .time');
            return [bot ? bot.innerText : '', top ? top.innerText : ''];
        }
        """, default=["", ""])
        if not isinstance(res, list) or len(res) < 2:
            return None, None, "--:--", "--:--"
        my_sec, my_str = parse_clock_text(res[0])
        opp_sec, opp_str = parse_clock_text(res[1])
        return my_sec, opp_sec, my_str, opp_str

    def get_players_info(self, is_black: bool | None = None) -> dict[str, str]:
        res = safe_evaluate(self.page, r"""
        () => {
            const cleanElo = (val) => {
                const s = String(val || '').trim();
                const m = s.match(/^(\d{3,4}\??)/);
                if (!m) return '';
                const n = parseInt(m[1], 10);
                return (n >= 100 && n <= 4000) ? m[1] : '';
            };
            const readUser = (sels) => {
                let root = null;
                for (const s of sels) {
                    const el = document.querySelector(s);
                    if (el) { root = el; break; }
                }
                if (!root) return { name: '', rating: '' };

                let name = '';
                const link = root.querySelector('.user-link, a[href*="/@/"]');
                if (link) {
                    const href = link.getAttribute('href') || '';
                    const hm = href.match(/\/@\/([A-Za-z0-9_-]{2,40})/);
                    if (hm) {
                        name = hm[1];
                    } else {
                        const clone = link.cloneNode(true);
                        clone.querySelectorAll('rating, .utitle, i, .rp, .diff, good, bad').forEach(el => el.remove());
                        name = (clone.textContent || '').replace(/\s+/g, ' ').trim();
                    }
                }
                if (!name) {
                    const clone = root.cloneNode(true);
                    clone.querySelectorAll('rating, .utitle, i, .rp, .diff, good, bad').forEach(el => el.remove());
                    name = (clone.textContent || '').replace(/\s+/g, ' ').trim();
                }

                let rating = '';
                const rEl = root.querySelector('rating');
                if (rEl) {
                    const rClone = rEl.cloneNode(true);
                    rClone.querySelectorAll('.rp, .diff, good, bad, span').forEach(el => {
                        const t = (el.textContent || '').trim();
                        if (/^[+-]\d+/.test(t)) el.remove();
                    });
                    rating = cleanElo(rClone.textContent || '');
                }
                if (!rating) {
                    let rawTxt = (root.innerText || root.textContent || '')
                        .replace(/\d+:\d+(?:\.\d+)?/g, ' ')
                        .replace(/[+-]\s*\d+/g, ' ');
                    if (name) {
                        const esc = name.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
                        rawTxt = rawTxt.replace(new RegExp(esc, 'gi'), ' ');
                    }
                    const m = rawTxt.match(/(?:^|\s)(\d{3,4}\??)(?:\s|$)/);
                    if (m) rating = cleanElo(m[1]);
                }
                if (rating && name.endsWith(rating)) {
                    name = name.slice(0, -rating.length).trim();
                }
                return { name, rating };
            };
            const me = readUser(['.round__app .ruser-bottom', '.ruser-bottom']);
            const opp = readUser(['.round__app .ruser-top', '.ruser-top']);
            return {
                my_name: me.name,
                my_rating: me.rating,
                opp_name: opp.name,
                opp_rating: opp.rating
            };
        }
        """, default=None)
        if isinstance(res, dict):
            return {
                "my_name": str(res.get("my_name") or "").strip(),
                "my_rating": str(res.get("my_rating") or "").strip(),
                "opp_name": str(res.get("opp_name") or "").strip(),
                "opp_rating": str(res.get("opp_rating") or "").strip(),
            }
        return {"my_name": "", "my_rating": "", "opp_name": "", "opp_rating": ""}

    def check_claim_victory(self):
        for sel in [
            ".claim-win button:first-child",
            ".rcontrols .claim-win button",
            "button.claim-victory",
            "button:has-text('Claim victory')",
            "button:has-text('Galibiyet ilan et')",
        ]:
            try:
                loc = self.page.locator(sel).first
                if loc.is_visible(timeout=120):
                    log("[*] Rakibin bağlantısı koptu, galibiyet talep ediliyor...")
                    loc.click(timeout=2000)
                    time.sleep(0.8)
                    return
            except Exception:
                pass

    def get_raw_game_over(self) -> dict:
        res = safe_evaluate(self.page, """
        () => {
            const vis = (el) => {
                if (!el) return false;
                const r = el.getBoundingClientRect();
                return r.width > 0 && r.height > 0;
            };
            const resWrap = document.querySelector('.rcontrols .result-wrap, .round__app .result-wrap');
            const statusEl = document.querySelector('.rcontrols .status, .result-wrap .status, .round__app .status');
            const resultEl = document.querySelector('.rcontrols .result-wrap .result, .result-wrap .result');
            const followUp = document.querySelector('.rcontrols .follow-up, .follow-up, .rcontrols .rematch, a.new-opponent');

            const result = resultEl ? (resultEl.innerText || '').trim() : '';
            const subtitle = statusEl ? (statusEl.innerText || '').trim() : '';
            const modalText = resWrap ? (resWrap.innerText || '').trim().slice(0, 300) : subtitle;
            const hasScore = /(1-0|0-1|½-½|1\\/2-1\\/2)/.test(result);

            const isOver = !!(vis(resWrap) || vis(followUp) || hasScore);
            return { isOver, title: result, subtitle, result, modalText, botWinner: false, topWinner: false };
        }
        """, default={})
        return res if isinstance(res, dict) else {}

    def handle_promotion(self, promotion: str | None, is_black: bool, x2: float, y2: float):
        if not promotion:
            return
        time.sleep(0.25)
        role_cls = self.PROMO_ROLE.get(promotion, "queen")
        try:
            self.page.locator(f"#promotion-choice piece.{role_cls}").first.click(timeout=2000)
        except Exception:
            self.mouse.click_at(x2, y2)


# ===================== ANA OYUN DÖNGÜSÜ =====================

def play_single_game(adapter: BaseSiteAdapter, engine, game_url: str):
    my_color = adapter.detect_player_color()
    is_black = (my_color == chess.BLACK)
    orientation = "black" if is_black else "white"
    form_factor = random.uniform(0.85, 1.15)
    log(f"[*] Rengimiz: {'Siyah' if is_black else 'Beyaz'} | Form: {form_factor:.2f}")

    board = chess.Board()
    last_fen_logged = board.fen()
    last_idle_check = time.time()
    last_popup_check = time.time()
    last_clock_sync = 0.0
    last_player_sync = 0.0
    desync_since: float | None = None
    consecutive_move_failures = 0
    zero_clock_since: dict[str, float | None] = {"me": None, "opp": None}
    init_clocks: dict[str, float | None] = {"me": None, "opp": None}
    clocks_started = False

    DASHBOARD.reset_board_history()
    players_info = adapter.get_players_info(is_black=is_black)
    last_players_logged = ""
    if any(players_info.values()):
        p_sig = f"{players_info.get('my_name','')} ({players_info.get('my_rating','')}) vs {players_info.get('opp_name','')} ({players_info.get('opp_rating','')})"
        last_players_logged = p_sig
        log(f"[*] Oyuncular: {p_sig}")
    DASHBOARD.update(
        status="Maç devam ediyor",
        status_tone="",
        game_url=game_url,
        eval_white_pct=50.0,
        eval_text="0.0",
        my_name=players_info.get("my_name", ""),
        my_rating=players_info.get("my_rating", ""),
        opp_name=players_info.get("opp_name", ""),
        opp_rating=players_info.get("opp_rating", ""),
    )
    DASHBOARD.update_board(board, orientation)

    def sync_live_state() -> tuple[bool, dict[int, str]]:
        nonlocal board, desync_since, last_fen_logged

        dom_pieces, is_animating = adapter.get_pieces_with_status()
        if is_animating or not dom_pieces:
            return False, dom_pieces

        san_moves = adapter.get_move_list_san()

        if san_moves:
            rebuilt_from_san = build_board_from_san_list(san_moves)
            if rebuilt_from_san is not None and board_to_piece_map(rebuilt_from_san) == dom_pieces:
                board = rebuilt_from_san
                desync_since = None
                if board.fen() != last_fen_logged:
                    last_fen_logged = board.fen()
                    if board.move_stack:
                        log(f"[*] Hamle algılandı ({len(board.move_stack)}): {board.peek().uci()}")
                    DASHBOARD.update_board(board, orientation, override_san_list=san_moves)
                return True, dom_pieces

        if sync_board_with_dom(dom_pieces, board):
            desync_since = None
            if board.fen() != last_fen_logged:
                last_fen_logged = board.fen()
                if board.move_stack:
                    log(f"[*] Hamle algılandı ({len(board.move_stack)}): {board.peek().uci()}")
                DASHBOARD.update_board(board, orientation, override_san_list=san_moves or None)
            return True, dom_pieces

        now_ts = time.time()
        if desync_since is None:
            desync_since = now_ts
            return False, dom_pieces

        if (now_ts - desync_since) >= 1.2:
            dom_turn = adapter.get_turn_from_dom(my_color)
            if dom_turn is None and san_moves:
                dom_turn = chess.WHITE if (len(san_moves) % 2 == 0) else chess.BLACK
            if dom_turn is None:
                dom_turn = not board.turn

            rebuilt = rebuild_board_from_dom(dom_pieces, dom_turn)
            if rebuilt is not None:
                board = rebuilt
                desync_since = None
                last_fen_logged = board.fen()
                turn_tr = "Beyaz" if board.turn == chess.WHITE else "Siyah"
                log(f"[!] Tahta senkronizasyonu canlı konumdan yenilendi (sıra: {turn_tr}).")
                DASHBOARD.update_board(board, orientation, override_san_list=san_moves or None)
                return True, dom_pieces

        return False, dom_pieces

    def detect_any_game_over() -> dict | None:
        ui_info = adapter.get_game_over_info(my_color=my_color, board=board)
        if ui_info:
            return ui_info

        if board.is_game_over():
            return parse_game_over_details({}, my_color, board)

        if len(board.move_stack) >= 2:
            now_ts = time.time()
            if zero_clock_since["opp"] is not None and (now_ts - zero_clock_since["opp"]) >= 4.0:
                return {"outcome": "Kazandın", "reason": "Rakibin süresi bitti", "reason_code": "timeout", "tone": "win"}
            if zero_clock_since["me"] is not None and (now_ts - zero_clock_since["me"]) >= 4.0:
                return {"outcome": "Kaybettin", "reason": "Süremiz bitti", "reason_code": "timeout", "tone": "loss"}

        return None

    def update_clocks_and_zero_tracker() -> tuple[float | None, str, str]:
        nonlocal clocks_started
        my_sec, opp_sec, my_str, opp_str = adapter.get_clocks()
        now_ts = time.time()
        if my_sec is not None and init_clocks["me"] is None:
            init_clocks["me"] = my_sec
        if opp_sec is not None and init_clocks["opp"] is None:
            init_clocks["opp"] = opp_sec

        if not clocks_started:
            if (
                len(board.move_stack) >= 2
                or (my_sec is not None and init_clocks["me"] is not None and my_sec < init_clocks["me"] - 0.05)
                or (opp_sec is not None and init_clocks["opp"] is not None and opp_sec < init_clocks["opp"] - 0.05)
            ):
                clocks_started = True

        if my_sec is not None and my_sec <= 0.01:
            if zero_clock_since["me"] is None:
                zero_clock_since["me"] = now_ts
        else:
            zero_clock_since["me"] = None

        if opp_sec is not None and opp_sec <= 0.01:
            if zero_clock_since["opp"] is None:
                zero_clock_since["opp"] = now_ts
        else:
            zero_clock_since["opp"] = None

        DASHBOARD.update(
            my_clock=my_str,
            opp_clock=opp_str,
            my_clock_sec=round(my_sec, 2) if my_sec is not None else None,
            opp_clock_sec=round(opp_sec, 2) if opp_sec is not None else None,
            clock_running=clocks_started,
        )
        return my_sec, my_str, opp_str

    def finish_game(info: dict):
        outcome = info["outcome"]
        reason = info["reason"]
        reason_code = info.get("reason_code", "other")
        tone = info["tone"]
        summary = f"{outcome} • {reason}"
        DASHBOARD.record_outcome(outcome)
        next_go_id = int(DASHBOARD.get_config("game_over_id", 0)) + 1
        with DASHBOARD.lock:
            last_res_obj = {
                "id": next_go_id,
                "finished_at": int(time.time()),
                "game_idx": int(DASHBOARD.state.get("game_idx") or 1),
                "max_games": int(DASHBOARD.state.get("max_games") or 1),
                "outcome": outcome,
                "reason": reason,
                "reason_code": reason_code,
                "tone": tone,
                "opp_name": str(DASHBOARD.state.get("opp_name") or ""),
                "opp_rating": str(DASHBOARD.state.get("opp_rating") or ""),
                "wins": int(DASHBOARD.state.get("wins") or 0),
                "draws": int(DASHBOARD.state.get("draws") or 0),
                "losses": int(DASHBOARD.state.get("losses") or 0),
                "site": str(DASHBOARD.state.get("site") or SITE),
            }
        DASHBOARD.update(
            status=summary,
            status_tone=tone,
            game_over=True,
            clock_running=False,
            game_over_outcome=outcome,
            game_over_reason=reason,
            game_over_reason_code=reason_code,
            game_over_tone=tone,
            game_over_id=next_go_id,
            last_result=last_res_obj,
        )
        DASHBOARD.update_board(board, orientation)
        log(f"[+] Maç sona erdi -> {summary}")

        # İptal edilmemiş gerçek maçları haftalık kotadan düş
        if outcome != "İptal" and len(board.move_stack) >= 2:
            my_detected = str(DASHBOARD.state.get("my_name") or "").strip()
            if my_detected:
                QUOTA.configure_identities(site_key=SITE, chess_user=my_detected)
            q_used, q_rem = QUOTA.record_game_played()
            DASHBOARD.update(quota_used=q_used, quota_limit=QUOTA.limit)
            if not QUOTA.exempt and QUOTA.limit > 0:
                log(f"[*] Haftalık oyun kotası: {q_used}/{QUOTA.limit} (kalan: {q_rem})")
        DASHBOARD.publish_live_state_async()
        FCM.send_result_async(last_res_obj)
        try:
            save_debug_screenshot(adapter.page, f"debug_gameover_{int(time.time())}.png")
        except Exception:
            pass

    while True:
        now = time.time()
        if now - last_clock_sync >= 0.5:
            last_clock_sync = now
            update_clocks_and_zero_tracker()
        with DASHBOARD.lock:
            _players_ready = bool(
                DASHBOARD.state.get("my_name")
                and DASHBOARD.state.get("my_rating")
                and DASHBOARD.state.get("opp_name")
                and DASHBOARD.state.get("opp_rating")
            )
        _player_interval = 15.0 if _players_ready else 3.0
        if now - last_player_sync >= _player_interval:
            last_player_sync = now
            try:
                live_url = adapter.page.url or ""
                if ("/game/" in live_url or ("lichess.org/" in live_url and len(live_url) > 25)) and live_url != game_url:
                    game_url = live_url
                    DASHBOARD.update(game_url=game_url)
            except Exception:
                pass
            p_info = adapter.get_players_info(is_black=is_black)
            non_empty = {k: v for k, v in p_info.items() if v}
            if non_empty:
                DASHBOARD.update(**non_empty)
                with DASHBOARD.lock:
                    cur_sig = (
                        f"{DASHBOARD.state.get('my_name','')} ({DASHBOARD.state.get('my_rating','')}) vs "
                        f"{DASHBOARD.state.get('opp_name','')} ({DASHBOARD.state.get('opp_rating','')})"
                    )
                if cur_sig != last_players_logged and any(non_empty.get(k) for k in ("my_rating", "opp_rating", "opp_name")):
                    last_players_logged = cur_sig
                    log(f"[*] Oyuncular güncellendi: {cur_sig}")

        if DASHBOARD.is_stop_requested():
            log("[!] Panelden acil durdurma istendi, maç döngüsünden çıkılıyor.")
            DASHBOARD.update(status="Panelden durduruldu", status_tone="draw")
            break

        over_info = detect_any_game_over()
        if over_info:
            finish_game(over_info)
            break

        synced, dom_pieces = sync_live_state()
        if not synced:
            time.sleep(0.2)
            continue

        if DASHBOARD.is_paused():
            DASHBOARD.update(status="Duraklatıldı (Panel)", status_tone="draw")
            time.sleep(0.35)
            continue

        if board.turn == my_color and not board.is_game_over():
            DASHBOARD.update(status="Bot düşünüyor...", status_tone="")
            t0 = time.time()
            best_move, tag, eval_w_cp, mate_w = choose_human_move(engine, board, form_factor)
            remaining_clock, _, _ = update_clocks_and_zero_tracker()
            target_delay = compute_think_time(board, tag, remaining_clock)

            aborted_mid_think = None
            stopped_or_paused = False
            while (time.time() - t0) < target_delay:
                if DASHBOARD.is_stop_requested() or DASHBOARD.is_paused():
                    stopped_or_paused = True
                    break
                if (time.time() - last_clock_sync) >= 0.5:
                    last_clock_sync = time.time()
                    update_clocks_and_zero_tracker()
                aborted_mid_think = detect_any_game_over()
                if aborted_mid_think:
                    break
                time.sleep(min(0.25, max(0.05, target_delay - (time.time() - t0))))

            if aborted_mid_think:
                finish_game(aborted_mid_think)
                break
            if stopped_or_paused:
                continue

            live_pieces, live_anim = adapter.get_pieces_with_status()
            expected_piece = board.piece_at(best_move.from_square)
            if (
                live_anim
                or not live_pieces
                or live_pieces != board_to_piece_map(board)
                or expected_piece is None
                or live_pieces.get(best_move.from_square) != expected_piece.symbol()
            ):
                log("[*] Hamle öncesi tahta değişimi algılandı, yeniden senkronize ediliyor...")
                time.sleep(0.25)
                continue

            clk_str = f"{remaining_clock:.0f}s" if remaining_clock is not None else "?"
            meta = f"{best_move.uci()} [{tag}] • {target_delay:.1f}s"
            log(f"    -> Hamle [{tag}] ({target_delay:.1f}s | saat:{clk_str}): {best_move.uci()}")
            DASHBOARD.update(status="Hamle oynanıyor...", status_tone="", last_move_meta=meta)

            moved_on_dom = adapter.make_move(best_move, is_black)
            if not moved_on_dom:
                consecutive_move_failures += 1
                log(f"[!] Hamle ekrana yansımadı ({best_move.uci()}, deneme {consecutive_move_failures}).")
                if consecutive_move_failures >= 2:
                    dom_turn = adapter.get_turn_from_dom(my_color)
                    cur_pieces, _ = adapter.get_pieces_with_status()
                    if dom_turn is not None and cur_pieces:
                        rebuilt = rebuild_board_from_dom(cur_pieces, dom_turn)
                        if rebuilt is not None:
                            board = rebuilt
                            last_fen_logged = board.fen()
                            log("[!] Tekrarlı hamle hatası sonrası tahta DOM'dan sıfırlandı.")
                    consecutive_move_failures = 0
                time.sleep(0.4)
                continue

            consecutive_move_failures = 0

            prev_fen = board.fen()
            for _ in range(12):
                time.sleep(0.10)
                ok_after, _ = sync_live_state()
                if ok_after and board.fen() != prev_fen:
                    break

            DASHBOARD.update_board(
                board,
                orientation,
                eval_cp_white=eval_w_cp,
                mate_white=mate_w,
                override_san_list=adapter.get_move_list_san() or None,
            )
            last_clock_sync = time.time()
            update_clocks_and_zero_tracker()
            DASHBOARD.update(status="Rakip bekleniyor...", status_tone="")
        else:
            adapter.check_claim_victory()
            if now - last_popup_check > 5.0:
                last_popup_check = now
                dismiss_popups_and_banners(adapter.page, adapter.is_game_over)
            if now - last_idle_check > random.uniform(4.0, 9.0):
                last_idle_check = now
                try:
                    adapter.mouse.idle_drift(adapter.get_board_box())
                except Exception:
                    pass
            time.sleep(0.14)


def build_adapter(context, page, mouse: HumanMouse) -> BaseSiteAdapter:
    if "lichess" in SITE:
        return LichessAdapter(context, page, mouse)
    return ChessComAdapter(context, page, mouse)


def main():
    global USER_CREDS_OVERRIDE
    acc_str = f" | Hesap: {ACCOUNT_ID}" if ACCOUNT_ID else ""
    mode_str = f" | Mod: {GAME_MODE}" + (f" ({FRIEND_TARGET})" if FRIEND_TARGET else "") if GAME_MODE != "normal" else ""
    log(
        f"[*] Site: {SITE}{acc_str} | Süre: {TIME_CONTROL} | Maç: {MAX_GAMES} | "
        f"Doğruluk: %{ACCURACY_PROFILE} | Düşünme: {MIN_THINK_SEC:.1f}s - {MAX_THINK_SEC:.1f}s{mode_str}"
    )
    if CREDS_BLOB:
        try:
            dec_obj = decrypt_creds_blob(CREDS_BLOB, PANEL_TOKEN_ENV)
            USER_CREDS_OVERRIDE = dec_obj if isinstance(dec_obj, dict) else {}
            log("[+] Kullanıcıya özel şifreli hesap bilgileri çözüldü (bellekte).")
        except AccountAuthError as aexc:
            err_obj = {
                "id": int(time.time()),
                "at": int(time.time()),
                "type": "auth",
                "code": aexc.code,
                "site": aexc.site or SITE,
                "account_id": ACCOUNT_ID or "default",
                "message": aexc.user_message,
            }
            DASHBOARD.update(status=f"Hesap Hatası: {aexc.user_message}", status_tone="loss", last_error=err_obj)
            log(f"[!] Hesap hatası: {aexc.user_message}")
            try:
                DASHBOARD._publish_to_github_pages("", online=False)
            except Exception:
                pass
            FCM.send_error_sync(err_obj)
            raise
    # 1. Aşama Kota Kontrolü (Tarayıcı açmadan önce: hesap + IP + cihaz + bilinen satranç adı)
    early_chess_u = (
        str(USER_CREDS_OVERRIDE.get("lu") or os.getenv("LICHESS_USERNAME") or "")
        if "lichess" in SITE
        else str(USER_CREDS_OVERRIDE.get("cu") or os.getenv("CHESS_USERNAME") or "")
    ).strip()
    QUOTA.configure_identities(
        site_key=SITE,
        account_id=ACCOUNT_ID or "default",
        chess_user=early_chess_u if "@" not in early_chess_u else "",
        client_ip=str(USER_CREDS_OVERRIDE.get("ip") or ""),
        device_id=str(USER_CREDS_OVERRIDE.get("dev") or ""),
    )
    try:
        allowed_games = QUOTA.check_and_enforce(MAX_GAMES)
        DASHBOARD.update(max_games=allowed_games, quota_used=QUOTA.used, quota_limit=QUOTA.limit)
        if allowed_games < MAX_GAMES:
            log(f"[*] Haftalık kota nedeniyle maç sayısı {MAX_GAMES} -> {allowed_games} olarak sınırlandı ({QUOTA.used}/{QUOTA.limit}).")
    except QuotaExceededError as qexc:
        err_obj = {
            "id": int(time.time()),
            "at": int(time.time()),
            "type": "quota",
            "code": qexc.code,
            "site": qexc.site or SITE,
            "account_id": ACCOUNT_ID or "default",
            "message": qexc.user_message,
        }
        DASHBOARD.update(status=f"Kota Dolu: {qexc.user_message}", status_tone="loss", last_error=err_obj, quota_used=qexc.used, quota_limit=qexc.limit)
        log(f"[!] {qexc.user_message}")
        try:
            DASHBOARD._publish_to_github_pages("", online=False)
        except Exception:
            pass
        FCM.send_error_sync(err_obj)
        return

    DASHBOARD.start()

    engine = chess.engine.SimpleEngine.popen_uci(STOCKFISH_PATH)

    proxy_cfg = build_playwright_proxy(PROXY_URL)
    if proxy_cfg:
        log("[*] Proxy bağlantısı aktif (PROXY_URL üzerinden çıkış yapılıyor).")

    with sync_playwright() as p:
        launch_kwargs = {
            "user_data_dir": "/tmp/chrome_profile",
            "channel": "chrome",
            "headless": False,
            "no_viewport": True,
            "args": [
                "--start-maximized",
                "--disable-notifications",
                "--disable-infobars",
                "--disable-quic",
                "--disable-dev-shm-usage",
            ],
        }
        if proxy_cfg:
            launch_kwargs["proxy"] = proxy_cfg
        context = p.chromium.launch_persistent_context(**launch_kwargs)
        if CAPTCHA_API_KEY:
            log(f"[*] Turnstile API çözücü etkin ({CAPTCHA_PROVIDER}).")
            try:
                context.add_init_script("""
                (() => {
                    window.__cbTsList = [];
                    const wrapTs = (obj) => {
                        if (!obj || obj.__cbWrapped) return obj;
                        const origRender = obj.render;
                        if (typeof origRender === 'function') {
                            obj.render = function(container, params) {
                                try {
                                    if (params && params.sitekey) {
                                        window.__cbTsList.push({
                                            sitekey: params.sitekey,
                                            action: params.action || '',
                                            cData: params.cData || '',
                                            chlPageData: params.chlPageData || '',
                                            callback: params.callback || null
                                        });
                                    }
                                } catch (e) {}
                                return origRender.apply(this, arguments);
                            };
                        }
                        obj.__cbWrapped = true;
                        return obj;
                    };
                    let _ts = window.turnstile ? wrapTs(window.turnstile) : undefined;
                    Object.defineProperty(window, 'turnstile', {
                        configurable: true,
                        get() { return _ts; },
                        set(v) { _ts = wrapTs(v); }
                    });
                })();
                """)
            except Exception:
                pass
        page = context.pages[0] if context.pages else context.new_page()
        mouse = HumanMouse(page)
        adapter = build_adapter(context, page, mouse)
        DASHBOARD.update(site=adapter.site_name)
        logged_in = False

        try:
            adapter.login()
            logged_in = True
            # 2. Aşama Kota Kontrolü (Gerçek giriş yapılan satranç kullanıcı adıyla kesin doğrulama!)
            real_chess_user = adapter.detect_logged_in_username()
            if real_chess_user:
                QUOTA.configure_identities(site_key=SITE, chess_user=real_chess_user)
            cur_req = int(DASHBOARD.get_config("max_games", MAX_GAMES))
            allowed_after = QUOTA.check_and_enforce(cur_req)
            DASHBOARD.update(max_games=allowed_after, quota_used=QUOTA.used, quota_limit=QUOTA.limit)
            if allowed_after < cur_req:
                log(f"[*] Satranç hesabı haftalık kotası gereği maç sayısı {cur_req} -> {allowed_after} yapıldı ({QUOTA.used}/{QUOTA.limit}).")
            prev_url = ""
            game_idx = 0
            while not DASHBOARD.is_stop_requested():
                cur_max = int(DASHBOARD.get_config("max_games", MAX_GAMES))
                if game_idx >= cur_max:
                    break
                if game_idx > 0 and not QUOTA.exempt and QUOTA.limit > 0 and QUOTA.remaining <= 0:
                    log(f"[*] Haftalık {QUOTA.limit} oyun limitine ulaşıldı, yeni maç başlatılmıyor.")
                    break
                game_idx += 1
                DASHBOARD.update(game_idx=game_idx)
                log(f"========== MAÇ {game_idx}/{cur_max} ==========")
                prev_url = adapter.start_new_game(prev_game_url=prev_url, game_idx=game_idx)
                if DASHBOARD.is_stop_requested() or not prev_url:
                    break
                play_single_game(adapter, engine, prev_url)
                if DASHBOARD.is_stop_requested():
                    break
                cur_max = int(DASHBOARD.get_config("max_games", MAX_GAMES))
                if game_idx < cur_max:
                    pause = random.uniform(6.0, 16.0)
                    DASHBOARD.update(status=f"Sonraki maç için bekleniyor ({pause:.0f}s)...", status_tone="")
                    log(f"[*] Sonraki maç öncesi {pause:.1f}s bekleniyor...")
                    wait_end = time.time() + pause
                    while time.time() < wait_end:
                        if DASHBOARD.is_stop_requested():
                            break
                        if game_idx >= int(DASHBOARD.get_config("max_games", MAX_GAMES)):
                            log("[*] Maç hedefi azaltıldı, sonraki maça geçilmiyor.")
                            break
                        time.sleep(0.4)
            if DASHBOARD.is_stop_requested():
                DASHBOARD.update(status="Panelden durduruldu", status_tone="draw")
            else:
                # Son maçın sonuç ekranı ve bildirimi telefona kesin ulaşsın diye tüneli kısa süre açık tut
                log("[*] Sonuç bildiriminin panele ulaşması için 10s bekleniyor...")
                end_wait = time.time() + 10.0
                while time.time() < end_wait and not DASHBOARD.is_stop_requested():
                    time.sleep(0.5)
                DASHBOARD.update(status="Tüm maçlar tamamlandı", status_tone="win")
        except QuotaExceededError as qexc:
            err_obj = {
                "id": int(time.time()),
                "at": int(time.time()),
                "type": "quota",
                "code": qexc.code,
                "site": qexc.site or adapter.site_name,
                "account_id": ACCOUNT_ID or "default",
                "message": qexc.user_message,
            }
            DASHBOARD.update(status=f"Kota Dolu: {qexc.user_message}", status_tone="loss", last_error=err_obj, quota_used=qexc.used, quota_limit=qexc.limit)
            log(f"[!] {qexc.user_message}")
            FCM.send_error_sync(err_obj)
            time.sleep(2.0)
            return
        except AccountAuthError as aexc:
            err_obj = {
                "id": int(time.time()),
                "at": int(time.time()),
                "type": "auth",
                "code": aexc.code,
                "site": aexc.site or adapter.site_name,
                "account_id": ACCOUNT_ID or "default",
                "message": aexc.user_message,
            }
            DASHBOARD.update(status=f"Hesap Hatası: {aexc.user_message}", status_tone="loss", last_error=err_obj)
            log(f"[!] Hesap/Giriş hatası: {aexc.user_message}")
            try:
                save_debug_screenshot(page, "debug_auth_error.png")
            except Exception:
                pass
            FCM.send_error_sync(err_obj)
            time.sleep(3.0)
            raise
        except Exception as exc:
            err_obj = {
                "id": int(time.time()),
                "at": int(time.time()),
                "type": "runtime",
                "code": "RUNTIME_ERROR",
                "site": adapter.site_name,
                "account_id": ACCOUNT_ID or "default",
                "message": str(exc)[:220],
            }
            DASHBOARD.update(status=f"Hata: {exc}", status_tone="loss", last_error=err_obj)
            log(f"[!] Hata oluştu: {exc}")
            traceback.print_exc()
            try:
                save_debug_screenshot(page, "debug_runtime_error.png")
            except Exception:
                pass
            FCM.send_error_sync(err_obj)
            time.sleep(2.5)
            raise
        finally:
            if logged_in:
                adapter.save_session()
            engine.quit()
            context.close()
            FCM.flush(4.0)
            DASHBOARD.stop()


if __name__ == "__main__":
    main()