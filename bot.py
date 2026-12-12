import os
import sys
import json
import time
import math
import random
import re
import traceback
import chess
import chess.engine
from patchright.sync_api import sync_playwright

try:
    import mss
except Exception:
    mss = None

SITE = (os.getenv("SITE") or "chess.com").strip().lower()
TIME_CONTROL = (os.getenv("TIME_CONTROL") or "10+0").strip()
STOCKFISH_PATH = os.getenv("STOCKFISH_PATH", "/usr/games/stockfish")
MAX_GAMES = max(1, int((os.getenv("MAX_GAMES") or "1").strip()))
ACCURACY_PROFILE = (os.getenv("ACCURACY_PROFILE") or "70-80").strip()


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

    ox = min(0.78, max(0.22, random.gauss(0.5, 0.13)))
    oy = min(0.78, max(0.22, random.gauss(0.5, 0.13)))

    x = board_box["x"] + (col + ox) * sq_w
    y = board_box["y"] + (row + oy) * sq_h
    return x, y


def choose_human_move(engine, board: chess.Board, form_factor: float) -> tuple[chess.Move, str]:
    legal_moves = list(board.legal_moves)
    if len(legal_moves) == 1:
        return legal_moves[0], "forced"

    cfg = ACCURACY_CONFIGS.get(ACCURACY_PROFILE)
    if not cfg:
        return engine.play(board, chess.engine.Limit(time=0.45)).move, "normal"

    history_key = tuple(m.uci() for m in board.move_stack)
    if history_key in OPENING_BOOK and random.random() < cfg["book_prob"]:
        book_moves = [chess.Move.from_uci(u) for u in OPENING_BOOK[history_key]]
        valid_book = [m for m in book_moves if m in legal_moves]
        if valid_book:
            return random.choice(valid_book), "book"

    multipv = min(cfg["multipv"], len(legal_moves))
    infos = engine.analyse(board, chess.engine.Limit(depth=cfg["depth"]), multipv=multipv)
    if not isinstance(infos, list):
        infos = [infos]

    candidates: list[tuple[chess.Move, int]] = []
    for info in infos:
        pv = info.get("pv")
        if not pv:
            continue
        score_obj = info.get("score")
        cp = score_obj.pov(board.turn).score(mate_score=10000) if score_obj else 0
        candidates.append((pv[0], cp))

    if not candidates:
        return engine.play(board, chess.engine.Limit(time=0.25)).move, "normal"

    candidates.sort(key=lambda item: item[1], reverse=True)
    best_move, best_cp = candidates[0]

    if best_cp >= 9998:
        return best_move, "mate"

    if board.move_stack:
        last_move = board.move_stack[-1]
        for cand_move, cand_cp in candidates:
            if cand_move.to_square == last_move.to_square and board.is_capture(cand_move):
                if (best_cp - cand_cp) <= 45 and random.random() < 0.85:
                    return cand_move, "recapture"

    eff_temp = max(12.0, cfg["temp"] * form_factor)
    eff_max_loss = int(cfg["max_cp_loss"] * form_factor)

    filtered = [(m, cp) for m, cp in candidates if (best_cp - cp) <= eff_max_loss]
    if not filtered:
        filtered = [candidates[0]]

    weights = [math.exp(-max(0, best_cp - cp) / eff_temp) for _, cp in filtered]
    chosen = random.choices(filtered, weights=weights, k=1)[0][0]
    return chosen, "normal"


def compute_think_time(board: chess.Board, tag: str, remaining_sec: float | None) -> float:
    ply = len(board.move_stack)

    if tag == "forced":
        delay = random.uniform(0.35, 1.05)
    elif tag == "book":
        delay = random.uniform(0.55, min(2.1, max(1.2, MIN_THINK_SEC)))
    elif tag == "recapture":
        delay = random.uniform(0.5, min(1.85, max(1.1, MIN_THINK_SEC)))
    elif tag == "mate":
        delay = random.uniform(0.45, 1.35)
    else:
        mode = MIN_THINK_SEC + (MAX_THINK_SEC - MIN_THINK_SEC) * 0.35
        delay = random.triangular(MIN_THINK_SEC, MAX_THINK_SEC, mode)

        legal_cnt = len(list(board.legal_moves))
        if ply >= 12 and legal_cnt >= 22 and random.random() < 0.14:
            delay *= random.uniform(1.6, 2.6)
            delay = min(delay, MAX_THINK_SEC * 2.8)

    if remaining_sec is not None:
        if remaining_sec < 25:
            delay = min(delay, random.uniform(0.25, 0.75))
        elif remaining_sec < 60:
            delay = min(delay, random.uniform(0.5, 1.6))
        elif remaining_sec < 120:
            delay = min(delay, random.uniform(1.0, 2.8))

    return max(0.25, delay)


# ===================== POP-UP VE ÜST BAR TEMİZLEYİCİ =====================

def close_chrome_top_infobar(page, mouse: HumanMouse) -> bool:
    """Chrome'un üstteki '--no-sandbox' uyarı çubuğunu tespit edip sağındaki '×' butonuna tıklar."""
    if mss is None:
        return False
    try:
        with mss.mss() as sct:
            mon = sct.monitors[1] if len(sct.monitors) > 1 else sct.monitors[0]
            w, h = mon["width"], mon["height"]
            if w < 800 or h < 400:
                return False
            shot = sct.grab(mon)

            def rgb_at(px: int, py: int) -> tuple[int, int, int]:
                idx = (py * w + px) * 4
                b, g, r = shot.bgra[idx], shot.bgra[idx + 1], shot.bgra[idx + 2]
                return r, g, b

            # Chrome'un sekme + adres çubuğu altında (y=75..105) açık renkli bilgi çubuğu var mı kontrol et
            for check_y in (86, 92, 98):
                r1, g1, b1 = rgb_at(int(w * 0.45), check_y)
                r2, g2, b2 = rgb_at(int(w * 0.75), check_y)
                is_light_bar_1 = (r1 > 215 and g1 > 205 and b1 > 150)
                is_light_bar_2 = (r2 > 215 and g2 > 205 and b2 > 150)
                if is_light_bar_1 and is_light_bar_2:
                    close_x = float(w - 18)
                    close_y = float(check_y)
                    print("[*] Tarayıcı üst bilgi çubuğu algılandı, kapatılıyor...")
                    mouse.click_at(close_x, close_y)
                    time.sleep(0.3)
                    return True
    except Exception:
        pass
    return False


def dismiss_popups_and_banners(page, mouse: HumanMouse, is_game_over_fn=None):
    """Üst bar, çerez banner'ı ve site içi pop-up pencerelerini otomatik kapatır."""
    close_chrome_top_infobar(page, mouse)

    # Oyun sonu modalını yanlışlıkla kapatmamak için kontrol
    if is_game_over_fn is not None:
        try:
            if is_game_over_fn():
                return
        except Exception:
            pass

    banner_and_popup_selectors = [
        # Üst duyuru / hesap doğrulama / bildirim çubukları
        ".header-banner-close",
        "[data-cy='header-banner-close']",
        ".notification-banner button[aria-label='Close']",
        ".banner-component button[aria-label='Close']",
        ".cc-banner-close",
        # Çerez ve gizlilik pencereleri
        "#onetrust-accept-btn-handler",
        "button[data-testid='cookie-policy-manage-dialog-accept-button']",
        ".cookie-banner button.cc-button-primary",
        # Site içi promosyon / üyelik / bilgilendirme pop-up'ları
        ".modal-seo-close",
        "[data-cy='modal-close']",
        ".cc-modal-close",
        "[role='dialog']:not(.game-over-modal-content) button[aria-label='Close']",
        "[role='dialog']:not(.game-over-modal-content) button[aria-label='Kapat']",
        ".cc-modal-component:not(.game-over-modal-content) button[aria-label='Close']",
        ".cc-modal-component:not(.game-over-modal-content) button[aria-label='Kapat']",
    ]

    for sel in banner_and_popup_selectors:
        try:
            loc = page.locator(sel).first
            if loc.is_visible(timeout=120):
                loc.click(timeout=1500)
                print(f"[*] Pop-up / üst bar kapatıldı ({sel}).")
                time.sleep(0.25)
        except Exception:
            pass


# ===================== YARDIMCI FONKSİYONLAR =====================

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


def parse_clock_text(text: str | None) -> float | None:
    if not text:
        return None
    cleaned = text.strip().replace("\n", "")
    m = re.search(r"(\d+):(\d+(?:\.\d+)?)", cleaned)
    if not m:
        return None
    return int(m.group(1)) * 60.0 + float(m.group(2))


def board_to_piece_map(board: chess.Board) -> dict[int, str]:
    return {sq: piece.symbol() for sq, piece in board.piece_map().items()}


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


def apply_raw_cookies(context, raw_cookies: list, default_domain: str) -> bool:
    cleaned = []
    for c in raw_cookies:
        if "name" not in c or "value" not in c:
            continue
        cookie = {
            "name": c["name"],
            "value": c["value"],
            "domain": c.get("domain", default_domain),
            "path": c.get("path", "/"),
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
    context.add_cookies(cleaned)
    return True


# ===================== SİTE ADAPTÖRLERİ =====================

class BaseSiteAdapter:
    site_name = "base"
    base_url = ""
    cookie_domain = ""
    session_file = ""

    def __init__(self, context, page, mouse: HumanMouse):
        self.context = context
        self.page = page
        self.mouse = mouse

    def save_session(self):
        try:
            cookies = self.context.cookies([self.base_url])
            if cookies:
                with open(self.session_file, "w", encoding="utf-8") as f:
                    json.dump(cookies, f)
                print(f"[+] {self.site_name} oturumu kaydedildi ({len(cookies)} çerez).")
        except Exception as e:
            print(f"[!] Oturum kaydetme hatası: {e}")

    def load_cached_cookies(self, env_cookies: str) -> bool:
        sources = []
        if os.path.exists(self.session_file):
            try:
                with open(self.session_file, "r", encoding="utf-8") as f:
                    data = json.load(f)
                if isinstance(data, list) and data:
                    sources.append(("kayıtlı oturum (cache)", data))
            except Exception:
                pass
        if env_cookies:
            try:
                data = json.loads(env_cookies)
                if isinstance(data, list) and data:
                    sources.append(("secret çerezleri", data))
            except Exception:
                pass

        for src_name, raw in sources:
            try:
                self.context.clear_cookies()
                if not apply_raw_cookies(self.context, raw, self.cookie_domain):
                    continue
                print(f"[*] {self.site_name} - {src_name} doğrulanıyor...")
                if self.verify_cookie_session():
                    print(f"[+] {self.site_name} - {src_name} ile doğrudan oturum açıldı!")
                    self.save_session()
                    return True
                print(f"[!] {src_name} geçersiz veya süresi dolmuş.")
            except Exception as e:
                print(f"[!] Çerez yükleme hatası: {e}")

        self.context.clear_cookies()
        return False

    def verify_cookie_session(self) -> bool:
        raise NotImplementedError

    def login(self):
        raise NotImplementedError

    def start_new_game(self, prev_game_url: str = "") -> str:
        raise NotImplementedError

    def detect_player_color(self) -> chess.Color:
        raise NotImplementedError

    def get_board_box(self) -> dict | None:
        raise NotImplementedError

    def get_pieces(self) -> dict[int, str]:
        raise NotImplementedError

    def get_clock_seconds(self) -> float | None:
        return None

    def is_game_over(self) -> bool:
        raise NotImplementedError

    def handle_promotion(self, promotion: str | None, is_black: bool, x2: float, y2: float):
        raise NotImplementedError

    def make_move(self, move: chess.Move, is_black: bool):
        board_box = self.get_board_box()
        if not board_box:
            print("[!] Tahta koordinatları alınamadı.")
            return

        uci = move.uci()
        from_sq, to_sq = uci[:2], uci[2:4]
        promotion = uci[4] if len(uci) == 5 else None

        x1, y1 = square_to_human_coords(from_sq, board_box, is_black)
        x2, y2 = square_to_human_coords(to_sq, board_box, is_black)

        before = self.get_pieces()

        use_drag = random.random() < 0.30
        if use_drag:
            self.mouse.drag_to(x1, y1, x2, y2)
        else:
            self.mouse.click_at(x1, y1)
            time.sleep(random.uniform(0.09, 0.24))
            self.mouse.click_at(x2, y2)

        self.handle_promotion(promotion, is_black, x2, y2)
        time.sleep(0.45)

        after = self.get_pieces()
        if before and after == before:
            if use_drag:
                self.mouse.click_at(x1, y1)
                time.sleep(random.uniform(0.1, 0.2))
                self.mouse.click_at(x2, y2)
            else:
                self.mouse.drag_to(x1, y1, x2, y2)
            self.handle_promotion(promotion, is_black, x2, y2)
            time.sleep(0.4)


class ChessComAdapter(BaseSiteAdapter):
    site_name = "Chess.com"
    base_url = "https://www.chess.com"
    cookie_domain = ".chess.com"
    session_file = "session_cookies_chesscom.json"

    def __init__(self, context, page, mouse: HumanMouse):
        super().__init__(context, page, mouse)
        self.username = os.getenv("CHESS_USERNAME")
        self.password = os.getenv("CHESS_PASSWORD")
        self.env_cookies = (os.getenv("CHESS_COOKIES") or "").strip()

    def is_cf_interstitial(self) -> bool:
        return bool(safe_evaluate(self.page, """
        () => {
            if (document.querySelector('#challenge-running, #challenge-stage, .cf-browser-verification, #cf-wrapper')) {
                return true;
            }
            const t = (document.title || '').toLowerCase();
            return t.includes('just a moment') || t.includes('attention required');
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
        for sel in [
            "iframe[src*='challenges.cloudflare.com']",
            "iframe[title*='Cloudflare']",
            ".cf-turnstile",
            "[id*='turnstile']",
            "#challenge-stage"
        ]:
            try:
                if self.page.locator(sel).first.is_visible(timeout=400):
                    return True
            except Exception:
                pass
        return False

    def click_turnstile(self, login_btn=None) -> bool:
        if self.is_turnstile_solved():
            return True
        if not self.has_turnstile_widget():
            return False

        for attempt in range(4):
            if self.is_turnstile_solved():
                return True
            box = None
            for sel in [
                "iframe[src*='challenges.cloudflare.com']",
                "iframe[title*='Cloudflare']",
                ".cf-turnstile",
                "[id*='turnstile']",
                "[data-sitekey]"
            ]:
                try:
                    el = self.page.locator(sel).first
                    if el.is_visible(timeout=700):
                        b = el.bounding_box()
                        if b and b["width"] > 40 and b["height"] > 20:
                            box = b
                            break
                except Exception:
                    pass

            if box:
                cx = box["x"] + random.uniform(24, 34)
                cy = box["y"] + (box["height"] / 2.0) + random.uniform(-3, 3)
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
                return False

            print(f"[*] Cloudflare kutucuğu tıklanıyor ({attempt + 1}/4)...")
            try:
                self.mouse.click_at(cx, cy)
            except Exception:
                time.sleep(1.5)
                continue

            for _ in range(8):
                time.sleep(0.8)
                if self.is_turnstile_solved() or not self.has_turnstile_widget():
                    return True

        return self.is_turnstile_solved()

    def pass_cf_if_needed(self):
        for attempt in range(6):
            if not self.is_cf_interstitial():
                return
            print(f"[*] Tam sayfa Cloudflare bekleniyor ({attempt + 1}/6)...")
            time.sleep(3)
            self.click_turnstile()
            time.sleep(3)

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

    def login(self):
        if not self.env_cookies and (not self.username or not self.password):
            raise RuntimeError("CHESS_USERNAME/CHESS_PASSWORD veya CHESS_COOKIES eksik.")
        if self.load_cached_cookies(self.env_cookies):
            dismiss_popups_and_banners(self.page, self.mouse, self.is_game_over)
            return

        print("[*] Chess.com giriş sayfasına gidiliyor...")
        self.page.goto("https://www.chess.com/login", wait_until="domcontentloaded", timeout=40000)
        time.sleep(3)
        self.pass_cf_if_needed()
        dismiss_popups_and_banners(self.page, self.mouse, self.is_game_over)
        if self.wait_login(timeout_sec=3):
            self.save_session()
            return

        for attempt in range(1, 4):
            print(f"[*] Chess.com giriş denemesi {attempt}/3...")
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
                print(f"[+] Chess.com girişi başarılı: {self.page.url}")
                self.save_session()
                dismiss_popups_and_banners(self.page, self.mouse, self.is_game_over)
                return
            time.sleep(2)

        self.page.screenshot(path="debug_login_error.png")
        raise RuntimeError("Chess.com girişi tamamlanamadı.")

    def find_green_sidebar_button_box(self) -> dict | None:
        return safe_evaluate(self.page, """
        () => {
            const board = document.querySelector('wc-chess-board, chess-board');
            const minLeft = board ? (board.getBoundingClientRect().right - 30) : 450;
            const buttons = Array.from(document.querySelectorAll('button'));
            for (const b of buttons) {
                if (b.disabled) continue;
                const r = b.getBoundingClientRect();
                if (r.width < 140 || r.height < 36 || r.left < minLeft) continue;
                const bg = getComputedStyle(b).backgroundColor || '';
                const m = bg.match(/rgba?\\((\\d+),\\s*(\\d+),\\s*(\\d+)/);
                if (m) {
                    const R = parseInt(m[1], 10);
                    const G = parseInt(m[2], 10);
                    const B = parseInt(m[3], 10);
                    if (G > R + 15 && G > B + 20 && G >= 110) {
                        return { x: r.left, y: r.top, width: r.width, height: r.height, text: (b.innerText || '').trim() };
                    }
                }
            }
            return null;
        }
        """, default=None)

    def click_start_play_button(self, timeout_sec: float = 10.0) -> bool:
        sels = [
            "button[data-cy='new-game-index-play']",
            ".create-game-component button[class*='primary']",
            ".new-game-index-component button[class*='primary']",
            ".quick-play-component button[class*='primary']",
            "#board-layout-sidebar button[class*='primary']",
            ".board-layout-sidebar button[class*='primary']",
            "button:has-text('Oyunu Başlatın')",
            "button:has-text('Start Game')",
            "button.ui_v5-button-primary",
            "button.cc-button-primary",
        ]
        deadline = time.time() + timeout_sec
        while time.time() < deadline:
            green_box = self.find_green_sidebar_button_box()
            if green_box:
                print(f"[*] Yeşil başlat butonu bulundu: '{green_box.get('text', '')}'")
                tx = green_box["x"] + green_box["width"] * random.uniform(0.32, 0.68)
                ty = green_box["y"] + green_box["height"] * random.uniform(0.32, 0.68)
                self.mouse.click_at(tx, ty)
                return True

            for sel in sels:
                try:
                    loc = self.page.locator(sel).first
                    if loc.is_visible(timeout=200):
                        box = loc.bounding_box()
                        if box and box["width"] >= 100:
                            print(f"[*] Başlat butonu seçiciyle bulundu: {sel}")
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
                        time.sleep(0.4)
                        btn.click(timeout=3000)
                        print(f"[+] Açılır onay penceresi kabul edildi ({sel}).")
                        time.sleep(2)
                        return True
            except Exception:
                pass
        return False

    def wait_game_start(self, prev_game_url: str, timeout_sec: int = 60) -> bool:
        deadline = time.time() + timeout_sec
        while time.time() < deadline:
            cur = self.page.url
            if "/game/live/" in cur and cur != prev_game_url and not self.is_game_over():
                return True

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

    def start_new_game(self, prev_game_url: str = "") -> str:
        print("[*] Chess.com yeni maç başlatılıyor...")
        self.page.goto("https://www.chess.com/play/online", wait_until="domcontentloaded", timeout=30000)
        time.sleep(2.5)
        self.pass_cf_if_needed()
        dismiss_popups_and_banners(self.page, self.mouse, self.is_game_over)

        if not self.click_start_play_button(timeout_sec=8.0):
            print("[*] Başlat butonu görünmüyor, 'Yeni Oyun' sekmesi açılıyor...")
            try:
                find_first_visible(self.page, ["[data-tab='newGame']", "a[href*='/play/online/new']"], timeout_ms=4000).click()
                time.sleep(1.5)
            except Exception:
                self.page.goto("https://www.chess.com/play/online/new", wait_until="domcontentloaded", timeout=30000)
                time.sleep(2.0)

            if not self.click_start_play_button(timeout_sec=10.0):
                self.page.screenshot(path="debug_no_play_button.png")
                raise RuntimeError("Chess.com başlatma butonu bulunamadı.")

        time.sleep(1.5)
        if self.handle_blocking_modal():
            time.sleep(1.5)
            self.click_start_play_button(timeout_sec=4.0)

        print("[*] Rakip bekleniyor...")
        if not self.wait_game_start(prev_game_url, timeout_sec=60):
            self.page.screenshot(path="debug_after_play_click.png")
            raise RuntimeError(f"Eşleşme zaman aşımı: {self.page.url}")

        self.page.locator("wc-chess-board, chess-board").first.wait_for(state="visible", timeout=15000)
        time.sleep(1.0)
        dismiss_popups_and_banners(self.page, self.mouse, self.is_game_over)
        print(f"[+] Maç başladı: {self.page.url}")
        return self.page.url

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

    def get_pieces(self) -> dict[int, str]:
        raw = safe_evaluate(self.page, """
        () => {
            const b = document.querySelector('wc-chess-board, chess-board');
            if (!b) return [];
            const root = b.shadowRoot || b;
            return Array.from(root.querySelectorAll('.piece')).map(el => el.className);
        }
        """, default=[])
        pm: dict[int, str] = {}
        if not isinstance(raw, list):
            return pm
        for cls_str in raw:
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
        return pm

    def get_clock_seconds(self) -> float | None:
        txt = safe_evaluate(self.page, """
        () => {
            const el = document.querySelector('.clock-bottom .clock-time-monospace, .player-bottom .clock-component, .clock-bottom');
            return el ? el.innerText : '';
        }
        """, default="")
        return parse_clock_text(txt)

    def is_game_over(self) -> bool:
        for sel in [
            ".game-over-modal-content",
            ".game-over-header-component",
            ".game-over-buttons-component",
            "[data-cy='game-over-modal']"
        ]:
            try:
                if self.page.locator(sel).first.is_visible(timeout=200):
                    return True
            except Exception:
                pass
        return False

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
        self.username = os.getenv("LICHESS_USERNAME") or os.getenv("CHESS_USERNAME")
        self.password = os.getenv("LICHESS_PASSWORD") or os.getenv("CHESS_PASSWORD")
        self.env_cookies = (os.getenv("LICHESS_COOKIES") or "").strip()

    def is_logged_in_dom(self) -> bool:
        return bool(safe_evaluate(self.page, """
        () => !!document.querySelector('#user_tag, a[href*="/@/"], .dasher .toggle')
        """, default=False))

    def verify_cookie_session(self) -> bool:
        self.page.goto("https://lichess.org/", wait_until="domcontentloaded", timeout=30000)
        time.sleep(2.0)
        return self.is_logged_in_dom()

    def login(self):
        if not self.env_cookies and (not self.username or not self.password):
            raise RuntimeError("LICHESS_USERNAME/LICHESS_PASSWORD veya LICHESS_COOKIES eksik.")
        if self.load_cached_cookies(self.env_cookies):
            dismiss_popups_and_banners(self.page, self.mouse, self.is_game_over)
            return

        print("[*] Lichess.org giriş sayfasına gidiliyor...")
        self.page.goto("https://lichess.org/login", wait_until="domcontentloaded", timeout=35000)
        time.sleep(2.0)
        dismiss_popups_and_banners(self.page, self.mouse, self.is_game_over)
        if self.is_logged_in_dom():
            self.save_session()
            return

        user_inp = find_first_visible(self.page, ["input[name='username']", "#form3-username"])
        user_inp.click()
        user_inp.fill("")
        user_inp.type(self.username, delay=random.randint(45, 95))

        pass_inp = find_first_visible(self.page, ["input[name='password']", "#form3-password"])
        pass_inp.click()
        pass_inp.fill("")
        pass_inp.type(self.password, delay=random.randint(45, 95))

        time.sleep(random.uniform(0.4, 0.8))
        find_first_visible(self.page, ["button.submit", "button[type='submit']"]).click()

        deadline = time.time() + 20
        while time.time() < deadline:
            if "/login" not in self.page.url and self.is_logged_in_dom():
                print(f"[+] Lichess girişi başarılı: {self.page.url}")
                self.save_session()
                dismiss_popups_and_banners(self.page, self.mouse, self.is_game_over)
                return
            time.sleep(0.5)

        self.page.screenshot(path="debug_login_error.png")
        raise RuntimeError("Lichess girişi tamamlanamadı.")

    def start_new_game(self, prev_game_url: str = "") -> str:
        print(f"[*] Lichess yeni maç başlatılıyor ({TIME_CONTROL})...")
        self.page.goto("https://lichess.org/", wait_until="domcontentloaded", timeout=30000)
        time.sleep(2.0)
        dismiss_popups_and_banners(self.page, self.mouse, self.is_game_over)

        pool_btn = find_first_visible(self.page, [
            f".lpools div[data-id='{TIME_CONTROL}']",
            ".lpools div[data-id='10+0']",
            ".lpools > div"
        ], timeout_ms=12000)
        pool_btn.click()

        print("[*] Rakip bekleniyor...")
        deadline = time.time() + 60
        while time.time() < deadline:
            cur = self.page.url
            if re.match(r"^https://lichess\.org/[A-Za-z0-9]{8,12}(?:/.*)?$", cur) and cur != prev_game_url:
                try:
                    if self.page.locator("cg-board").first.is_visible(timeout=500):
                        time.sleep(1.0)
                        dismiss_popups_and_banners(self.page, self.mouse, self.is_game_over)
                        print(f"[+] Lichess maçı başladı: {cur}")
                        return cur
                except Exception:
                    pass
            time.sleep(0.4)

        self.page.screenshot(path="debug_after_play_click.png")
        raise RuntimeError(f"Lichess eşleşme zaman aşımı: {self.page.url}")

    def detect_player_color(self) -> chess.Color:
        is_black = safe_evaluate(self.page, """
        () => {
            const wrap = document.querySelector('.cg-wrap');
            return wrap ? wrap.classList.contains('orientation-black') : false;
        }
        """, default=False)
        return chess.BLACK if is_black else chess.WHITE

    def get_board_box(self) -> dict | None:
        return self.page.locator("cg-board").first.bounding_box()

    def get_pieces(self) -> dict[int, str]:
        raw = safe_evaluate(self.page, """
        () => {
            const wrap = document.querySelector('.cg-wrap');
            const board = document.querySelector('cg-board');
            if (!wrap || !board) return [];
            const isBlack = wrap.classList.contains('orientation-black');
            const rect = board.getBoundingClientRect();
            if (!rect.width || !rect.height) return [];
            const sqW = rect.width / 8.0;
            const sqH = rect.height / 8.0;
            const out = [];
            for (const p of board.querySelectorAll('piece')) {
                if (p.classList.contains('ghost')) continue;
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
            return out;
        }
        """, default=[])

        pm: dict[int, str] = {}
        if not isinstance(raw, list):
            return pm
        for item in raw:
            tokens = str(item.get("cls", "")).split()
            color = "w" if "white" in tokens else ("b" if "black" in tokens else None)
            role = next((self.ROLE_MAP[t] for t in tokens if t in self.ROLE_MAP), None)
            if color and role:
                sym = role.upper() if color == "w" else role
                pm[chess.square(int(item["file"]), int(item["rank"]))] = sym
        return pm

    def get_clock_seconds(self) -> float | None:
        txt = safe_evaluate(self.page, """
        () => {
            const el = document.querySelector('.rclock-bottom .time');
            return el ? el.innerText : '';
        }
        """, default="")
        return parse_clock_text(txt)

    def is_game_over(self) -> bool:
        for sel in [
            ".rcontrols .follow-up",
            ".rcontrols .result-wrap",
            ".rcontrols .rematch",
            ".rcontrols a.new-opponent"
        ]:
            try:
                if self.page.locator(sel).first.is_visible(timeout=200):
                    return True
            except Exception:
                pass
        return False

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

def play_single_game(adapter: BaseSiteAdapter, engine):
    my_color = adapter.detect_player_color()
    is_black = (my_color == chess.BLACK)
    form_factor = random.uniform(0.85, 1.15)
    print(f"[*] Rengimiz: {'Siyah' if is_black else 'Beyaz'} | Maç form katsayısı: {form_factor:.2f}")

    board = chess.Board()
    last_move_count = 0
    last_idle_check = time.time()
    last_popup_check = time.time()

    while True:
        if adapter.is_game_over() or board.is_game_over():
            print("[+] Maç sona erdi.")
            adapter.page.screenshot(path=f"debug_gameover_{int(time.time())}.png")
            break

        dom_pieces = adapter.get_pieces()
        if sync_board_with_dom(dom_pieces, board):
            if len(board.move_stack) > last_move_count:
                last_move_count = len(board.move_stack)
                print(f"[*] Hamle algılandı ({last_move_count}): {board.peek().uci()}")

        if board.turn == my_color and not board.is_game_over():
            t0 = time.time()
            best_move, tag = choose_human_move(engine, board, form_factor)
            remaining_clock = adapter.get_clock_seconds()
            target_delay = compute_think_time(board, tag, remaining_clock)

            wait_left = target_delay - (time.time() - t0)
            if wait_left > 0:
                time.sleep(wait_left)

            if adapter.is_game_over():
                break

            clk_str = f"{remaining_clock:.0f}s" if remaining_clock is not None else "?"
            print(f"    -> Hamle [{tag}] ({target_delay:.1f}s | saat:{clk_str}): {best_move.uci()}")
            adapter.make_move(best_move, is_black)

            time.sleep(0.45)
            if sync_board_with_dom(adapter.get_pieces(), board):
                last_move_count = len(board.move_stack)
        else:
            now = time.time()
            if now - last_popup_check > 5.0:
                last_popup_check = now
                dismiss_popups_and_banners(adapter.page, adapter.mouse, adapter.is_game_over)
            if now - last_idle_check > random.uniform(4.0, 9.0):
                last_idle_check = now
                try:
                    adapter.mouse.idle_drift(adapter.get_board_box())
                except Exception:
                    pass
            time.sleep(0.35)


def build_adapter(context, page, mouse: HumanMouse) -> BaseSiteAdapter:
    if "lichess" in SITE:
        return LichessAdapter(context, page, mouse)
    return ChessComAdapter(context, page, mouse)


def main():
    print(
        f"[*] Site: {SITE} | Süre: {TIME_CONTROL} | Maç: {MAX_GAMES} | "
        f"Doğruluk: %{ACCURACY_PROFILE} | Düşünme: {MIN_THINK_SEC:.1f}s - {MAX_THINK_SEC:.1f}s"
    )

    engine = chess.engine.SimpleEngine.popen_uci(STOCKFISH_PATH)

    with sync_playwright() as p:
        context = p.chromium.launch_persistent_context(
            user_data_dir="/tmp/chrome_profile",
            channel="chrome",
            headless=False,
            no_viewport=True,
            args=[
                "--start-maximized",
                "--disable-notifications",
                "--disable-infobars",
            ],
        )
        page = context.pages[0] if context.pages else context.new_page()
        mouse = HumanMouse(page)
        adapter = build_adapter(context, page, mouse)
        logged_in = False

        try:
            adapter.login()
            logged_in = True
            prev_url = ""
            for game_idx in range(1, MAX_GAMES + 1):
                print(f"\n========== MAÇ {game_idx}/{MAX_GAMES} ==========")
                prev_url = adapter.start_new_game(prev_game_url=prev_url)
                play_single_game(adapter, engine)
                if game_idx < MAX_GAMES:
                    pause = random.uniform(6.0, 16.0)
                    print(f"[*] Sonraki maç öncesi {pause:.1f}s bekleniyor...")
                    time.sleep(pause)
        except Exception as exc:
            print(f"[!] Hata oluştu: {exc}")
            traceback.print_exc()
            try:
                page.screenshot(path="debug_runtime_error.png")
            except Exception:
                pass
            raise
        finally:
            if logged_in:
                adapter.save_session()
            engine.quit()
            context.close()


if __name__ == "__main__":
    main()
