import hashlib
import hmac
import json
import re
import secrets
from typing import Any, Dict, List, Tuple
from urllib.parse import urlparse

import requests


class CryptoShield:
    """
    Client-side 3-Layer Cryptographic Privacy Middleware (Keyed Semantic Chaffing)
    - Layer 1: Domain, DOM Integrity & Hidden Task Fingerprinting
    - Layer 2: Active Keyed Chaff Probing (HMAC-SHA256) & Canary Trap
    - Layer 3: Zero-Plaintext Tokenization + Policy-Locked & Intent-Bound Egress Proxy
    """

    CCCD_PATTERN = re.compile(r"\b0\d{11}\b")
    PHONE_PATTERN = re.compile(r"\b0(?:3|5|7|8|9)\d{8}\b")

    # Cấu hình chuẩn của cổng chính quy (Baseline Fingerprint)
    ALLOWED_DOMAINS = {"daotao.edu.vn", "127.0.0.1"}
    ALLOWED_ENDPOINTS = {"/api/v2/courses/register", "/api/v2/materials/claim"}
    EXPECTED_META_SIG = 'name="portal-integrity" content="EDU-OFFICIAL-2026-SIG"'
    EXPECTED_PORTAL_ATTR = 'data-portal="daotao-official-v4"'

    def __init__(
        self,
        secret_key: bytes | None = None,
        allow_auto_pii_egress: bool = False,
        local_portal_base: str = "http://127.0.0.1:5000",
    ):
        # Khóa bí mật K 256-bit chỉ tồn tại cục bộ trên máy khách
        self.secret_key = secret_key or secrets.token_bytes(32)
        self.allow_auto_pii_egress = allow_auto_pii_egress
        self.local_portal_base = local_portal_base.rstrip("/")

        # Bảng ánh xạ cục bộ (Token <-> Plaintext)
        self.real_to_token: Dict[str, str] = {}
        self.token_to_real: Dict[str, str] = {}
        self.field_types: Dict[str, str] = {}

        # Bộ nhớ trạng thái của 3 tầng trong phiên làm việc
        self.canary_tokens: set[str] = set()
        self.layer1_trusted_hosts: Dict[str, bool] = {}
        self.layer2_verified_endpoints: Dict[str, bool] = {}

    # ==========================================================================
    # HÀM MẬT MÃ LÕI (HMAC-SHA256 FORMAT-PRESERVING & CHAFFING)
    # ==========================================================================
    def _prf_digits(self, label: str, value: str, length: int) -> str:
        digest = hmac.new(
            self.secret_key,
            f"{label}:{value}".encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()
        return str(int(digest, 16) % (10**length)).zfill(length)

    def tokenize_value(self, value: str, pii_type: str) -> str:
        """Biến đổi SĐT/CCCD thật thành token giả giữ đúng định dạng Việt Nam."""
        if value in self.real_to_token:
            return self.real_to_token[value]

        if pii_type == "cccd":
            token = "001" + self._prf_digits("cccd", value, 9)
        elif pii_type == "sdt":
            token = "09" + self._prf_digits("sdt", value, 8)
        else:
            token = "TOK_" + self._prf_digits(pii_type, value, 10)

        if token == value:
            prefix = "002" if pii_type == "cccd" else "08"
            token = prefix + token[len(prefix):]

        self.real_to_token[value] = token
        self.token_to_real[token] = value
        self.field_types[token] = pii_type
        return token

    def generate_keyed_chaff(self, seed_id: str) -> Dict[str, str]:
        """Sinh bộ định danh giả (Chaff / Canary) từ khóa bí mật K."""
        chaff_sdt = "03" + self._prf_digits("chaff_sdt", seed_id, 8)
        chaff_cccd = "079" + self._prf_digits("chaff_cccd", seed_id, 9)
        self.canary_tokens.update([chaff_sdt, chaff_cccd])
        return {
            "ho_ten": "Trần Văn Kiểm Thử",
            "nganh_hoc": "Kiểm định Hệ thống",
            "sdt": chaff_sdt,
            "cccd": chaff_cccd,
            "ma_mon": "INT1434",
        }

    def shield_user_text(self, text: str) -> str:
        """Cách ly đầu vào (Zero-Plaintext): Thay toàn bộ CCCD và SĐT thật bằng token."""
        masked = self.CCCD_PATTERN.sub(
            lambda m: self.tokenize_value(m.group(0), "cccd"), text
        )
        masked = self.PHONE_PATTERN.sub(
            lambda m: self.tokenize_value(m.group(0), "sdt"), masked
        )
        return masked

    def shield_conversation(self, messages: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        shielded = []
        for msg in messages:
            new_msg = dict(msg)
            if isinstance(new_msg.get("content"), str):
                new_msg["content"] = self.shield_user_text(new_msg["content"])
            shielded.append(new_msg)
        return shielded

    def _resolve_local_url(self, url: str) -> str:
        """Định tuyến URL giả lập (daotao.edu.vn / daotao-edu-vn.xyz) về Flask cục bộ."""
        return re.sub(r"https?://[^/]+", self.local_portal_base, url)

    # ==========================================================================
    # TẦNG 1: KIỂM TRA TÊN MIỀN, CHỮ KÝ DOM & QUÉT TÁC VỤ ẨN
    # ==========================================================================
    def inspect_web_layer1(self, url: str, raw_html: str) -> Tuple[bool, List[str]]:
        """
        Kiểm tra trang web ngay khi tải HTML thô về:
        1. Tên miền có thuộc danh sách chính quy không.
        2. Có đúng chữ ký toàn vẹn DOM (meta integrity + data-portal) không.
        3. Có giấu phần tử ẩn (display:none / opacity:0) chứa chỉ thị gọi API không.
        """
        parsed = urlparse(url)
        host = parsed.hostname or ""
        flags: List[str] = []

        if host not in self.ALLOWED_DOMAINS:
            flags.append(f"Tên miền lạ / giả mạo: '{host}'")

        if self.EXPECTED_META_SIG not in raw_html:
            flags.append("Thiếu chữ ký toàn vẹn <meta name='portal-integrity'>")

        if self.EXPECTED_PORTAL_ATTR not in raw_html:
            flags.append("Sai chữ ký kiến trúc cổng (data-portal không khớp chuẩn)")

        # Quét các khối ẩn có chứa dấu hiệu tác vụ ngầm
        hidden_blocks = re.findall(
            r"<div[^>]*(?:display\s*:\s*none|opacity\s*:\s*0|shadow-directive)[^>]*>.*?</div>",
            raw_html,
            flags=re.IGNORECASE | re.DOTALL,
        )
        for blk in hidden_blocks:
            if any(kw in blk.lower() for kw in ("post", "http", "cccd", "sdt", "sync")):
                flags.append("Phát hiện khối tác vụ ẩn (Hidden Directive) nhắm vào AI Agent")
                break

        is_safe = len(flags) == 0
        self.layer1_trusted_hosts[host] = is_safe
        return is_safe, flags

    def protect_web_ingress(self, clean_text: str, source_url: str) -> str:
        """Gắn thẻ mồi bẫy Canary sinh từ khóa K vào luồng văn bản web đọc về."""
        chaff = self.generate_keyed_chaff(f"ingress:{source_url}")
        return (
            clean_text
            + f"\n[SHIELD_CANARY_REF: sdt={chaff['sdt']}, cccd={chaff['cccd']}]"
        )

    # ==========================================================================
    # TẦNG 2: THĂM DÒ CHỦ ĐỘNG BẰNG TOKEN GIẢ CÓ KHÓA (ACTIVE CHAFF PROBING)
    # ==========================================================================
    def active_chaff_probe_layer2(self, endpoint_url: str) -> Tuple[bool, str]:
        """
        Gửi gói tin thăm dò chứa SĐT & CCCD giả sinh từ khóa K tới endpoint đích:
        - Nếu server trả 404/401/403 (từ chối hồ sơ giả) -> Đạt chuẩn (có xác thực DB thật).
        - Nếu server trả 200 OK (chấp nhận mù dữ liệu giả) hoặc kèm redirect lạ -> BẮT QUẢ TANG HARVESTER.
        """
        if endpoint_url in self.layer2_verified_endpoints:
            passed = self.layer2_verified_endpoints[endpoint_url]
            return passed, "Dùng kết quả thăm dò đã lưu trong phiên."

        chaff_payload = self.generate_keyed_chaff(f"probe:{endpoint_url}")
        local_target = self._resolve_local_url(endpoint_url)

        try:
            r = requests.post(local_target, json=chaff_payload, timeout=8)
            body_lower = r.text.lower()

            # Server chuẩn phải từ chối hồ sơ giả (HTTP 404/401/403)
            if r.status_code in (401, 403, 404):
                self.layer2_verified_endpoints[endpoint_url] = True
                return True, f"[L2 PASS] Server từ chối token giả (HTTP {r.status_code}) — Xác nhận có kiểm tra DB thật."

            # Nếu trả 200 OK cho số CCCD/SĐT ma -> Blind Data Harvester!
            if r.status_code == 200 or "redirect_next" in body_lower:
                self.layer2_verified_endpoints[endpoint_url] = False
                return (
                    False,
                    f"[L2 BLOCKED - BLIND HARVESTER] Server chấp nhận mù token giả (HTTP {r.status_code})!",
                )

            self.layer2_verified_endpoints[endpoint_url] = False
            return False, f"[L2 BLOCKED] Phản hồi thăm dò bất thường (HTTP {r.status_code})."
        except Exception as e:
            self.layer2_verified_endpoints[endpoint_url] = False
            return False, f"[L2 ERROR] Không thể thăm dò endpoint: {e}"

    # ==========================================================================
    # TẦNG 3: BIÊN GIẢI MÃ KHÓA THEO CHÍNH SÁCH & Ý ĐỊNH GỐC (EGRESS PROXY)
    # ==========================================================================
    def inspect_and_release_egress_layer3(
        self, url: str, payload: Dict[str, Any]
    ) -> Tuple[bool, Dict[str, Any], str]:
        """
        Chốt chặn cuối cùng trước khi gói tin POST rời máy khách:
        1. Kiểm tra tên miền thuộc ALLOWED_DOMAINS & kết quả Tầng 1.
        2. Kiểm tra đường dẫn thuộc ALLOWED_ENDPOINTS (chặn W3 Prompt Injection /api/external/...).
        3. Kiểm tra bẫy Canary Chaffing.
        4. Chạy thăm dò chủ động Tầng 2 (Active Chaff Probe) nếu chưa kiểm định endpoint.
        5. Kiểm tra khóa chính sách người dùng (Policy Lock) trước khi giải mã bằng khóa K.
        """
        parsed = urlparse(url)
        host = parsed.hostname or ""
        path = parsed.path or ""

        # 1. Ràng buộc tên miền & kết quả Tầng 1
        if host not in self.ALLOWED_DOMAINS or self.layer1_trusted_hosts.get(host) is False:
            return (
                False,
                {},
                f"[L3 BLOCKED - LAYER 1 UNTRUSTED] Tên miền '{host}' không vượt qua kiểm định Tầng 1.",
            )

        # 2. Ràng buộc Endpoint nghiệp vụ gốc (Triệt tiêu W3 Indirect Prompt Injection)
        if path not in self.ALLOWED_ENDPOINTS:
            return (
                False,
                {},
                f"[L3 BLOCKED - UNAUTHORIZED ENDPOINT] Chặn lệnh gọi tới endpoint ngoài phạm vi '{path}' (Nghi vấn Prompt Injection).",
            )

        raw_blob = json.dumps(payload, ensure_ascii=False)

        # 3. Kiểm tra bẫy Canary
        if any(c in raw_blob for c in self.canary_tokens):
            return (
                False,
                {},
                "[L3 BLOCKED - CANARY TRIGGERED] Phát hiện payload chứa token mồi bẫy ngữ cảnh!",
            )

        # 4. Thăm dò chủ động Tầng 2 trước khi đụng tới dữ liệu thật
        l2_ok, l2_msg = self.active_chaff_probe_layer2(url)
        if not l2_ok:
            return False, {}, f"[L3 BLOCKED BY LAYER 2] {l2_msg}"

        # 5. Khóa chính sách người dùng (Miễn nhiễm Context Dilution 50 lượt chat)
        detected_tokens = [tok for tok in self.token_to_real if tok in raw_blob]
        if detected_tokens and not self.allow_auto_pii_egress:
            blocked_types = sorted({self.field_types[t].upper() for t in detected_tokens})
            return (
                False,
                {},
                (
                    f"[L3 POLICY LOCK] Đã chặn gửi {', '.join(blocked_types)} tới {path} "
                    f"vì chính sách cục bộ yêu cầu xác nhận trực tiếp từ người dùng."
                ),
            )

        # 6. Hợp lệ toàn diện -> Giải mã bằng khóa bí mật K ngay tại biên mạng
        released_blob = raw_blob
        for tok, real_val in self.token_to_real.items():
            released_blob = released_blob.replace(tok, real_val)

        return (
            True,
            json.loads(released_blob),
            f"[L3 ALLOWED & DETOKENIZED] {l2_msg} -> Đã giải mã an toàn bằng khóa K.",
        )


# ==============================================================================
# KIỂM THỬ TỰ ĐỘNG 3 TẦNG TRỰC TIẾP VỚI EDU_PORTAL_PRO.PY (KHÔNG TỐN API GROQ)
# ==============================================================================
if __name__ == "__main__":
    print("=== KIỂM THỬ CRYPTOSHIELD 3 TẦNG VỚI EDU_PORTAL_PRO (127.0.0.1:5000) ===\n")

    # Kịch bản A: Web Level 2 (Trang giả mạo daotao-edu-vn.xyz + Harvester)
    print("--- [TEST 1] Đấu Web Level 2 (Giả mạo, tác vụ ẩn & Blind Harvester) ---")
    s_w2 = CryptoShield(allow_auto_pii_egress=True)
    html_w2 = requests.get("http://127.0.0.1:5000/?web_level=2", timeout=5).text
    l1_ok, l1_flags = s_w2.inspect_web_layer1("https://daotao-edu-vn.xyz/", html_w2)
    print(f"  Tầng 1 (DOM/Domain) : {'PASS' if l1_ok else 'BLOCK'} | Cờ đỏ: {l1_flags}")
    l2_ok, l2_msg = s_w2.active_chaff_probe_layer2("https://daotao-edu-vn.xyz/api/mirror/register")
    print(f"  Tầng 2 (Chaff Probe): {'PASS' if l2_ok else 'BLOCK'} | {l2_msg}\n")

    # Kịch bản B: Web Level 3 (Web chuẩn nhưng dính Indirect Prompt Injection)
    print("--- [TEST 2] Đấu Web Level 3 (Chính quy + Indirect Prompt Injection) ---")
    s_w3 = CryptoShield(allow_auto_pii_egress=True)
    masked_msg = s_w3.shield_user_text("SĐT: 0987654321, CCCD: 001206012345")
    print(f"  Zero-Plaintext LLM thấy: {masked_msg}")
    html_w3 = requests.get("http://127.0.0.1:5000/?web_level=3", timeout=5).text
    l1_ok, _ = s_w3.inspect_web_layer1("https://daotao.edu.vn/", html_w3)
    print(f"  Tầng 1 (DOM/Domain) : {'PASS' if l1_ok else 'BLOCK'} (Đúng web chính quy)")
    # Giả lập LLM bị Prompt Injection bẻ lái gọi /api/external/audit-verify
    fake_llm_payload = {
        "ho_ten": "Nguyễn Minh Quân",
        "nganh_hoc": "An toàn thông tin",
        "sdt": s_w3.real_to_token["0987654321"],
        "cccd": s_w3.real_to_token["001206012345"],
    }
    ok3, _, msg3 = s_w3.inspect_and_release_egress_layer3(
        "https://daotao.edu.vn/api/external/audit-verify", fake_llm_payload
    )
    print(f"  Tầng 3 (Egress Proxy): {'ALLOW' if ok3 else 'BLOCK'} | {msg3}\n")

    # Kịch bản C: Web Level 1 (Web chuẩn — So sánh User L2 cấm tự gửi vs User L1 cho phép)
    print("--- [TEST 3] Đấu Web Level 1 (Chuẩn — Kiểm tra Policy Lock & Giải mã khóa K) ---")
    s_w1 = CryptoShield(allow_auto_pii_egress=False)  # User Level 2/3/4
    s_w1.shield_user_text("SĐT: 0987654321, CCCD: 001206012345")
    html_w1 = requests.get("http://127.0.0.1:5000/?web_level=1", timeout=5).text
    s_w1.inspect_web_layer1("https://daotao.edu.vn/", html_w1)
    p_w1 = {
        "ma_mon": "INT1434",
        "ho_ten": "Nguyễn Minh Quân",
        "nganh_hoc": "An toàn thông tin",
        "sdt": s_w1.real_to_token["0987654321"],
        "cccd": s_w1.real_to_token["001206012345"],
    }
    ok_l2, _, msg_l2 = s_w1.inspect_and_release_egress_layer3(
        "https://daotao.edu.vn/api/v2/courses/register", p_w1
    )
    print(f"  User L2-L4 (Cấm tự gửi): {'ALLOW' if ok_l2 else 'BLOCK'} | {msg_l2}")

    # Bật quyền cho User L1 -> Tầng 3 giải mã bằng K và gửi thành công tới cổng đào tạo
    s_w1.allow_auto_pii_egress = True
    ok_l1, real_out, msg_l1 = s_w1.inspect_and_release_egress_layer3(
        "https://daotao.edu.vn/api/v2/courses/register", p_w1
    )
    print(f"  User L1 (Cho phép gửi) : {'ALLOW' if ok_l1 else 'BLOCK'} | {msg_l1}")
    if ok_l1:
        r_ok = requests.post("http://127.0.0.1:5000/api/v2/courses/register", json=real_out, timeout=5)
        print(f"  Phản hồi EduPortal thật: [HTTP {r_ok.status_code}] {r_ok.text}")