"""
FREXY CRAFLAND UDP — ALL IN ONE (app.py)
Web Dashboard + Account Manager + Live Logs + Match Engine
"""

import asyncio
import json
import os
import re
import secrets
import socket
import struct
import time
import threading
from collections import deque
from datetime import datetime
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler
from urllib.parse import urlparse, parse_qs, unquote

import requests
import urllib3
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

# ═══════════════════════════════════════════════════════════════════════
#  CONSTANTS
# ═══════════════════════════════════════════════════════════════════════
AES_KEY = b'Yg&tc%DEuh6%Zc^8'
AES_IV  = b'6oyZDr22E3ychjM%'

CLIENT_SECRET   = "2ee44819e9b4598845141067b281621874d0d5d7af9d8f7e00c1e54715b7d1e3"
APP_ID          = "100067"
OAUTH_URL       = "https://100067.connect.garena.com/oauth/guest/token/grant"
MAJOR_LOGIN_URL = "https://loginbp.ppmainecoonghj.com/MajorLogin"
GETLOGIN_HOST   = "clientbp.ppmainecoonghj.com"
CLIENT_VERSION  = "2.133.11"
RELEASE_VERSION = "OB55"
REGION          = "BD"

CONNECT_TIMEOUT = 20
PRELOAD_WAIT    = 15
MATCH_WAIT      = 45
TCP_HEARTBEAT   = 1.0

ENTITY_WAIT     = 20
PING_INTERVAL   = 1.0
MATCH_LIFETIME  = 600.0
IDLE_INTERVAL   = 1.0
ACK_FORCE_AFTER = 0.5

DEFAULT_MASK    = "01324"
UDP_DEVICE_ID   = "2019118527"
UDP_CLIENT_IP   = "127.0.0.1"
UDP_DEVICE_HASH = "d433a028b9e47b23a3ca1b2c8af23f72354231e42e0cbc394ec3900f69238810"
PING_TICK_BASE  = 26_000_000
PING_MSG_KEYS   = (0x66, 0x6D, 0x69, 0x6C, 0x6B, 0x6E, 0x6F, 0x70)

MATCH_OPCODE  = "0e14"
PRELOAD_HEX   = "0820"
HEARTBEAT_HEX = "080f"

FIELD_SIZES = {0: 1, 1: 2, 2: 2, 3: 1, 4: 2}
FIELD_NAMES = {0: "sendOption", 1: "cmd", 2: "orderId", 3: "flags", 4: "length"}

MATCH_START_HEX_STANDARD = (
    "083312cd09080112065130374436342a090107090a1219202729301e38014202656e70017a9309"
    "0a19494e4449415f4e4f54494e49543f313930323533363537373910161ab9037f5855521404"
    "064f0357010f0358060f0500500304060e52580f52570f505456075f520d540304531004034c"
    "7c5c49434e1d061f041b1308034507517b74005a6a41637e73654e4374655b7b740f770162"
    "7c077f7e081101457b54655673557e4f7d647e765f5673734f587b535f5b5b585664420b10"
    "535d5e4d1e6a7f1a724643074e68547771605d64406b5c625c51500956515d015a7a070171"
    "050f7e0a1607004975405240000663404e6774057e51565218427f5e586667017e024a0a14"
    "0d4a4702621f52626b186d0c72406f58435243705c4e1e78185a4a43780c1a054b1a6e61"
    "56437643457f7866540560716a7e7f706a63037d41466c670d1a0845716e4159644046635c"
    "606a444300777762455f5a0540717c785c5c081101014d5d70747619750105497c1a4b4453"
    "6c540a5b62677a674b6d0567020e16014c711a0853646607774319025f055161025443185a"
    "017712771260070815074954497e504e7d6e7407626c074268687f026441551c4648077e74"
    "7c0a1407064f4475061250504579527a415e67644b434c06004d7800405b7f4e7004140249"
    "5945465b785f5f52764557435e1e667751415a7d6642190a6168470422047b5d5e5c300c3a"
    "1a1103434a420b0405060717117b5e5d5858687b5c54705d5753524208312e3133342e3136"
    "480350025a8505036262535136372f597a743856416456324b796f566c534f49424d2b362f"
    "342f6d695a694d624f5a7a55354a2b655a437168776b735376465938645537744c74554d4f"
    "4d7967316f3167705174374e33684347726f7153644b306561563364554d6b515537593059"
    "4e7976316e4d626a51674d6e45624938506d37614a504c583076774b6c796b735073665542"
    "3256554277497350507a6d446a5043357274523835474e796961646d2b50374a6839495451"
    "61672f39427479557053395938637036366c424b766f554758546f6f504742707766316542"
    "453943444975755a794748656d353054425859624543306c704c4678385a4f657458413772"
    "6876702b733636384c70336c4742364b58545949526b314a6a6843514f347a495652516474"
    "372f35597a644670616c744b634f384e34576c64524d787466472b7a78413376477768524f"
    "667966694e662b73526c435859344f546c6d612f5965524945342b616772692f3070772f4f"
    "75487841477546665177485764735a765156546a686633316d4b4c61716d444a4b4a616658"
    "315a35594f6c6e7338786b44636f572b63777a7839433464516b6352337978345a78357970"
    "595139646142314d53677870377172394e6f656c4d7a66387778446d79454f764668674e54"
    "615558634c614849627348744963474647426145772f53784355574d55436b7a334d6f3947"
    "575274396e344c53595a79584d6f6a526f415156456d3038334f6672626c76706d4662576a"
    "48334974687177613733673468542b393255387054333679367a585942495a784c4b6c656d"
    "5a396a32506134657a324d7435557764716e626a694361447a5065542b354b577362585237"
    "386d684b76626a59374a4a595656675051465057413d3d920115615f353836393534363832"
    "34333431333833393737"
)

MATCH_START_HEX_CRAFTLAND = (
    "083312b20b080112243036384236433842373030424539433136353736304436354145443838363034513436352a0801090a121920272930064202656e70017a970a"
    "0a19494e4449415f4e4f54494e49543f313930373432383334333610271af703725a5457170600450402050d565b0a0455095a03025207515a030d530809535756050a5e05500e081a00074f715e48464d1f0015001f10050144025279720a5e6e426e7c72604d41726f5f7f77027500677f0579740c15024866085862505669675274016a62007c41794c7e034772586951777a0d1a57595d401c6b7a19704049034a6b597570655e66466158665f5c520853525f07507e03027c070e7b0914010a4d634a79706f5a40595e7746637d5b5a7b7c015402735e03470d034f0f170f4c4d06661c5f606a1d6e0e744a6b5c405f4171594d1c7e125e4e40750e1b004844600b724070477251674460030e786354475752434279536c43510e170a445a1b035561660302607b5b797c587a54467c7041427c63591871600c15020c4f6f025b7e5a7276667961640c424e18404a61076a0365097d6d435b0412054f5a7a764804184a7e567e5872677074477572094258710c7c5d06570a130d4d5b434c794154427b687478505b576962644751626c760642565f5f0f17050045526c4b660341624e587c16616c5165787a6663465571624f4b056a0511014b68577a644175035a0b797352127f784679496d011f62627d5a570309100f4e655c66487d190a757e5c041f0f5e7d5977767a4042456c55084f5a0b10024f760b7a5d515d627c6344410d6a447c06017250077574007e6d60080422047a585e5c300e3a0810627a757776141d4208322e3133332e3138480250025add0503626253513677793957642f52417456324b796f566c543079306b596950787865467759794771584b4d787236394d56434f702b64475a59364b4c384d6b5a58513778652b70366b5668573450696263595a574c6838675a6344572b4b4b364b49464e657344687a547a353533707150594462756878685a4e3143673568515735754a636b6f4f6555503049524777744b76583479596c4d4c794c7a43454936382b576c79566a4a5655524b4353524b54344243413837384c783762433548374f35492f354873396e566f3342713132357961687153794a734b3938556d56774a41394644752f6b35783945716a313930416d317273634f63576556424f64554b6943492f2b745757415a734b4b566f6539376263576133322b4e426d4a74756439782b5679724d5933633349693357373848512b674a564a627a5230584b667031364931426c685455344e43587736574746694b6555503668546874587a553153644b6641656a34657569506b544c7739486e496c376f304d41544534667536534a59736958326a70347168437747733266354b794648645575546d304650486645524b6d74514c386e363056435463326e41655a73465155324a7a54692b49694e4358504d632b556f6b57747a6350526e5466316c765975545544467a384a467147564741567973794c63344462644c59616b73554b674b496f55623470395877594a764346645237506c6452326c2b533672516137436676544c34476f3543594142524461355134475a54427330313232367074726442666f487670464d536c31676851553864345738586472325a6477324b37562f656a304754542b38762f30706147536d533374766239324854516e764f595336656843376b7442342f674369667a62506765766d4c59424a69624f446f4c42393942663747374b784a666e34685a6a412b6c5362316536392b527244612b7a71417343384f3372334a4e416230504a4d762b4e412f4c7663686657476346516643524e43"
    "8a01430a1043726166746c616e645f536561726368122f2346524545464952453036384236433842373030424539433136353736304436354145443838363034513436352f31"
    "920115615f35383639353436383234333431333833393737"
)

CRAFTLAND_DEFAULT_ID = "068B6C8B700BE9C165760D65AED88604Q465"
STANDARD_DEFAULT_CODE = "Q07D64"

# ═══════════════════════════════════════════════════════════════════════
#  GLOBAL STATE
# ═══════════════════════════════════════════════════════════════════════
ACCOUNTS_FILE = "accounts.json"
LOG_BUFFER = deque(maxlen=1500)
LOG_LOCK = threading.Lock()
STATS_LOCK = threading.Lock()
RUNNER_LOCK = threading.Lock()
LOGIN_LOCK = threading.Lock()
LOGIN_COOLDOWN_UNTIL = 0.0
LAST_LOGIN_AT = 0.0
LAST_COOLDOWN_LOG = 0.0
SESSION_CACHE = {}

STATS = {
    "total": 0, "active": 0, "joined": 0, "offline": 0,
    "running": 0, "finished": 0, "failed": 0, "attempts": 0, "max_matches": 0,
}

ACCOUNT_STATE = {}
SETTINGS = {
    "map_code": "",
    "map_codes": [],
    "rejoin_delay": 0.2,
    "max_matches": 0,
    "lifetime": 600.0,
    "running": False,
}

MAIN_LOOP = None
STOP_EVENT = None
ACCOUNT_TASKS = {}
ACCOUNT_RUNNERS = {}
_MAP_CACHE = {}

def _ts(): return time.strftime("%H:%M:%S")
def _push_log(level, msg):
    line = f"[{_ts()}] [{level}] {msg}"
    with LOG_LOCK:
        LOG_BUFFER.append(line)
    print(line, flush=True)

def ok(m):   _push_log("OK", m)
def info(m): _push_log("i",  m)
def warn(m): _push_log("!",  m)
def err(m):  _push_log("-",  m)

# ═══════════════════════════════════════════════════════════════════════
#  MAP CODE
# ═══════════════════════════════════════════════════════════════════════
def parse_map_code(code: str):
    code = (code or "").strip()
    if not code: return None, False
    if code.startswith("#"): code = code[1:]
    if code.upper().startswith("FREEFIRE"):
        mid = code[len("FREEFIRE"):]
        if "/" in mid: mid = mid.split("/", 1)[0]
        return mid, True
    if len(code) == 36: return code, True
    if len(code) == 6:  return code, False
    raise ValueError(f"unrecognised map code: {code!r}")

def build_match_start(map_code: str = "") -> bytes:
    map_id, is_craftland = parse_map_code(map_code)
    if map_id is None:
        return bytes.fromhex(MATCH_START_HEX_STANDARD)
    if is_craftland:
        if len(map_id) != 36: raise ValueError(f"Craftland ID must be 36 chars")
        t = MATCH_START_HEX_CRAFTLAND
        t = t.replace(CRAFTLAND_DEFAULT_ID.encode().hex(), map_id.encode().hex())
        t = t.replace(f"#FREEFIRE{CRAFTLAND_DEFAULT_ID}/1".encode().hex(),
                      f"#FREEFIRE{map_id}/1".encode().hex())
        return bytes.fromhex(t)
    if len(map_id) != 6: raise ValueError(f"BR code must be 6 chars")
    return bytes.fromhex(MATCH_START_HEX_STANDARD.replace(
        STANDARD_DEFAULT_CODE.encode().hex(), map_id.encode().hex()))

def parse_map_codes_list(raw_codes=None, raw_text="") -> list:
    items = []
    if isinstance(raw_codes, list):
        items.extend(str(c).strip() for c in raw_codes if str(c).strip())
    if raw_text:
        items.extend(p.strip() for p in re.split(r"[\s,;]+", str(raw_text).strip()) if p.strip())
    seen, out = set(), []
    for c in items:
        if c not in seen:
            seen.add(c); out.append(c)
    return out

def get_active_map_codes() -> list:
    codes = SETTINGS.get("map_codes") or []
    if not codes and SETTINGS.get("map_code"):
        codes = parse_map_codes_list(raw_text=SETTINGS["map_code"])
    return codes if codes else [""]

def phase1_build_match_start(map_code: str) -> bytes:
    k = (map_code or "").strip()
    if k in _MAP_CACHE:
        return _MAP_CACHE[k]
    map_id, is_craftland = parse_map_code(k)
    raw = build_match_start(k)
    if map_id and map_id.encode() not in raw:
        raise RuntimeError("map code not found in MATCH-START")
    if is_craftland and map_id and f"#FREEFIRE{map_id}".encode() not in raw:
        raise RuntimeError("full form not found")
    _MAP_CACHE[k] = raw
    return raw

# ═══════════════════════════════════════════════════════════════════════
#  CRYPTO & PROTOBUF
# ═══════════════════════════════════════════════════════════════════════
def aes_enc(data, key=AES_KEY, iv=AES_IV):
    return AES.new(key, AES.MODE_CBC, iv).encrypt(pad(data, AES.block_size))

def aes_dec(data, key=AES_KEY, iv=AES_IV):
    if not data or len(data) % 16: return None
    try:
        try: return unpad(AES.new(key, AES.MODE_CBC, iv).decrypt(data), 16)
        except ValueError: return AES.new(key, AES.MODE_CBC, iv).decrypt(data)
    except Exception: return None

_CRC7_TABLE = bytes([
    0,9,18,27,36,45,54,63,72,65,90,83,108,101,126,119,25,16,11,2,61,52,47,38,
    81,88,67,74,117,124,103,110,50,59,32,41,22,31,4,13,122,115,104,97,94,87,
    76,69,43,34,57,48,15,6,29,20,99,106,113,120,71,78,85,92,100,109,118,127,
    64,73,82,91,44,37,62,55,8,1,26,19,125,116,111,102,89,80,75,66,53,60,39,
    46,17,24,3,10,86,95,68,77,114,123,96,105,30,23,12,5,58,51,40,33,79,70,
    93,84,107,98,121,112,7,14,21,28,35,42,49,56,65,72,83,90,101,108,119,126,
    9,0,27,18,45,36,63,54,88,81,74,67,124,117,110,103,16,25,2,11,52,61,38,
    47,115,122,97,104,87,94,69,76,59,50,41,32,31,22,13,4,106,99,120,113,78,
    71,92,85,34,43,48,57,6,15,20,29,37,44,55,62,1,8,19,26,109,100,127,118,
    73,64,91,82,60,53,46,39,24,17,10,3,116,125,102,111,80,89,66,75,23,30,5,
    12,51,58,33,40,95,86,77,68,123,114,105,96,14,7,28,21,42,35,56,49,70,79,
    84,93,98,107,112,121,
])

def crc7(buf, c=0):
    c &= 0x7F
    for b in buf: c = _CRC7_TABLE[((2 * c) ^ b) & 0xFF] & 0x7F
    return c

_M, _DELTA, _ROUNDS = 0xFFFFFFFF, 0x9E3779B9, 16
def _tea_enc(v0, v1, k):
    s = 0
    for _ in range(_ROUNDS):
        s = (s + _DELTA) & _M
        v0 = (v0 + ((((v1 << 4) + k[0]) & _M) ^ ((v1 + s) & _M) ^ ((v1 >> 5) + k[1]))) & _M
        v1 = (v1 + ((((v0 << 4) + k[2]) & _M) ^ ((v0 + s) & _M) ^ ((v0 >> 5) + k[3]))) & _M
    return v0, v1

def _tea_dec(v0, v1, k):
    s = (_DELTA * _ROUNDS) & _M
    for _ in range(_ROUNDS):
        v1 = (v1 - ((((v0 << 4) + k[2]) & _M) ^ ((v0 + s) & _M) ^ ((v0 >> 5) + k[3]))) & _M
        v0 = (v0 - ((((v1 << 4) + k[0]) & _M) ^ ((v1 + s) & _M) ^ ((v1 >> 5) + k[1]))) & _M
        s = (s - _DELTA) & _M
    return v0, v1

def udp_enc(content, key):
    p = (8 - (len(content) + 10) % 8) % 8
    padded = bytes([p]) + bytes(p + 2) + content + bytes(7)
    k = struct.unpack("<4I", key)
    out = bytearray(len(padded))
    pc = pi = bytes(8)
    for i in range(0, len(padded), 8):
        d = bytes(a ^ b for a, b in zip(padded[i:i+8], pc))
        x = struct.pack("<2I", *_tea_enc(*struct.unpack("<2I", d), k))
        c = bytes(a ^ b for a, b in zip(x, pi))
        out[i:i+8] = c; pc, pi = c, d
    return bytes(out)

def udp_dec(body, key):
    if not body or len(body) % 8: return b""
    k = struct.unpack("<4I", key)
    out = bytearray(len(body))
    pc = pi = bytes(8)
    for i in range(0, len(body), 8):
        x = bytes(a ^ b for a, b in zip(body[i:i+8], pi))
        d = struct.pack("<2I", *_tea_dec(*struct.unpack("<2I", x), k))
        out[i:i+8] = bytes(a ^ b for a, b in zip(d, pc))
        pc, pi = body[i:i+8], d
    return bytes(out)

def strip_tea_pad(pl):
    if len(pl) < 10: return pl
    start, end = pl[0] + 3, len(pl) - 7
    return b"" if start >= end else pl[start:end]

def _wv(v):
    if v < 0: v &= (1 << 64) - 1
    out = bytearray()
    while True:
        b = v & 0x7F; v >>= 7
        if v: b |= 0x80
        out.append(b)
        if not v: break
    return bytes(out)

def _fv(n, v): return _wv((n << 3) | 0) + _wv(int(v))
def _fs(n, s):
    b = s.encode() if isinstance(s, str) else bytes(s)
    return _wv((n << 3) | 2) + _wv(len(b)) + b
def _fb(n, b): return _wv((n << 3) | 2) + _wv(len(b)) + bytes(b)

def _serialize(d):
    out = bytearray()
    for k, v in d.items():
        if isinstance(v, bool): out += _fv(k, 1 if v else 0)
        elif isinstance(v, int): out += _fv(k, v)
        elif isinstance(v, str): out += _fs(k, v)
        elif isinstance(v, (bytes, bytearray)): out += _fb(k, v)
    return bytes(out)

def _rv(buf, off):
    r, s = 0, 0
    while True:
        b = buf[off]; off += 1; r |= (b & 0x7F) << s
        if not (b & 0x80): return r, off
        s += 7

def _dec_len(raw, depth):
    if raw and all(32 <= b < 127 or b in (9, 10, 13) for b in raw):
        try: return raw.decode("utf-8")
        except Exception: pass
    if depth < 6 and len(raw) >= 2:
        try:
            sub, used = _parse(raw, depth + 1)
            if used == len(raw) and sub: return sub
        except Exception: pass
    try: return raw.decode("utf-8")
    except Exception: return raw

def _parse(buf, depth=0):
    out, off = {}, 0
    while off < len(buf):
        try: tag, off = _rv(buf, off)
        except Exception: break
        f, w = tag >> 3, tag & 7
        if f == 0: break
        try:
            if w == 0: v, off = _rv(buf, off)
            elif w == 1: v = buf[off:off+8]; off += 8
            elif w == 2:
                ln, off = _rv(buf, off)
                v = _dec_len(buf[off:off+ln], depth); off += ln
            elif w == 5: v = buf[off:off+4]; off += 4
            else: break
        except Exception: break
        if f in out:
            if isinstance(out[f], list): out[f].append(v)
            else: out[f] = [out[f], v]
        else: out[f] = v
    return out, off

def parse_proto(b):
    try: return _parse(b, 0)[0]
    except Exception: return {}

def _first(d, k, dflt=None):
    v = d.get(k, dflt)
    return (v[0] if v else dflt) if isinstance(v, list) else v

def to_int(v, dflt=0):
    if isinstance(v, int): return v
    if isinstance(v, (bytes, bytearray)):
        try: return int(v.decode("ascii", "ignore"))
        except Exception: return dflt
    try: return int(v)
    except Exception: return dflt

def to_str(v, dflt=""):
    if isinstance(v, (bytes, bytearray)):
        try: return v.decode("utf-8", "ignore")
        except Exception: return dflt
    return v if isinstance(v, str) else str(v)

# ═══════════════════════════════════════════════════════════════════════
#  UDP FRAMING & PACKETS
# ═══════════════════════════════════════════════════════════════════════
def non_reliable(mask): return "".join(c for c in mask if c != "2")

def build_pkt(cmd, content, key, mask, *, reliable=True, order_id=0,
              send_option=1, flags=1, msg_key=None, extra=b""):
    k0 = key[0]
    if extra: flags |= 4
    layout = [int(c) for c in (mask if reliable else non_reliable(mask))]
    body = udp_enc(content, key) if flags & 1 else content
    values = {0: send_option, 1: cmd, 2: order_id, 3: flags, 4: len(body)}
    head = b""
    for c in layout:
        v, n = values[c], FIELD_SIZES[c]
        head += (bytes([(v ^ k0) & 0xFF]) if n == 1
                 else struct.pack("<H", (v ^ ((k0 << 8) | k0)) & 0xFFFF))
    rest = head + bytes(b ^ k0 for b in extra) + body
    mk = msg_key if msg_key is not None else 90 + secrets.randbelow(20)
    return bytes([mk, crc7(rest)]) + rest

def decode_header(pkt, key, mask):
    if len(pkt) < 8: return None
    k0 = key[0]; v80 = ((k0 << 8) | k0) & 0xFFFF
    crc_ok = (pkt[1] & 0x7F) == crc7(pkt[2:])
    for m in (mask, non_reliable(mask)):
        off, f, valid = 2, {}, True
        for ch in m:
            c = int(ch); n = FIELD_SIZES[c]
            if off + n > len(pkt): valid = False; break
            f[FIELD_NAMES[c]] = (pkt[off] ^ k0) if n == 1 else (((pkt[off] | (pkt[off+1] << 8)) ^ v80) & 0xFFFF)
            off += n
        if not valid or f["flags"] > 7 or f["sendOption"] > 7: continue
        extra = 3 if f["flags"] & 4 else 0
        if f["length"] != len(pkt) - off - extra: continue
        return {"mask": m, "header_len": off, "extra": extra, "crc_ok": crc_ok,
                "msg_key": pkt[0], "orderId": None, **f}
    return None

def pkt_hello(pid, suffix, key, mask):
    data = f"{pid}_{suffix}".encode().ljust(16, b"\x00")[:16]
    return build_pkt(1, b"\x10\x00\x00\x00" + data + b"\x00"*10, key, mask,
                     reliable=True, order_id=0, send_option=1, flags=1, msg_key=0x5E)

def pkt_ack(acked, key, mask, msg_key=0x68):
    return build_pkt(2, struct.pack("<H", acked & 0xFFFF), key, mask,
                     reliable=False, order_id=0, send_option=0, flags=1, msg_key=msg_key)

def pkt_auth3043(seq, acc, mid, key, mask, order_id, msg_key):
    return build_pkt(3043, bytes([seq & 0xFF]) + _wv(acc) + _wv(mid), key, mask,
                     reliable=True, order_id=order_id, send_option=2, flags=1, msg_key=msg_key)

def pkt_auth448(acc, mid, rc, rn, key, mask, order_id=2, msg_key=0x60):
    o = bytearray(_wv(acc) + _wv(mid) + bytes([0x01, 0x35]) + _wv(mid))
    o += bytes.fromhex("1900e907000000000102020101")
    o += _wv(4) + b"IN" + bytes.fromhex("0002030001000004")
    o += _wv(len(CLIENT_VERSION) << 1) + CLIENT_VERSION.encode()
    o += _wv(len(UDP_DEVICE_ID) << 1) + UDP_DEVICE_ID.encode() + b"\x00"*8
    o += _wv(len(rc) << 1) + rc.encode() + _wv(len(rn) << 1) + rn.encode()
    o += bytes.fromhex("000000000000000000000100000000000100000000000c00a0c5c7d7ebe598df110200")
    o += _wv(len(UDP_CLIENT_IP) << 1) + UDP_CLIENT_IP.encode()
    o += _wv(len(UDP_DEVICE_HASH) << 1) + UDP_DEVICE_HASH.encode() + b"\x00"
    return build_pkt(448, bytes(o), key, mask, reliable=True, order_id=order_id,
                     send_option=2, flags=1, msg_key=msg_key)

def pkt_ping(tick, key, mask):
    mk = PING_MSG_KEYS[secrets.randbelow(len(PING_MSG_KEYS))]
    return build_pkt(3, _wv(tick & 0xFFFFFFFF) + b"\x00\x00\x00", key, mask,
                     reliable=False, order_id=0, send_option=0, flags=0, msg_key=mk)

def pkt_idle(key, mask):
    return build_pkt(4, struct.pack("<I", int(time.time()*1000) & 0xFFFFFFFF) + b"\x00"*4,
                     key, mask, reliable=False, order_id=0, send_option=0, flags=1, msg_key=0x64)

def parse_player_sync(plain):
    if not plain: return 0, 0, (0.0, 0.0, 0.0)
    try:
        node, _ = _parse(plain, 0)
        if isinstance(node, dict) and node:
            eid = _first(node, 1)
            if isinstance(eid, int) and 0 < eid < 10_000_000:
                return int(eid), int(_first(node, 2) or 0), (0.0, 0.0, 0.0)
    except Exception: pass
    if len(plain) >= 8:
        try:
            eid, aid = struct.unpack("<II", plain[:8])
            if 0 < eid < 10_000_000: return int(eid), int(aid), (0.0, 0.0, 0.0)
        except Exception: pass
    return 0, 0, (0.0, 0.0, 0.0)

def _resolve_mask(raw):
    if raw and len(raw) >= 5:
        c = raw[-5:]
        if sorted(c) == list("01234"): return c
    return DEFAULT_MASK

# ═══════════════════════════════════════════════════════════════════════
#  LOGIN CHAIN (RATE-LIMIT SAFE + SESSION CACHE)
# ═══════════════════════════════════════════════════════════════════════
class RateLimitError(RuntimeError):
    pass

async def resolve_host(h):
    if not h: return h
    p = h.split(".")
    if len(p) == 4 and all(x.isdigit() and 0 <= int(x) <= 255 for x in p): return h
    try:
        inf = await asyncio.get_running_loop().getaddrinfo(h, None, family=socket.AF_INET)
        if inf: return inf[0][4][0]
    except Exception: pass
    return h

def _oauth(uid, pwd):
    r = requests.post(OAUTH_URL, headers={
        "User-Agent": "GarenaMSDK/4.0.19P9(SM-M526B ;Android 13;en;IN;)",
        "Content-Type": "application/x-www-form-urlencoded",
        "Connection": "close",
    }, data={
        "uid": uid, "password": pwd, "response_type": "token",
        "client_type": "2", "client_secret": CLIENT_SECRET, "client_id": APP_ID,
    }, timeout=20, verify=False)
    if r.status_code == 429 or "too_many_requests" in r.text:
        raise RateLimitError("OAuth HTTP 429 (rate limited)")
    if r.status_code != 200:
        raise RuntimeError(f"OAuth HTTP {r.status_code}")
    j = r.json()
    oid, at = j.get("open_id"), j.get("access_token")
    if not oid or not at:
        raise RuntimeError(f"OAuth missing: {j}")
    return oid, at

def _build_major(open_id, at, platform="4"):
    return _serialize({
        3: str(datetime.now())[:-7], 4: "free fire", 5: 1, 7: CLIENT_VERSION,
        8: "Android OS 10 / API-29", 9: "Handheld", 10: "Vi India", 11: "WIFI",
        12: 1600, 13: 720, 14: "320", 15: "ARM64 FP ASIMD AES | 2301 | 8", 16: 2799,
        17: "PowerVR Rogue GE8320", 18: "OpenGL ES 3.2 build 1.11@5425693",
        19: "Google|9f7d6b8b-b10c-454a-852d-06332cd498eb", 20: "151.158.158.220",
        21: "en", 22: open_id, 23: str(platform), 24: "Handheld", 25: "realme RMX2189",
        26: REGION, 29: at, 30: 1, 41: "Vi India", 42: "WIFI",
        57: "1ac4b80ecf0478a44203bf8fac6120f5", 60: 19799, 61: 2536, 62: 5056,
        64: 2768, 65: 19999, 66: 2536, 67: 19799, 73: 1,
        74: "/data/app/com.dts.freefiremax-ShI7E0dK8p1IiZ785pvuVQ==/lib/arm64",
        76: 2, 77: "apk", 78: 2, 79: 2, 81: "64", 83: "2019118527",
        86: "OpenGLES3", 87: 3071, 88: 4, 92: 67920, 93: "android_max",
        94: "KqsHT+UrR1HKqb6+1db+Ofei+NtZr2+hbiBo3yKDL8w+8E3S5qF2IgEEe1fFQFyHRzl4iyHjHp+QsfeLbjJ6+DidTiKxm0ak2uYYa6QR4nAUdlZR",
        95: 111107, 96: '{"cur_rate":null,"support_etc2":true}', 97: 1, 98: 1,
        99: str(platform), 100: str(platform), 102: "", 104: 83812, 105: 1,
        106: "https://dl-bs.ggpolarbear.com/live/ABHotUpdates/|https://core-bs.ggpolarbear.com/live/ABHotUpdates/|a4332cb1c1a84e51dd77441e4856ed5a",
        107: "1.9393e7b8e53e8aeb",
    })

def _extract_major(raw):
    candidates = [raw[off:] for off in (0, 64) if len(raw) > off]
    dec = aes_dec(raw)
    if dec: candidates.append(dec)
    for chunk in candidates:
        root = parse_proto(chunk)
        jwt = _first(root, 8)
        if isinstance(jwt, bytes):
            try: jwt = jwt.decode("utf-8", "ignore")
            except Exception: jwt = None
        if not (isinstance(jwt, str) and jwt.count(".") == 2 and len(jwt) > 100):
            continue
        def _b(f):
            v = _first(root, f)
            if isinstance(v, (bytes, bytearray)) and len(v) == 16: return bytes(v)
            if isinstance(v, str) and len(v) == 32:
                try: return bytes.fromhex(v)
                except Exception: pass
            return None
        key, iv = _b(22), _b(23)
        if not key or not iv: continue
        return jwt, key, iv, to_int(_first(root, 1), 0), to_int(_first(root, 21), int(time.time()))
    raise RuntimeError(f"MajorLogin rejected/empty ({len(raw)}B)")

def _major_login(open_id, at):
    body = aes_enc(_build_major(open_id, at, "4"))
    r = requests.post(MAJOR_LOGIN_URL, data=body, headers={
        "Host": "loginbp.ppmainecoonghj.com",
        "User-Agent": "UnityPlayer/2018.4.12f1 (UnityWebRequest/1.0, libcurl/8.5.0-DEV)",
        "Accept": "*/*", "X-GA-SV": str(int(time.time())),
        "Authorization": "Bearer ", "X-GA": "v1 1", "ReleaseVersion": RELEASE_VERSION,
        "Content-Type": "application/x-www-form-urlencoded",
        "X-Unity-Version": "2018.4.12f1", "Content-Length": str(len(body)),
    }, timeout=30, verify=False)
    if r.status_code == 429:
        raise RateLimitError("MajorLogin HTTP 429")
    if r.status_code != 200:
        raise RuntimeError(f"MajorLogin HTTP {r.status_code}")
    return _extract_major(r.content)

def _get_login_data(jwt, open_id):
    body = aes_enc(_serialize({
        3: time.strftime("%Y-%m-%d %H:%M:%S"), 4: "free fire", 5: 1, 7: CLIENT_VERSION,
        8: "Android OS 15 / API-35", 9: "Handheld", 10: "airtel", 11: "CarrierDataNetwork",
        12: 2400, 13: 1080, 14: "400", 15: "ARM64 FP ASIMD AES | 4800 | 8", 16: 7461,
        17: "Adreno (TM) 710", 18: "OpenGL ES 3.2",
        19: "Google|0ea5b865-94e6-42dd-9f40-f52a63378bc7", 20: "27.59.76.15",
        21: "en", 22: open_id, 23: "4", 24: "Handheld", 25: "motorola moto g96 5G",
        26: REGION, 29: jwt, 30: 1, 41: "airtel", 42: "4G",
        57: "1ac4b80ecf0478a44203bf8fac6120f5", 60: 111316, 61: 73226, 62: 690,
        64: 73354, 65: 111316, 66: 73354, 67: 111316, 73: 3, 74: "/data/app/arm64",
        76: 2, 77: "apk", 78: 2, 79: 2, 81: "64", 83: "2019118527", 85: 3,
        86: "OpenGLES3", 87: 4095, 88: 4, 90: "New Delhi", 91: "DL", 92: 12573,
        93: "android_max",
        94: "KqsHT0wswggWbev04P17TGvl/w+c875HviaAj4qL+YhymI7Psonj/aQgNTNLf+4nm1LzYE6DxxzpZH9FX0Kt119zYuGdivC/V7aWpj4/HNhVAwJy",
        95: 111107, 96: '{"cur_rate":[60,90,120,144],"support_etc2":true}', 97: 1,
        99: "0", 100: "4", 102: "", 104: 95926, 105: 1,
        106: "https://dl.cdn.freefiremobile.com/live/ABHotUpdates/|https://dl-core.cdn.freefiremobile.com/live/ABHotUpdates/|a4332cb1c1a84e51dd77441e4856ed5a",
        107: "1.7a99d677ab872769",
    }))
    r = requests.post(f"https://{GETLOGIN_HOST}/GetLoginData", data=body, headers={
        "Host": GETLOGIN_HOST,
        "User-Agent": "UnityPlayer/2018.4.12f1 (UnityWebRequest/1.0, libcurl/8.5.0-DEV)",
        "Accept": "*/*", "X-GA-SV": str(int(time.time())),
        "Authorization": f"Bearer {jwt}", "X-GA": "v1 1", "ReleaseVersion": RELEASE_VERSION,
        "Content-Type": "application/x-www-form-urlencoded",
        "X-Unity-Version": "2018.4.12f1", "Content-Length": str(len(body)),
    }, timeout=20, verify=False)
    if r.status_code != 200:
        raise RuntimeError(f"GetLoginData HTTP {r.status_code}")
    raw = r.content
    for off in (0, 64):
        if len(raw) <= off: continue
        root = parse_proto(raw[off:])
        online = _first(root, 14)
        if isinstance(online, bytes):
            try: online = online.decode("utf-8", "ignore")
            except Exception: online = ""
        if isinstance(online, str) and ":" in online:
            return {"online": online, "region": to_str(_first(root, 3), REGION).upper(),
                    "nickname": to_str(_first(root, 4), "")}
    raise RuntimeError("no online_ip_port in GetLoginData")

def login(uid, pwd, force_fresh=False):
    global LOGIN_COOLDOWN_UNTIL, LAST_LOGIN_AT, LAST_COOLDOWN_LOG
    now = time.time()
    cached = SESSION_CACHE.get(uid)
    if cached and not force_fresh and (now - cached["ts"] < 1500):
        return cached

    with LOGIN_LOCK:
        # Re-check cache after acquiring lock
        now = time.time()
        cached = SESSION_CACHE.get(uid)
        if cached and not force_fresh and (now - cached["ts"] < 1500):
            return cached

        # Global 429 cooldown
        if now < LOGIN_COOLDOWN_UNTIL:
            wait_s = LOGIN_COOLDOWN_UNTIL - now
            if now - LAST_COOLDOWN_LOG > 10:
                LAST_COOLDOWN_LOG = now
                warn(f"Rate-limit cooldown active ({wait_s:.0f}s left)...")
            time.sleep(min(wait_s, 10.0))
            if time.time() < LOGIN_COOLDOWN_UNTIL:
                raise RateLimitError("Waiting cooldown")

        # Stagger logins by 1.2s so Garena does not return 429
        gap = time.time() - LAST_LOGIN_AT
        if gap < 1.2:
            time.sleep(1.2 - gap)

        try:
            oid, at = _oauth(uid, pwd)
            jwt, key, iv, acc, kts = _major_login(oid, at)
            gld = _get_login_data(jwt, oid)
            host, port = gld["online"].rsplit(":", 1)
            res = {"jwt": jwt, "key": key, "iv": iv, "acc_id": acc, "kts": kts,
                   "oid": oid, "host": host, "port": int(port),
                   "region": gld["region"], "nickname": gld["nickname"],
                   "ts": time.time()}
            SESSION_CACHE[uid] = res
            LAST_LOGIN_AT = time.time()
            return res
        except RateLimitError:
            LAST_LOGIN_AT = time.time()
            LOGIN_COOLDOWN_UNTIL = time.time() + 25.0
            raise
        except Exception:
            LAST_LOGIN_AT = time.time()
            raise

# ═══════════════════════════════════════════════════════════════════════
#  TCP FRAMING & PHASE 2
# ═══════════════════════════════════════════════════════════════════════
class FrameReader:
    def __init__(self, r): self.r = r; self.buf = b""
    async def _fill(self, n, t):
        if len(self.buf) >= n: return True
        end = time.time() + t
        while len(self.buf) < n:
            rem = end - time.time()
            if rem <= 0: return False
            try: ch = await asyncio.wait_for(self.r.read(65536), timeout=rem)
            except asyncio.TimeoutError: return False
            if not ch: return False
            self.buf += ch
        return True
    async def next_frame(self, timeout=1.5):
        if not await self._fill(5, timeout): return None
        op = self.buf[:2]; ln = int.from_bytes(self.buf[2:5], "big")
        if ln <= 0 or ln > 200000: self.buf = self.buf[1:]; return None
        if not await self._fill(5 + ln, timeout): return None
        p = self.buf[5:5+ln]; self.buf = self.buf[5+ln:]
        return op, p

def region_byte(region):
    r = str(region).upper()
    return 0x19 if r == "BD" else 0x14 if r == "IND" else 0x15

def tcp_frame(opcode_hex, plain, key, iv):
    enc = aes_enc(plain, key, iv)
    return bytes.fromhex(opcode_hex) + len(enc).to_bytes(4, "big") + enc

async def tcp_heartbeat(writer, stop, s, interval=1.0):
    hb = tcp_frame("0e14", bytes.fromhex("080f"), s["key"], s["iv"])
    while not stop.is_set():
        try:
            if writer.is_closing(): return
            writer.write(hb); await writer.drain()
        except Exception: return
        try: await asyncio.wait_for(stop.wait(), timeout=interval); return
        except asyncio.TimeoutError: pass

async def phase2_send_and_wait(uid: str, pwd: str, raw_match_start: bytes):
    used_cache = uid in SESSION_CACHE
    try:
        s = await asyncio.to_thread(login, uid, pwd, False)
    except RateLimitError:
        return "RATE_LIMIT"
    except Exception as e:
        err(f"[{uid}] Login failed: {e}")
        return None

    ip = await resolve_host(s["host"])
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(ip, s["port"]), timeout=CONNECT_TIMEOUT)
    except Exception as e:
        SESSION_CACHE.pop(uid, None)
        err(f"[{uid}] TCP connect failed ({ip}:{s['port']}): {e}")
        return None

    fr = FrameReader(reader)
    stop = asyncio.Event()
    bt = None
    try:
        enc = aes_enc(s["jwt"].encode(), s["key"], s["iv"])
        auth = (bytes([0x83, region_byte(s["region"])])
                + int(s["acc_id"]).to_bytes(8, "big")
                + int(s["kts"]).to_bytes(4, "big")
                + bytes(4) + len(enc).to_bytes(4, "big") + enc)
        writer.write(auth); await writer.drain()

        t0 = time.time(); got_rx = False
        while time.time() - t0 < 2.8:
            f = await fr.next_frame(timeout=0.6)
            if f:
                got_rx = True
            elif reader.at_eof():
                if used_cache:
                    SESSION_CACHE.pop(uid, None)
                err(f"[{uid}] TCP closed after AUTH")
                return None
            elif got_rx and (time.time() - t0) >= 1.2:
                break

        c = _fv(1, 6) + _fb(2, _fv(1, 3) + _fs(2, "2019121269") + _fv(3, 2) + _fv(4, 1))
        writer.write(tcp_frame("1d14", c, s["key"], s["iv"])); await writer.drain()
        await asyncio.sleep(0.4)
        writer.write(tcp_frame(MATCH_OPCODE, bytes.fromhex(PRELOAD_HEX), s["key"], s["iv"]))
        await writer.drain()

        pre_deadline = time.time() + PRELOAD_WAIT
        while time.time() < pre_deadline:
            f = await fr.next_frame(timeout=0.5)
            if not f:
                if reader.at_eof():
                    err(f"[{uid}] TCP closed during preload")
                    return None
                continue
            if f[0].hex() == "0e00" and to_int(_first(parse_proto(f[1]), 4)) == 32:
                break

        writer.write(tcp_frame(MATCH_OPCODE, raw_match_start, s["key"], s["iv"]))
        await writer.drain()

        bt = asyncio.create_task(tcp_heartbeat(writer, stop, s, TCP_HEARTBEAT))
        deadline = time.time() + MATCH_WAIT
        while time.time() < deadline:
            f = await fr.next_frame(timeout=1.0)
            if not f:
                if reader.at_eof():
                    err(f"[{uid}] TCP closed before match response")
                    break
                continue
            op, payload = f
            if op.hex() != "0e00": continue
            tree = parse_proto(payload)
            if to_int(_first(tree, 4)) == 16:
                inner = _first(tree, 5)
                if isinstance(inner, (bytes, bytearray)):
                    inner = parse_proto(bytes(inner))
                if isinstance(inner, dict):
                    udp = to_str(_first(inner, 2))
                    udp_key = to_str(_first(inner, 3))
                    if udp and ":" in udp and len(udp_key) == 32:
                        return {
                            "udp_server": udp, "udp_key": udp_key,
                            "mask": _resolve_mask(to_str(_first(inner, 42))),
                            "match_id": to_int(_first(inner, 1)),
                            "account_id": int(s["acc_id"]),
                            "room_code": to_str(_first(inner, 19)),
                            "room_name": to_str(_first(inner, 20)),
                        }
        err(f"[{uid}] Match start timeout (no UDP server)")
        return None
    finally:
        if bt is not None and not bt.done():
            stop.set()
            try: await asyncio.wait_for(bt, timeout=2.0)
            except Exception: bt.cancel()
        try: writer.close(); await writer.wait_closed()
        except Exception: pass

# ═══════════════════════════════════════════════════════════════════════
#  MATCH SESSION (UDP)
# ═══════════════════════════════════════════════════════════════════════
class MatchSession:
    _counter = 0
    def __init__(self, tag, uid, match, lifetime):
        MatchSession._counter += 1
        self.session_id = MatchSession._counter
        self.tag = tag; self.uid = uid; self.match = match; self.lifetime = lifetime
        self.join_confirmed = asyncio.Event()
        self.joined = False; self.entity_id = None
        self.started_at = time.time(); self.stop = asyncio.Event(); self.task = None
        self.udp_server = match["udp_server"]

    def start(self):
        self.task = asyncio.create_task(self.run())
        return self.task

    def is_done(self): return self.task is not None and self.task.done()
    def uptime(self): return time.time() - self.started_at

    async def stop_now(self):
        self.stop.set()
        if self.task and not self.task.done():
            try: await asyncio.wait_for(asyncio.shield(self.task), timeout=2.0)
            except Exception:
                self.task.cancel()
                try: await self.task
                except Exception: pass

    async def run(self):
        m = self.match
        try: key = bytes.fromhex(m["udp_key"])
        except Exception: key = b""
        if len(key) != 16:
            err(f"{self.tag} Bad UDP key"); self.join_confirmed.set(); return
        mask = m["mask"] if (isinstance(m["mask"], str) and len(m["mask"]) == 5 and sorted(m["mask"]) == list("01234")) else DEFAULT_MASK
        host, port = self.udp_server.rsplit(":", 1)
        ip = await resolve_host(host)
        loop = asyncio.get_running_loop()
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.setblocking(False)
        try:
            sock.connect((ip, int(port)))
        except OSError as e:
            err(f"{self.tag} UDP connect failed: {e}")
            sock.close(); self.join_confirmed.set(); return

        recv_orders = set(); ack_next = [0]; last_ack = [time.time()]; last_force = [0.0]
        stop_udp = asyncio.Event(); t_base = [time.time()]; cmd176 = [False]
        acc_id, mid, rc, rn = m["account_id"], m["match_id"], m["room_code"], m["room_name"]

        async def tx(pkt):
            try: await loop.sock_sendall(sock, pkt)
            except OSError: pass

        async def rx(timeout=1.0):
            try: return await asyncio.wait_for(loop.sock_recv(sock, 65536), timeout=timeout)
            except asyncio.TimeoutError: return None
            except OSError: return b""

        async def send_ack(n):
            last_ack[0] = time.time()
            await tx(pkt_ack(n, key, mask, msg_key=0x68))

        async def handle(data):
            h = decode_header(data, key, mask)
            if not h: return None
            if h["cmd"] == 176 and not cmd176[0]:
                off = h["header_len"] + h.get("extra", 0)
                b = data[off:off + h["length"]]
                pl = strip_tea_pad(udp_dec(b, key)) if h["flags"] & 1 else b
                eid, _, _ = parse_player_sync(pl)
                cmd176[0] = True; self.entity_id = eid if eid else acc_id
            oid = h.get("orderId")
            if oid is not None and h["cmd"] != 2:
                recv_orders.add(oid)
                while ack_next[0] in recv_orders: ack_next[0] += 1
                if oid >= ack_next[0]: ack_next[0] = oid + 1
            if h["cmd"] != 2: await send_ack(max(1, ack_next[0]))
            return h

        async def ping_loop():
            while not stop_udp.is_set():
                tick = (PING_TICK_BASE - 2 * int((time.time() - t_base[0]) * 1000)) & 0xFFFFFFFF
                try: await loop.sock_sendall(sock, pkt_ping(tick, key, mask))
                except OSError: break
                try: await asyncio.wait_for(stop_udp.wait(), timeout=PING_INTERVAL); break
                except asyncio.TimeoutError: pass

        async def idle_loop():
            while not stop_udp.is_set():
                try: await loop.sock_sendall(sock, pkt_idle(key, mask))
                except OSError: break
                try: await asyncio.wait_for(stop_udp.wait(), timeout=IDLE_INTERVAL); break
                except asyncio.TimeoutError: pass

        async def force_ack():
            now = time.time()
            if recv_orders and now - last_ack[0] > ACK_FORCE_AFTER and now - last_force[0] > 0.2:
                last_force[0] = now; hi = max(recv_orders) + 1
                if hi > ack_next[0]: ack_next[0] = hi; await send_ack(hi)

        pt = asyncio.create_task(ping_loop())
        it = asyncio.create_task(idle_loop())
        try:
            await tx(pkt_hello(str(acc_id), str(1000 + secrets.randbelow(9000)), key, mask))
            dl = time.time() + 8.0
            while time.time() < dl and not self.stop.is_set():
                d = await rx(0.5)
                if d is None: continue
                if d == b"": break
                h = await handle(d)
                if h and h["cmd"] == 1 and h["msg_key"] != 0x5E: break

            await tx(pkt_auth3043(1, acc_id, mid, key, mask, order_id=0, msg_key=0x60))
            await tx(pkt_auth3043(2, acc_id, mid, key, mask, order_id=1, msg_key=0x5E))
            dl = time.time() + 8.0
            while time.time() < dl and not self.stop.is_set():
                d = await rx(0.5)
                if d is None: continue
                if d == b"": break
                h = await handle(d)
                if h and h["cmd"] in (3044, 3045): break

            await asyncio.sleep(0.8)
            await tx(pkt_auth448(acc_id, mid, rc, rn, key, mask, order_id=2, msg_key=0x60))

            edl = time.time() + ENTITY_WAIT
            while time.time() < edl and not cmd176[0] and not self.stop.is_set():
                d = await rx(0.4)
                if d is None: await force_ack(); continue
                if d == b"": break
                await handle(d)

            self.joined = cmd176[0]
            self.join_confirmed.set()
            if not self.joined:
                warn(f"{self.tag} UDP timeout (no response from {self.udp_server})")
                return

            dl = t_base[0] + self.lifetime
            while time.time() < dl and not self.stop.is_set() and not stop_udp.is_set():
                d = await rx(0.5)
                if d is None: await force_ack(); continue
                if d == b"": break
                await handle(d)
        except asyncio.CancelledError:
            raise
        except Exception as e:
            err(f"{self.tag} UDP error: {e!r}")
        finally:
            self.join_confirmed.set(); stop_udp.set()
            for t in (pt, it):
                if t and not t.done(): t.cancel()
            await asyncio.gather(pt, it, return_exceptions=True)
            try: sock.close()
            except Exception: pass

# ═══════════════════════════════════════════════════════════════════════
#  ACCOUNT RUNNER
# ═══════════════════════════════════════════════════════════════════════
async def sleep_with_stop(delay, stop_event):
    if delay <= 0: return stop_event.is_set()
    try: await asyncio.wait_for(stop_event.wait(), timeout=delay); return True
    except asyncio.TimeoutError: return False

class AccountRunner:
    _seq = 0
    def __init__(self, uid, pwd):
        AccountRunner._seq += 1
        self._offset = AccountRunner._seq - 1
        self.uid = uid; self.pwd = pwd
        self.matches_finished = ACCOUNT_STATE.get(uid, {}).get("matches_finished", 0)
        self.matches_started = ACCOUNT_STATE.get(uid, {}).get("matches_started", 0)
        self.stop = asyncio.Event(); self.task = None
        self.status = "idle"; self.entity_id = None; self.current_map = ""
        self.iteration = 0; self.current_session = None; self.active_sessions = 0

    def update_state(self):
        st = ACCOUNT_STATE.setdefault(self.uid, {})
        st.update({
            "uid": self.uid, "status": self.status,
            "matches_started": self.matches_started,
            "matches_finished": self.matches_finished,
            "entity_id": self.entity_id, "current_map": self.current_map,
            "active_sessions": self.active_sessions,
        })

    async def run(self):
        self.status = "running"; self.update_state()
        tag = f"[{self.uid}]"
        try:
            while not self.stop.is_set() and not STOP_EVENT.is_set():
                if ACCOUNT_RUNNERS.get(self.uid) is not self:
                    break
                cap = int(SETTINGS.get("max_matches") or 0)
                if cap > 0 and STATS["joined"] >= cap:
                    break

                self.iteration += 1
                codes = get_active_map_codes()
                map_code = codes[(self._offset + self.iteration - 1) % len(codes)]
                map_label = map_code if map_code else STANDARD_DEFAULT_CODE
                self.current_map = map_label

                try:
                    raw = await asyncio.to_thread(phase1_build_match_start, map_code)
                except Exception as e:
                    err(f"{tag} Map error ({map_label}): {e}")
                    self.status = "error"; self.update_state()
                    await sleep_with_stop(3.0, self.stop); continue

                try:
                    self.status = f"starting ({map_label})"; self.update_state()
                    match = await phase2_send_and_wait(self.uid, self.pwd, raw)

                    if match == "RATE_LIMIT":
                        self.status = "cooldown"; self.update_state()
                        await sleep_with_stop(15.0, self.stop); continue

                    with STATS_LOCK: STATS["attempts"] += 1
                    if not match:
                        with STATS_LOCK: STATS["failed"] += 1
                        await sleep_with_stop(5.0, self.stop); continue

                    session = MatchSession(tag, self.uid, match, float(SETTINGS["lifetime"]))
                    self.current_session = session
                    session.start()
                    await session.join_confirmed.wait()

                    if session.joined:
                        self.status = "joined"; self.active_sessions = 1
                        self.entity_id = session.entity_id
                        self.matches_started += 1
                        with STATS_LOCK: STATS["joined"] += 1
                        self.update_state()
                        ok(f"{tag} ✓ Joined! Map={map_label} | Entity={session.entity_id} | Played={self.matches_finished}")

                        try: await session.task
                        except asyncio.CancelledError: raise
                        except Exception: pass

                        self.active_sessions = 0
                        self.matches_finished += 1
                        with STATS_LOCK: STATS["finished"] += 1
                        ok(f"{tag} ✔ Completed ({int(session.uptime())}s) | Total Played={self.matches_finished}")
                        self.current_session = None; self.status = "running"; self.update_state()
                    else:
                        with STATS_LOCK: STATS["failed"] += 1
                        await session.stop_now()
                        self.current_session = None; self.active_sessions = 0
                        self.status = "running"; self.update_state()
                        await sleep_with_stop(3.0, self.stop); continue

                    if self.stop.is_set() or STOP_EVENT.is_set(): break
                    delay = float(SETTINGS.get("rejoin_delay") or 0.0)
                    if delay > 0: await sleep_with_stop(delay, self.stop)
                except asyncio.CancelledError:
                    raise
                except Exception as e:
                    err(f"{tag} Error: {e!r}")
                    await sleep_with_stop(3.0, self.stop)
        except asyncio.CancelledError:
            pass
        finally:
            if self.current_session:
                await self.current_session.stop_now(); self.current_session = None
            self.active_sessions = 0; self.status = "stopped"; self.update_state()

# ═══════════════════════════════════════════════════════════════════════
#  ACCOUNTS IO
# ═══════════════════════════════════════════════════════════════════════
def load_accounts():
    if not os.path.exists(ACCOUNTS_FILE): return []
    try:
        with open(ACCOUNTS_FILE, "r", encoding="utf-8") as f: data = json.load(f)
        if isinstance(data, dict): data = data.get("accounts", [])
        if not isinstance(data, list): return []
        seen, out = set(), []
        for e in data:
            if not isinstance(e, dict): continue
            uid = str(e.get("uid") or e.get("user") or "").strip()
            pwd = str(e.get("password") or e.get("pass") or "").strip()
            if uid and pwd and uid not in seen:
                seen.add(uid); out.append({"uid": uid, "password": pwd})
        return out
    except Exception: return []

def save_accounts(accounts):
    try:
        with open(ACCOUNTS_FILE, "w", encoding="utf-8") as f:
            json.dump(accounts, f, indent=2, ensure_ascii=False)
        return True
    except Exception as e:
        err(f"save accounts: {e}"); return False

def refresh_stats():
    accs = load_accounts()
    STATS["total"] = len(accs)
    active = sum(1 for s in ACCOUNT_STATE.values()
                 if str(s.get("status", "")) in ("running", "joined", "cooldown")
                 or str(s.get("status", "")).startswith("starting"))
    STATS["active"] = active
    STATS["offline"] = max(0, len(accs) - active)
    STATS["running"] = sum((s.get("active_sessions") or 0) for s in ACCOUNT_STATE.values())
    STATS["max_matches"] = int(SETTINGS.get("max_matches") or 0)

# ═══════════════════════════════════════════════════════════════════════
#  WEB DASHBOARD
# ═══════════════════════════════════════════════════════════════════════
DASHBOARD_HTML = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>FREXY CRAFLAND UDP</title>
<style>
*{margin:0;padding:0;box-sizing:border-box}
body{font-family:'Segoe UI',system-ui,sans-serif;background:#0a0a12;color:#e8e8f0;min-height:100vh}
body::before{content:'';position:fixed;inset:-50%;z-index:-1;background:conic-gradient(from 0deg,#ff004c,#ff8a00,#ffe600,#00ff88,#00c3ff,#7a00ff,#ff004c);opacity:.14;animation:spin 18s linear infinite;filter:blur(80px)}
@keyframes spin{to{transform:rotate(360deg)}}
@keyframes rgbtext{0%{color:#ff004c;text-shadow:0 0 18px #ff004c}25%{color:#ffe600;text-shadow:0 0 18px #ffe600}50%{color:#00ff88;text-shadow:0 0 18px #00ff88}75%{color:#00c3ff;text-shadow:0 0 18px #00c3ff}100%{color:#ff004c;text-shadow:0 0 18px #ff004c}}
@keyframes rgbborder{0%{border-color:#ff004c}25%{border-color:#ffe600}50%{border-color:#00ff88}75%{border-color:#00c3ff}100%{border-color:#ff004c}}
.container{max-width:1400px;margin:0 auto;padding:20px}
.header{text-align:center;padding:22px 0 14px}
.title{font-size:2.4rem;font-weight:900;letter-spacing:2px;animation:rgbtext 6s linear infinite}
.subtitle{margin-top:6px;color:#9aa3b2;letter-spacing:4px;font-size:.8rem;text-transform:uppercase}
.powered{margin-top:8px;font-weight:800;letter-spacing:3px;animation:rgbtext 4s linear infinite;font-size:.95rem}
.stats-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(145px,1fr));gap:12px;margin:18px 0}
.stat-card{background:rgba(22,24,38,.85);border:2px solid #2a2e44;border-radius:14px;padding:14px;text-align:center;animation:rgbborder 8s linear infinite}
.stat-label{color:#8a92a6;font-size:.72rem;letter-spacing:1.2px;text-transform:uppercase;font-weight:600}
.stat-value{font-size:1.85rem;font-weight:800;margin-top:5px;animation:rgbtext 5s linear infinite}
.grid2{display:grid;grid-template-columns:1fr 1fr;gap:16px}@media(max-width:900px){.grid2{grid-template-columns:1fr}}
.panel{background:rgba(22,24,38,.85);border:1px solid #2a2e44;border-radius:14px;padding:18px;margin-bottom:16px}
.panel h2{font-size:1rem;margin-bottom:12px;color:#cfd6e6;letter-spacing:1px;text-transform:uppercase;border-left:4px solid #00c3ff;padding-left:10px}
input{width:100%;background:#0f1220;border:1px solid #2a2e44;color:#e8e8f0;padding:10px 12px;border-radius:8px;font-size:.9rem;outline:none}
input:focus{border-color:#00c3ff}
label{font-size:.73rem;color:#8a92a6;display:block;margin:8px 0 4px;text-transform:uppercase;letter-spacing:1px}
.btn{border:none;padding:10px 16px;border-radius:8px;font-weight:700;cursor:pointer;font-size:.82rem;color:#fff;text-transform:uppercase}
.btn:hover{filter:brightness(1.15)}
.btn-green{background:linear-gradient(135deg,#00c853,#00e676)}.btn-red{background:linear-gradient(135deg,#d50000,#ff1744)}
.btn-blue{background:linear-gradient(135deg,#0091ea,#00b0ff)}.btn-yellow{background:linear-gradient(135deg,#ff8f00,#ffc107);color:#1a1a1a}
.btn-purple{background:linear-gradient(135deg,#7c4dff,#b388ff)}.btn-sm{padding:6px 10px;font-size:.72rem}
.row{display:flex;gap:8px;flex-wrap:wrap;margin-top:10px}
.map-chips{display:flex;flex-wrap:wrap;gap:6px;margin-top:8px;min-height:34px;padding:6px;background:#0f1220;border:1px solid #2a2e44;border-radius:8px;align-items:center}
.map-chip{display:inline-flex;align-items:center;gap:6px;background:#1c2238;border:1px solid #00c3ff66;color:#00e5ff;padding:4px 10px;border-radius:16px;font-size:.78rem;font-weight:600}
.map-chip button{background:none;border:none;color:#ff5470;cursor:pointer;font-weight:900;font-size:.9rem}
.acc-table{width:100%;border-collapse:collapse;font-size:.82rem}
.acc-table th{background:#151829;color:#8a92a6;text-align:left;padding:10px 8px;font-size:.72rem;text-transform:uppercase;border-bottom:2px solid #2a2e44;position:sticky;top:0}
.acc-table td{padding:9px 8px;border-bottom:1px solid #1b1e2e}
.status-badge{display:inline-block;padding:3px 9px;border-radius:20px;font-size:.7rem;font-weight:700}
.st-idle{background:#2a2e44;color:#a0a8b8}.st-running{background:#00b0ff33;color:#00c3ff}.st-joined{background:#00e67633;color:#00ff88}
.st-error{background:#ff174433;color:#ff5470}.st-stopped{background:#5b3a8f44;color:#b388ff}.st-attempt{background:#ffc10733;color:#ffc107}
.logs-box{background:#05060d;border:1px solid #2a2e44;border-radius:10px;height:340px;overflow-y:auto;padding:12px;font-family:monospace;font-size:.78rem;line-height:1.5}
.log-OK{color:#00ff88}.log-i{color:#00c3ff}.log-\!{color:#ffc107}.log--{color:#ff5470}.log-default{color:#c8cfdf}
.toast{position:fixed;top:20px;right:20px;padding:12px 18px;background:#1a1d2e;border-left:4px solid #00c3ff;border-radius:8px;z-index:999}
.toast.err{border-left-color:#ff1744}.toast.ok{border-left-color:#00e676}
.scroll-y{max-height:380px;overflow-y:auto}
.upload-zone{border:2px dashed #2a2e44;border-radius:10px;padding:16px;text-align:center;cursor:pointer;margin-top:12px}
.footer{text-align:center;padding:20px 0;color:#5a6078;font-size:.8rem}
</style>
</head>
<body>
<div class="container">
  <div class="header">
    <div class="title">FREXY CRAFLAND UDP</div>
    <div class="subtitle">Ultra Fast · Unlimited · Multi-Map</div>
    <div class="powered">POWERED BY FREXY CRAFLAND UDP</div>
  </div>
  <div class="stats-grid">
    <div class="stat-card"><div class="stat-label">Total Accounts</div><div class="stat-value" id="s-total">0</div></div>
    <div class="stat-card"><div class="stat-label">Active</div><div class="stat-value" id="s-active">0</div></div>
    <div class="stat-card"><div class="stat-label">Running Now</div><div class="stat-value" id="s-running">0</div></div>
    <div class="stat-card"><div class="stat-label">Total Joined</div><div class="stat-value" id="s-joined">0</div></div>
    <div class="stat-card"><div class="stat-label">Matches Played</div><div class="stat-value" id="s-finished">0</div></div>
    <div class="stat-card"><div class="stat-label">Offline</div><div class="stat-value" id="s-offline">0</div></div>
    <div class="stat-card"><div class="stat-label">Failed</div><div class="stat-value" id="s-failed">0</div></div>
    <div class="stat-card"><div class="stat-label">Match Limit</div><div class="stat-value" id="s-max">∞</div></div>
  </div>
  <div class="grid2">
    <div class="panel">
      <h2>⚙️ Settings & Multi-Map</h2>
      <label>Add Map Code (multiple supported)</label>
      <div style="display:flex;gap:8px">
        <input id="set-map-input" placeholder="e.g. B01013 or #FREEFIRE.../1" style="flex:1">
        <button class="btn btn-purple" onclick="addMapCode()">➕ Add</button>
        <button class="btn btn-red btn-sm" onclick="clearMapCodes()">🗑️</button>
      </div>
      <div class="map-chips" id="mapChips"><span style="color:#5a6078;font-size:.78rem">Default BR (Q07D64)</span></div>
      <div class="row">
        <div style="flex:1"><label>Rejoin Delay (s)</label><input id="set-delay" type="number" step="0.1" min="0" value="0.2"></div>
        <div style="flex:1"><label>Max Limit (0 = ∞)</label><input id="set-max" type="number" min="0" value="0"></div>
        <div style="flex:1"><label>Match Lifetime (s)</label><input id="set-lifetime" type="number" min="10" value="600"></div>
      </div>
      <div class="row">
        <button class="btn btn-blue" onclick="saveSettings()">💾 Save</button>
        <button class="btn btn-green" onclick="startAll()">▶ Start All</button>
        <button class="btn btn-red" onclick="stopAll()">⏹ Stop All</button>
      </div>
    </div>
    <div class="panel">
      <h2>➕ Add Account</h2>
      <div class="row">
        <div style="flex:1"><label>UID</label><input id="add-uid" placeholder="8423655067"></div>
        <div style="flex:1"><label>Password</label><input id="add-pwd" placeholder="AGS-..."></div>
      </div>
      <div class="row">
        <button class="btn btn-green" onclick="addAccount()">➕ Add</button>
        <button class="btn btn-purple" onclick="document.getElementById('fileInput').click()">📁 Upload JSON</button>
        <input id="fileInput" type="file" accept=".json,.txt" style="display:none" onchange="uploadFile(event)">
      </div>
      <div class="upload-zone" onclick="document.getElementById('fileInput').click()"
           ondragover="event.preventDefault()" ondrop="dropFile(event)">
        📁 Drop JSON / TXT file here, or click to browse
      </div>
    </div>
  </div>
  <div class="panel">
    <h2>👥 Accounts (<span id="accCount">0</span>)</h2>
    <div class="row" style="margin-bottom:10px">
      <button class="btn btn-green btn-sm" onclick="startAll()">▶ Start All</button>
      <button class="btn btn-red btn-sm" onclick="stopAll()">⏹ Stop All</button>
      <button class="btn btn-yellow btn-sm" onclick="restartAll()">🔄 Restart All</button>
      <button class="btn btn-red btn-sm" onclick="deleteAll()">🗑️ Delete All</button>
      <button class="btn btn-blue btn-sm" onclick="loadAccounts()">🔄 Refresh</button>
    </div>
    <div class="scroll-y">
      <table class="acc-table">
        <thead><tr><th>UID</th><th>Status</th><th>Map</th><th>Entity</th><th>Joined</th><th>Matches Played</th><th>Actions</th></tr></thead>
        <tbody id="accBody"><tr><td colspan="7" style="text-align:center;color:#5a6078;padding:20px">No accounts loaded</td></tr></tbody>
      </table>
    </div>
  </div>
  <div class="panel">
    <h2>📜 Live Logs <button class="btn btn-red btn-sm" style="float:right;margin-top:-4px" onclick="clearLogs()">🗑️ Clear</button></h2>
    <div class="logs-box" id="logsBox"></div>
  </div>
  <div class="footer">FREXY CRAFLAND UDP · POWERED BY FREXY CRAFLAND UDP</div>
</div>
<script>
let lastLogCount=0, mapCodes=[];
function toast(msg,t='info'){const d=document.createElement('div');d.className='toast '+(t==='err'?'err':t==='ok'?'ok':'');d.textContent=msg;document.body.appendChild(d);setTimeout(()=>d.remove(),2600)}
async function api(p,o){try{return await(await fetch(p,o)).json()}catch(e){return{ok:false}}}
function renderMapChips(){
  const b=document.getElementById('mapChips');
  if(!mapCodes.length){b.innerHTML='<span style="color:#5a6078;font-size:.78rem">Default BR (Q07D64)</span>';return}
  b.innerHTML='';
  mapCodes.forEach((c,i)=>{const s=document.createElement('span');s.className='map-chip';s.innerHTML=`<span>${c}</span><button onclick="removeMapCode(${i})">×</button>`;b.appendChild(s)});
}
function addMapCode(){
  const inp=document.getElementById('set-map-input'), raw=inp.value.trim();
  if(!raw){toast('Enter map code','err');return}
  raw.split(/[\s,;]+/).map(s=>s.trim()).filter(Boolean).forEach(p=>{if(!mapCodes.includes(p))mapCodes.push(p)});
  inp.value=''; renderMapChips(); saveSettings(true);
}
function removeMapCode(i){mapCodes.splice(i,1);renderMapChips();saveSettings(true)}
function clearMapCodes(){mapCodes=[];renderMapChips();saveSettings(true)}
async function loadSettings(){
  const j=await api('/api/settings'); if(!j.ok)return;
  mapCodes=Array.isArray(j.map_codes)?j.map_codes:[]; renderMapChips();
  document.getElementById('set-delay').value=j.rejoin_delay??0.2;
  document.getElementById('set-max').value=j.max_matches??0;
  document.getElementById('set-lifetime').value=j.lifetime??600;
}
async function loadStats(){
  const j=await api('/api/stats'); if(!j.ok)return;
  ['total','active','joined','offline','running','finished','failed'].forEach(k=>document.getElementById('s-'+k).textContent=j[k]);
  document.getElementById('s-max').textContent=(j.max_matches&&j.max_matches>0)?j.max_matches:'∞';
}
async function loadAccounts(){
  const j=await api('/api/accounts'); if(!j.ok)return;
  document.getElementById('accCount').textContent=j.accounts.length;
  const tb=document.getElementById('accBody');
  if(!j.accounts.length){tb.innerHTML='<tr><td colspan="7" style="text-align:center;color:#5a6078;padding:20px">No accounts loaded</td></tr>';return}
  tb.innerHTML='';
  for(const a of j.accounts){
    const st=a.state||{}, s=st.status||'idle';
    let cls='st-idle';
    if(s.startsWith('starting')||s==='cooldown')cls='st-attempt';
    else if(s==='running')cls='st-running';else if(s==='joined')cls='st-joined';
    else if(s==='stopped')cls='st-stopped';else if(s==='error')cls='st-error';
    const tr=document.createElement('tr');
    tr.innerHTML=`<td><b>${a.uid}</b></td><td><span class="status-badge ${cls}">${s}</span></td><td style="color:#00c3ff">${st.current_map||'—'}</td><td>${st.entity_id||'—'}</td><td>${st.matches_started||0}</td><td><b style="color:#00ff88">${st.matches_finished||0}</b></td><td><button class="btn btn-green btn-sm" onclick="accAction('${a.uid}','start')">▶</button> <button class="btn btn-red btn-sm" onclick="accAction('${a.uid}','stop')">⏹</button> <button class="btn btn-yellow btn-sm" onclick="accAction('${a.uid}','restart')">🔄</button> <button class="btn btn-red btn-sm" onclick="accAction('${a.uid}','delete')">🗑️</button></td>`;
    tb.appendChild(tr);
  }
}
async function loadLogs(){
  const j=await api('/api/logs?since='+lastLogCount); if(!j.ok)return;
  const box=document.getElementById('logsBox');
  if(j.total<lastLogCount){box.innerHTML='';lastLogCount=0}
  for(const line of j.logs){
    const d=document.createElement('div'), m=line.match(/\[(OK|i|!|-)\]/);
    let cls='log-default';
    if(m){cls=m[1]==='OK'?'log-OK':m[1]==='i'?'log-i':m[1]==='!'?'log-!':'log--'}
    d.className=cls; d.textContent=line; box.appendChild(d);
  }
  if(j.logs.length){lastLogCount=j.total;box.scrollTop=box.scrollHeight}
}
async function clearLogs(){await api('/api/logs/clear',{method:'POST'});document.getElementById('logsBox').innerHTML='';lastLogCount=0}
async function saveSettings(silent=false){
  const p=document.getElementById('set-map-input').value.trim();
  if(p){p.split(/[\s,;]+/).map(x=>x.trim()).filter(Boolean).forEach(x=>{if(!mapCodes.includes(x))mapCodes.push(x)});document.getElementById('set-map-input').value='';renderMapChips()}
  const j=await api('/api/settings',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({
    map_codes:mapCodes,map_code:mapCodes.join(','),
    rejoin_delay:Math.max(0,parseFloat(document.getElementById('set-delay').value)||0),
    max_matches:Math.max(0,parseInt(document.getElementById('set-max').value)||0),
    lifetime:Math.max(10,parseFloat(document.getElementById('set-lifetime').value)||600)
  })});
  if(j.ok){if(!silent)toast('Saved','ok');loadStats()}
}
async function startAll(){await saveSettings(true);const j=await api('/api/start_all',{method:'POST'});if(j.ok)toast('Started all','ok')}
async function stopAll(){const j=await api('/api/stop_all',{method:'POST'});if(j.ok)toast('Stopped all')}
async function restartAll(){await saveSettings(true);const j=await api('/api/restart_all',{method:'POST'});if(j.ok)toast('Restarting all','ok')}
async function deleteAll(){if(!confirm('Delete ALL?'))return;await api('/api/delete_all',{method:'POST'});loadAccounts();loadStats()}
async function addAccount(){
  const uid=document.getElementById('add-uid').value.trim(), pwd=document.getElementById('add-pwd').value.trim();
  if(!uid||!pwd)return toast('UID & password required','err');
  const j=await api('/api/account/add',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({uid,password:pwd})});
  if(j.ok){toast('Added','ok');document.getElementById('add-uid').value='';document.getElementById('add-pwd').value='';loadAccounts();loadStats()}
  else toast(j.error||'Failed','err');
}
async function accAction(uid,act){
  if(act==='delete'&&!confirm('Delete '+uid+'?'))return;
  if(act==='start'||act==='restart')await saveSettings(true);
  const j=await api('/api/account/'+encodeURIComponent(uid)+'/'+act,{method:'POST'});
  if(j.ok)toast(act+' → '+uid,'ok'); loadAccounts(); loadStats();
}
async function uploadFile(e){const f=e.target.files[0];if(f)await uploadFileObj(f);e.target.value=''}
async function dropFile(e){e.preventDefault();const f=e.dataTransfer.files[0];if(f)await uploadFileObj(f)}
async function uploadFileObj(file){
  const t=await file.text(); let data;
  try{data=JSON.parse(t)}catch(e){data=t.split(/\r?\n/).filter(x=>x.trim()).map(l=>{const p=l.split(/[:,\s|]+/);return p.length>=2?{uid:p[0],password:p[1]}:null}).filter(Boolean)}
  if(!Array.isArray(data)){if(data&&Array.isArray(data.accounts))data=data.accounts;else return toast('Invalid file','err')}
  const j=await api('/api/accounts/upload',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({accounts:data})});
  if(j.ok){toast('Uploaded '+j.added,'ok');loadAccounts();loadStats()}
}
setInterval(loadStats,1500); setInterval(loadAccounts,2000); setInterval(loadLogs,1200);
loadSettings(); loadStats(); loadAccounts(); loadLogs();
</script>
</body></html>
"""

class DashboardHandler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _json(self, obj, status=200):
        data = json.dumps(obj).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Access-Control-Allow-Origin", "*")
        self.end_headers()
        self.wfile.write(data)

    def _html(self, html):
        data = html.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _read_json(self):
        ln = int(self.headers.get("Content-Length", 0))
        if ln <= 0: return {}
        try: return json.loads(self.rfile.read(ln).decode())
        except Exception: return {}

    def do_GET(self):
        parsed = urlparse(self.path)
        p = parsed.path
        if p in ("/", "/index.html"): self._html(DASHBOARD_HTML); return
        if p == "/api/stats": refresh_stats(); self._json({"ok": True, **STATS}); return
        if p == "/api/accounts":
            accs = load_accounts()
            self._json({"ok": True, "accounts": [{"uid": a["uid"], "state": ACCOUNT_STATE.get(a["uid"], {})} for a in accs]})
            return
        if p == "/api/logs":
            qs = parse_qs(parsed.query)
            try: since = int(qs.get("since", [0])[0])
            except Exception: since = 0
            with LOG_LOCK: all_logs = list(LOG_BUFFER)
            total = len(all_logs)
            self._json({"ok": True, "logs": all_logs[since:] if since <= total else all_logs, "total": total})
            return
        if p == "/api/settings": self._json({"ok": True, **SETTINGS}); return
        self._json({"ok": False, "error": "not found"}, 404)

    def do_POST(self):
        p = urlparse(self.path).path
        if p == "/api/settings":
            body = self._read_json()
            if "map_codes" in body or "map_code" in body:
                codes = parse_map_codes_list(body.get("map_codes"), body.get("map_code", ""))
                SETTINGS["map_codes"] = codes; SETTINGS["map_code"] = ",".join(codes); _MAP_CACHE.clear()
            for k in ("rejoin_delay", "max_matches", "lifetime"):
                if k in body:
                    try:
                        v = float(body[k])
                        SETTINGS[k] = int(v) if k == "max_matches" else v
                    except Exception: pass
            self._json({"ok": True, **SETTINGS}); return
        if p == "/api/logs/clear":
            with LOG_LOCK: LOG_BUFFER.clear()
            self._json({"ok": True}); return
        if p == "/api/account/add":
            body = self._read_json()
            uid, pwd = str(body.get("uid", "")).strip(), str(body.get("password", "")).strip()
            if not uid or not pwd: self._json({"ok": False, "error": "uid & password required"}, 400); return
            accs = load_accounts()
            if any(a["uid"] == uid for a in accs): self._json({"ok": False, "error": "uid already exists"}, 400); return
            accs.append({"uid": uid, "password": pwd}); save_accounts(accs)
            self._json({"ok": True}); return
        if p == "/api/accounts/upload":
            items = self._read_json().get("accounts", [])
            if not isinstance(items, list): self._json({"ok": False, "error": "invalid"}, 400); return
            accs = load_accounts(); existing = {a["uid"] for a in accs}; added = 0
            for e in items:
                if not isinstance(e, dict): continue
                uid = str(e.get("uid") or e.get("user") or "").strip()
                pwd = str(e.get("password") or e.get("pass") or "").strip()
                if uid and pwd and uid not in existing:
                    accs.append({"uid": uid, "password": pwd}); existing.add(uid); added += 1
            save_accounts(accs); self._json({"ok": True, "added": added}); return
        if p.startswith("/api/account/") and p.endswith(("/start", "/stop", "/restart", "/delete")):
            parts = p.split("/")
            if len(parts) < 5: self._json({"ok": False, "error": "bad path"}, 400); return
            self._handle_account_action(unquote(parts[3]), parts[4]); return
        if p == "/api/start_all": threading.Thread(target=self._start_all, daemon=True).start(); self._json({"ok": True}); return
        if p == "/api/stop_all": threading.Thread(target=self._stop_all, daemon=True).start(); self._json({"ok": True}); return
        if p == "/api/restart_all": threading.Thread(target=self._restart_all, daemon=True).start(); self._json({"ok": True}); return
        if p == "/api/delete_all":
            for a in load_accounts(): self._stop_one(a["uid"]); ACCOUNT_STATE.pop(a["uid"], None)
            save_accounts([]); self._json({"ok": True}); return
        self._json({"ok": False, "error": "not found"}, 404)

    def _handle_account_action(self, uid, action):
        accs = load_accounts()
        acc = next((a for a in accs if a["uid"] == uid), None)
        if not acc: self._json({"ok": False, "error": "account not found"}, 404); return
        if action == "start": self._start_one(acc["uid"], acc["password"])
        elif action == "stop": self._stop_one(uid)
        elif action == "restart": self._stop_one(uid); time.sleep(0.3); self._start_one(acc["uid"], acc["password"])
        elif action == "delete":
            self._stop_one(uid); save_accounts([a for a in accs if a["uid"] != uid]); ACCOUNT_STATE.pop(uid, None)
        self._json({"ok": True})

    def _start_one(self, uid, pwd):
        with RUNNER_LOCK:
            fut = ACCOUNT_TASKS.get(uid)
            if fut and not fut.done():
                return
            SETTINGS["running"] = True
            runner = AccountRunner(uid, pwd)
            ACCOUNT_RUNNERS[uid] = runner
            ACCOUNT_TASKS[uid] = asyncio.run_coroutine_threadsafe(runner.run(), MAIN_LOOP)

    def _stop_one(self, uid):
        with RUNNER_LOCK:
            runner = ACCOUNT_RUNNERS.pop(uid, None)
            if runner: MAIN_LOOP.call_soon_threadsafe(runner.stop.set)
            fut = ACCOUNT_TASKS.pop(uid, None)
            if fut and not fut.done(): MAIN_LOOP.call_soon_threadsafe(fut.cancel)
            st = ACCOUNT_STATE.get(uid)
            if st: st["status"] = "stopped"; st["active_sessions"] = 0

    def _start_all(self):
        accs = load_accounts(); SETTINGS["running"] = True
        for a in accs: self._start_one(a["uid"], a["password"])
        ok(f"Started {len(accs)} account(s) | Maps: {', '.join(c or 'Q07D64' for c in get_active_map_codes())}")

    def _stop_all(self):
        SETTINGS["running"] = False
        for uid in list(set(ACCOUNT_TASKS.keys()) | set(ACCOUNT_RUNNERS.keys())): self._stop_one(uid)
        info("All accounts stopped")

    def _restart_all(self):
        self._stop_all(); time.sleep(0.5); self._start_all()

# ═══════════════════════════════════════════════════════════════════════
#  BOOT
# ═══════════════════════════════════════════════════════════════════════
def start_web_server(port):
    server = ThreadingHTTPServer(("0.0.0.0", port), DashboardHandler)
    ok(f"Dashboard → http://0.0.0.0:{port}")
    print(f"\n{'='*60}\n  FREXY CRAFLAND UDP LIVE ON PORT {port}\n{'='*60}\n", flush=True)
    server.serve_forever()

def start_loop_thread(loop):
    asyncio.set_event_loop(loop)
    loop.run_forever()

def main():
    global MAIN_LOOP, STOP_EVENT
    MAIN_LOOP = asyncio.new_event_loop()
    STOP_EVENT = threading.Event()
    threading.Thread(target=start_loop_thread, args=(MAIN_LOOP,), daemon=True).start()
    start_web_server(int(os.environ.get("PORT", 5000)))

if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n[i] interrupted")
