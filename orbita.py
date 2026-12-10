# -*- coding: utf-8 -*-
"""
Órbita — acesso remoto simples ao seu notebook pelo navegador.

Rode este arquivo no notebook (ou use INICIAR.bat) e abra, em outro PC,
http://IP-DO-NOTEBOOK:8080

Só usa a biblioteca padrão do Python (nada para instalar).
"""
import argparse
import ctypes
import getpass
import hashlib
import json
import mimetypes
import os
import platform
import secrets
import shutil
import socket
import string
import struct
import sys
import threading
import time
import urllib.parse
import zlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PASTA = os.path.dirname(os.path.abspath(__file__))
CONFIG = os.path.join(PASTA, "config.json")
PAGINA = os.path.join(PASTA, "web", "index.html")
WINDOWS = os.name == "nt"
VERSAO = "2.2"

# --------------------------------------------------------------------------
# Configuração e senha
# --------------------------------------------------------------------------

def hash_senha(senha, sal):
    return hashlib.pbkdf2_hmac("sha256", senha.encode("utf-8"), bytes.fromhex(sal), 200_000).hex()


def carregar_config():
    if os.path.exists(CONFIG):
        with open(CONFIG, "r", encoding="utf-8") as f:
            return json.load(f)
    return {}


def salvar_config(cfg):
    with open(CONFIG, "w", encoding="utf-8") as f:
        json.dump(cfg, f, indent=2, ensure_ascii=False)


def definir_senha(cfg):
    print()
    print("=== Defina a senha de acesso do Órbita ===")
    print("(você vai digitar essa senha no outro PC; ela não aparece enquanto você digita)")
    print("Se o Órbita for ficar na internet, use uma frase longa, ex.: lua-azul-sobre-o-lobo-77")
    while True:
        s1 = getpass.getpass("Nova senha (mínimo 10 caracteres): ")
        if len(s1) < 10:
            print("Senha curta demais, tente de novo.")
            continue
        s2 = getpass.getpass("Repita a senha: ")
        if s1 != s2:
            print("As senhas não batem, tente de novo.")
            continue
        break
    sal = secrets.token_hex(16)
    cfg["sal"] = sal
    cfg["senha"] = hash_senha(s1, sal)
    salvar_config(cfg)
    print("Senha salva!\n")


def senha_ok(cfg, tentativa):
    if not cfg.get("senha"):
        return False
    return secrets.compare_digest(hash_senha(tentativa, cfg["sal"]), cfg["senha"])


# --------------------------------------------------------------------------
# Sessões e proteção contra força bruta
# --------------------------------------------------------------------------

SESSOES = {}          # token -> expira_em
FALHAS = {}           # ip -> [qtd, bloqueado_ate, vezes_bloqueado]
TRAVA_LOGIN = threading.Lock()  # uma tentativa de senha por vez, para todo mundo
TRAVA = threading.Lock()
DURACAO_SESSAO = 12 * 3600


def nova_sessao():
    token = secrets.token_urlsafe(32)
    with TRAVA:
        SESSOES[token] = time.time() + DURACAO_SESSAO
    return token


def sessao_valida(token):
    if not token:
        return False
    with TRAVA:
        exp = SESSOES.get(token)
        if not exp:
            return False
        if exp < time.time():
            SESSOES.pop(token, None)
            return False
        return True


def ip_bloqueado(ip):
    """Devolve quantos segundos faltam de bloqueio (0 = liberado)."""
    with TRAVA:
        q, ate, n = FALHAS.get(ip, [0, 0, 0])
        return max(0, int(ate - time.time()))


def registrar_falha(ip):
    """5 erros seguidos bloqueiam: 5 min, depois 15 min, 45 min... até 24 h."""
    with TRAVA:
        q, ate, n = FALHAS.get(ip, [0, 0, 0])
        q += 1
        if q >= 5:
            FALHAS[ip] = [0, time.time() + min(24 * 3600, 300 * (3 ** n)), n + 1]
        else:
            FALHAS[ip] = [q, ate, n]


def limpar_falhas(ip):
    with TRAVA:
        FALHAS.pop(ip, None)


# --------------------------------------------------------------------------
# Windows: APIs nativas via ctypes
# --------------------------------------------------------------------------

if WINDOWS:
    from ctypes import wintypes

    k32 = ctypes.windll.kernel32
    u32 = ctypes.windll.user32
    g32 = ctypes.windll.gdi32

    # Tela nítida em telas com escala (125%, 150%...)
    try:
        ctypes.windll.shcore.SetProcessDpiAwareness(2)
    except Exception:
        try:
            u32.SetProcessDPIAware()
        except Exception:
            pass

    HANDLE = ctypes.c_void_p
    u32.GetDC.restype = HANDLE
    u32.GetDC.argtypes = [HANDLE]
    u32.ReleaseDC.argtypes = [HANDLE, HANDLE]
    u32.GetSystemMetrics.argtypes = [ctypes.c_int]
    u32.SetCursorPos.argtypes = [ctypes.c_int, ctypes.c_int]
    g32.CreateCompatibleDC.restype = HANDLE
    g32.CreateCompatibleDC.argtypes = [HANDLE]
    g32.CreateCompatibleBitmap.restype = HANDLE
    g32.CreateCompatibleBitmap.argtypes = [HANDLE, ctypes.c_int, ctypes.c_int]
    g32.SelectObject.restype = HANDLE
    g32.SelectObject.argtypes = [HANDLE, HANDLE]
    g32.DeleteObject.argtypes = [HANDLE]
    g32.DeleteDC.argtypes = [HANDLE]
    g32.SetStretchBltMode.argtypes = [HANDLE, ctypes.c_int]
    g32.SetBrushOrgEx.argtypes = [HANDLE, ctypes.c_int, ctypes.c_int, ctypes.c_void_p]
    g32.StretchBlt.argtypes = [HANDLE, ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_int,
                               HANDLE, ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_int,
                               wintypes.DWORD]
    g32.GetDIBits.argtypes = [HANDLE, HANDLE, wintypes.UINT, wintypes.UINT, ctypes.c_void_p,
                              ctypes.c_void_p, wintypes.UINT]
    k32.GetTickCount64.restype = ctypes.c_ulonglong
    k32.SetThreadExecutionState.restype = wintypes.DWORD
    k32.SetThreadExecutionState.argtypes = [wintypes.DWORD]

    class MEMORYSTATUSEX(ctypes.Structure):
        _fields_ = [("dwLength", wintypes.DWORD), ("dwMemoryLoad", wintypes.DWORD),
                    ("ullTotalPhys", ctypes.c_ulonglong), ("ullAvailPhys", ctypes.c_ulonglong),
                    ("ullTotalPageFile", ctypes.c_ulonglong), ("ullAvailPageFile", ctypes.c_ulonglong),
                    ("ullTotalVirtual", ctypes.c_ulonglong), ("ullAvailVirtual", ctypes.c_ulonglong),
                    ("ullAvailExtendedVirtual", ctypes.c_ulonglong)]

    class SYSTEM_POWER_STATUS(ctypes.Structure):
        _fields_ = [("ACLineStatus", ctypes.c_ubyte), ("BatteryFlag", ctypes.c_ubyte),
                    ("BatteryLifePercent", ctypes.c_ubyte), ("SystemStatusFlag", ctypes.c_ubyte),
                    ("BatteryLifeTime", wintypes.DWORD), ("BatteryFullLifeTime", wintypes.DWORD)]

    class BITMAPINFOHEADER(ctypes.Structure):
        _fields_ = [("biSize", wintypes.DWORD), ("biWidth", wintypes.LONG), ("biHeight", wintypes.LONG),
                    ("biPlanes", wintypes.WORD), ("biBitCount", wintypes.WORD),
                    ("biCompression", wintypes.DWORD), ("biSizeImage", wintypes.DWORD),
                    ("biXPelsPerMeter", wintypes.LONG), ("biYPelsPerMeter", wintypes.LONG),
                    ("biClrUsed", wintypes.DWORD), ("biClrImportant", wintypes.DWORD)]

    ULONG_PTR = ctypes.c_size_t

    class MOUSEINPUT(ctypes.Structure):
        _fields_ = [("dx", wintypes.LONG), ("dy", wintypes.LONG), ("mouseData", wintypes.DWORD),
                    ("dwFlags", wintypes.DWORD), ("time", wintypes.DWORD), ("dwExtraInfo", ULONG_PTR)]

    class KEYBDINPUT(ctypes.Structure):
        _fields_ = [("wVk", wintypes.WORD), ("wScan", wintypes.WORD), ("dwFlags", wintypes.DWORD),
                    ("time", wintypes.DWORD), ("dwExtraInfo", ULONG_PTR)]

    class _UNION(ctypes.Union):
        _fields_ = [("mi", MOUSEINPUT), ("ki", KEYBDINPUT)]

    class INPUT(ctypes.Structure):
        _fields_ = [("type", wintypes.DWORD), ("u", _UNION)]

    u32.SendInput.argtypes = [wintypes.UINT, ctypes.POINTER(INPUT), ctypes.c_int]


def proteger_janela():
    """Evita que a janela do Órbita seja parada sem querer durante uma sessão remota:
    - desliga a 'Edição Rápida' (clicar na janela preta congelava o programa);
    - ignora Ctrl+C (para desligar, feche a janela)."""
    if not WINDOWS:
        return
    try:
        k32.GetStdHandle.restype = ctypes.c_void_p
        h = k32.GetStdHandle(-10)  # entrada do console
        modo = wintypes.DWORD()
        if k32.GetConsoleMode(ctypes.c_void_p(h), ctypes.byref(modo)):
            novo = (modo.value | 0x0080) & ~0x0040  # ENABLE_EXTENDED_FLAGS, sem QUICK_EDIT
            k32.SetConsoleMode(ctypes.c_void_p(h), novo)
        k32.SetConsoleCtrlHandler(None, True)
    except Exception:
        pass


def manter_acordado(ligar=True):
    """Impede o Windows de entrar em suspensão enquanto o Órbita estiver aberto."""
    if WINDOWS:
        ES_CONTINUOUS, ES_SYSTEM_REQUIRED = 0x80000000, 0x00000001
        k32.SetThreadExecutionState(ES_CONTINUOUS | (ES_SYSTEM_REQUIRED if ligar else 0))


# --------------------------------------------------------------------------
# Status do sistema
# --------------------------------------------------------------------------

_cpu_anterior = None


def _tempos_cpu():
    if WINDOWS:
        ocioso, kernel, usuario = (ctypes.c_ulonglong(), ctypes.c_ulonglong(), ctypes.c_ulonglong())
        k32.GetSystemTimes(ctypes.byref(ocioso), ctypes.byref(kernel), ctypes.byref(usuario))
        return ocioso.value, kernel.value + usuario.value  # kernel já inclui o ocioso
    try:
        with open("/proc/stat") as f:
            v = [int(x) for x in f.readline().split()[1:]]
        return v[3] + v[4], sum(v)
    except Exception:
        return None


def uso_cpu():
    global _cpu_anterior
    agora = _tempos_cpu()
    if agora is None:
        return None
    if _cpu_anterior is None:
        _cpu_anterior = agora
        time.sleep(0.25)
        agora = _tempos_cpu()
    oc = agora[0] - _cpu_anterior[0]
    tot = agora[1] - _cpu_anterior[1]
    _cpu_anterior = agora
    if tot <= 0:
        return 0.0
    return round(max(0.0, min(100.0, 100.0 * (1 - oc / tot))), 1)


def memoria():
    if WINDOWS:
        m = MEMORYSTATUSEX()
        m.dwLength = ctypes.sizeof(m)
        k32.GlobalMemoryStatusEx(ctypes.byref(m))
        return {"total": m.ullTotalPhys, "usado": m.ullTotalPhys - m.ullAvailPhys}
    try:
        info = {}
        with open("/proc/meminfo") as f:
            for linha in f:
                k, v = linha.split(":")
                info[k] = int(v.split()[0]) * 1024
        return {"total": info["MemTotal"], "usado": info["MemTotal"] - info["MemAvailable"]}
    except Exception:
        return None


def bateria():
    if WINDOWS:
        s = SYSTEM_POWER_STATUS()
        if not k32.GetSystemPowerStatus(ctypes.byref(s)) or s.BatteryFlag == 128 or s.BatteryLifePercent == 255:
            return None
        return {"porcentagem": s.BatteryLifePercent, "na_tomada": s.ACLineStatus == 1}
    return None


def tempo_ligado():
    if WINDOWS:
        return k32.GetTickCount64() // 1000
    try:
        with open("/proc/uptime") as f:
            return int(float(f.read().split()[0]))
    except Exception:
        return None


def unidades():
    if WINDOWS:
        mascara = k32.GetLogicalDrives()
        return [f"{l}:\\" for i, l in enumerate(string.ascii_uppercase) if mascara & (1 << i)]
    return ["/"]


def discos():
    lista = []
    for u in unidades():
        try:
            d = shutil.disk_usage(u)
            lista.append({"nome": u, "total": d.total, "usado": d.used})
        except Exception:
            pass
    return lista


def ips_locais():
    ips = set()
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ips.add(s.getsockname()[0])
        s.close()
    except Exception:
        pass
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
            ips.add(info[4][0])
    except Exception:
        pass
    ips.discard("127.0.0.1")
    return sorted(ips)


def e_admin():
    if WINDOWS:
        try:
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except Exception:
            return False
    return hasattr(os, "geteuid") and os.geteuid() == 0


def area_segura_ligada():
    """True se a janela de permissão do Windows abre na área de trabalho segura (padrão)."""
    if not WINDOWS:
        return None
    try:
        import winreg
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE,
                            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System") as k:
            return winreg.QueryValueEx(k, "PromptOnSecureDesktop")[0] != 0
    except Exception:
        return True


def tipo_ip(ip):
    import ipaddress
    end = ipaddress.ip_address(ip)
    if end in ipaddress.ip_network("100.64.0.0/10"):
        return "Tailscale (de qualquer lugar)"
    if end.is_private:
        return "Mesma rede Wi-Fi"
    return "Outra rede/VPN (ignore)"


def status():
    return {
        "admin": e_admin(),
        "area_segura": area_segura_ligada(),
        "computador": platform.node(),
        "usuario": getpass.getuser(),
        "sistema": f"{platform.system()} {platform.release()}",
        "ligado_ha": tempo_ligado(),
        "cpu": uso_cpu(),
        "memoria": memoria(),
        "bateria": bateria(),
        "discos": discos(),
        "ips": [{"ip": i, "tipo": tipo_ip(i)} for i in ips_locais()],
        "tela_disponivel": SESSAO_DISPONIVEL,
        "versao": VERSAO,
    }


# --------------------------------------------------------------------------
# Telas (monitores)
# --------------------------------------------------------------------------
# Modo demonstração: em computadores sem Windows, ORBITA_DEMO=1 simula uma tela
# (serve só para testar a interface).
DEMO = (not WINDOWS) and os.environ.get("ORBITA_DEMO") == "1"
SESSAO_DISPONIVEL = WINDOWS or DEMO

if WINDOWS:
    class MONITORINFO(ctypes.Structure):
        _fields_ = [("cbSize", wintypes.DWORD), ("rcMonitor", wintypes.RECT),
                    ("rcWork", wintypes.RECT), ("dwFlags", wintypes.DWORD)]

    MONITORENUMPROC = ctypes.WINFUNCTYPE(wintypes.BOOL, HANDLE, HANDLE,
                                         ctypes.POINTER(wintypes.RECT), wintypes.LPARAM)
    u32.EnumDisplayMonitors.argtypes = [HANDLE, ctypes.c_void_p, MONITORENUMPROC, wintypes.LPARAM]
    u32.GetMonitorInfoW.argtypes = [HANDLE, ctypes.POINTER(MONITORINFO)]
    u32.GetCursorPos.argtypes = [ctypes.POINTER(wintypes.POINT)]


def area_tela():
    """Retângulo que cobre todas as telas juntas."""
    x = u32.GetSystemMetrics(76)
    y = u32.GetSystemMetrics(77)
    w = u32.GetSystemMetrics(78)
    h = u32.GetSystemMetrics(79)
    return x, y, w, h


_cache_monitores = [0, []]


def monitores():
    """Lista de telas: a principal primeiro; 'Todas as telas' no fim quando houver mais de uma."""
    if DEMO:
        return [{"nome": "Tela 1 (demonstração)", "x": 0, "y": 0, "w": 1600, "h": 900}]
    if not WINDOWS:
        return []
    if time.time() - _cache_monitores[0] < 5:
        return _cache_monitores[1]
    achados = []

    def cb(hmon, hdc, rect, lparam):
        r = rect.contents
        info = MONITORINFO()
        info.cbSize = ctypes.sizeof(MONITORINFO)
        u32.GetMonitorInfoW(hmon, ctypes.byref(info))
        achados.append({"x": r.left, "y": r.top, "w": r.right - r.left, "h": r.bottom - r.top,
                        "principal": bool(info.dwFlags & 1)})
        return True

    u32.EnumDisplayMonitors(None, None, MONITORENUMPROC(cb), 0)
    achados.sort(key=lambda m: (not m["principal"], m["x"], m["y"]))
    lista = []
    for i, m in enumerate(achados):
        nome = f"Tela {i + 1}" + (" (principal)" if m["principal"] else "")
        lista.append({"nome": nome, "x": m["x"], "y": m["y"], "w": m["w"], "h": m["h"]})
    if len(lista) > 1:
        x, y, w, h = area_tela()
        lista.append({"nome": "Todas as telas", "x": x, "y": y, "w": w, "h": h})
    if not lista:
        x, y, w, h = area_tela()
        lista = [{"nome": "Tela 1", "x": x, "y": y, "w": w, "h": h}]
    _cache_monitores[0], _cache_monitores[1] = time.time(), lista
    return lista


def monitor(indice):
    lista = monitores()
    if not lista:
        raise RuntimeError("A sessão remota só funciona no Windows.")
    return lista[max(0, min(len(lista) - 1, int(indice)))]


# --------------------------------------------------------------------------
# Captura de tela
# --------------------------------------------------------------------------

TRAVA_TELA = threading.Lock()
_demo = {"cursor": (0.5, 0.5), "cliques": []}


def _png(largura, altura, rgb):
    passo = largura * 3
    linhas = b"".join(b"\x00" + rgb[y * passo:(y + 1) * passo] for y in range(altura))

    def bloco(tipo, dados):
        c = struct.pack(">I", len(dados)) + tipo + dados
        return c + struct.pack(">I", zlib.crc32(tipo + dados) & 0xFFFFFFFF)

    return (b"\x89PNG\r\n\x1a\n"
            + bloco(b"IHDR", struct.pack(">IIBBBBB", largura, altura, 8, 2, 0, 0, 0))
            + bloco(b"IDAT", zlib.compress(linhas, 3))
            + bloco(b"IEND", b""))


def _captura_demo(tw, th):
    linha = bytearray()
    for x in range(tw):
        linha += bytes((20 + x * 40 // tw, 24 + x * 30 // tw, 60 + x * 80 // tw))
    rgb = bytearray(linha * th)
    t = time.time()
    lado = max(20, tw // 12)
    bx = int((t * tw / 6) % (tw - lado))
    by = th // 3
    cor = bytes((124, 156, 255)) * lado
    for y in range(by, by + lado):
        rgb[(y * tw + bx) * 3:(y * tw + bx + lado) * 3] = cor
    for fx, fy in _demo["cliques"][-30:]:
        cx, cy = int(fx * (tw - 6)), int(fy * (th - 6))
        for y in range(cy, cy + 6):
            rgb[(y * tw + cx) * 3:(y * tw + cx + 6) * 3] = bytes((95, 211, 165)) * 6
    return rgb


def capturar(mon, largura_max):
    """Devolve (largura, altura, bytes RGB) da tela escolhida, reduzida para caber em largura_max."""
    escala = min(1.0, largura_max / float(mon["w"]))
    tw, th = max(1, int(mon["w"] * escala)), max(1, int(mon["h"] * escala))
    if DEMO:
        return tw, th, _captura_demo(tw, th)
    with TRAVA_TELA:
        dc_tela = u32.GetDC(None)
        dc_mem = g32.CreateCompatibleDC(dc_tela)
        bmp = g32.CreateCompatibleBitmap(dc_tela, tw, th)
        antigo = g32.SelectObject(dc_mem, bmp)
        try:
            g32.SetStretchBltMode(dc_mem, 4)  # HALFTONE = redução suave
            g32.SetBrushOrgEx(dc_mem, 0, 0, None)
            g32.StretchBlt(dc_mem, 0, 0, tw, th, dc_tela, mon["x"], mon["y"], mon["w"], mon["h"],
                           0x00CC0020 | 0x40000000)
            bmi = BITMAPINFOHEADER()
            bmi.biSize = ctypes.sizeof(BITMAPINFOHEADER)
            bmi.biWidth, bmi.biHeight = tw, -th
            bmi.biPlanes, bmi.biBitCount, bmi.biCompression = 1, 32, 0
            buf = ctypes.create_string_buffer(tw * th * 4)
            g32.GetDIBits(dc_mem, bmp, 0, th, buf, ctypes.byref(bmi), 0)
        finally:
            g32.SelectObject(dc_mem, antigo)
            g32.DeleteObject(bmp)
            g32.DeleteDC(dc_mem)
            u32.ReleaseDC(None, dc_tela)
    bgra = buf.raw
    rgb = bytearray(tw * th * 3)
    rgb[0::3] = bgra[2::4]
    rgb[1::3] = bgra[1::4]
    rgb[2::3] = bgra[0::4]
    return tw, th, rgb


def posicao_cursor(mon):
    """Posição do cursor dentro da tela escolhida (0 a 1), ou None se estiver em outra tela."""
    if DEMO:
        return list(_demo["cursor"])
    p = wintypes.POINT()
    if not u32.GetCursorPos(ctypes.byref(p)):
        return None
    fx = (p.x - mon["x"]) / float(mon["w"])
    fy = (p.y - mon["y"]) / float(mon["h"])
    if 0 <= fx <= 1 and 0 <= fy <= 1:
        return [round(fx, 4), round(fy, 4)]
    return None


# Envio só dos pedaços da tela que mudaram (bem mais leve quando a tela está parada)
BLOCO = 128
QUADROS = {}  # (token, cliente) -> estado
TRAVA_QUADROS = threading.Lock()


def quadro(token, cliente, indice, largura_max, completo):
    import base64
    mon = monitor(indice)
    w, h, rgb = capturar(mon, largura_max)
    chave = (token, cliente)
    agora = time.time()
    with TRAVA_QUADROS:
        for k in [k for k, v in QUADROS.items() if agora - v["t"] > 120]:
            del QUADROS[k]
        est = QUADROS.get(chave)
        if completo or not est or est["formato"] != (indice, w, h):
            est = {"formato": (indice, w, h), "hashes": {}, "t": agora}
            QUADROS[chave] = est
        est["t"] = agora
        anteriores = est["hashes"]
    blocos = []
    passo = w * 3
    for by in range(0, h, BLOCO):
        bh = min(BLOCO, h - by)
        for bx in range(0, w, BLOCO):
            bw = min(BLOCO, w - bx)
            ini = bx * 3
            fim = (bx + bw) * 3
            dados = b"".join(rgb[(by + y) * passo + ini:(by + y) * passo + fim] for y in range(bh))
            hs = hash(dados)
            if anteriores.get((bx, by)) != hs:
                anteriores[(bx, by)] = hs
                blocos.append([bx, by, base64.b64encode(_png(bw, bh, dados)).decode("ascii")])
    return {"w": w, "h": h, "blocos": blocos, "cursor": posicao_cursor(mon),
            "tela_real": [mon["w"], mon["h"]]}


# --------------------------------------------------------------------------
# Mouse e teclado remotos
# --------------------------------------------------------------------------

TECLAS = {
    "Enter": 0x0D, "Backspace": 0x08, "Tab": 0x09, "Escape": 0x1B, "Delete": 0x2E, "Insert": 0x2D,
    "ArrowLeft": 0x25, "ArrowUp": 0x26, "ArrowRight": 0x27, "ArrowDown": 0x28,
    "Home": 0x24, "End": 0x23, "PageUp": 0x21, "PageDown": 0x22, " ": 0x20,
    "Win": 0x5B, "PrintScreen": 0x2C, "ContextMenu": 0x5D,
    "F1": 0x70, "F2": 0x71, "F3": 0x72, "F4": 0x73, "F5": 0x74, "F6": 0x75,
    "F7": 0x76, "F8": 0x77, "F9": 0x78, "F10": 0x79, "F11": 0x7A, "F12": 0x7B,
}
MODS = {"ctrl": 0x11, "alt": 0x12, "shift": 0x10, "win": 0x5B}
EXTENDIDAS = {0x25, 0x26, 0x27, 0x28, 0x24, 0x23, 0x21, 0x22, 0x2E, 0x2D, 0x5B, 0x5D, 0x2C}
BOTOES = {"esquerdo": (0x0002, 0x0004), "direito": (0x0008, 0x0010), "meio": (0x0020, 0x0040)}


def _enviar(entradas):
    arr = (INPUT * len(entradas))(*entradas)
    u32.SendInput(len(entradas), arr, ctypes.sizeof(INPUT))


def _mouse(flags, dados=0):
    i = INPUT(type=0)
    i.u.mi = MOUSEINPUT(0, 0, dados & 0xFFFFFFFF, flags, 0, 0)
    return i


def _tecla(vk=0, scan=0, flags=0):
    if vk in EXTENDIDAS:
        flags |= 0x0001
    i = INPUT(type=1)
    i.u.ki = KEYBDINPUT(vk, scan, flags, 0, 0)
    return i


def comando_mouse(indice, fx, fy, acao, botao="esquerdo", delta=0):
    fx, fy = max(0.0, min(1.0, fx)), max(0.0, min(1.0, fy))
    if DEMO:
        _demo["cursor"] = (fx, fy)
        if acao == "descer":
            _demo["cliques"].append((fx, fy))
        return
    mon = monitor(indice)
    u32.SetCursorPos(int(mon["x"] + fx * (mon["w"] - 1)), int(mon["y"] + fy * (mon["h"] - 1)))
    desce, sobe = BOTOES.get(botao, BOTOES["esquerdo"])
    if acao == "descer":
        _enviar([_mouse(desce)])
    elif acao == "subir":
        _enviar([_mouse(sobe)])
    elif acao == "rolar":
        _enviar([_mouse(0x0800, int(delta))])
    elif acao == "rolar_lado":
        _enviar([_mouse(0x1000, int(delta))])


def digitar(texto):
    if DEMO:
        return
    entradas = []
    dados = texto.encode("utf-16-le")
    for i in range(0, len(dados), 2):
        unidade = int.from_bytes(dados[i:i + 2], "little")
        if unidade == 10:  # quebra de linha vira Enter
            entradas += [_tecla(0x0D), _tecla(0x0D, flags=0x0002)]
            continue
        if unidade == 13:
            continue
        entradas += [_tecla(scan=unidade, flags=0x0004), _tecla(scan=unidade, flags=0x0004 | 0x0002)]
    if entradas:
        _enviar(entradas)


def tecla_especial(nome, mods):
    if nome in TECLAS:
        vk = TECLAS[nome]
    elif len(nome) == 1 and nome.upper() in string.ascii_uppercase + string.digits:
        vk = ord(nome.upper())
    else:
        raise ValueError("Tecla desconhecida: " + nome)
    if DEMO:
        return
    mvk = [MODS[m] for m in mods if m in MODS and MODS[m] != vk]
    entradas = [_tecla(m) for m in mvk]
    entradas += [_tecla(vk), _tecla(vk, flags=0x0002)]
    entradas += [_tecla(m, flags=0x0002) for m in reversed(mvk)]
    _enviar(entradas)


def executar_entradas(comandos):
    """Executa, na ordem, uma lista de comandos de mouse e teclado vindos do navegador."""
    if not SESSAO_DISPONIVEL:
        raise RuntimeError("Controle remoto só funciona no Windows.")
    for c in comandos[:500]:
        tipo = c.get("t")
        if tipo == "mouse":
            comando_mouse(c.get("tela", 0), float(c["x"]), float(c["y"]), c.get("acao", "mover"),
                          c.get("botao", "esquerdo"), c.get("delta", 0))
        elif tipo == "texto":
            digitar(str(c.get("texto", "")))
        elif tipo == "tecla":
            tecla_especial(str(c["tecla"]), c.get("mods", []))


# --------------------------------------------------------------------------
# Área de transferência (copiar e colar)
# --------------------------------------------------------------------------

TRAVA_CLIP = threading.Lock()
_clip_demo = [""]

if WINDOWS:
    u32.OpenClipboard.argtypes = [HANDLE]
    u32.GetClipboardData.restype = HANDLE
    u32.GetClipboardData.argtypes = [wintypes.UINT]
    u32.SetClipboardData.restype = HANDLE
    u32.SetClipboardData.argtypes = [wintypes.UINT, HANDLE]
    k32.GlobalAlloc.restype = HANDLE
    k32.GlobalAlloc.argtypes = [wintypes.UINT, ctypes.c_size_t]
    k32.GlobalLock.restype = ctypes.c_void_p
    k32.GlobalLock.argtypes = [HANDLE]
    k32.GlobalUnlock.argtypes = [HANDLE]
    k32.GlobalFree.argtypes = [HANDLE]


def _abrir_clip():
    for _ in range(20):
        if u32.OpenClipboard(None):
            return
        time.sleep(0.05)
    raise RuntimeError("A área de transferência está ocupada por outro programa. Tente de novo.")


def ler_clip():
    if not WINDOWS:
        return _clip_demo[0]
    with TRAVA_CLIP:
        _abrir_clip()
        try:
            h = u32.GetClipboardData(13)  # CF_UNICODETEXT
            if not h:
                return ""
            p = k32.GlobalLock(h)
            if not p:
                return ""
            try:
                return ctypes.wstring_at(p)
            finally:
                k32.GlobalUnlock(h)
        finally:
            u32.CloseClipboard()


def escrever_clip(texto):
    if not WINDOWS:
        _clip_demo[0] = texto
        return
    dados = texto.replace("\r\n", "\n").replace("\n", "\r\n").encode("utf-16-le") + b"\x00\x00"
    with TRAVA_CLIP:
        h = k32.GlobalAlloc(0x0002, len(dados))  # GMEM_MOVEABLE
        p = k32.GlobalLock(h)
        ctypes.memmove(p, dados, len(dados))
        k32.GlobalUnlock(h)
        _abrir_clip()
        try:
            u32.EmptyClipboard()
            if not u32.SetClipboardData(13, h):
                k32.GlobalFree(h)
                raise RuntimeError("Não foi possível copiar para o notebook.")
        finally:
            u32.CloseClipboard()


# --------------------------------------------------------------------------
# Energia
# --------------------------------------------------------------------------

def energia(acao):
    import subprocess
    if not WINDOWS:
        raise RuntimeError("Só funciona no Windows.")
    sem_janela = 0x08000000
    comandos = {
        "reiniciar": ["shutdown", "/r", "/t", "10", "/c", "Reiniciado pelo Órbita"],
        "desligar": ["shutdown", "/s", "/t", "10", "/c", "Desligado pelo Órbita"],
        "cancelar": ["shutdown", "/a"],
        "suspender": ["rundll32.exe", "powrprof.dll,SetSuspendState", "0,1,0"],
    }
    if acao == "bloquear":
        u32.LockWorkStation()
        return
    if acao not in comandos:
        raise ValueError("Ação desconhecida.")
    subprocess.Popen(comandos[acao], creationflags=sem_janela)


# --------------------------------------------------------------------------
# Arquivos
# --------------------------------------------------------------------------

def listar(caminho):
    if not caminho:
        return {"caminho": "", "pai": None, "itens": [
            {"nome": u, "caminho": u, "pasta": True, "tamanho": None, "modificado": None} for u in unidades()]}
    caminho = os.path.abspath(caminho)
    if not os.path.isdir(caminho):
        raise FileNotFoundError("Pasta não encontrada.")
    itens = []
    with os.scandir(caminho) as it:
        for e in it:
            try:
                pasta = e.is_dir()
                st = e.stat()
                itens.append({"nome": e.name, "caminho": e.path, "pasta": pasta,
                              "tamanho": None if pasta else st.st_size, "modificado": int(st.st_mtime)})
            except OSError:
                continue
    itens.sort(key=lambda i: (not i["pasta"], i["nome"].lower()))
    pai = os.path.dirname(caminho)
    if pai == caminho:  # raiz de uma unidade
        pai = "" if WINDOWS else None
    return {"caminho": caminho, "pai": pai, "itens": itens}


def nome_livre(pasta, nome):
    nome = os.path.basename(nome.replace("\\", "/")).strip() or "arquivo"
    for ruim in '<>:"/\\|?*':
        nome = nome.replace(ruim, "_")
    destino = os.path.join(pasta, nome)
    base, ext = os.path.splitext(nome)
    n = 1
    while os.path.exists(destino):
        destino = os.path.join(pasta, f"{base} ({n}){ext}")
        n += 1
    return destino


# --------------------------------------------------------------------------
# Servidor web
# --------------------------------------------------------------------------

def agora_txt():
    return time.strftime("%H:%M:%S")


LOG = os.path.join(PASTA, "orbita.log")
TRAVA_LOG = threading.Lock()


def registrar(msg, na_tela=True):
    """Mostra na janela e guarda em orbita.log (com data), para saber o que aconteceu depois."""
    if na_tela:
        print(f"[{agora_txt()}] {msg}")
    try:
        with TRAVA_LOG:
            if os.path.exists(LOG) and os.path.getsize(LOG) > 1_000_000:
                os.replace(LOG, LOG + ".anterior")
            with open(LOG, "a", encoding="utf-8") as f:
                f.write(f"{time.strftime('%Y-%m-%d %H:%M:%S')}  {msg}\n")
    except OSError:
        pass


class Orbita(BaseHTTPRequestHandler):
    server_version = "Orbita/" + VERSAO
    protocol_version = "HTTP/1.1"  # conexão reaproveitada = sessão mais rápida
    cfg = {}

    def log_message(self, fmt, *args):
        pass  # silencioso; eventos importantes são impressos à parte

    # ---- utilidades
    def _token(self):
        for parte in self.headers.get("Cookie", "").split(";"):
            k, _, v = parte.strip().partition("=")
            if k == "orbita":
                return v
        return None

    def _logado(self):
        return sessao_valida(self._token())

    def _ip(self):
        """IP de quem está acessando. Atrás do Cloudflare Tunnel, toda conexão vem do próprio
        notebook; nesse caso o IP verdadeiro vem no cabeçalho CF-Connecting-IP."""
        ip = self.client_address[0]
        if ip.startswith("::ffff:"):
            ip = ip[7:]
        if ip in ("127.0.0.1", "::1"):
            real = self.headers.get("CF-Connecting-IP") or self.headers.get("X-Forwarded-For", "").split(",")[0]
            if real.strip():
                return real.strip()
        return ip

    def _https(self):
        return (self.headers.get("X-Forwarded-Proto", "").lower() == "https"
                or '"https"' in self.headers.get("CF-Visitor", ""))

    def end_headers(self):
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        super().end_headers()

    def _json(self, dados, codigo=200, extra=None):
        corpo = json.dumps(dados, ensure_ascii=False).encode("utf-8")
        self.send_response(codigo)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(corpo)))
        self.send_header("Cache-Control", "no-store")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        if codigo >= 400 and self.command == "POST":
            self.send_header("Connection", "close")
            self.close_connection = True
        self.end_headers()
        self.wfile.write(corpo)

    def _erro(self, msg, codigo=400):
        self._json({"erro": msg}, codigo)

    def _corpo_json(self):
        n = int(self.headers.get("Content-Length", 0) or 0)
        if n > 2_000_000:
            raise ValueError("Requisição grande demais.")
        return json.loads(self.rfile.read(n) or b"{}")

    def _query(self):
        return urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)

    def _rota(self):
        return urllib.parse.urlparse(self.path).path

    # ---- GET
    def do_GET(self):
        rota = self._rota()
        try:
            if rota == "/":
                with open(PAGINA, "rb") as f:
                    corpo = f.read()
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(corpo)))
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                self.wfile.write(corpo)
                return
            if rota == "/api/sessao":
                return self._json({"logado": self._logado()})
            if not self._logado():
                return self._erro("Faça login.", 401)
            q = self._query()
            pegar = lambda k, padrao: q.get(k, [padrao])[0]
            if rota == "/api/status":
                return self._json(status())
            if rota == "/api/arquivos":
                return self._json(listar(pegar("caminho", "")))
            if rota == "/api/baixar":
                return self._baixar(pegar("caminho", ""))
            if rota == "/api/monitores":
                return self._json({"telas": [m["nome"] for m in monitores()],
                                   "disponivel": SESSAO_DISPONIVEL})
            if rota == "/api/quadro":
                if not SESSAO_DISPONIVEL:
                    return self._erro("A sessão remota só funciona no Windows.", 501)
                cliente = pegar("cliente", "")[:40]
                completo = pegar("completo", "0") == "1"
                if completo:
                    registrar(f"Sessão remota aberta/atualizada por {self._ip()}")
                largura = max(320, min(3840, int(pegar("largura", "1280"))))
                return self._json(quadro(self._token(), cliente, int(pegar("tela", "0")), largura, completo))
            if rota == "/api/clip":
                return self._json({"texto": ler_clip()})
            self._erro("Não encontrado.", 404)
        except (FileNotFoundError, NotADirectoryError) as e:
            self._erro(str(e) or "Não encontrado.", 404)
        except PermissionError:
            self._erro("Sem permissão para acessar isso.", 403)
        except (ConnectionError, BrokenPipeError):
            self.close_connection = True
        except Exception as e:
            self._erro(str(e), 500)

    def _baixar(self, caminho):
        if not os.path.isfile(caminho):
            return self._erro("Arquivo não encontrado.", 404)
        tamanho = os.path.getsize(caminho)
        nome = os.path.basename(caminho)
        tipo = mimetypes.guess_type(nome)[0] or "application/octet-stream"
        self.send_response(200)
        self.send_header("Content-Type", tipo)
        self.send_header("Content-Length", str(tamanho))
        self.send_header("Content-Disposition",
                         "attachment; filename*=UTF-8''" + urllib.parse.quote(nome))
        self.end_headers()
        with open(caminho, "rb") as f:
            shutil.copyfileobj(f, self.wfile, 1024 * 1024)

    # ---- POST
    def do_POST(self):
        rota = self._rota()
        ip = self._ip()
        # cabeçalho próprio: impede que outros sites mandem comandos pelo seu navegador
        if self.headers.get("X-Orbita") != "1":
            return self._erro("Requisição recusada.", 403)
        try:
            if rota == "/api/login":
                falta = ip_bloqueado(ip)
                if falta:
                    return self._erro(f"Muitas tentativas erradas. Espere {(falta + 59) // 60} min.", 429)
                dados = self._corpo_json()
                with TRAVA_LOGIN:
                    time.sleep(0.4)
                    certa = senha_ok(self.cfg, str(dados.get("senha", "")))
                if certa:
                    limpar_falhas(ip)
                    token = nova_sessao()
                    seguro = "; Secure" if self._https() else ""
                    registrar(f"Login feito a partir de {ip}" + (" (pela internet)" if self._https() else ""))
                    return self._json({"ok": True}, extra={
                        "Set-Cookie": f"orbita={token}; Path=/; HttpOnly; SameSite=Strict; Max-Age={DURACAO_SESSAO}{seguro}"})
                registrar_falha(ip)
                registrar(f"Senha errada vinda de {ip}")
                return self._erro("Senha incorreta.", 401)
            if not self._logado():
                return self._erro("Faça login.", 401)
            if rota == "/api/sair":
                with TRAVA:
                    SESSOES.pop(self._token(), None)
                return self._json({"ok": True}, extra={"Set-Cookie": "orbita=; Path=/; Max-Age=0"})
            if rota == "/api/enviar":
                return self._receber_arquivo()
            dados = self._corpo_json()
            if rota == "/api/entrada":
                executar_entradas(dados.get("comandos", []))
                return self._json({"ok": True})
            if rota == "/api/clip":
                escrever_clip(str(dados.get("texto", "")))
                if dados.get("colar"):
                    executar_entradas([{"t": "tecla", "tecla": "v", "mods": ["ctrl"]}])
                return self._json({"ok": True})
            if rota == "/api/energia":
                acao = str(dados.get("acao", ""))
                registrar(f"Energia: {acao} (pedido por {ip})")
                energia(acao)
                return self._json({"ok": True})
            if rota == "/api/nova-pasta":
                pai = dados.get("caminho", "")
                if not os.path.isdir(pai):
                    return self._erro("Pasta de destino não existe.")
                os.makedirs(nome_livre(pai, dados.get("nome", "Nova pasta")))
                return self._json({"ok": True})
            self._erro("Não encontrado.", 404)
        except PermissionError:
            self._erro("Sem permissão para isso.", 403)
        except (ConnectionError, BrokenPipeError):
            self.close_connection = True
        except Exception as e:
            self._erro(str(e), 500)

    def _receber_arquivo(self):
        q = self._query()
        pasta = q.get("pasta", [""])[0]
        nome = q.get("nome", ["arquivo"])[0]
        if not os.path.isdir(pasta):
            return self._erro("Pasta de destino não existe.")
        restante = int(self.headers.get("Content-Length", 0) or 0)
        destino = nome_livre(pasta, nome)
        temp = destino + ".orbita-parcial"
        try:
            with open(temp, "wb") as f:
                while restante > 0:
                    pedaco = self.rfile.read(min(1024 * 1024, restante))
                    if not pedaco:
                        raise ConnectionError("Envio interrompido.")
                    f.write(pedaco)
                    restante -= len(pedaco)
            os.replace(temp, destino)
        except Exception:
            if os.path.exists(temp):
                os.remove(temp)
            raise
        registrar(f"Arquivo recebido: {destino}")
        return self._json({"ok": True, "salvo_em": destino})


# --------------------------------------------------------------------------
# Início
# --------------------------------------------------------------------------

class Silencioso:
    """Não enche a janela com erros de conexões que caíram no meio (comuns pela internet)."""

    def handle_error(self, request, client_address):
        tipo = sys.exc_info()[0]
        if tipo and issubclass(tipo, (ConnectionError, TimeoutError)):
            return
        import traceback
        registrar("ERRO numa requisição:\n" + traceback.format_exc(), na_tela=False)
        super().handle_error(request, client_address)


class ServidorSimples(Silencioso, ThreadingHTTPServer):
    pass


class ServidorDuplo(Silencioso, ThreadingHTTPServer):
    """Atende em IPv4 e IPv6 ao mesmo tempo (o cloudflared às vezes usa ::1 para 'localhost')."""
    address_family = socket.AF_INET6

    def server_bind(self):
        try:
            self.socket.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
        except (AttributeError, OSError):
            pass
        super().server_bind()


def ligar_servidor(porta):
    try:
        return ServidorDuplo(("::", porta), Orbita)
    except OSError as e:
        if getattr(e, "errno", None) in (98, 10048):  # porta em uso
            raise
        return ServidorSimples(("0.0.0.0", porta), Orbita)  # computador sem IPv6

def main():
    ap = argparse.ArgumentParser(description="Órbita — acesso remoto pelo navegador")
    ap.add_argument("--porta", type=int, help="porta do site (padrão 8080)")
    ap.add_argument("--trocar-senha", action="store_true", help="define uma nova senha")
    args = ap.parse_args()

    cfg = carregar_config()
    if args.porta:
        cfg["porta"] = args.porta
        salvar_config(cfg)
    if args.trocar_senha or not cfg.get("senha"):
        definir_senha(cfg)
    porta = int(cfg.get("porta", 8080))
    Orbita.cfg = cfg

    try:
        servidor = ligar_servidor(porta)
    except OSError:
        print(f"\nA porta {porta} já está em uso: o Órbita provavelmente já está aberto em outra janela.")
        print("Se não estiver, feche o outro programa ou rode com --porta 8090.")
        registrar(f"Não iniciou: porta {porta} em uso.", na_tela=False)
        sys.exit(3)
    servidor.daemon_threads = True
    manter_acordado(True)
    proteger_janela()
    registrar(f"Órbita {VERSAO} iniciado na porta {porta}" + (" (administrador)" if e_admin() else ""), na_tela=False)

    print("=" * 60)
    print(f"  ÓRBITA {VERSAO} está no ar!  (não feche esta janela)")
    print("=" * 60)
    if e_admin():
        print("  Modo: ADMINISTRADOR (consegue mexer em janelas de administrador)")
    else:
        print("  Modo: normal (para mais poder, use INICIAR-COMO-ADMIN.bat)")
    if DEMO:
        print("  MODO DEMONSTRAÇÃO: a tela é simulada.")
    print("-" * 60)
    print(f"  {'Neste notebook:':<30}http://localhost:{porta}")
    for ip in ips_locais():
        print(f"  {tipo_ip(ip) + ':':<30}http://{ip}:{porta}")
    print("-" * 60)
    print("  O notebook não vai entrar em suspensão enquanto isto estiver aberto.")
    print("  Para desligar o Órbita, feche esta janela.")
    print("  Se ele parar por algum motivo, volta sozinho em 5 segundos.")
    print("=" * 60)
    try:
        servidor.serve_forever()
    except KeyboardInterrupt:
        registrar("Desligado com Ctrl+C.")
    except BaseException:
        import traceback
        registrar("O Órbita parou por um erro:\n" + traceback.format_exc())
        raise
    finally:
        manter_acordado(False)
        servidor.server_close()
        print("Órbita desligado.")


if __name__ == "__main__":
    main()
