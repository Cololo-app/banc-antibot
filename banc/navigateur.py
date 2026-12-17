"""Décodage d'un User-Agent : navigateur, moteur, système, appareil (comme l'outil de Proxidize).

Ordre de détection repris de Proxidize : Edg/, OPR/, SamsungBrowser/, Firefox/, CriOS/, Chrome/,
puis les jetons génériques. Tout navigateur sur iOS tourne sur WebKit, quel que soit son nom.
Les valeurs attendues (plateforme, oscpu, vendor, productSub) servent aux règles de cohérence.
"""

from __future__ import annotations

import re
from typing import Any, Optional

ROBOTS = re.compile(
    r"bot\b|crawl|spider|slurp|curl/|wget/|python-requests|python-httpx|python-urllib|aiohttp|"
    r"go-http-client|java/|okhttp|libwww|scrapy|httpclient|headlesschrome|phantomjs|selenium|"
    r"puppeteer|playwright|electron/", re.I)
APPLIS = (("FBAN", "Facebook"), ("FBAV", "Facebook"), ("Instagram", "Instagram"), ("MicroMessenger", "WeChat"),
          ("Line/", "LINE"), ("musical_ly", "TikTok"), ("BytedanceWebview", "TikTok"), ("Twitter", "Twitter/X"),
          ("Snapchat", "Snapchat"))


def _version(motif: str, ua: str) -> Optional[str]:
    m = re.search(motif, ua)
    return m.group(1) if m else None


def decoder(ua: Optional[str]) -> dict[str, Any]:
    ua = ua or ""
    d: dict[str, Any] = {"brut": ua, "navigateur": None, "version": None, "moteur": None,
                         "version_moteur": None, "systeme": None, "version_systeme": None,
                         "appareil": None, "appli": None, "robot": bool(ROBOTS.search(ua)) or not ua}
    ios = bool(re.search(r"iPhone|iPad|iPod", ua))

    for motif, nom in ((r"Edg(?:e|A|iOS)?/([\d.]+)", "Edge"), (r"OPR/([\d.]+)", "Opera"),
                       (r"SamsungBrowser/([\d.]+)", "Samsung Internet"), (r"Firefox/([\d.]+)", "Firefox"),
                       (r"FxiOS/([\d.]+)", "Firefox"), (r"CriOS/([\d.]+)", "Chrome"),
                       (r"HeadlessChrome/([\d.]+)", "Chrome headless"), (r"Chrome/([\d.]+)", "Chrome"),
                       (r"Version/([\d.]+).*Safari/", "Safari"), (r"curl/([\d.]+)", "curl"),
                       (r"python-requests/([\d.]+)", "python-requests"), (r"python-httpx/([\d.]+)", "httpx")):
        v = _version(motif, ua)
        if v:
            d["navigateur"], d["version"] = nom, v
            break

    if ios or (d["navigateur"] == "Safari"):
        d["moteur"], d["version_moteur"] = "WebKit", _version(r"AppleWebKit/([\d.]+)", ua)
    elif d["navigateur"] == "Firefox":
        d["moteur"], d["version_moteur"] = "Gecko", _version(r"rv:([\d.]+)", ua)
    elif d["navigateur"] in ("Chrome", "Chrome headless", "Edge", "Opera", "Samsung Internet"):
        d["moteur"], d["version_moteur"] = "Blink", _version(r"Chrome/([\d.]+)", ua)
    elif "Trident/" in ua:
        d["moteur"], d["version_moteur"] = "Trident", _version(r"Trident/([\d.]+)", ua)

    if "Windows" in ua:
        nt = _version(r"Windows NT ([\d.]+)", ua)
        d["systeme"] = "Windows"
        d["version_systeme"] = {"10.0": "10 ou 11", "6.3": "8.1", "6.2": "8", "6.1": "7"}.get(nt or "", nt)
    elif ios:
        d["systeme"] = "iPadOS" if "iPad" in ua else "iOS"
        d["version_systeme"] = (_version(r"OS ([\d_]+) like Mac", ua) or "").replace("_", ".") or None
    elif "Android" in ua:
        d["systeme"], d["version_systeme"] = "Android", _version(r"Android ([\d.]+)", ua)
    elif "Mac OS X" in ua:
        d["systeme"] = "macOS"
        d["version_systeme"] = (_version(r"Mac OS X ([\d_.]+)", ua) or "").replace("_", ".") or None
    elif "CrOS" in ua:
        d["systeme"] = "ChromeOS"
    elif "Linux" in ua or "X11" in ua:
        d["systeme"] = "Linux"

    if d["robot"] and d["navigateur"] not in ("Chrome headless",) and d["moteur"] is None:
        d["appareil"] = "robot"
    elif "iPad" in ua or ("Android" in ua and "Mobile" not in ua):
        d["appareil"] = "tablette"
    elif re.search(r"Mobile|iPhone|iPod", ua):
        d["appareil"] = "mobile"
    else:
        d["appareil"] = "bureau"
    d["appli"] = next((nom for jeton, nom in APPLIS if jeton in ua), None)
    return d


def majeure(version: Optional[str]) -> Optional[int]:
    try:
        return int(str(version).split(".")[0])
    except (TypeError, ValueError):
        return None


# Ce qu'un navigateur honnête rend en JavaScript pour un système donné.
PLATEFORMES = {
    "Windows": ("Win32",),
    "macOS": ("MacIntel",),
    "Linux": ("Linux x86_64", "Linux aarch64", "Linux i686", "Linux armv7l", "Linux armv8l"),
    "Android": ("Linux armv8l", "Linux aarch64", "Linux armv7l", "Linux armv81", "Linux x86_64", "Linux i686"),
    "iOS": ("iPhone", "iPod"),
    "iPadOS": ("iPad", "MacIntel"),
    "ChromeOS": ("Linux x86_64", "Linux aarch64", "Linux armv7l"),
}
OSCPU_FIREFOX = {"Windows": r"^Windows NT [\d.]+(; (Win64; x64|WOW64))?$", "macOS": r"^Intel Mac OS X [\d.]+$",
                 "Linux": r"^Linux (x86_64|aarch64|i686|armv7l)$"}
VENDORS = {"Gecko": ("",), "Blink": ("Google Inc.",), "WebKit": ("Apple Computer, Inc.",)}
PRODUCT_SUB = {"Gecko": "20100101", "Blink": "20030107", "WebKit": "20030107"}
PLATEFORMES_CH = {"Windows": "Windows", "macOS": "macOS", "Linux": "Linux", "Android": "Android",
                  "ChromeOS": "Chrome OS"}
