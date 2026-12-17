"""Notre serveur STUN : d'où part l'UDP du navigateur, et répète-t-il fidèlement ce qu'on lui dit ?

Deux questions auxquelles les STUN publics ne répondent pas :
- d'où part vraiment l'UDP ? L'adresse source du paquet reçu fait foi ; elle est rattachée au
  passage par une demande Allocate (URL « turn: » dans la page) dont le nom d'utilisateur est
  l'identifiant du passage. On la refuse ensuite (486) : rien n'est jamais relayé ;
- le navigateur réécrit-il les adresses WebRTC qu'il annonce (Camoucat sait y mettre l'IP du
  proxy) ? On répond aux demandes Binding par une ADRESSE LEURRE, réservée à la documentation :
  un navigateur honnête annonce ce leurre, un navigateur qui réécrit se trahit.

Un paquet venu de la machine du banc elle-même ne prouve pas une fuite : un navigateur lancé ici
joint cette adresse en direct, sans passer par son proxy (constaté avec Camoucat le 17/12/2026).

Garde-fous : réponses d'environ 30 à 70 octets (pas d'amplification utile), au plus
LIMITE_PAR_SECONDE réponses par adresse et par seconde, paquets invalides ignorés.
"""

from __future__ import annotations

import asyncio
import ipaddress
import logging
import re
import secrets
import socket
import struct
import time
from collections import OrderedDict, deque
from typing import Callable, Optional

log = logging.getLogger("banc.stun")

COOKIE = 0x2112A442
BINDING, ALLOCATE = 0x0001, 0x0003
BINDING_OK, ALLOCATE_ERREUR = 0x0101, 0x0113
USERNAME, ERROR_CODE, REALM, NONCE, XOR_MAPPED = 0x0006, 0x0009, 0x0014, 0x0015, 0x0020
LIMITE_PAR_SECONDE = 20
LEURRE = "203.0.113.77"                          # TEST-NET-3 : jamais attribuée sur Internet
ID_PASSAGE = re.compile(r"^\d{8}-\d{6}-[0-9a-f]{6}$")


def est_locale(ip: str, _cache: dict[str, bool] = {}) -> bool:
    """Cette adresse est-elle celle de la machine du banc ? (on ne peut lier une socket qu'à ses adresses)"""
    if ip not in _cache:
        famille = socket.AF_INET6 if ":" in ip else socket.AF_INET
        try:
            with socket.socket(famille, socket.SOCK_DGRAM) as s:
                s.bind((ip, 0))
            _cache[ip] = True
        except OSError:
            _cache[ip] = False
    return _cache[ip]


def lire_message(d: bytes) -> Optional[tuple[int, bytes, dict[int, bytes]]]:
    """(type, transaction, attributs) d'une demande STUN valide, sinon None."""
    if not 20 <= len(d) <= 1200 or d[0] & 0xC0:
        return None
    type_, longueur, cookie = struct.unpack("!HHI", d[:8])
    if cookie != COOKIE or longueur % 4 or 20 + longueur > len(d):
        return None
    attributs: dict[int, bytes] = {}
    i, fin = 20, 20 + longueur
    while i + 4 <= fin:
        t, n = struct.unpack("!HH", d[i:i + 4])
        valeur = d[i + 4:i + 4 + n]
        if len(valeur) != n or i + 4 + n > fin:
            return None
        attributs.setdefault(t, valeur)
        i += 4 + n + (-n % 4)
    return type_, d[8:20], attributs


def attribut(type_: int, valeur: bytes) -> bytes:
    return struct.pack("!HH", type_, len(valeur)) + valeur + b"\0" * (-len(valeur) % 4)


def adresse_xor(ip: str, port: int, transaction: bytes) -> bytes:
    a = ipaddress.ip_address(ip)
    masque = struct.pack("!I", COOKIE) + transaction
    octets = bytes(x ^ y for x, y in zip(a.packed, masque))
    return struct.pack("!BBH", 0, 1 if a.version == 4 else 2, port ^ (COOKIE >> 16)) + octets


def reponse(type_: int, transaction: bytes, *attributs: bytes) -> bytes:
    corps = b"".join(attributs)
    return struct.pack("!HHI", type_, len(corps), COOKIE) + transaction + corps


def erreur(code: int, motif: str) -> bytes:
    return attribut(ERROR_CODE, struct.pack("!HBB", 0, code // 100, code % 100) + motif.encode())


class ServeurSTUN(asyncio.DatagramProtocol):
    def __init__(self, noter: Callable[[str, str, int], None]) -> None:
        self.noter = noter                       # (identifiant du passage, IP source, port source)
        self.transport: Optional[asyncio.DatagramTransport] = None
        self.recents: deque[tuple[float, str, int]] = deque(maxlen=2000)    # demandes Binding
        self._debit: OrderedDict[str, list[float]] = OrderedDict()
        self._nonce = secrets.token_hex(8).encode()
        self.recues = 0

    def connection_made(self, transport) -> None:
        self.transport = transport

    def _trop(self, ip: str) -> bool:
        t = time.monotonic()
        instants = self._debit.setdefault(ip, [])
        self._debit.move_to_end(ip)
        while len(self._debit) > 5000:
            self._debit.popitem(last=False)
        instants[:] = [x for x in instants if t - x < 1]
        if len(instants) >= LIMITE_PAR_SECONDE:
            return True
        instants.append(t)
        return False

    def datagram_received(self, data: bytes, addr) -> None:
        ip, port = addr[0], addr[1]
        message = lire_message(data)
        if message is None or self._trop(ip):
            return
        type_, transaction, attributs = message
        self.recues += 1
        if type_ == BINDING:
            self.recents.append((time.time(), ip, port))
            sortie = reponse(BINDING_OK, transaction, attribut(XOR_MAPPED, adresse_xor(LEURRE, port, transaction)))
        elif type_ == ALLOCATE:
            nom = attributs.get(USERNAME)
            if nom is None:
                sortie = reponse(ALLOCATE_ERREUR, transaction, erreur(401, "Unauthorized"),
                                 attribut(REALM, b"banc"), attribut(NONCE, self._nonce))
            else:
                ident = nom.decode("utf-8", "replace")
                if ID_PASSAGE.match(ident):
                    self.noter(ident, ip, port)
                sortie = reponse(ALLOCATE_ERREUR, transaction, erreur(486, "Allocation Quota Reached"))
        else:
            return
        if self.transport:
            self.transport.sendto(sortie, addr)

    def sources_recentes(self, ports: set[int], depuis: float) -> list[tuple[str, int]]:
        """Adresses sources des demandes Binding récentes venues d'un de ces ports."""
        vues = [(ip, port) for t, ip, port in self.recents if t >= depuis and port in ports]
        return list(dict.fromkeys(vues))


async def ouvrir(adresse: str, noter: Callable[[str, str, int], None]) -> tuple[asyncio.DatagramTransport, ServeurSTUN]:
    hote, _, port = adresse.rpartition(":")
    boucle = asyncio.get_running_loop()
    transport, serveur = await boucle.create_datagram_endpoint(lambda: ServeurSTUN(noter), local_addr=(hote, int(port)))
    log.info("STUN en écoute sur %s:%s (udp)", hote, port)
    return transport, serveur
