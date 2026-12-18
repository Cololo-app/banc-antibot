"""Fabrique les fichiers témoins du critère H10 (ressources chargées comme un navigateur).

    python3 -m venv /tmp/v && /tmp/v/bin/pip install fonttools
    /tmp/v/bin/python deploy/fabriquer-temoins.py

Le service n'a pas besoin de fontTools : il sert les fichiers déjà fabriqués, rangés dans
banc/temoins/ et versionnés dans git. On ne relance ce script que pour les changer.

- police.woff : police « Banc Temoin », dessinée ici (aucune licence de police tierce), avec
  une seule coche (U+2713). La page l'applique au titre, avec repli sur la police système :
  le navigateur la télécharge pour savoir quels caractères elle couvre, sans rien changer à
  l'affichage.
- image.png : la pastille verte du titre (32 × 32), écrite sans bibliothèque d'images.
"""

from __future__ import annotations

import math
import struct
import zlib
from pathlib import Path

DOSSIER = Path(__file__).resolve().parent.parent / "banc" / "temoins"


# --------------------------------------------------------------------------------------------
# Image : pastille verte et coche blanche, lissée par suréchantillonnage
# --------------------------------------------------------------------------------------------
def _distance_segment(px: float, py: float, ax: float, ay: float, bx: float, by: float) -> float:
    dx, dy = bx - ax, by - ay
    t = max(0.0, min(1.0, ((px - ax) * dx + (py - ay) * dy) / (dx * dx + dy * dy)))
    return math.hypot(px - (ax + t * dx), py - (ay + t * dy))


def pastille(taille: int = 32, echantillons: int = 4) -> bytes:
    vert = (26, 127, 55)
    coche = ((9.0, 16.6), (14.0, 21.5), (23.5, 11.0))
    lignes = []
    for y in range(taille):
        ligne = bytearray()
        for x in range(taille):
            disque = trait = 0
            for sy in range(echantillons):
                for sx in range(echantillons):
                    px = x + (sx + 0.5) / echantillons
                    py = y + (sy + 0.5) / echantillons
                    if math.hypot(px - taille / 2, py - taille / 2) <= taille / 2 - 0.5:
                        disque += 1
                        if min(_distance_segment(px, py, *coche[i], *coche[i + 1]) for i in range(2)) <= 1.7:
                            trait += 1
            n = echantillons * echantillons
            alpha = disque / n
            blanc = trait / disque if disque else 0
            couleur = [round(c + (255 - c) * blanc) for c in vert]
            ligne += bytes(couleur + [round(alpha * 255)])
        lignes.append(bytes(ligne))

    def morceau(type_: bytes, donnees: bytes) -> bytes:
        return struct.pack("!I", len(donnees)) + type_ + donnees + struct.pack("!I", zlib.crc32(type_ + donnees))

    brut = b"".join(b"\x00" + ligne for ligne in lignes)
    return (b"\x89PNG\r\n\x1a\n" + morceau(b"IHDR", struct.pack("!IIBBBBB", taille, taille, 8, 6, 0, 0, 0))
            + morceau(b"IDAT", zlib.compress(brut, 9)) + morceau(b"IEND", b""))


# --------------------------------------------------------------------------------------------
# Police : « Banc Temoin », une coche et une espace
# --------------------------------------------------------------------------------------------
def police() -> bytes:
    import io

    from fontTools.fontBuilder import FontBuilder
    from fontTools.pens.ttGlyphPen import TTGlyphPen

    def polygone(points):
        stylo = TTGlyphPen(None)
        stylo.moveTo(points[0])
        for point in points[1:]:
            stylo.lineTo(point)
        stylo.closePath()
        return stylo.glyph()

    def vide():
        return TTGlyphPen(None).glyph()

    fb = FontBuilder(1000, isTTF=True)
    fb.setupGlyphOrder([".notdef", "space", "check"])
    fb.setupCharacterMap({0x20: "space", 0x2713: "check"})
    glyphes = {
        ".notdef": polygone([(50, 0), (50, 700), (550, 700), (550, 0)]),
        "space": vide(),
        "check": polygone([(80, 360), (180, 460), (320, 300), (640, 700), (740, 610), (320, 80)]),
    }
    fb.setupGlyf(glyphes)
    chasses = {".notdef": 600, "space": 300, "check": 820}
    table = fb.font["glyf"]
    fb.setupHorizontalMetrics({nom: (chasse, getattr(table[nom], "xMin", 0)) for nom, chasse in chasses.items()})
    fb.setupHorizontalHeader(ascent=800, descent=-200)
    fb.setupNameTable({"familyName": "Banc Temoin", "styleName": "Regular",
                       "copyright": "Banc anti-bot, police d'essai dessinée pour le banc"})
    fb.setupOS2(sTypoAscender=800, sTypoDescender=-200, usWinAscent=800, usWinDescent=200)
    fb.setupPost()
    fb.font.flavor = "woff"
    sortie = io.BytesIO()
    fb.save(sortie)
    return sortie.getvalue()


def main() -> None:
    DOSSIER.mkdir(parents=True, exist_ok=True)
    (DOSSIER / "image.png").write_bytes(pastille())
    (DOSSIER / "police.woff").write_bytes(police())
    for f in sorted(DOSSIER.iterdir()):
        print(f"{f.relative_to(DOSSIER.parent.parent)} : {f.stat().st_size} octets")


if __name__ == "__main__":
    main()
