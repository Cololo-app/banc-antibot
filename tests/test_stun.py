"""Serveur STUN : codage (vecteur de la RFC 5769) et échanges réels sur la boucle locale."""
from tests import outils  # noqa: F401 — réglages avant banc.*

import asyncio
import struct
import unittest

from banc import stun

TRANSACTION = bytes.fromhex("b7e7a701bc34d686fa87dfae")


def demande(type_, *attributs, transaction=TRANSACTION):
    corps = b"".join(attributs)
    return struct.pack("!HHI", type_, len(corps), stun.COOKIE) + transaction + corps


class Codage(unittest.TestCase):
    def test_xor_mapped_address_rfc5769(self):
        # Réponse d'exemple IPv4 de la RFC 5769 : 192.0.2.1, port 32853.
        self.assertEqual(stun.adresse_xor("192.0.2.1", 32853, TRANSACTION), bytes.fromhex("0001a147e112a643"))

    def test_messages_invalides(self):
        self.assertIsNone(stun.lire_message(b"GET / HTTP/1.1\r\n\r\n"))
        self.assertIsNone(stun.lire_message(demande(stun.BINDING)[:10]))
        self.assertIsNone(stun.lire_message(b"\x80" + demande(stun.BINDING)[1:]))
        mauvais_cookie = bytearray(demande(stun.BINDING))
        mauvais_cookie[4] ^= 1
        self.assertIsNone(stun.lire_message(bytes(mauvais_cookie)))

    def test_attribut_complete_a_quatre_octets(self):
        type_, transaction, attributs = stun.lire_message(demande(stun.ALLOCATE, stun.attribut(stun.USERNAME, b"abcde")))
        self.assertEqual((type_, transaction, attributs[stun.USERNAME]), (stun.ALLOCATE, TRANSACTION, b"abcde"))


class AdressesLocales(unittest.TestCase):
    def test_machine_du_banc(self):
        self.assertTrue(stun.est_locale("127.0.0.1"))
        self.assertFalse(stun.est_locale("203.0.113.77"))


class Echanges(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.notes = []
        self.transport, self.serveur = await stun.ouvrir("127.0.0.1:0", lambda *a: self.notes.append(a))
        self.port = self.transport.get_extra_info("sockname")[1]

    async def asyncTearDown(self):
        self.transport.close()

    async def echanger(self, *messages):
        recus = asyncio.Queue()

        class Client(asyncio.DatagramProtocol):
            def datagram_received(self, data, addr):
                recus.put_nowait(data)

        boucle = asyncio.get_running_loop()
        t, _ = await boucle.create_datagram_endpoint(Client, remote_addr=("127.0.0.1", self.port))
        try:
            for m in messages:
                t.sendto(m)
            reponses = []
            for _ in messages:
                try:
                    reponses.append(await asyncio.wait_for(recus.get(), 0.5))
                except asyncio.TimeoutError:
                    break
            return reponses, t.get_extra_info("sockname")
        finally:
            t.close()

    async def test_binding(self):
        (r,), (ip, port) = await self.echanger(demande(stun.BINDING))
        type_, transaction, attributs = stun.lire_message(r)
        self.assertEqual((type_, transaction), (stun.BINDING_OK, TRANSACTION))
        # Réponse leurre : vrai port (pour rapprocher la demande du candidat), adresse réservée.
        self.assertEqual(attributs[stun.XOR_MAPPED], stun.adresse_xor(stun.LEURRE, port, TRANSACTION))
        self.assertEqual(self.serveur.sources_recentes({port}, 0), [(ip, port)])
        self.assertLessEqual(len(r), 40)

    async def test_allocate_note_le_passage_sans_rien_relayer(self):
        ident = "20261217-211038-3205ba"
        (r1,), _ = await self.echanger(demande(stun.ALLOCATE))
        self.assertEqual(stun.lire_message(r1)[2][stun.ERROR_CODE][2:4], bytes([4, 1]))
        (r2,), (ip, port) = await self.echanger(demande(stun.ALLOCATE, stun.attribut(stun.USERNAME, ident.encode())))
        self.assertEqual(stun.lire_message(r2)[2][stun.ERROR_CODE][2:4], bytes([4, 86]))
        self.assertEqual(self.notes, [(ident, ip, port)])

    async def test_nom_inconnu_et_paquet_invalide(self):
        await self.echanger(demande(stun.ALLOCATE, stun.attribut(stun.USERNAME, b"n'importe quoi")))
        self.assertEqual(self.notes, [])
        reponses, _ = await self.echanger(b"pas du STUN")
        self.assertEqual(reponses, [])

    async def test_limite_par_adresse(self):
        reponses, _ = await self.echanger(*[demande(stun.BINDING)] * 30)
        self.assertEqual(len(reponses), stun.LIMITE_PAR_SECONDE)


if __name__ == "__main__":
    unittest.main()
