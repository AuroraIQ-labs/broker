#
# Copyright (c) 2022 Virtual Cable S.L.
# All rights reserved.
#
# Redistribution and use in source and binary forms, with or without modification,
# are permitted provided that the following conditions are met:
#
#    * Redistributions of source code must retain the above copyright notice,
#      this list of conditions and the following disclaimer.
#    * Redistributions in binary form must reproduce the above copyright notice,
#      this list of conditions and the following disclaimer in the documentation
#      and/or other materials provided with the distribution.
#    * Neither the name of Virtual Cable S.L. nor the names of its contributors
#      may be used to endorse or promote products derived from this software
#      without specific prior written permission.
#
# THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS"
# AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
# IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
# DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE
# FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
# DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR
# SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER
# CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY,
# OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
# OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

"""
Author: Adolfo Gómez, dkmaster at dkmon dot com
"""

import datetime
import uuid as uuid_type
import typing
import base64

from django.conf import settings

from uds.core import types
from uds.core import consts
from uds.core.managers import crypto
from uds.core.types.crypto import TunnelMaterial

from ...utils.test import UDSTestCase

TEST_STRING = "abcdefghijklπερισσότεροήλιγότερομεγάλοκείμενογιαχαρακτήρεςmnopqrstuvwxyz或多或少的字符长文本ABCD"
CRYPTED_STRING = (
    b"H\x85\xedtL\xca6\x8cmv4D\x1b\xbe-/4\xfc\xa8\xe9\x08\x96\x9dON\x7f\x94"
    b"\x11`\x91(0JkC\xd6\xab\xe4\x95\xe3\x84\xd3\xd4\x10\xdeJm\x17\xb7O\x10T"
    b'\xc9"j{\xf3\xc5\xa5\xd1R\xc5\x0c\xe4!_\x03\x1elQ2\x8d3\x17\r\x84\xc0>'
    b"\x92z2.\xf81=\xed\xf6z\xc6\x057\xe1\xb8\x7f\xc6\xc2\x14>\x10\xa4\xec\x85"
    b"3pdux\xbbB\xc8\xe7\x8f\x96\xc3\x9f\x07\xaa\x13\xf1\x0c\x7f\xf2\xe0d\x99"
    b"\x12\xc6s\xa5\xd9^\xd2\xbb|=\x93=\xfb\xab>w\x04\x9cti\xb9\xcf@\\\xd5\x1c"
    b"\xd9\x90\x04Y\x82 \xb5\xa2\xf1"
)

UDSK = crypto.UDSK  # Store original UDSK


class CryptoManagerTest(UDSTestCase):
    manager = crypto.CryptoManager.manager()
    _oldUDSK: bytes

    @typing.override
    def setUp(self) -> None:
        # Override UDSK
        crypto.UDSK = b"1234567890123456"  # type: ignore  # UDSK is final,
        return super().setUp()

    @typing.override
    def tearDown(self) -> None:
        crypto.UDSK = UDSK  # type: ignore  # UDSK is final,
        return super().tearDown()

    def test_rsa(self) -> None:
        testStr = "Test string"
        cryptStr = self.manager.encrypt(testStr)

        self.assertIsInstance(cryptStr, str, "Crypted string is not unicode")

        decryptStr = self.manager.decrypt(cryptStr)

        self.assertIsInstance(decryptStr, str, "Decrypted string is not unicode")
        self.assertEqual(
            decryptStr,
            testStr,
            f"Decrypted test string failed!: {decryptStr} vs {testStr}",
        )

    def test_xor(self) -> None:
        testStr1a = (
            'Test String more or less with strange chars €@"áéöüìùòàäñÑ@æßðđŋħ←↓→þøŧ¶€ł@łĸµn”“«»“”nµłĸŋđðßææ@ł€¶ŧ←↓→øþ'
        )
        testStr1b = "Test String 2 with some ł€¶ŧ←↓→øþ"

        testStr2a = "xor string chasquera"
        testStr2b = "xor string chasquera #~½¬æßð"

        for s1 in (testStr1a, testStr1b):
            for s2 in (testStr2a, testStr2b):
                xor = self.manager.xor(s1, s2)
                self.assertIsInstance(xor, bytes, "Returned xor string is not bytes")
                xorxor = self.manager.xor(xor, s2)
                self.assertEqual(xorxor.decode("utf-8"), s1)

    def test_symcrypt(self) -> None:
        testStr1a = (
            'Test String more or less with strange chars €@"áéöüìùòàäñÑ@æßðđŋħ←↓→þøŧ¶€ł@łĸµn”“«»“”nµłĸŋđðßææ@ł€¶ŧ←↓→øþ'
        )
        testStr1b = "Test String 2 with some ł€¶ŧ←↓→øþ"

        testStr2a = "xor string chasquera"
        testStr2b = "xor string chasquera #~½¬æßð"

        for s1 in (testStr1a, testStr1b):
            for s2 in (testStr2a, testStr2b):
                sym = self.manager.symmetric_encrypt(s1, s2)
                self.assertIsInstance(sym, bytes, "Returned xor string is not bytes")
                symd = self.manager.symmetric_decrypt(sym, s2)
                self.assertEqual(symd, s1)

    def test_encrypt_password_roundtrip(self) -> None:
        password = "sup3r-s3cret-p@ss"
        encrypted = self.manager.encrypt_password(password)
        self.assertIsInstance(encrypted, str)
        self.assertEqual(self.manager.decrypt_password(encrypted), password)

    def test_encrypt_password_empty(self) -> None:
        # An empty password still yields a full secure payload (3 magic + 16
        # IV + 16 ciphertext = 35 bytes), so the ``> 20`` length guard in
        # ``decrypt_password`` always holds for the new format.
        encrypted = self.manager.encrypt_password("")
        data = base64.b64decode(encrypted)
        self.assertGreater(len(data), 20)
        self.assertEqual(self.manager.decrypt_password(encrypted), "")

    def test_encrypt_password_random_iv(self) -> None:
        # The same password must never produce the same stored value, so a
        # leaked value cannot be correlated across components.
        password = "same-password-for-every-component"
        first = self.manager.encrypt_password(password)
        second = self.manager.encrypt_password(password)
        self.assertNotEqual(first, second)
        self.assertEqual(self.manager.decrypt_password(first), password)
        self.assertEqual(self.manager.decrypt_password(second), password)

    def test_encrypt_password_new_format(self) -> None:
        # New format is base64(MAGIC + IV(16) + ciphertext): it must start
        # with the magic marker and be well over 20 bytes once decoded.
        encrypted = self.manager.encrypt_password("any-password")
        data = base64.b64decode(encrypted)
        self.assertTrue(data.startswith(consts.security.PASSWORD_ENCRYPTION_MAGIC))
        self.assertGreater(len(data), 20)

    def test_decrypt_password_legacy_compat(self) -> None:
        # Values stored with the legacy format (fixed IV, no magic) must keep
        # loading through the new decoder. Built with the current overridden
        # UDSK so the key matches the one decrypt_password will use.
        legacy = self.manager.aes256_cbc_encrypt(b"legacy-password", crypto.UDSK, True).decode()
        self.assertEqual(self.manager.decrypt_password(legacy), "legacy-password")

    def test_decrypt_password_plaintext_passthrough(self) -> None:
        # Passwords migrated from plaintext storage (never encrypted) must be
        # returned unchanged.
        plaintext = "Migrated p@ssword!"
        self.assertEqual(self.manager.decrypt_password(plaintext), plaintext)

    def test_certs(self) -> None:
        # Right now, only tests that these methods do not fails
        self.manager.load_private_key(settings.RSA_KEY)

        self.manager.load_certificate(settings.CERTIFICATE)
        self.manager.load_certificate(settings.CERTIFICATE.encode("utf8"))

    def test_hash(self) -> None:
        testStr = "Test String for hash"
        # knownHashValue = '4e1311c1378993b34430988f4836b8e6b8beb219'

        for _ in (testStr, testStr.encode("utf-8")):
            hashValue = self.manager.hash(testStr)
            self.assertIsInstance(hashValue, str, "Returned hash must be an string")

    def test_uuid(self) -> None:
        uuid = self.manager.uuid()
        # Ensure is an string
        self.assertIsInstance(uuid, str)
        # Ensure is lowercase
        self.assertEqual(uuid, uuid.lower())
        # Ensure is a valid uuid
        uuid_type.UUID(uuid)

        for o in (
            (1, "47c69004-5f4c-5266-b93d-747b318e2d3f"),
            (1.1, "dfdae060-00a9-5e8d-9a28-3b77b8af18eb"),
            ("Test String", "dce56818-2231-5d0f-abd3-73b3b8c1c7ee"),
            (
                datetime.datetime(2014, 9, 15, 17, 2, 12),  # ruff: ignore[DTZ001]
                "a42521d7-2b2f-5767-992c-482aef05b25c",
            ),
        ):
            uuid = self.manager.uuid(o[0])
            self.assertIsInstance(uuid, str, "Returned uuid must be an string")
            self.assertEqual(uuid, o[1])
            # Ensure is lowercase
            self.assertEqual(uuid, uuid.lower())
            # Ensure is a valid uuid
            uuid_type.UUID(uuid)

    def test_fast_crypt(self) -> None:
        # Fast crypt uses random padding text, so the last block can be different
        self.assertEqual(self.manager.fast_crypt(TEST_STRING.encode())[:-16], CRYPTED_STRING[:-16])

    def test_fast_decrypt(self) -> None:
        self.assertEqual(self.manager.fast_decrypt(CRYPTED_STRING).decode(), TEST_STRING)

    def test_kem_module(self) -> None:
        pub_key_b64, priv_key_b64 = crypto.kem.generate_keypair()

        # ML-KEM-1024 wire sizes (FIPS 203); the client and tunnel-server
        # must use the same parameter set.
        self.assertEqual(len(base64.b64decode(pub_key_b64)), 1568)
        self.assertEqual(len(base64.b64decode(priv_key_b64)), 3168)

        shared_secret_enc, ciphertext = crypto.kem.encrypt(pub_key_b64)
        self.assertEqual(len(ciphertext), 1568)

        shared_secret_dec = crypto.kem.decrypt(priv_key_b64, ciphertext)

        self.assertEqual(
            shared_secret_enc,
            shared_secret_dec,
            "KEM shared secrets do not match!",
        )

    def test_derive_tunnel_material(self) -> None:
        shared_secret = b"\x01" * 32
        ticket_id = b"\x41" * 48
        material = self.manager.derive_tunnel_material(shared_secret, ticket_id)

        # Expected values calculated with known-good implementation
        EXPECTED = TunnelMaterial(
            key_payload=b"T\x93\xcb\xb2O\x07\x8cq~\xbc\x1e\xddzX\x05\xadq\xa6\r\xf4\xfaz\xa1\r?<\xcc\xbf\xef\x97\x11!",
            key_send=b"\xb0=\xbe\xe9\x9e\xf1A\xa1\x88\xc7\xc6\xfa\x8b\xdb\x0f\x07v\xeeu\xa47!J)G\xaa\xc4\x11\x81,\xd1\xe9",
            key_receive=b"\x7f\xb6\xe0{\xf7\x9e\xe3\xd3\xf4\xe1\x11& Y7(\xbeh\xa01\xb1\xbe\x18\x04\xac\x17Ta\xbcp\xb9$",
            nonce_payload=b"K\x96\xa7\x90\xce\x88\xb9\x96\xa1\xc8\xfc\xc3",
        )
        self.assertIsInstance(material, types.crypto.TunnelMaterial)
        self.assertEqual(material, EXPECTED)

    def test_as_encrypted_dict(self) -> None:
        (
            shared_secret,
            data,
        ) = self.manager.encrypted_dict(
            {"key": "value", "number": 42},
            "A" * 48,
            shared_secret=b"\x01" * 32,
            ciphertext=b"\x02" * 64,  # will only be encoded on ciphertext, any value will do
        )
        EXPECTED = {
            "algorithm": "MLKEM1024-AES-256-GCM",
            "ciphertext": "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAg==",
            "data": "QwVXqUBTA76PxOQ5h/i4QBAi0p9u8OCvOWzJ9i0Q1ynYcFXIunJhRVmUjOxaZw==",
        }
        self.assertIsInstance(shared_secret, bytes)
        self.assertEqual(shared_secret, b"\x01" * 32)
        self.assertIsInstance(data, dict)
        self.assertEqual(data, EXPECTED)

    def test_decrypted_dict_rejects_unknown_algorithm(self) -> None:
        _, data = self.manager.encrypted_dict(
            {"key": "value"},
            "A" * 48,
            shared_secret=b"\x01" * 32,
            ciphertext=b"\x02" * 64,
        )
        _, priv_key_b64 = crypto.kem.generate_keypair()

        # Fail closed on any suite tag other than the current one, including
        # the legacy pre-KEM-1024 tag.
        for tag in ("AES-256-GCM", "MLKEM768-AES-256-GCM", ""):
            with self.subTest(tag=tag):
                tampered = dict(data, algorithm=tag)
                with self.assertRaises(ValueError):
                    self.manager.decrypted_dict(tampered, "A" * 48, priv_key_b64)

    def test_encrypted_dict_roundtrip(self) -> None:
        pub_key_b64, priv_key_b64 = crypto.kem.generate_keypair()
        payload = {"key": "value", "number": 42}
        ticket_id = "B" * 48

        shared_secret, data = self.manager.encrypted_dict(payload, ticket_id, kem_key_b64=pub_key_b64)

        self.assertEqual(len(shared_secret), 32)
        self.assertEqual(data["algorithm"], "MLKEM1024-AES-256-GCM")
        recovered = self.manager.decrypted_dict(data, ticket_id, priv_key_b64)
        self.assertEqual(recovered, payload)
