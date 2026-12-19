import base64
import hashlib
import json
import os
import sqlite3
from contextlib import closing
from dataclasses import dataclass

import win32crypt
import pywintypes
from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PrivateKey, MLKEM768PublicKey
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


PREFIX = "AEGIS1."
MAX_BYTES = 1800


def protect(data):
    return win32crypt.CryptProtectData(data, "Aegis", None, None, None, 1)


def reveal(data):
    try:
        return win32crypt.CryptUnprotectData(data, None, None, None, 1)[1]
    except pywintypes.error as exc:
        raise ValueError("Не удалось открыть данные профиля Windows.") from exc


def fingerprint(card):
    return hashlib.sha256(card).hexdigest()


def identity(db, account):
    with db:
        db.execute("CREATE TABLE IF NOT EXISTS identities(account TEXT PRIMARY KEY, secret BLOB NOT NULL)")
        db.execute("CREATE TABLE IF NOT EXISTS contacts(account TEXT, peer TEXT, card BLOB NOT NULL, PRIMARY KEY(account,peer))")
        db.execute("BEGIN IMMEDIATE")
        row = db.execute("SELECT secret FROM identities WHERE account=?", (account,)).fetchone()
        if row:
            raw = reveal(row[0])
            return Ed25519PrivateKey.from_private_bytes(raw[:32]), MLKEM768PrivateKey.from_seed_bytes(raw[32:])
        signing = Ed25519PrivateKey.generate()
        kem = MLKEM768PrivateKey.generate()
        secret = protect(signing.private_bytes_raw() + kem.private_bytes_raw())
        db.execute("INSERT INTO identities VALUES (?, ?)", (account, secret))
        return signing, kem


def public_card(signing, kem):
    return signing.public_key().public_bytes_raw() + kem.public_key().public_bytes_raw()


def publication(path, account):
    with closing(sqlite3.connect(path)) as db:
        signing, kem = identity(db, account)
    card = public_card(signing, kem)
    signature = signing.sign(b"AegisCard1:" + account.encode() + card)
    return {"card": base64.b64encode(card).decode(), "signature": base64.b64encode(signature).decode()}


def configure(path, account, peer, chat, bundle):
    remote = base64.b64decode(bundle["card"], validate=True)
    signature = base64.b64decode(bundle["signature"], validate=True)
    MLKEM768PublicKey.from_public_bytes(remote[32:])
    Ed25519PublicKey.from_public_bytes(remote[:32]).verify(
        signature, b"AegisCard1:" + peer.encode() + remote
    )
    with closing(sqlite3.connect(path)) as db, db:
        signing, kem = identity(db, account)
        card = public_card(signing, kem)
        if remote == card:
            raise ValueError("Собственный ключ")
        db.execute("BEGIN IMMEDIATE")
        row = db.execute("SELECT card FROM contacts WHERE account=? AND peer=?", (account, peer)).fetchone()
        if row:
            if reveal(row[0]) != remote:
                print("Ключ собеседника изменился. Подключение заблокировано.")
                return None
        else:
            db.execute("INSERT INTO contacts VALUES (?, ?, ?)", (account, peer, protect(remote)))
            print("Первое подключение. Ключ запомнен автоматически. Для проверки сверьте отпечатки.")
        print("Ваш отпечаток:", fingerprint(card))
        print("Отпечаток собеседника:", fingerprint(remote))
        return Channel(account, peer, chat, signing, kem, remote)


def cipher(secret, header):
    key = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=header).derive(secret)
    return ChaCha20Poly1305(key)


@dataclass
class Channel:
    account: str
    peer: str
    chat: int
    signing: Ed25519PrivateKey
    kem: MLKEM768PrivateKey
    remote: bytes

    def header(self, message_id, incoming):
        local = public_card(self.signing, self.kem)
        parties = [(self.account, fingerprint(local)), (self.peer, fingerprint(self.remote))]
        if incoming:
            parties.reverse()
        return json.dumps([PREFIX, parties, self.chat, message_id], separators=(",", ":")).encode()

    def seal(self, message_id, text):
        data = text.encode()
        if not 0 < len(data) <= MAX_BYTES:
            raise ValueError("Недопустимый размер")
        header = self.header(message_id, False)
        secret, capsule = MLKEM768PublicKey.from_public_bytes(self.remote[32:]).encapsulate()
        nonce = os.urandom(12)
        payload = capsule + nonce + cipher(secret, header).encrypt(nonce, data, header)
        signature = self.signing.sign(header + payload)
        return PREFIX + base64.b64encode(signature + payload).decode()

    def open(self, message_id, wire):
        if not wire.startswith(PREFIX):
            raise ValueError("Требуется защищённый пакет")
        raw = base64.b64decode(wire[len(PREFIX):].encode("ascii"), validate=True)
        signature, payload = raw[:64], raw[64:]
        header = self.header(message_id, True)
        try:
            Ed25519PublicKey.from_public_bytes(self.remote[:32]).verify(signature, header + payload)
            secret = self.kem.decapsulate(payload[:1088])
            data = cipher(secret, header).decrypt(payload[1088:1100], payload[1100:], header)
        except (InvalidSignature, InvalidTag) as exc:
            raise ValueError("Проверка пакета не прошла") from exc
        if not 0 < len(data) <= MAX_BYTES:
            raise ValueError("Недопустимый размер")
        return data.decode()
