import os
import base64
from dataclasses import dataclass
from typing import Dict, Optional, Tuple

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import x25519, ed25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.hmac import HMAC

def hkdf_derive(input_key_material: bytes, length: int, info: bytes, salt: bytes = b"\x00" * 32) -> bytes:
    return HKDF(
        algorithm=hashes.SHA256(),
        length=length,
        salt=salt,
        info=info,
    ).derive(input_key_material)

def kdf_rk(rk: bytes, dh_out: bytes) -> Tuple[bytes, bytes]:
    derived = hkdf_derive(dh_out, 64, info=b"DoubleRatchet_RK", salt=rk)
    return derived[:32], derived[32:]

def kdf_ck(ck: bytes) -> Tuple[bytes, bytes]:
    h_mk = HMAC(ck, hashes.SHA256())
    h_mk.update(b"\x01")
    mk = h_mk.finalize()

    h_ck = HMAC(ck, hashes.SHA256())
    h_ck.update(b"\x02")
    next_ck = h_ck.finalize()
    return next_ck, mk

def pub_bytes(key) -> bytes:
    if hasattr(key, "public_key"):
        key = key.public_key()
    return key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)

@dataclass
class PreKeyBundle:
    identity_dh_pub: bytes
    identity_sign_pub: bytes
    signed_prekey_pub: bytes
    signed_prekey_sig: bytes
    one_time_prekey_pub: Optional[bytes] = None

@dataclass
class RatchetHeader:
    dh_pub: bytes
    pn: int
    n: int

    def to_bytes(self) -> bytes:
        return self.dh_pub + self.pn.to_bytes(4, "big") + self.n.to_bytes(4, "big")

@dataclass
class EncryptedMessage:
    header: RatchetHeader
    nonce: bytes
    ciphertext: bytes
    x3dh_identity_pub: Optional[bytes] = None
    x3dh_ephemeral_pub: Optional[bytes] = None
    used_otpk: bool = False

class E2EEClient:
    def __init__(self, name: str):
        self.name = name
        self.ik_dh = x25519.X25519PrivateKey.generate()
        self.ik_sign = ed25519.Ed25519PrivateKey.generate()

        self.spk = x25519.X25519PrivateKey.generate()
        self.spk_sig = self.ik_sign.sign(pub_bytes(self.spk))
        self.otpk: Optional[x25519.X25519PrivateKey] = x25519.X25519PrivateKey.generate()

        self.dhs: Optional[x25519.X25519PrivateKey] = None
        self.dhr: Optional[x25519.X25519PublicKey] = None
        self.rk: Optional[bytes] = None
        self.cks: Optional[bytes] = None
        self.ckr: Optional[bytes] = None
        self.ns: int = 0
        self.nr: int = 0
        self.pn: int = 0
        self.mk_skipped: Dict[Tuple[bytes, int], bytes] = {}
        self.pending_x3dh: Optional[Tuple[bytes, bool]] = None

    def get_prekey_bundle(self) -> PreKeyBundle:
        return PreKeyBundle(
            identity_dh_pub=pub_bytes(self.ik_dh),
            identity_sign_pub=pub_bytes(self.ik_sign),
            signed_prekey_pub=pub_bytes(self.spk),
            signed_prekey_sig=self.spk_sig,
            one_time_prekey_pub=pub_bytes(self.otpk) if self.otpk else None,
        )

    def init_session_as_sender(self, bundle: PreKeyBundle):
        sign_pub = ed25519.Ed25519PublicKey.from_public_bytes(bundle.identity_sign_pub)
        sign_pub.verify(bundle.signed_prekey_sig, bundle.signed_prekey_pub)

        bob_ik = x25519.X25519PublicKey.from_public_bytes(bundle.identity_dh_pub)
        bob_spk = x25519.X25519PublicKey.from_public_bytes(bundle.signed_prekey_pub)
        ek_a = x25519.X25519PrivateKey.generate()

        dh1 = self.ik_dh.exchange(bob_spk)
        dh2 = ek_a.exchange(bob_ik)
        dh3 = ek_a.exchange(bob_spk)
        dh_concat = dh1 + dh2 + dh3

        used_otpk = False
        if bundle.one_time_prekey_pub:
            bob_otpk = x25519.X25519PublicKey.from_public_bytes(bundle.one_time_prekey_pub)
            dh_concat += ek_a.exchange(bob_otpk)
            used_otpk = True

        sk = hkdf_derive(dh_concat, 32, info=b"X3DH_SharedSecret")
        self.dhs = x25519.X25519PrivateKey.generate()
        self.dhr = bob_spk
        self.rk, self.cks = kdf_rk(sk, self.dhs.exchange(self.dhr))
        self.ns = 0
        self.nr = 0
        self.pn = 0

        self.pending_x3dh = (pub_bytes(ek_a), used_otpk)

    def init_session_as_receiver(self, msg: EncryptedMessage):
        if not msg.x3dh_identity_pub or not msg.x3dh_ephemeral_pub:
            raise ValueError("Cannot initialize session: missing X3DH handshake headers.")

        alice_ik = x25519.X25519PublicKey.from_public_bytes(msg.x3dh_identity_pub)
        alice_ek = x25519.X25519PublicKey.from_public_bytes(msg.x3dh_ephemeral_pub)

        dh1 = self.spk.exchange(alice_ik)
        dh2 = self.ik_dh.exchange(alice_ek)
        dh3 = self.spk.exchange(alice_ek)
        dh_concat = dh1 + dh2 + dh3

        if msg.used_otpk and self.otpk:
            dh_concat += self.otpk.exchange(alice_ek)
            self.otpk = None

        sk = hkdf_derive(dh_concat, 32, info=b"X3DH_SharedSecret")
        self.rk = sk
        self.dhs = self.spk
        self.ns = 0
        self.nr = 0
        self.pn = 0

    def encrypt(self, plaintext: str) -> EncryptedMessage:
        if self.cks is None or self.dhs is None:
            raise RuntimeError("Session not initialized.")

        self.cks, mk = kdf_ck(self.cks)
        header = RatchetHeader(dh_pub=pub_bytes(self.dhs), pn=self.pn, n=self.ns)
        self.ns += 1

        nonce = os.urandom(12)
        ciphertext = AESGCM(mk).encrypt(nonce, plaintext.encode("utf-8"), header.to_bytes())

        return EncryptedMessage(
            header=header,
            nonce=nonce,
            ciphertext=ciphertext,
            x3dh_identity_pub=pub_bytes(self.ik_dh) if self.pending_x3dh else None,
            x3dh_ephemeral_pub=self.pending_x3dh[0] if self.pending_x3dh else None,
            used_otpk=self.pending_x3dh[1] if self.pending_x3dh else False,
        )

    def _skip_message_keys(self, until: int):
        if self.ckr is None or self.dhr is None:
            return
        while self.nr < until:
            self.ckr, mk = kdf_ck(self.ckr)
            self.mk_skipped[(pub_bytes(self.dhr), self.nr)] = mk
            self.nr += 1

    def _dh_ratchet(self, remote_dh_pub: x25519.X25519PublicKey):
        self.pn = self.ns
        self.ns = 0
        self.nr = 0
        self.dhr = remote_dh_pub
        self.rk, self.ckr = kdf_rk(self.rk, self.dhs.exchange(self.dhr))
        self.dhs = x25519.X25519PrivateKey.generate()
        self.rk, self.cks = kdf_rk(self.rk, self.dhs.exchange(self.dhr))

    def decrypt(self, msg: EncryptedMessage) -> str:
        if self.rk is None:
            self.init_session_as_receiver(msg)

        self.pending_x3dh = None

        skipped_key = (msg.header.dh_pub, msg.header.n)
        if skipped_key in self.mk_skipped:
            mk = self.mk_skipped.pop(skipped_key)
            pt = AESGCM(mk).decrypt(msg.nonce, msg.ciphertext, msg.header.to_bytes())
            return pt.decode("utf-8")

        current_dhr_bytes = pub_bytes(self.dhr) if self.dhr else None
        if msg.header.dh_pub != current_dhr_bytes:
            self._skip_message_keys(msg.header.pn)
            remote_pub = x25519.X25519PublicKey.from_public_bytes(msg.header.dh_pub)
            self._dh_ratchet(remote_pub)

        self._skip_message_keys(msg.header.n)
        self.ckr, mk = kdf_ck(self.ckr)
        self.nr += 1

        pt = AESGCM(mk).decrypt(msg.nonce, msg.ciphertext, msg.header.to_bytes())
        return pt.decode("utf-8")

def msg_to_dict(msg: EncryptedMessage) -> dict:
    return {
        "dh_pub": base64.b64encode(msg.header.dh_pub).decode(),
        "pn": msg.header.pn,
        "n": msg.header.n,
        "nonce": base64.b64encode(msg.nonce).decode(),
        "ciphertext": base64.b64encode(msg.ciphertext).decode(),
        "x3dh_identity_pub": base64.b64encode(msg.x3dh_identity_pub).decode() if msg.x3dh_identity_pub else None,
        "x3dh_ephemeral_pub": base64.b64encode(msg.x3dh_ephemeral_pub).decode() if msg.x3dh_ephemeral_pub else None,
        "used_otpk": msg.used_otpk,
    }

def dict_to_msg(d: dict) -> EncryptedMessage:
    header = RatchetHeader(
        dh_pub=base64.b64decode(d["dh_pub"]),
        pn=d["pn"],
        n=d["n"],
    )
    return EncryptedMessage(
        header=header,
        nonce=base64.b64decode(d["nonce"]),
        ciphertext=base64.b64decode(d["ciphertext"]),
        x3dh_identity_pub=base64.b64decode(d["x3dh_identity_pub"]) if d.get("x3dh_identity_pub") else None,
        x3dh_ephemeral_pub=base64.b64decode(d["x3dh_ephemeral_pub"]) if d.get("x3dh_ephemeral_pub") else None,
        used_otpk=d.get("used_otpk", False),
    )


def bundle_to_dict(bundle: PreKeyBundle) -> dict:
    return {
        "identity_dh_pub": base64.b64encode(bundle.identity_dh_pub).decode(),
        "identity_sign_pub": base64.b64encode(bundle.identity_sign_pub).decode(),
        "signed_prekey_pub": base64.b64encode(bundle.signed_prekey_pub).decode(),
        "signed_prekey_sig": base64.b64encode(bundle.signed_prekey_sig).decode(),
        "one_time_prekey_pub": (
            base64.b64encode(bundle.one_time_prekey_pub).decode()
            if bundle.one_time_prekey_pub
            else None
        ),
    }


def dict_to_bundle(d: dict) -> PreKeyBundle:
    return PreKeyBundle(
        identity_dh_pub=base64.b64decode(d["identity_dh_pub"]),
        identity_sign_pub=base64.b64decode(d["identity_sign_pub"]),
        signed_prekey_pub=base64.b64decode(d["signed_prekey_pub"]),
        signed_prekey_sig=base64.b64decode(d["signed_prekey_sig"]),
        one_time_prekey_pub=(
            base64.b64decode(d["one_time_prekey_pub"])
            if d.get("one_time_prekey_pub")
            else None
        ),
    )
