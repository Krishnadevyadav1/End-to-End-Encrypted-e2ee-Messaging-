from __future__ import annotations

from threading import Lock
from typing import Optional

from fastapi import FastAPI, HTTPException
from fastapi.responses import HTMLResponse
from pydantic import BaseModel, Field


ALLOWED_USERS = {"alice", "bob"}


class PublicPreKeyBundle(BaseModel):
    identity_dh_pub: str
    identity_sign_pub: str
    signed_prekey_pub: str
    signed_prekey_sig: str
    one_time_prekey_pub: Optional[str] = None


class WirePacket(BaseModel):
    dh_pub: str
    pn: int = Field(ge=0)
    n: int = Field(ge=0)
    nonce: str
    ciphertext: str
    x3dh_identity_pub: Optional[str] = None
    x3dh_ephemeral_pub: Optional[str] = None
    used_otpk: bool = False


class QueueMessageRequest(BaseModel):
    sender: str
    recipient: str
    packet: WirePacket


class RelayState:
    def __init__(self) -> None:
        self.bundles: dict[str, dict] = {}
        self.inboxes: dict[str, list[dict]] = {user: [] for user in ALLOWED_USERS}
        self.lock = Lock()


state = RelayState()
app = FastAPI(title="Crypto-free E2EE Relay")


def normalize_user(user: str) -> str:
    normalized = user.strip().lower()
    if normalized not in ALLOWED_USERS:
        raise HTTPException(status_code=404, detail="Unknown user")
    return normalized


@app.get("/", response_class=HTMLResponse)
def serve_relay_page() -> str:
    with open("index.html", "r", encoding="utf-8") as f:
        return f.read()


@app.get("/health")
def health() -> dict:
    return {"status": "ok", "service": "relay", "crypto": False}


@app.post("/bundles/{user}")
def publish_bundle(user: str, bundle: PublicPreKeyBundle) -> dict:
    user = normalize_user(user)
    with state.lock:
        state.bundles[user] = bundle.model_dump()
    return {"status": "published", "user": user}


@app.get("/bundles/{user}")
def get_bundle(user: str) -> dict:
    user = normalize_user(user)
    with state.lock:
        bundle = state.bundles.get(user)
        if bundle is None:
            raise HTTPException(status_code=404, detail=f"{user} has not published a bundle")
        return bundle


@app.post("/messages")
def queue_message(request: QueueMessageRequest) -> dict:
    sender = normalize_user(request.sender)
    recipient = normalize_user(request.recipient)
    if sender == recipient:
        raise HTTPException(status_code=400, detail="Sender and recipient must differ")

    with state.lock:
        state.inboxes[recipient].append(request.packet.model_dump())
        count = len(state.inboxes[recipient])

    return {"status": "queued", "recipient": recipient, "queued_count": count}


@app.get("/messages/{user}")
def drain_messages(user: str) -> dict:
    user = normalize_user(user)
    with state.lock:
        packets = state.inboxes[user]
        state.inboxes[user] = []
    return {"messages": packets}


@app.get("/wire/{user}")
def inspect_queued_wire_packets(user: str) -> dict:
    user = normalize_user(user)
    with state.lock:
        queued = list(state.inboxes[user])
    return {"recipient": user, "queued": queued}


@app.post("/tamper/{recipient}")
def tamper_last_packet(recipient: str) -> dict:
    recipient = normalize_user(recipient)
    with state.lock:
        if not state.inboxes[recipient]:
            raise HTTPException(status_code=400, detail="No queued packet to tamper with")
        packet = state.inboxes[recipient][-1]
        ciphertext = packet["ciphertext"]
        packet["ciphertext"] = ("A" if ciphertext[0] != "A" else "B") + ciphertext[1:]
        modified = dict(packet)
    return {"status": "tampered", "recipient": recipient, "packet": modified}


@app.get("/state")
def relay_state() -> dict:
    with state.lock:
        return {
            "published_bundles": sorted(state.bundles),
            "inbox_counts": {
                user: len(packets) for user, packets in state.inboxes.items()
            },
        }
