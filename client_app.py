from __future__ import annotations

import argparse
import json
import threading
from contextlib import asynccontextmanager
from datetime import datetime
from typing import Optional
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

import uvicorn
from fastapi import FastAPI, HTTPException
from fastapi.responses import HTMLResponse
from pydantic import BaseModel

from crypto_engine import (
    E2EEClient,
    bundle_to_dict,
    dict_to_bundle,
    dict_to_msg,
    msg_to_dict,
)


class RelayUnavailable(RuntimeError):
    pass


class RelayResponseError(RuntimeError):
    def __init__(self, status: int, detail: str) -> None:
        super().__init__(detail)
        self.status = status


class ClientActionError(RuntimeError):
    pass


def request_json(
    method: str,
    url: str,
    payload: Optional[dict] = None,
    timeout: float = 2.0,
) -> dict:
    data = None
    headers = {"Accept": "application/json"}
    if payload is not None:
        data = json.dumps(payload).encode("utf-8")
        headers["Content-Type"] = "application/json"

    request = Request(url, data=data, headers=headers, method=method)
    try:
        with urlopen(request, timeout=timeout) as response:
            return json.loads(response.read().decode("utf-8"))
    except HTTPError as exc:
        body = exc.read().decode("utf-8", errors="replace")
        try:
            detail = json.loads(body).get("detail", body)
        except json.JSONDecodeError:
            detail = body
        raise RelayResponseError(exc.code, str(detail)) from exc
    except (URLError, TimeoutError, OSError) as exc:
        raise RelayUnavailable("Relay is unreachable") from exc


class ClientState:
    def __init__(self, user: str, relay_url: str) -> None:
        if user not in {"alice", "bob"}:
            raise ValueError("User must be 'alice' or 'bob'")

        self.user = user
        self.peer = "bob" if user == "alice" else "alice"
        self.initiator = user == "alice"
        self.relay_url = relay_url.rstrip("/")
        self.engine = E2EEClient(user.capitalize())
        self.public_bundle = bundle_to_dict(self.engine.get_prekey_bundle())

        self.registered = False
        self.relay_reachable = False
        self.peer_bundle_available = False
        self.session_initialized = False
        self.receiving = True

        self.lock = threading.RLock()
        self.stop_event = threading.Event()
        self.messages: list[dict] = []
        self.logs: list[dict] = []
        self.message_sequence = 0
        self.log_sequence = 0
        self._last_waiting_log = ""

    def _log_locked(self, text: str, level: str = "info") -> None:
        self.log_sequence += 1
        self.logs.append(
            {
                "id": self.log_sequence,
                "time": datetime.now().strftime("%H:%M:%S"),
                "level": level,
                "text": text,
            }
        )
        self.logs = self.logs[-250:]

    def _add_message_locked(
        self, direction: str, text: str, status: str, packet_number: Optional[int]
    ) -> None:
        self.message_sequence += 1
        self.messages.append(
            {
                "id": self.message_sequence,
                "time": datetime.now().strftime("%H:%M:%S"),
                "direction": direction,
                "text": text,
                "status": status,
                "n": packet_number,
            }
        )
        self.messages = self.messages[-200:]

    def _mark_relay_available_locked(self) -> None:
        if not self.relay_reachable:
            self._log_locked(
                f"Connected to relay at {self.relay_url}. Encryption remains local.",
                "success",
            )
        self.relay_reachable = True

    def _mark_relay_unavailable_locked(self) -> None:
        if self.relay_reachable or not self.logs:
            self._log_locked(
                f"Relay unavailable at {self.relay_url}. Retrying automatically.",
                "error",
            )
        self.relay_reachable = False
        self.registered = False

    def _log_waiting_once_locked(self, message: str) -> None:
        if self._last_waiting_log != message:
            self._log_locked(message, "warning")
            self._last_waiting_log = message

    def _publish_bundle_locked(self) -> None:
        if self.registered:
            return
        try:
            request_json(
                "POST",
                f"{self.relay_url}/bundles/{self.user}",
                self.public_bundle,
            )
        except RelayUnavailable:
            self._mark_relay_unavailable_locked()
            return
        except RelayResponseError as exc:
            self._mark_relay_available_locked()
            self._log_locked(f"Could not publish public bundle: {exc}", "error")
            return

        self._mark_relay_available_locked()
        self.registered = True
        self._log_locked(
            f"Published {self.user}'s public prekey bundle. Private keys never left this process.",
            "success",
        )

    def _fetch_peer_bundle_locked(self) -> Optional[dict]:
        try:
            bundle = request_json(
                "GET", f"{self.relay_url}/bundles/{self.peer}"
            )
        except RelayResponseError as exc:
            self._mark_relay_available_locked()
            if exc.status == 404:
                self.peer_bundle_available = False
                self._log_waiting_once_locked(
                    f"Waiting for {self.peer.capitalize()} to publish a public bundle."
                )
                return None
            self._log_locked(f"Could not fetch peer bundle: {exc}", "error")
            return None
        except RelayUnavailable:
            self._mark_relay_unavailable_locked()
            return None

        self._mark_relay_available_locked()
        if not self.peer_bundle_available:
            self._log_locked(
                f"Fetched {self.peer.capitalize()}'s public prekey bundle.", "info"
            )
        self.peer_bundle_available = True
        self._last_waiting_log = ""
        return bundle

    def _initialize_sender_session_locked(self, peer_bundle: dict) -> None:
        if not self.initiator or self.session_initialized:
            return
        try:
            self.engine.init_session_as_sender(dict_to_bundle(peer_bundle))
        except Exception as exc:
            self._log_locked(
                f"Peer bundle verification failed: {type(exc).__name__}", "error"
            )
            return

        self.session_initialized = True
        self._log_locked(
            "X3DH sender session established after verifying the peer's signed prekey.",
            "success",
        )

    def _receive_locked(self) -> None:
        if not self.receiving:
            return
        try:
            response = request_json(
                "GET", f"{self.relay_url}/messages/{self.user}"
            )
        except RelayResponseError as exc:
            self._mark_relay_available_locked()
            self._log_locked(f"Could not read encrypted inbox: {exc}", "error")
            return
        except RelayUnavailable:
            self._mark_relay_unavailable_locked()
            return

        self._mark_relay_available_locked()
        for packet in response.get("messages", []):
            ciphertext = str(packet.get("ciphertext", ""))
            packet_number = int(packet.get("n", -1))
            self._log_locked(
                f"Incoming encrypted packet n={packet_number}, "
                f"ciphertext={ciphertext[:24]}...",
                "wire",
            )
            try:
                message = dict_to_msg(packet)
                plaintext = self.engine.decrypt(message)
                self.session_initialized = True
                self._add_message_locked(
                    "peer", plaintext, "ok", packet_number
                )
                self._log_locked(
                    f"Decrypted packet n={packet_number} locally with AES-GCM.",
                    "success",
                )
            except Exception as exc:
                self._add_message_locked(
                    "system",
                    f"REJECTED packet n={packet_number}: {type(exc).__name__}",
                    "error",
                    packet_number,
                )
                self._log_locked(
                    f"AES-GCM rejected packet n={packet_number}: "
                    f"{type(exc).__name__}.",
                    "error",
                )

    def tick(self) -> None:
        with self.lock:
            self._publish_bundle_locked()
            peer_bundle = self._fetch_peer_bundle_locked()
            if peer_bundle:
                self._initialize_sender_session_locked(peer_bundle)
            self._receive_locked()

    def snapshot(self) -> dict:
        with self.lock:
            if not self.relay_reachable:
                status = "Relay unavailable"
                status_level = "error"
            elif self.session_initialized:
                status = "Secure session ready"
                status_level = "ready"
            elif self.initiator:
                status = f"Waiting for {self.peer.capitalize()}"
                status_level = "waiting"
            else:
                status = "Waiting for first encrypted message"
                status_level = "waiting"

            return {
                "user": self.user,
                "peer": self.peer,
                "relay_url": self.relay_url,
                "relay_reachable": self.relay_reachable,
                "peer_bundle_available": self.peer_bundle_available,
                "session_initialized": self.session_initialized,
                "receiving": self.receiving,
                "can_send": self.session_initialized and self.relay_reachable,
                "status": status,
                "status_level": status_level,
                "messages": list(self.messages),
                "logs": list(self.logs),
            }

    def send(self, text: str) -> None:
        clean_text = text.strip()
        if not clean_text:
            raise ClientActionError("Message cannot be empty")

        with self.lock:
            if not self.relay_reachable:
                raise ClientActionError("Relay is currently unavailable")
            if not self.session_initialized:
                raise ClientActionError(
                    f"Wait until the secure session with {self.peer} is ready"
                )

            encrypted = self.engine.encrypt(clean_text)
            packet = msg_to_dict(encrypted)
            try:
                request_json(
                    "POST",
                    f"{self.relay_url}/messages",
                    {
                        "sender": self.user,
                        "recipient": self.peer,
                        "packet": packet,
                    },
                )
            except RelayResponseError as exc:
                self._mark_relay_available_locked()
                raise ClientActionError(f"Relay rejected packet: {exc}") from exc
            except RelayUnavailable as exc:
                self._mark_relay_unavailable_locked()
                raise ClientActionError("Relay became unavailable") from exc

            self._mark_relay_available_locked()
            self._add_message_locked("me", clean_text, "ok", packet["n"])
            self._log_locked(
                f"Encrypted locally and queued packet n={packet['n']}. "
                f"Relay received ciphertext={packet['ciphertext'][:24]}...",
                "wire",
            )

    def set_receiving(self, enabled: bool) -> None:
        with self.lock:
            self.receiving = enabled
            self._log_locked(
                f"Automatic ciphertext retrieval is now "
                f"{'ON' if enabled else 'PAUSED'}.",
                "info",
            )

    def tamper_peer_inbox(self) -> None:
        with self.lock:
            try:
                request_json(
                    "POST", f"{self.relay_url}/tamper/{self.peer}"
                )
            except RelayResponseError as exc:
                self._mark_relay_available_locked()
                raise ClientActionError(
                    f"No queued packet could be tampered with: {exc}"
                ) from exc
            except RelayUnavailable as exc:
                self._mark_relay_unavailable_locked()
                raise ClientActionError("Relay is unavailable") from exc

            self._mark_relay_available_locked()
            self._log_locked(
                f"Simulated relay attack: modified one ciphertext character "
                f"in {self.peer}'s inbox.",
                "error",
            )

    def run_loop(self) -> None:
        while not self.stop_event.is_set():
            self.tick()
            self.stop_event.wait(1.2)


class SendPayload(BaseModel):
    text: str


class ReceivingPayload(BaseModel):
    enabled: bool


def create_app(user: str, relay_url: str) -> FastAPI:
    state = ClientState(user, relay_url)

    @asynccontextmanager
    async def lifespan(_: FastAPI):
        worker = threading.Thread(
            target=state.run_loop,
            name=f"{user}-client-worker",
            daemon=True,
        )
        worker.start()
        yield
        state.stop_event.set()

    app = FastAPI(title=f"{user.capitalize()} E2EE Client", lifespan=lifespan)

    @app.get("/", response_class=HTMLResponse)
    def serve_client_ui() -> str:
        with open("client.html", "r", encoding="utf-8") as f:
            return f.read()

    @app.get("/api/state")
    def get_state() -> dict:
        return state.snapshot()

    @app.post("/api/send")
    def send_message(payload: SendPayload) -> dict:
        try:
            state.send(payload.text)
        except ClientActionError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        return state.snapshot()

    @app.post("/api/receiving")
    def set_receiving(payload: ReceivingPayload) -> dict:
        state.set_receiving(payload.enabled)
        if payload.enabled:
            state.tick()
        return state.snapshot()

    @app.post("/api/tamper")
    def tamper_peer_inbox() -> dict:
        try:
            state.tamper_peer_inbox()
        except ClientActionError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        return state.snapshot()

    @app.post("/api/refresh")
    def refresh() -> dict:
        state.tick()
        return state.snapshot()

    return app


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Run one local E2EE client process."
    )
    parser.add_argument("user", choices=["alice", "bob"])
    parser.add_argument(
        "--relay",
        default="http://127.0.0.1:8000",
        help="Central relay URL",
    )
    parser.add_argument(
        "--host",
        default="127.0.0.1",
        help="Address for this user's local client UI",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=8001,
        help="Port for this user's local client UI",
    )
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    app = create_app(args.user.lower(), args.relay)
    uvicorn.run(app, host=args.host, port=args.port)


if __name__ == "__main__":
    main()
