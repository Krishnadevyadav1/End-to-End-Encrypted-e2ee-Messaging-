# X3DH + Double Ratchet College Demonstration

This project demonstrates the Signal-style X3DH handshake and Double Ratchet protocol
with a strict separation between a relay server and two client processes.

## Security boundary

```text
Alice browser -> Alice local client -> ciphertext -> central relay
                                                       |
Bob browser   <- Bob local client   <- ciphertext <----+
```

- `relay.py` imports no cryptography code and stores only public prekey bundles and
  encrypted packets.
- `client_app.py alice` owns Alice's private keys and ratchet state.
- `client_app.py bob` owns Bob's private keys and ratchet state.
- The browser UI talks to its own local client. Plaintext never goes to the central relay.

This is a demonstration architecture, not a production messenger. It intentionally omits
account authentication, durable key storage, multiple devices, groups, backups, and key
transparency.

## Install

Run from this project directory:

```powershell
python -m pip install -r requirements.txt
```

## Run locally

Open three PowerShell windows in the project directory.

Relay:

```powershell
python -m uvicorn relay:app --host 127.0.0.1 --port 8000
```

Alice's local client:

```powershell
python client_app.py alice --relay http://127.0.0.1:8000 --port 8001
```

Bob's local client:

```powershell
python client_app.py bob --relay http://127.0.0.1:8000 --port 8002
```

Open:

- Alice: <http://127.0.0.1:8001>
- Bob: <http://127.0.0.1:8002>
- Relay status: <http://127.0.0.1:8000>

Alice must publish her bundle first, Bob must publish his bundle, and then Alice waits for
Bob's bundle so that she can initialize X3DH. Bob's receive session initializes when Alice's
first encrypted message arrives.

## Demonstration steps

1. Start the relay.
2. Start Alice and open her UI.
3. Start Bob and open his UI.
4. Send a message from Alice to Bob.
5. Observe that the wire log shows ciphertext, not plaintext.
6. Verify Bob receives the decrypted text on his device.
7. Reply from Bob to Alice.
8. Pause Bob's retrieval, send another message from Alice, and click "Tamper peer inbox"
   from Alice. Resume Bob's retrieval and observe that AES-GCM rejects the packet.

## Demonstrate with two laptops

Run the relay on one machine with:

```powershell
python -m uvicorn relay:app --host 0.0.0.0 --port 8000
```

Allow TCP port 8000 through the host firewall. Run one local client on each laptop:

```powershell
python client_app.py alice --relay http://RELAY-IP:8000 --port 8001
python client_app.py bob --relay http://RELAY-IP:8000 --port 8002
```

Each person opens `http://127.0.0.1:8001` or `http://127.0.0.1:8002` on their own machine.
The client-to-relay connection should use HTTPS in a real deployment.

## Files

| File | Role |
| --- | --- |
| `relay.py` | Crypto-free central relay |
| `client_app.py` | One local client process per user |
| `client.html` | Single-user browser UI |
| `crypto_engine.py` | X3DH and Double Ratchet implementation |
| `server.py` | Compatibility alias for `relay:app` |
| `index.html` | Central relay status page |
