# Security model and limits

## Who we protect against

| Attacker | Protection |
|---|---|
| Someone listening to the network | Messages are end-to-end encrypted |
| The server, or someone who hacked it | It never receives a secret key or readable text |
| A server that changes, repeats or invents messages | Every message is authenticated and accepted once |
| A server that replaces users' keys | Detected by comparing safety numbers |
| Someone recording today to decrypt with a future quantum computer | Hybrid key exchange with ML-KEM-768 |
| Someone who steals the current session keys | Past messages stay secret, and the conversation heals |
| Someone who copies the browser's stored data | It is encrypted with a key made from the password (scrypt) |

Each line except the first and last is tested in `tests/attacks.test.ts`, `tests/handshake.test.ts` or `tests/messenger.test.ts`, or proved in `formal/`.

## Limits

**Identity**
- Safety numbers only help if users compare them. Until then, the server could be impersonating a contact.
- Authentication is not post-quantum. Someone with a quantum computer today could impersonate users.
- The server decides who owns a username. Safety numbers are the only independent check.

**Quantum protection**
- It comes from the key exchange only. The Double Ratchet uses X25519, so the keys that heal a conversation are not post-quantum. Signal has since added a post-quantum ratchet.

**Metadata**
- The server knows who talks to whom, when, and roughly how much.

**Devices**
- Someone who controls an unlocked device can read its history.
- The app is served by the same server it doesn't trust. A malicious server could send modified code, a problem shared by all encrypted web apps. A signed desktop or mobile app would reduce this risk.
- JavaScript can't guarantee that deleted keys leave the memory.
- There is one device per account, and a lost password can't be recovered.

**Availability**
- The server can refuse to deliver messages, or use up someone's one-time prekeys.
- Requests are not rate-limited.

**Assurance**
- The project has had no independent security audit.

## Reusing or replacing the cryptography

We wrote the protocol, not the algorithms. X25519, Ed25519, ML-KEM, ChaCha20-Poly1305, HKDF and scrypt come from the `noble` libraries. In the tests, the final key is also recomputed with OpenSSL's X25519 and HKDF.
