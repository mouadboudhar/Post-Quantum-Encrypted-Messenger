# Post-Quantum Encrypted Messenger

A one-to-one messenger designed so that the server can't read messages, stolen keys have limited impact, and traffic recorded today stays protected against future quantum computers. The design is inspired by Signal's PQXDH and Double Ratchet.

> This is a course project. It has not had a security audit, so don't use it for sensitive conversations.

## Status

- [x] Hybrid key exchange (X25519 + ML-KEM-768)
- [ ] Double Ratchet
- [ ] Chat app and server
- [ ] Attacker panel
- [ ] ProVerif model

## Setup

Requires Node.js 22.12 or later (22, 24 or 26).

```sh
npm ci
npm test
npm run typecheck
```

`npm test` runs normal exchanges and attacks against them. All tests should pass.

## Code

| File | Role |
|---|---|
| `src/protocol/identity.ts` | Long-term keys and safety numbers |
| `src/protocol/prekeys.ts` | Published keys and their signatures |
| `src/protocol/handshake.ts` | Hybrid key exchange |
| `src/protocol/bytes.ts` | Labels and encoding |
| `tests/` | Normal use and attacks |

The cryptographic primitives come from the [`noble`](https://paulmillr.com/noble/) libraries. This project implements only the protocol built on them, described in [docs/key-exchange.md](docs/key-exchange.md).
