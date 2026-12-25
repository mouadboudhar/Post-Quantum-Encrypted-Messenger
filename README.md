# Post-Quantum Encrypted Messenger

A one-to-one messenger where the server can't read messages, stolen keys have limited impact, and traffic recorded today stays protected against future quantum computers. The design is inspired by Signal's PQXDH and Double Ratchet.

It includes an **attack lab**: two real clients, with the view of an attacker who controls the server between them.

> This is a course project. It has not had a security audit, so don't use it for sensitive conversations.

## Features

- Hybrid key exchange combining X25519 and ML-KEM-768
- Double Ratchet, with a new key for every message
- Safety numbers to detect impersonation
- Offline delivery, and local storage encrypted with a password
- Attacks you can run live: key theft, tampering, replay and impersonation
- Formal analysis of the key exchange with ProVerif

## Run it

Requires [Node.js](https://nodejs.org) 22.18 or later.

```sh
npm ci
```

**Messenger**, at <http://localhost:3000>:

```sh
npm start
```

Open it in two tabs and create one account in each.

**Attack lab**, at <http://localhost:3001>:

```sh
npm run lab
```

Follow the [demo script](docs/demo.md).

## Check it

```sh
npm test
npm run typecheck
npm run proverif
```

The last command needs [ProVerif](docs/formal-analysis.md#run-it).

## Documentation

1. [Key exchange](docs/key-exchange.md)
2. [Messages: the Double Ratchet](docs/messages.md)
3. [Formal analysis](docs/formal-analysis.md)
4. [Security model and limits](docs/security.md)
5. [Demo script](docs/demo.md)

## Code

| Folder | Role |
|---|---|
| `src/protocol/` | Keys, key exchange, Double Ratchet, login |
| `src/client/` | Sessions, connection to the server, encrypted storage |
| `src/server/` | Relay server and its database |
| `src/lab/` | The attacker, and a deliberately weak design for comparison |
| `src/web/` | Interfaces of the messenger and the lab |
| `formal/` | ProVerif models |
| `tests/` | Normal use and attacks |

The cryptographic algorithms come from the [`noble`](https://paulmillr.com/noble/) libraries. This project implements the protocol built on them.
