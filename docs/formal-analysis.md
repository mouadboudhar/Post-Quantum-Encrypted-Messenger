# Formal analysis with ProVerif

Tests check the attacks we thought of. [ProVerif](https://bblanche.gitlabpages.inria.fr/proverif/) searches for any attack possible in a model of the protocol, with an unlimited number of conversations. The attacker controls the whole network, including the server.

The model is in `formal/pqxdh.pvl`. It covers the key exchange and the first encrypted message. Each scenario gives the attacker different powers.

## Results

| Scenario | Question | Result |
|---|---|---|
| 1. Normal use | Is the message secret? Does Bob accept only conversations Alice really started, once each? | **Proved** |
| 2. Quantum computer later | Recorded today, X25519 and Ed25519 broken later: is the message still secret? | **Proved** |
| 3. ML-KEM broken | Does X25519 protect everything alone? | **Proved** |
| 4. Both broken | Is the message still secret? | Attack found, as expected |
| 5. Keys stolen before rotation | Stored keys stolen later: is the message still secret? | **Attack found** |
| 6. Keys stolen after rotation | The same, once the old prekeys are deleted | **Proved** |
| 7. Safety number not compared | Is the message secret? | Attack found: impersonation |
| 8. Quantum computer now | Can a quantum attacker impersonate Bob today? | Attack found: known limit |
| 9. Alice talks to the attacker too | Does it endanger her conversation with Bob? | **Proved safe** |

The attacks matter as much as the proofs. Scenario 4 shows that 2 and 3 are not true by accident, and scenario 1 also checks that Bob can finish a conversation at all.

## What ProVerif taught us

We first expected scenario 5 to be secure. Bob deletes each one-time prekey after use, so a later theft should not include all the keys needed. ProVerif found this attack:

1. One-time prekeys are not signed, so a dishonest server gives Alice a **fake** one. ProVerif reused Bob's signed prekey in its place.
2. Alice sends her first message. The attacker records it.
3. Later, Bob's reusable prekeys are stolen. The key he deleted was never involved, so the attacker can compute the shared key.

Signing one-time prekeys would not be enough, because the server can also claim that none are left. The solution was to limit how long the reusable prekeys exist: they are now replaced every 7 days and deleted 7 days after that, at the user's next connection. Scenario 6 proves that messages are safe once this has happened.

This only concerns messages sent before Bob's first reply. After that, the Double Ratchet uses keys that were never stored on the server.

## Limits

- **Cryptography is assumed to be perfect.** ProVerif would not find a weak algorithm or a timing leak.
- **The model is not the code.** A programming mistake would not appear here, which is what the tests are for.
- **The Double Ratchet is not modelled.** Its ever-growing chain of keys is difficult for ProVerif. It is tested instead.
- **The model always uses a one-time prekey.** Without one, a first message can be replayed.

## Run it

Install [ProVerif 2.05](https://bblanche.gitlabpages.inria.fr/proverif/install.html), then:

```sh
npm run proverif
```

If ProVerif isn't on your PATH, set the `PROVERIF` variable to the full path of the program. In PowerShell:

```powershell
$env:PROVERIF = "C:\path\to\proverif.exe"
```

All nine scenarios run at once and take about a minute. The command fails if any result differs from the one written in the scenario's file.
