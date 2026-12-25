# Demo script (about 3 minutes)

Start the lab with `npm run lab` and open <http://localhost:3001>. Alice and Bob are two real clients. The middle panel shows what an attacker who controls the server sees.

## 1. The server can't read anything (30 s)

- Alice: `The meeting is at 6pm`
- Bob: `See you there`

> The server passes the messages on, but only sees encrypted bytes. The sending key at the top of each chat changes with every message.

## 2. Steal Alice's keys (60 s)

Click **Steal Alice's keys**.

> The attacker now has all of Alice's current keys. Past messages opened: 0 of 2. Those keys were already deleted.

Continue the conversation:

- Alice: `The door code is 4821`. The attacker **reads** it.
- Bob: `Noted`. The attacker **reads** it.
- Alice: `New code: 7730`. The attacker **can't read** it.

> Alice's reply used a new random key. The conversation repaired itself, without anyone noticing the theft.

## 3. The same theft without the ratchet (30 s)

Turn off **Double Ratchet**. Send one message each way, then steal the keys again.

> With one key for the whole conversation, everything opens at once: past and future.

Turn **Double Ratchet** back on.

## 4. The server impersonates Bob (45 s)

Turn on **Server replaces the keys**, then send one message each way.

> The chat looks normal, but the server reads everything. Encryption can't prevent this by itself. The safety numbers at the bottom are now different, and that is how Alice and Bob find out.

## If there is time

- **Modify next message**, then send one: Bob's app rejects it.
- **Replay last message**: rejected too, but accepted when the ratchet is off.

## Before the presentation

- Run `npm run lab` once while online. After that, no internet connection is needed.
- Record a video of the demo as a backup.
- Click **New conversation** to start again from zero.

## Likely questions

**Why not use ML-KEM alone?** It is recent. If a weakness is found, X25519 still protects the messages.

**Is it fully post-quantum?** No. Confidentiality of the key exchange is. Authentication and the ongoing ratchet are not.

**What did you prove?** That the key exchange is secure in ProVerif's model, where cryptography is perfect. Not that the code has no bugs.

**What did ProVerif find?** An attack on our own first design, using a fake one-time prekey. See [formal-analysis.md](formal-analysis.md).

**How is it different from Signal?** Same ideas, but simpler: no groups, one device per user, no post-quantum ratchet, no protection of metadata, and no audit.
