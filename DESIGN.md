# OTIS — Design and Security Rationale

> **One Secret. Two Devices. Infinite Synchronization.**

[Türkçe](TASARIM.md) · Format tag `OTIS\0\0\0\1` · Reference implementation: `otis.py` · Tests: `test_otis.py`

OTIS has three modes:
- **Vault mode** (sections 1–4): data of any size, kept for decades, with forward secrecy. Security rests on a single assumption, A1.
- **True one-time pad mode** (section 5): small secrets such as passwords, codes or short notes. Secrecy and integrity rest on no computational assumption.
- **Message mode** (section 6): offline messaging between two devices; unlimited messages, forward secrecy. Security rests on A1.

What OTIS protects against, and what it does not, is summarized in section 9 (threat model).

## 1. Three layers

| Layer | What it does | Property |
|---|---|---|
| Step counter `i` | Increases 2048 times per second | Only moves forward |
| Secret permutation `p = π(i)` | Maps the step to a secret position in a space of 2²⁵⁶ variations | Jumps in no visible order, never repeats |
| Forward-moving value state | One-way tree with 2¹²⁸ leaves; only the current leaf and the future are stored | The past is deleted and cannot be recomputed |

Value of a step: `V(i) = HMAC-SHA512(leaf_i, "OTIS|deger|" ‖ π(i))`, 512 bits.

**Secret permutation.** `π` is an 8-round Feistel network keyed with the order secret `P` (512 bits). The round function is HMAC-SHA512 and the half-width is 128 bits. Every step lands on exactly one position. Relative to the previous step, positions jump "backwards" about half of the time and "forwards" the other half. Whoever knows the secret maps a position back to its step with `π⁻¹`.

**Forward-moving state.** The key file does not contain the root of the tree. It holds only the current leaf and at most 128 nodes that cover every later step. A node can derive only the leaves below it. So once the key moves to step `j` with `ilerle(j)`, no leaf before `j` can ever be computed again. Jumping to any step costs at most 128 HMAC evaluations.

## 2. Box and turning lid

```
MAGIC 8 | key id 16 | box_id 32 | position p 32 | salt n 32 | wrapped CK 64 | lid tag 64 | body tag 64 | body …
└──────────────────────────────────── 312-byte lid ────────────────────────────────────────────┘
```

- **Body:** The data is locked once with a random content key unique to the box (CK, 512 bits). Its pad is `HMAC(Ks, block no)` and its tag is `HMAC(Km, MAGIC ‖ box_id ‖ C)`. The body is never touched again.
- **Lid:** CK is XORed with a 64-byte pad derived from `V(i)`. For CK this is a one-time pad in the strict sense. The lid tag covers every field of the lid and the body tag.
- **Rotation (`dondur`):** Every lid in the vault is opened at its old step, rewrapped at the current step with a fresh salt, and then the key moves forward and deletes the old steps. Even for a 10 GB box only 312 bytes are written.
- **Crash safety:** The order is: compute the new lids, write them to a journal, write them to the boxes, save the key, delete the journal. If the process stops before the key is saved, the old state is still in place and the next run finishes the job from the journal. No box is ever lost (`test_kesinti_sonrasi…`).
- **Position visible, step hidden:** A box carries the position `p` instead of the step. An observer cannot tell when a box was locked, how much time passed between two boxes, or their order.

## 3. Security rationale

**Single assumption (A1):** HMAC-SHA512 with a random key is a pseudorandom function (PRF).

1. **Permutation (PRP).** By the Luby–Rackoff theorem (1988), a Feistel network with PRF rounds is a strong pseudorandom permutation from 4 rounds on. OTIS uses 8. For the roughly 2⁴² steps used in 40 years, the distinguishing bound `q²/2¹²⁸ ≈ 2⁻⁴⁴` is negligible.
2. **Forward secrecy.** The tree is a GGM construction (Goldreich–Goldwasser–Micali, 1986). Under A1, deleted leaves are indistinguishable from random to anyone who knows the stored nodes. This is the standard argument for forward-secure generators (Bellare–Yee, 2003). Consequence: whoever captures the key's current state cannot open an old copy of a box taken before the rotation (`test_dondurme…`). Precisely: this protects old copies and boxes that are no longer in the vault. The current copy of a box that is still in the vault opens with the current key, as it must, because its content is the same.
3. **Secrecy.** In a sequence of hybrid games, first `V(i)`, then the lid pad, then the body pad are replaced with truly random values. At that point both lid and body are one-time pads. The total difference is bounded by the sum of PRF advantages plus the salt-collision probability `q²/2²⁵⁷`.
4. **Integrity.** There are two 512-bit tags (lid and body). A single flipped bit is detected; the chance of guessing a valid tag is 2⁻⁵¹² per attempt. Because the lid tag covers the body tag, a lid cannot be moved onto another box's body.
5. **Brute force.** Finding the secrets classically takes 2⁵¹² trials. With a quantum computer (Grover) it takes about 2²⁵⁶ sequential steps; at 10⁹ steps per second that is ≈ 3.7 × 10⁶⁰ years.

## 4. Honest limits

1. **Assumption-based.** By Shannon's bound, security is not unconditional; it rests on A1.
2. **Boxes must be in the vault.** Copies that are outside the vault during a rotation stay at the old step and cannot be opened once the key has moved on. This is exactly what forward secrecy means. Keep backups inside the vault, or add them before rotating.
3. **One shared vault for two devices.** A device whose state is ahead of a box's step cannot open that box; a device that is behind always can. When both devices rotate the same vault, boxes always sit at the most recent step and both devices can open them (`test_iki_cihaz…`).
4. **Traces on disk.** The old key state is replaced atomically, but SSDs may not physically erase the old block right away. Full-disk encryption (e.g. BitLocker) is recommended.
5. **One value per rotation.** Each step's value wraps the lids in the vault once during that rotation (each lid with its own salt), and is then deleted.
6. **Prototype.** Apart from tag comparison, the Python code is not hardened against side-channel attacks. No independent cryptographic review has taken place.

## 5. True one-time pad mode

**Pad.** A string of truly random bytes, loaded onto both devices once (an A file and a B file with the same content). A sends only from the first half, B only from the second half. So the two devices can never use the same byte, even without communicating (`test_yonler_cakismaz…`).

**Message.** Each message consumes its own pad region: 132 bytes of tag key plus as many pad bytes as the message. The ciphertext is `C = message ⊕ pad`, the Vernam cipher exactly. The tag is a one-time polynomial MAC over the prime field 2⁵²¹ − 1 (Wegman–Carter, 1981).

**Used values are deleted.** The sender zeroes the pad region in its own copy before the message leaves the device. The cursor moves past the region first, so even after a crash the region can never be chosen again. The receiver deletes the region in its copy after opening and delivering the message. As a result every message can be read **only once**; even if the pads are captured from both devices, messages already read cannot be opened.

**Security (assumption-free).**
1. *Secrecy:* Because the pad region is uniformly random and used once, by Shannon's theorem (1949) the ciphertext carries no information about the message. This holds against unlimited computing power, quantum computers included.
2. *Integrity:* The tag key `(r, s)` is random and used once. For a message of L blocks the chance of forging a tag is at most `(L + 1) / (2⁵²¹ − 1)`. This also holds against unlimited computing power.

**Honest limits.**
1. *Source of randomness:* The pad comes from the operating system's cryptographic generator (BCryptGenRandom on Windows). It is seeded with hardware noise, but strictly speaking it is itself a computation. For a fully assumption-free pad, pass output from a hardware random number generator or dice rolls with `--ek-entropi`. The pad is XORed with it; if either source is truly random, the pad is truly random.
2. *The pad runs out:* This is the price of needing no assumption (Shannon's bound). A 1 MiB pad carries about 524 KB of messages in each direction. When it is used up, the two devices need a new pad carried by hand.
3. *Moving the pad:* Move the pad between devices only physically (USB stick, by hand). A pad sent over a network loses its assumption-free status.
4. *Traces on disk:* As in vault mode, SSDs may not erase a zeroed block right away. Full-disk encryption is recommended.

## 6. Message mode

**Channel.** The `kanal` command produces two files, A and B. They contain the shared order secret `P` and a separate one-way tree for each direction (A→B and B→A). Each device keeps the remaining leaves of its own direction and the not-yet-opened leaves of the other direction. Because the directions are separate, the two devices can never use the same leaf.

**Sending.** The sender takes the next unused step `i` in its direction, derives the leaf and deletes it at once. The message does not leave the device until the state is saved to disk; after a crash at worst one step is wasted, but no step is ever used twice. The step is hidden by the secret permutation (`p = π(2i + direction)`), so neither the order nor the number of messages can be read from them.

```
MAGIC 8 | position p 32 | C | tag 64
V = HMAC(leaf_i, "OTIS|mesaj-deger|" ‖ p)     C = message ⊕ HMAC(Ks, block no)     tag = HMAC(Km, header ‖ C)
```

The channel id is not part of the message, so an observer cannot tell that two messages belong to the same channel.

**Receiving.** The receiver finds the step and direction with `π⁻¹(p)`, derives the leaf, checks the tag and opens the message. It then deletes **only that leaf** from the tree (puncturing). Late or out-of-order messages can therefore still be opened, while an opened message can never be opened again: its leaf is gone and cannot be recomputed from the remaining nodes.

**Security.**
1. *Secrecy and integrity:* Same argument as for vault mode. Under A1 every leaf is indistinguishable from random; when pad and tag key are random, encryption becomes a one-time pad.
2. *Forward secrecy:* The leaf of every sent and opened message is deleted on both devices. Even if one of them is captured today, messages opened before that cannot be opened (puncturing in a GGM tree; Bellare–Yee 2003, Green–Miers 2015).
3. *Replay:* The same message sent a second time is rejected.

**Honest limits.**
1. *Messages not yet arrived:* The leaves of messages still in transit or lost are kept on the receiving side in case they arrive late. If the receiving device is captured, those messages can be opened. This is the price of allowing out-of-order delivery.
2. *Carrier:* A carrier such as WhatsApp, email or a USB stick moves the message. It can neither read nor alter the content, but it can delay or drop the message, and it sees who the message goes to.
3. *State size:* With in-order delivery each side keeps at most 128 nodes. Every lost message adds at most 128 more nodes on the receiving side.

## 7. Implementation security

Correct mathematics can still be broken by implementation mistakes. The measures below close the weaknesses found in an internal audit. Each one is guarded by a test.

1. **Concurrent use.** When the same channel or pad file was used by two processes at once, both could pick the same value and use it for two messages, leaking the XOR of the two messages (demonstrated during the audit). Every state file is now protected by an operating-system lock (`fcntl.flock`, or `msvcrt.locking` on Windows). The lock covers only the "read, pick a value, save" moment; passwords and messages are asked for before it is taken. The test is deterministic: it widens the race window on purpose and proves first that the weakness really occurs without the lock, then that the lock closes it.
2. **File permissions.** Key, channel and pad files, as well as opened contents, are created readable by their owner only (`0600`). Previously they were readable by everyone on Linux and macOS.
3. **Atomic, durable writes.** State files are written to a unique temporary file, flushed to disk and swapped in one step; then the directory is flushed too. After a sudden power loss you get either the old state or the new one, never a mix.
4. **Password.** scrypt uses the OWASP-recommended parameters N = 2¹⁷, r = 8, p = 1, so every password guess needs about 128 MiB of memory. The parameter is stored in the file.
5. **Clock skew.** The rotation target can never be behind the most advanced lid in the vault. Even if a device with a slow clock rotates, boxes never fall back to a step the other device cannot reach.
6. **Comparisons.** All tag comparisons are constant-time (`hmac.compare_digest`).

**Honest limits for all modes.**
1. *Metadata:* Encrypted content cannot be read, but its size is visible. One-time pad messages carry their pad offset in the clear, which reveals the order of messages in one direction. Vault boxes show which key they belong to.
2. *Backups and cloud history:* An old copy of a key, channel or pad file brings deleted values back, and forward secrecy is lost for that copy. Do not keep these files in folders with version history such as OneDrive, Google Drive or Dropbox, or in backups. The two devices are the backup.
3. *No post-compromise recovery:* If a key file is stolen, later boxes and messages can also be read until a new key is created. If you suspect compromise, create a new key, channel or pad.
4. *Memory:* Python cannot reliably erase secrets from memory; the swap or hibernation file may write them to disk. The Rust program erases secrets as soon as they are no longer needed, but the operating system may already have copied them. Full-disk encryption reduces this risk.

## 8. Verification

`python test_otis.py` runs 27 tests.
- *Vault mode:* invertibility and non-repetition of the permutation, out-of-order jumps, forward secrecy, rotation, two devices and 40 years, a box left outside the vault, crash recovery, wrong key and tampering, password, fixed test vectors.
- *One-time pad mode:* ciphertext equals `message ⊕ pad` exactly, single read and deletion on both sides, directions never overlap and sending stops when the pad runs out, tampering and wrong pad, extra entropy.
- *Message mode:* both directions, out-of-order delivery and single opening; used leaves cannot be recomputed on either side and the state stays small; puncturing deletes exactly one leaf; tampering, another channel, and loading from a password-protected file.
- *Implementation security:* concurrent sends never reuse a value or a pad byte (and the weakness is shown to occur without the lock), file permissions and scrypt parameter, clock skew, messages cannot be linked to a channel.
- *Command line:* runs as a real process in both English and Turkish; both devices see the same fingerprint for a key, channel or pad, and a channel or pad replaced or changed on the way shows a different one; a secret file in a synced folder (OneDrive, Dropbox, Google Drive, iCloud and others) triggers a warning.

The position and value in `test_vektorleri.json` were verified by recomputing them with nothing but `hmac`, without using the implementation's code.

**Second implementation (`otis-rs/`).** A complete Rust implementation with the same commands and file formats, written from this document without reusing the Python code. It keeps every secret in memory that is erased when it goes out of scope (`zeroize`) and compares tags in constant time. `capraz_test.py` runs on Windows, macOS and Linux in both directions: Python locks boxes of 7 sizes (with and without a password, before and after a 40-year rotation), channel messages out of order and one-time pad messages, and Rust must open every one of them byte for byte and reject tampered ones; Rust creates keys, boxes, rotations, channels and pads, and Python must open everything; a rotation Python leaves unfinished is completed by Rust; Python and Rust processes sending on the same channel at the same moment must never use the same leaf; and both compute the same fingerprints. Writing the first, opening-only version found a bug in how the Rust side passed parameters to its scrypt library, not in the protocol.

**Third implementation (`docs/otis-cekirdek.js`).** The vault mode in plain JavaScript with no dependencies, including its own SHA-512, used by the live demo page. `docs/test-cekirdek.js` checks its SHA-512 and HMAC against Node's built-in implementation, reproduces the test vectors, and has JavaScript open boxes locked by Python and Python open boxes locked by JavaScript. The demo creates a fresh key in the visitor's browser, sends nothing over the network and is meant for showing how OTIS works, not for protecting real secrets.

**Fuzzing (`fuzz_otis.py`).** Valid boxes, messages, pad messages and key files are corrupted at random. The only acceptable outcomes are a clean rejection or, for an unchanged input, the exact original content. The first run found that a corrupted key or channel file crashed with a Python traceback instead of a clean error; this was fixed. Afterwards, 200,000 attempts (6,000 also given to the Rust implementation) produced no findings. A run of 20,000 attempts is part of the automatic checks.

**Automated protocol verification (`proverif/`).** The message and vault protocols are modeled in ProVerif, a standard tool that searches for attacks by an adversary who controls the whole network (Dolev–Yao model, HMAC as a one-way function). `kontrol.py` runs every model on each change and compares the results with the expected ones written in the model, including expected attacks. A model that "proves" everything could be empty, so each model also contains a scenario where an attack *must* be found.

| Model | Property | Result |
|---|---|---|
| `kasa.pv` | An old copy of a box removed from the vault stays secret even if the current key state is captured later (forward secrecy) | proved |
| `kasa.pv` | The current copy of a box still in the vault opens with the current key | attack found, as expected |
| `kasa.pv` | Every opened content was really locked (integrity) | proved |
| `mesaj.pv` | Opened messages stay secret even if both devices' states are captured later (forward secrecy) | proved |
| `mesaj.pv` | A message still in transit is exposed if the receiver is captured (the limit in section 6) | attack found, as expected |
| `mesaj.pv` | Every accepted message was sent exactly once by the other device (authentication, no replay) | proved |

The one-time pad mode is not modeled symbolically: its security is information-theoretic and rests on Shannon's proof, which is stronger than a symbolic model.

## 9. Threat model

This section says, for each kind of attacker, what OTIS protects and what it does not. "Device state" means the key, channel or pad file.

**Assumptions about the world.**
- The shared secret reaches the second device without anyone else seeing it (by hand, on a USB stick, never over a network). Whoever copies it on the way can read everything that secret protects. OTIS has no way to detect this.
- While you lock or open something, the device itself is not under the attacker's control.
- The operating system's random generator works (for the one-time pad, see `--ek-entropi` in section 5).

| Attacker | Protected | Not protected | Where |
|---|---|---|---|
| Sees, stores, changes, delays or drops everything between the devices (network, carrier, cloud) | Content cannot be read; any change is detected; a message cannot be replayed; in vault and message mode, the order and number of messages and when a box was locked stay hidden | Size of content, the fact that something was sent, to whom, and when; the order of one-time pad messages in one direction; dropping or delaying a message | 2, 6, 7, 8 |
| Has a box or message, but no device state | Content, as long as A1 holds (one-time pad: unconditionally) | – | 3, 5 |
| Captures device state today | Old box copies taken before a rotation; messages already opened; one-time pad messages already read | Everything the current state can open: boxes still in the vault, messages still in transit, and everything new until a new key is created | 3, 4, 6, 7 |
| Captures a password-protected device state | Content, as long as the password resists guessing (scrypt, about 128 MiB of memory per guess) | A weak password | 7 |
| Finds an old copy of the device state (backup, cloud version history) | – | Everything that old copy could open: forward secrecy is lost for that copy | 7 |
| Runs malware on the device while it is in use | – | Everything that passes through the device: no encryption tool can protect against this | – |
| Has physical access to the disk later | Deleted values, if full-disk encryption is used | Without it, possibly old blocks on an SSD, swap or hibernation file | 4, 5, 7 |
| Measures timing, power or cache behaviour | Tag comparisons (constant-time) | Other parts of the Python code are not hardened | 4, 7 |
| Forces you to hand over the key | – | OTIS offers no deniability: an opened box shows its real content | – |

**Quantum computers.** OTIS uses no public-key cryptography (no RSA, no elliptic curves), so Shor's algorithm, which breaks those, has nothing to attack. The shared secret is moved by hand instead of being agreed over a network. Against the symmetric parts, Grover's algorithm at best halves the security level in bits: finding a 512-bit secret drops from 2⁵¹² to about 2²⁵⁶ steps (section 3). NIST's 2026 transition plan says it does not expect to move away from its symmetric standards as part of the post-quantum migration and places SHA-512 in its highest security category (category 5) (NIST IR 8547, sections 2.1.3 and 4.1.3). The one-time pad mode does not depend on computation at all, so it holds against any computer. The weakest point against a quantum computer is the same as against a classical one: a weak password on a device state. In theory Grover could speed up password guessing quadratically, which makes a strong password matter even more.

**Artificial intelligence.** No publicly known method, with or without AI, can distinguish HMAC-SHA512 with a secret key from a random function. Such a method would be a mathematical breakthrough and would break much of today's internet security, not only OTIS. Where AI is already effective is finding mistakes in code: in 2024 Google's Big Sleep agent found an exploitable bug in SQLite that years of fuzzing had missed. The realistic risk for OTIS is therefore an implementation error, not the mathematics. OTIS answers this by being fully open and by checking itself in several independent ways: tests that prove each risk (section 8), fuzzing, three implementations that must agree byte for byte, and automated protocol verification. The internal audit in section 7 found a real flaw in exactly this way. Reviews with any tool, AI included, are welcome; see [SECURITY.md](SECURITY.md).

## References

- Shannon, C. E. (1949). Communication Theory of Secrecy Systems. *Bell System Technical Journal*, 28(4).
- Wegman, M. N., Carter, J. L. (1981). New hash functions and their use in authentication and set equality. *JCSS*, 22(3).
- Goldreich, O., Goldwasser, S., Micali, S. (1986). How to construct random functions. *Journal of the ACM*, 33(4).
- Luby, M., Rackoff, C. (1988). How to construct pseudorandom permutations from pseudorandom functions. *SIAM Journal on Computing*, 17(2).
- Bellare, M., Canetti, R., Krawczyk, H. (1996). Keying hash functions for message authentication. *CRYPTO '96*.
- Blanchet, B. (2001). An efficient cryptographic protocol verifier based on Prolog rules. *CSFW 2001*.
- Bellare, M., Yee, B. (2003). Forward-security in private-key cryptography. *CT-RSA 2003*.
- Big Sleep team, Google Project Zero and Google DeepMind (2024). From Naptime to Big Sleep: Using Large Language Models To Catch Vulnerabilities In Real-World Code. Project Zero blog.
- Green, M. D., Miers, I. (2015). Forward secure asynchronous messaging from puncturable encryption. *IEEE S&P 2015*.
- Moody, D., Perlner, R., Regenscheid, A., Robinson, A., Cooper, D. (2026). Transition to Post-Quantum Cryptography Standards. NIST IR 8547.
