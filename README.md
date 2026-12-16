# OTIS

**One Secret. Two Devices. Infinite Synchronization.**

<a href="https://dev-motopack.github.io/otis/"><img src="https://raw.githubusercontent.com/dev-motopack/otis/main/docs/kafes.svg" width="100%" alt="An OTIS key's secret positions jumping in a hidden order, step after step"></a>

Every dot is one step of an OTIS key: its position in a space of 2<sup>256</sup>, jumping forwards and backwards in a secret order and never repeating. What you see is a recording: the first 128 steps of a public demo key, computed by OTIS, slowed down 128 times and replayed as an 8-second loop. The loop repeats; the real key does not, and it takes 2048 steps per second. **[Run it live in your browser](https://dev-motopack.github.io/otis/)**: there a new key is created on your device and never leaves it, and you can lock a box and watch its lid turn.

[Türkçe](https://github.com/dev-motopack/otis/blob/main/README.tr.md) · [Design and security rationale](https://github.com/dev-motopack/otis/blob/main/DESIGN.md) · [Security policy](https://github.com/dev-motopack/otis/blob/main/SECURITY.md) · License: Apache-2.0

OTIS is free, open-source encryption for two devices that share one secret. It was built for everyone, with no commercial goal, so that anyone can protect what matters to them and check exactly how that protection works.

> **⚠ Status: research prototype, not yet independently audited.**
> The design and its security arguments are public in [DESIGN.md](https://github.com/dev-motopack/otis/blob/main/DESIGN.md) and every claim is covered by tests, but no independent cryptographer has reviewed OTIS yet. Until that happens, do not rely on it as your only protection for life-critical secrets. The one exception is the one-time pad mode, whose security does not depend on any computational assumption. Please read [SECURITY.md](https://github.com/dev-motopack/otis/blob/main/SECURITY.md) and help us find problems.

## Three modes

| Mode | For | Security rests on |
|---|---|---|
| **Vault** | Files of any size, kept for decades | HMAC-SHA512 being a pseudorandom function |
| **True one-time pad** | Small secrets: passwords, seed phrases, codes | Nothing computational. Shannon's perfect secrecy |
| **Messages** | Two devices talking over any carrier (email, chat, USB), no network code | HMAC-SHA512 being a pseudorandom function |

**How it works, in one paragraph.** A step counter moves forward 2048 times per second and never goes back. A secret permutation throws each step to an unpredictable position in a space of 2²⁵⁶ positions, so positions jump around in a secret order and never repeat. Each step's 512-bit value comes from a one-way tree: once the key moves forward, past values are deleted and can never be computed again. In the vault, every box's lid turns together with the key, so the key and the lock always match ("Key = Lock"). Once a box is removed from the vault and the vault is rotated, every old copy of it left anywhere (in a backup, on a stolen disk) becomes permanently unreadable, even if the key is stolen later. A box that is still in the vault can, of course, be opened with the current key.

## Install

Python 3.8 or newer. No other packages: OTIS uses only the Python standard library, so the same code can still be run decades from now.

```sh
pip install otis-crypto
```

This installs the `otis` command. OTIS is a single file, so you can also run it without installing: download `otis.py` and use `python otis.py` instead of `otis`. The examples below use `python otis.py`.

The command-line interface speaks English and Turkish. The language follows your system language, or set it with `OTIS_LANG=en` or `OTIS_LANG=tr`. Every command has an English and a Turkish name (`lock` = `kilitle`, `rotate` = `dondur`, …); code comments are in Turkish. `otis --version` shows the version.

## Vault mode

```sh
python otis.py key my.key --password           # create key (copy it to the second device now)
python otis.py lock my.key vault/secret.pdf     # lock -> vault/secret.pdf.otis
python otis.py rotate my.key vault              # rotate every lid to now, delete old values
python otis.py open my.key vault/secret.pdf.otis -o secret.pdf
python otis.py status my.key                    # status and fingerprint (also for channel and pad files)
python otis.py watch my.key --seconds 5         # watch the counter jump in secret order
```

- After copying the key, run `status` on both devices and compare the fingerprints by eye. If they differ, the file was changed on the way: do not use it. The same works for channel and pad files (for a pad, before any message).
- If you lose the key, the boxes cannot be opened. There is no recovery, no master key, no reset.
- Keep every copy of a box inside the vault when you rotate. A copy left outside stays at an old step and becomes unopenable.
- When both devices rotate the same vault, both can always open every box.
- Do not keep key, channel or pad files in folders with version history (OneDrive, Google Drive, Dropbox) or in backups: an old copy brings deleted values back. The two devices are the backup. OTIS prints a warning when a key, channel or pad file sits in a known synced folder.

## True one-time pad mode

```sh
python otis.py pad A.ped B.ped --size 1048576    # carry B.ped to the other device by hand, delete it here
python otis.py pad-lock A.ped                    # type a message, get one line of text to send
python otis.py pad-open B.ped "<message>"        # opens exactly once
```

Each message can be opened only once; the pad bytes it used are erased on both devices. For a pad that is random without any assumption, add `--extra-entropy <file>` with output from a hardware random number generator or dice rolls.

## Message mode

```sh
python otis.py channel A.kanal B.kanal --password  # carry B.kanal to the other device
python otis.py send A.kanal                        # type a message, get one line of text to send
python otis.py receive B.kanal "<message>"         # opens exactly once, even if messages arrive out of order
```

## Rust program

`otis-rs/` is a second, complete implementation of OTIS in Rust, with the same commands and the same file formats: one device can use the Python version and the other the Rust version. Unlike Python, it erases secrets from memory as soon as they are no longer needed and compares every tag in constant time. With Rust installed:

```sh
cargo build --release --manifest-path otis-rs/Cargo.toml    # -> otis-rs/target/release/otis-rs
otis-rs/target/release/otis-rs key my.key --password
```

Differences from the Python version: there is no `watch` command, and times are shown in UTC. For automated tests a password can also be given in the `OTIS_PAROLA` environment variable; other programs of the same user may be able to read it, so do not use it for real secrets. Erasing memory is best effort: the operating system may already have copied a secret to its swap file.

## Verify it yourself

```sh
python test_otis.py                                    # 27 tests
cargo build --release --manifest-path otis-rs/Cargo.toml
python capraz_test.py otis-rs/target/release/otis-rs          # cross-implementation test, both directions
python fuzz_otis.py 20000 otis-rs/target/release/otis-rs      # fuzzing with malformed inputs
```

- **Second implementation.** `otis-rs/` is written from [DESIGN.md](https://github.com/dev-motopack/otis/blob/main/DESIGN.md) alone without reusing the Python code. The cross-implementation test runs in both directions on Windows, macOS and Linux: Rust opens every box, channel message and one-time pad message that Python creates (including password-protected files and boxes rotated 40 years ahead), Python opens everything Rust creates, either side completes a rotation the other left unfinished, and Python and Rust processes sending on the same channel at the same moment never use the same value. Both implementations come from the same project, so their independence is limited; implementations by other people are very welcome.
- **Fuzzing.** `fuzz_otis.py` feeds OTIS corrupted boxes, messages and key files (bit flips, truncation, splicing, extreme header values, random bytes). The only acceptable outcomes are a clean rejection or, for an unchanged input, the exact original content. In 200,000 attempts, with 6,000 of them also given to the Rust implementation, there were no findings.
- **Automated protocol verification.** The message and vault protocols are modeled in ProVerif (`proverif/`). It proves forward secrecy, integrity and authentication with replay protection, and finds exactly the attacks the documentation lists as known limits. See [DESIGN.md](https://github.com/dev-motopack/otis/blob/main/DESIGN.md), section 8.
- All of this runs automatically on Windows, macOS and Linux for every change (see the Actions tab). `test_vektorleri.json` holds fixed test vectors that can be recomputed with nothing but `hmac` and `hashlib`.

## How OTIS was made

The idea and requirements of OTIS come from Batuhan, who does not write code. The design, the Python, Rust and JavaScript implementations, the tests, the fuzzing harness, the ProVerif models and the documentation were produced by Claude, an AI model made by Anthropic, in conversation with him and at his direction. He made the decisions on scope, naming, licensing and publication. Because most of the work was machine-generated, independent review matters even more than usual: every claim here is meant to be checked against the code and the tests.

## Contributing

OTIS becomes trustworthy only when many people try to break it and fail. Reviews, attacks, second implementations and translations are all welcome. Report vulnerabilities privately as described in [SECURITY.md](https://github.com/dev-motopack/otis/blob/main/SECURITY.md); open an issue for everything else.

## License

Apache License 2.0. Anyone may use, modify and share OTIS for any purpose, including commercial use. The license also includes a patent grant, so no contributor can later use a patent against users.
