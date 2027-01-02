# PassForge CLI

A tiny, dependency-free command-line tool to **generate strong passwords**,
create **memorable passphrases**, and **check password strength** — fully
offline, using Python's cryptographically secure `secrets` module.

No installs, no accounts, no network. Just Python 3.8+.

## Quick start

```bash
git clone https://github.com/qamartrader/passforge-cli.git
cd passforge-cli

# Generate a 16-character password
python passforge.py generate

# Longer passwords, five at a time
python passforge.py generate --length 24 --count 5

# Letters and digits only (for sites that reject symbols)
python passforge.py generate --no-symbols

# Avoid look-alike characters (l, I, 1, O, 0)
python passforge.py generate --avoid-ambiguous

# A memorable passphrase
python passforge.py passphrase --words 5
# e.g. Amber-Falcon-River-Cedar-42

# Check how strong an existing password is
python passforge.py check "your-password-here"

# A non-trivial numeric PIN (never 123456 / 111111 / 121212)
python passforge.py pin --length 6

# Copy straight to the clipboard, wiped automatically after 30 seconds
python passforge.py generate --copy --clear-after 30

# Site refuses some characters? Exclude them; --no-repeat = all different
python passforge.py generate --exclude '@#"' --no-repeat

# Machine-readable output for scripts
python passforge.py generate --json
python passforge.py check --json "your-password-here"

# Passphrase from your own word list (one word per line)
python passforge.py passphrase --wordlist my-words.txt

# Audit a whole list at once (one password per line; never echoed back)
python passforge.py audit my-passwords.txt
python passforge.py audit --json < my-passwords.txt

# Opt-in leak check: hidden prompt, only 5 hash chars leave your PC
python passforge.py breach
python passforge.py breach --json
```

## Why PassForge?

- **Secure by default** — randomness comes from `secrets`, not `random`.
- **Guaranteed variety** — every generated password contains at least one
  lowercase, uppercase, digit, and symbol (unless you turn a pool off).
- **Passphrases that stick** — four to six random words beat a short,
  complicated password for both memory and strength.
- **Honest strength check** — entropy estimate in bits, a clear label,
  an offline crack-time estimate, and practical tips. Common passwords
  are flagged instantly, and guessable patterns entropy alone misses —
  keyboard walks (`qwerty`), straight runs (`abcd`, `1234`), repeated
  blocks — slash the score with a clear warning.
- **Clipboard with auto-clear** — `--copy --clear-after 30` puts the
  secret on your clipboard and wipes it 30 seconds later, so it does
  not sit there for every app to read. Works on Windows, macOS and
  Linux (Wayland/X11) with no extra installs.
- **Fits site rules** — `--exclude '@#"'` keeps refused characters out
  entirely, and `--no-repeat` makes every character different while still
  covering lowercase, uppercase, digits and symbols. Excluding a whole
  pool is refused with a clear error instead of a silently weaker password.
- **Breach check, privacy-first** — `breach` asks Have I Been Pwned via
  k-anonymity: only the first 5 characters of the SHA-1 hash leave your
  machine, never the password. Hidden prompt, so nothing lands in shell
  history. Offline by default; this one command is opt-in.
- **Batch audit, zero exposure** — `audit` grades a whole password list
  (weak / fair / strong counts, reused entries, common and patterned
  hits, one A–F grade) without ever printing a password. The checker
  also sees through leet-speak (`P@ssw0rd!` is still `password`) and
  flags years/dates attackers guess early.
- **PINs that are not a joke** — `pin` never returns all-same digits,
  straight runs, or repeated blocks.
- **Script-friendly** — `--json` on every command, `--version`, and
  custom passphrase word lists with `--wordlist`.
- **Zero dependencies** — one file, standard library only.

## Options

### `generate`

| Flag | Meaning |
|---|---|
| `--length N` | Password length (default 16) |
| `--count N` | Generate N passwords |
| `--no-symbols` | Letters and digits only |
| `--no-digits` | No digits |
| `--no-upper` | No uppercase letters |
| `--avoid-ambiguous` | Skip `l I 1 O 0` |
| `--exclude CHARS` | Characters a site refuses; never appear |
| `--no-repeat` | Every character different |
| `--copy` | Copy the first result to the clipboard |
| `--clear-after N` | Wipe the clipboard after N seconds (with `--copy`) |
| `--json` | Machine-readable JSON output |

### `passphrase`

| Flag | Meaning |
|---|---|
| `--words N` | Number of words (default 4) |
| `--count N` | Generate N passphrases |
| `--separator S` | Word separator (default `-`) |
| `--wordlist FILE` | Custom word list, one word per line (`#` = comment) |
| `--copy` / `--clear-after N` / `--json` | As above |

### `check`

```bash
python passforge.py check "hunter2"
# Strength: [#----] Very weak  (~36 bits of entropy)
#   tip: Use at least 12 characters.
#   ...
```

### `audit`

```bash
python passforge.py audit my-passwords.txt
# Batch audit: grade C (42 passwords, average score 2.1/4)
#   weak or worse: 9   fair: 18   strong or better: 15
#   reused entries: 6 of 42 (39 unique)
#   common/leet-common: 3   guessable patterns: 11
#   (passwords themselves are never printed)
```

### `pin`

```bash
python passforge.py pin --length 6 --count 3
# 498832  (never 123456, 111111 or 121212)
```

## Tests

```bash
python -m unittest discover -s tests
```

## Roadmap

- [x] Copy to clipboard with auto-clear (`--copy --clear-after`)
- [x] PIN generator (`pin`)
- [x] Custom word list for passphrases (`--wordlist`)
- [x] JSON output for scripts (`--json`)
- [x] Site-rule passwords (`--exclude`, `--no-repeat`)
- [x] Batch audit (`audit`, passwords never echoed)
- [x] Opt-in breach check (`breach`, HIBP k-anonymity — password never sent)
- [ ] Bulk generation to a file
- [ ] Optional breach check (k-anonymity, password never leaves the PC)

## License

MIT — free to use, copy, and modify. See [LICENSE](LICENSE).
