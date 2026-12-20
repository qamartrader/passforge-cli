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
```

## Why PassForge?

- **Secure by default** — randomness comes from `secrets`, not `random`.
- **Guaranteed variety** — every generated password contains at least one
  lowercase, uppercase, digit, and symbol (unless you turn a pool off).
- **Passphrases that stick** — four to six random words beat a short,
  complicated password for both memory and strength.
- **Honest strength check** — entropy estimate in bits, a clear label,
  and practical tips. Common passwords are flagged instantly.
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

### `passphrase`

| Flag | Meaning |
|---|---|
| `--words N` | Number of words (default 4) |
| `--count N` | Generate N passphrases |
| `--separator S` | Word separator (default `-`) |

### `check`

```bash
python passforge.py check "hunter2"
# Strength: [#----] Very weak  (~36 bits of entropy)
#   tip: Use at least 12 characters.
#   ...
```

## Tests

```bash
python -m unittest discover -s tests
```

## Roadmap

- [ ] Copy to clipboard (`--copy`)
- [ ] PIN generator
- [ ] Bulk generation to a file
- [ ] Custom word list for passphrases

## License

MIT — free to use, copy, and modify. See [LICENSE](LICENSE).
