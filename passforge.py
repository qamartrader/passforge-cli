#!/usr/bin/env python3
"""PassForge - a tiny, dependency-free password generator and strength checker.

Generate strong random passwords, memorable passphrases, and check how
strong an existing password is. Everything runs locally; nothing is
sent anywhere.

Examples:
    python passforge.py generate
    python passforge.py generate --length 24 --count 5
    python passforge.py generate --no-symbols
    python passforge.py passphrase --words 5
    python passforge.py check "my-password-here"
    python passforge.py pin --length 6
    python passforge.py generate --copy --clear-after 30
    python passforge.py generate --json
    python passforge.py generate --exclude '@#"' --no-repeat
    python passforge.py audit my-passwords.txt   # one per line, never echoed
    python passforge.py breach          # opt-in leak check, hidden prompt
"""

import argparse
import getpass
import hashlib
import json
import math
import os
import secrets
import string
import subprocess
import sys
import time
import urllib.request

__version__ = "1.4.0"

# A small built-in word list for passphrases (easy to type, easy to remember).
WORDS = [
    "amber", "anchor", "apple", "arrow", "atlas", "bamboo", "banjo", "beacon",
    "birch", "breeze", "bridge", "bronze", "cactus", "candle", "canyon",
    "cedar", "cherry", "cipher", "cliff", "cobalt", "comet", "copper",
    "coral", "crystal", "dawn", "delta", "desert", "diamond", "dolphin",
    "dragon", "drift", "dune", "eagle", "echo", "ember", "emerald", "falcon",
    "fern", "fjord", "flame", "flint", "forest", "frost", "galaxy", "garden",
    "glacier", "golden", "granite", "harbor", "hazel", "heron", "horizon",
    "iceberg", "indigo", "iris", "island", "ivory", "jade", "jasper",
    "juniper", "karma", "kayak", "lagoon", "lantern", "larch", "lava",
    "lemon", "lily", "linen", "lion", "lotus", "lunar", "magnet", "mango",
    "maple", "marble", "meadow", "meteor", "mint", "mirror", "mist",
    "monsoon", "mosaic", "moss", "nectar", "nickel", "nimbus", "nomad",
    "north", "oasis", "ocean", "olive", "onyx", "opal", "orbit", "orchid",
    "osprey", "otter", "palm", "panda", "papaya", "pebble", "pepper",
    "petal", "phoenix", "pine", "piper", "plaza", "plum", "polar", "pond",
    "poplar", "prairie", "prism", "puma", "quartz", "quiver", "rain",
    "raven", "reed", "reef", "ridge", "river", "robin", "rocket", "rowan",
    "ruby", "saffron", "sage", "salmon", "sand", "sapphire", "satin",
    "sequoia", "shadow", "shell", "sierra", "silk", "silver", "sky",
    "slate", "snow", "solar", "sparrow", "spice", "spruce", "stone",
    "storm", "stream", "summit", "sunset", "surf", "tango", "teak",
    "tempest", "thistle", "tide", "tiger", "timber", "topaz", "tornado",
    "tower", "trail", "tulip", "tundra", "turtle", "twilight", "umbra",
    "valley", "vanilla", "velvet", "venus", "verbena", "violet", "viper",
    "vista", "volcano", "walnut", "waterfall", "wave", "willow", "winter",
    "wisteria", "wolf", "wren", "yarrow", "yellow", "yonder", "zephyr",
    "zinc", "zinnia",
]

COMMON_PASSWORDS = {
    "123456", "123456789", "12345678", "password", "qwerty", "abc123",
    "football", "monkey", "letmein", "dragon", "111111", "baseball",
    "iloveyou", "trustno1", "sunshine", "master", "welcome", "shadow",
    "ashley", "michael", "ninja", "mustang", "password1", "1234567890",
}


def generate_password(length=16, use_symbols=True, use_digits=True,
                      use_upper=True, avoid_ambiguous=False,
                      exclude="", no_repeat=False):
    """Return a cryptographically secure random password.

    exclude: characters a site refuses (e.g. quotes or @) - they never appear.
    no_repeat: every character is different, still covering every pool.
    """
    if length < 4:
        raise ValueError("length must be at least 4")
    pools = [string.ascii_lowercase]
    if use_upper:
        pools.append(string.ascii_uppercase)
    if use_digits:
        pools.append(string.digits)
    if use_symbols:
        pools.append("!@#$%^&*()-_=+[]{}<>?")

    banned = set(exclude or "")
    if avoid_ambiguous:
        banned |= set("lI1O0o")
    if banned:
        pools = ["".join(c for c in pool if c not in banned) for pool in pools]
    if any(not pool for pool in pools):
        raise ValueError("exclude removes every character from a required pool; "
                         "turn that pool off or exclude fewer characters")
    alphabet = "".join(pools)
    if no_repeat and length > len(alphabet):
        raise ValueError(f"no-repeat length {length} exceeds the {len(alphabet)} "
                         "available characters")

    # Guarantee at least one character from every selected pool.
    chars = [secrets.choice(pool) for pool in pools]
    if no_repeat:
        rest = [c for c in alphabet if c not in chars]
        chars += secrets.SystemRandom().sample(rest, length - len(chars))
    else:
        chars += [secrets.choice(alphabet) for _ in range(length - len(chars))]
    secrets.SystemRandom().shuffle(chars)
    return "".join(chars)


def generate_passphrase(words=4, separator="-", capitalize=True, add_number=True, wordlist=None):
    """Return a memorable passphrase like 'Amber-Falcon-River-42'."""
    if words < 2:
        raise ValueError("words must be at least 2")
    chosen = [secrets.choice(wordlist or WORDS) for _ in range(words)]
    if capitalize:
        chosen = [w.capitalize() for w in chosen]
    phrase = separator.join(chosen)
    if add_number:
        phrase += separator + str(secrets.randbelow(90) + 10)
    return phrase


def generate_pin(length=6):
    """Return a numeric PIN that is never trivial (all-same, straight run,
    or a repeated block like 121212)."""
    if length < 4:
        raise ValueError("PIN length must be at least 4")
    while True:
        pin = "".join(secrets.choice(string.digits) for _ in range(length))
        if len(set(pin)) == 1:
            continue
        digits = [int(c) for c in pin]
        if all(digits[i + 1] - digits[i] == 1 for i in range(length - 1)):
            continue
        if all(digits[i + 1] - digits[i] == -1 for i in range(length - 1)):
            continue
        if length % 2 == 0 and pin[: length // 2] == pin[length // 2:]:
            continue
        return pin


def load_wordlist(path):
    """Load a custom passphrase word list: one word per line, # = comment."""
    words = []
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            word = line.strip()
            if word and not word.startswith("#"):
                words.append(word)
    if len(words) < 8:
        raise ValueError("word list needs at least 8 words")
    return words


KEYBOARD_ROWS = ["qwertyuiop", "asdfghjkl", "zxcvbnm", "1234567890"]


def find_patterns(password):
    """Spot guessable patterns entropy alone misses: runs, keyboard walks,
    and repeated blocks. Returns a list of human-readable warnings."""
    warnings = []
    low = password.lower()
    for i in range(len(low) - 3):
        chunk = low[i:i + 4]
        if chunk.isalnum() and all(ord(chunk[j + 1]) - ord(chunk[j]) == 1 for j in range(3)):
            warnings.append(f"Contains a straight run ('{chunk}') - attackers try those first.")
            break
    for row in KEYBOARD_ROWS:
        for i in range(len(row) - 3):
            if row[i:i + 4] in low or row[i:i + 4][::-1] in low:
                warnings.append("Contains a keyboard walk (like 'qwerty') - very guessable.")
                return warnings
    for size in (2, 3, 4):
        if len(password) >= size * 3:
            block = password[:size]
            if block * (len(password) // size) == password[: size * (len(password) // size)]:
                warnings.append("Repeats the same block over and over.")
                break
    if leet_normalized(password) in COMMON_PASSWORDS and low not in COMMON_PASSWORDS:
        warnings.append("Leet-speak version of a common password (like 'p@ssw0rd') - attackers try those too.")
    digits = "".join(c for c in password if c.isdigit())
    if any(1900 <= int(digits[i:i + 4]) <= 2099 for i in range(len(digits) - 3)):
        warnings.append("Contains a year/date - birthdays and anniversaries are guessed early.")
    return warnings


LEET_MAP = str.maketrans({"@": "a", "4": "a", "8": "b", "3": "e", "6": "g",
                          "1": "l", "!": "i", "0": "o", "$": "s", "5": "s",
                          "7": "t", "2": "z"})


def leet_normalized(password):
    """Undo leet-speak and strip trailing digits/symbols, so 'P@ssw0rd!'
    is recognised as the common password it really is."""
    core = password.lower().rstrip("0123456789!@#$%^&*()-_=+[]{}<>?.,")
    return core.translate(LEET_MAP)


def crack_time_estimate(password):
    """Rough time to brute-force at 10 billion guesses/sec (fast offline
    hash, modern GPU rig). Returns a human-readable string."""
    bits = entropy_bits(password)
    if find_patterns(password):
        bits = max(bits - 30, 0)
    seconds = (2 ** max(bits - 1, 0)) / 1e10
    if seconds < 1:
        return "under a second"
    units = [("year", 365.25 * 24 * 3600), ("day", 24 * 3600),
             ("hour", 3600), ("minute", 60), ("second", 1)]
    for name, size in units:
        if seconds >= size:
            value = seconds / size
            if value >= 1e12:
                return f"{value:.1e} {name}s"
            return f"about {value:,.0f} {name}{'s' if value != 1 else ''}"
    return "under a second"


def copy_to_clipboard(text):
    """Copy via the platform clipboard tool (stdlib only, no dependency).
    Returns True on success."""
    if sys.platform.startswith("win"):
        cmd = ["clip"]
    elif sys.platform == "darwin":
        cmd = ["pbcopy"]
    elif os.environ.get("WAYLAND_DISPLAY"):
        cmd = ["wl-copy"]
    else:
        cmd = ["xclip", "-selection", "clipboard"]
    try:
        subprocess.run(cmd, input=text.encode(), check=True,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        return True
    except (OSError, subprocess.CalledProcessError):
        # Linux fallback chain
        for alt in (["xsel", "--clipboard", "--input"], ["wl-copy"]):
            try:
                subprocess.run(alt, input=text.encode(), check=True,
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                return True
            except (OSError, subprocess.CalledProcessError):
                continue
        return False


def copy_with_auto_clear(text, clear_after=0):
    """Copy, then optionally wipe the clipboard after N seconds so the
    secret does not sit there for every app to read."""
    if not copy_to_clipboard(text):
        print("warning: no clipboard tool found, copy it manually", file=sys.stderr)
        return False
    print("copied to clipboard", file=sys.stderr)
    if clear_after and clear_after > 0:
        print(f"clipboard clears in {clear_after}s (Ctrl+C to keep it)", file=sys.stderr)
        try:
            time.sleep(clear_after)
            copy_to_clipboard("")
            print("clipboard cleared", file=sys.stderr)
        except KeyboardInterrupt:
            print("kept on clipboard", file=sys.stderr)
    return True


def entropy_bits(password):
    """Estimate password entropy in bits from its character pool size."""
    pool = 0
    if any(c.islower() for c in password):
        pool += 26
    if any(c.isupper() for c in password):
        pool += 26
    if any(c.isdigit() for c in password):
        pool += 10
    if any(not c.isalnum() for c in password):
        pool += 32
    if pool == 0:
        return 0.0
    return len(password) * math.log2(pool)


def check_strength(password):
    """Return (score 0-4, label, list of tips) for a password."""
    tips = []
    if password.lower() in COMMON_PASSWORDS:
        return 0, "Very weak", ["This is one of the most common passwords. Change it now."]
    if leet_normalized(password) in COMMON_PASSWORDS:
        extra = [w for w in find_patterns(password) if "Leet-speak" not in w]
        return 0, "Very weak", ["This is a common password in disguise - leet-speak "
                                "or extra digits/symbols (like 'p@ssw0rd'). Change it now."] + extra
    if len(password) < 8:
        tips.append("Use at least 12 characters.")
    if not any(c.isupper() for c in password):
        tips.append("Add uppercase letters.")
    if not any(c.islower() for c in password):
        tips.append("Add lowercase letters.")
    if not any(c.isdigit() for c in password):
        tips.append("Add numbers.")
    if not any(not c.isalnum() for c in password):
        tips.append("Add symbols like ! @ # $.")
    if len(set(password)) <= 3:
        tips.append("Avoid repeating the same few characters.")

    pattern_warnings = find_patterns(password)
    tips.extend(pattern_warnings)
    bits = entropy_bits(password)
    if pattern_warnings:
        bits = max(bits - 30, 0)  # patterns slash real-world strength
    if bits < 28:
        score, label = 0, "Very weak"
    elif bits < 45:
        score, label = 1, "Weak"
    elif bits < 65:
        score, label = 2, "Fair"
    elif bits < 90:
        score, label = 3, "Strong"
    else:
        score, label = 4, "Excellent"
    return score, label, tips


def audit_passwords(passwords):
    """Audit a batch (e.g. an exported password list) without ever echoing
    a password back: counts, reuse, common/patterned hits and one grade."""
    entries = [p for p in passwords if p]
    if not entries:
        raise ValueError("no passwords to audit")
    if len(entries) > 10000:
        raise ValueError("audit is capped at 10000 passwords per run")
    scores = [check_strength(p)[0] for p in entries]
    seen = {}
    for p in entries:
        seen[p] = seen.get(p, 0) + 1
    reused = sum(count for count in seen.values() if count > 1)
    weak = sum(1 for sc in scores if sc <= 1)
    average = sum(scores) / len(scores)
    grade = ("A" if average >= 3.5 and not reused else
             "B" if average >= 2.8 else
             "C" if average >= 2.0 else
             "D" if average >= 1.2 else "F")
    return {
        "total": len(entries),
        "grade": grade,
        "average_score": round(average, 2),
        "weak_or_worse": weak,
        "fair": sum(1 for sc in scores if sc == 2),
        "strong_or_better": sum(1 for sc in scores if sc >= 3),
        "reused_entries": reused,
        "unique_passwords": len(seen),
        "common_passwords": sum(1 for p in entries
                                 if p.lower() in COMMON_PASSWORDS
                                 or leet_normalized(p) in COMMON_PASSWORDS),
        "patterned": sum(1 for p in entries if find_patterns(p)),
    }


def breach_count(password, fetch=None, timeout=10):
    """Opt-in Have I Been Pwned check using k-anonymity.

    Only the first 5 hex chars of the SHA-1 hash leave this machine;
    the password and full hash never do. Returns how many times the
    password appears in known breaches (0 = not found).
    """
    digest = hashlib.sha1(password.encode("utf-8")).hexdigest().upper()
    prefix, suffix = digest[:5], digest[5:]
    if fetch is None:
        def fetch(url):
            req = urllib.request.Request(
                url, headers={"User-Agent": f"PassForge/{__version__}"})
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                return resp.read().decode("utf-8", "replace")
    body = fetch(f"https://api.pwnedpasswords.com/range/{prefix}")
    for line in body.splitlines():
        tail, _, count = line.partition(":")
        if tail.strip().upper() == suffix:
            try:
                return int(count.strip())
            except ValueError:
                return 0
    return 0



def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="passforge",
        description="Generate strong passwords and passphrases, and check password strength. Offline by default; breach check is opt-in.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    gen = sub.add_parser("generate", help="Generate random password(s)")
    gen.add_argument("--length", type=int, default=16, help="Password length (default 16)")
    gen.add_argument("--count", type=int, default=1, help="How many to generate (default 1)")
    gen.add_argument("--no-symbols", action="store_true", help="Letters and digits only")
    gen.add_argument("--no-digits", action="store_true", help="No digits")
    gen.add_argument("--no-upper", action="store_true", help="Lowercase only (plus digits/symbols)")
    gen.add_argument("--avoid-ambiguous", action="store_true",
                     help="Skip look-alike characters (l, I, 1, O, 0)")
    gen.add_argument("--exclude", default="", metavar="CHARS",
                     help="Characters a site refuses; they never appear, e.g. --exclude '@#\"'")
    gen.add_argument("--no-repeat", action="store_true",
                     help="Every character different, still covering every pool")
    gen.add_argument("--copy", action="store_true", help="Copy the first result to the clipboard")
    gen.add_argument("--clear-after", type=int, default=0, metavar="SECONDS",
                     help="Wipe the clipboard after N seconds (with --copy)")
    gen.add_argument("--json", action="store_true", help="Machine-readable JSON output")

    phrase = sub.add_parser("passphrase", help="Generate a memorable passphrase")
    phrase.add_argument("--words", type=int, default=4, help="Number of words (default 4)")
    phrase.add_argument("--count", type=int, default=1, help="How many to generate (default 1)")
    phrase.add_argument("--separator", default="-", help="Word separator (default '-')")
    phrase.add_argument("--wordlist", metavar="FILE",
                        help="Custom word list file (one word per line)")
    phrase.add_argument("--copy", action="store_true", help="Copy the first result to the clipboard")
    phrase.add_argument("--clear-after", type=int, default=0, metavar="SECONDS",
                        help="Wipe the clipboard after N seconds (with --copy)")
    phrase.add_argument("--json", action="store_true", help="Machine-readable JSON output")

    pin = sub.add_parser("pin", help="Generate a non-trivial numeric PIN")
    pin.add_argument("--length", type=int, default=6, help="PIN length (default 6)")
    pin.add_argument("--count", type=int, default=1, help="How many to generate (default 1)")
    pin.add_argument("--copy", action="store_true", help="Copy the first result to the clipboard")
    pin.add_argument("--clear-after", type=int, default=0, metavar="SECONDS",
                     help="Wipe the clipboard after N seconds (with --copy)")
    pin.add_argument("--json", action="store_true", help="Machine-readable JSON output")

    check = sub.add_parser("check", help="Check the strength of a password")
    check.add_argument("password", help="The password to check (quote it)")
    check.add_argument("--json", action="store_true", help="Machine-readable JSON output")

    audit = sub.add_parser("audit", help="Audit many passwords (one per line); passwords are never echoed")
    audit.add_argument("file", nargs="?", default="-",
                       help="File with one password per line, or '-' / omitted for stdin")
    audit.add_argument("--json", action="store_true", help="Machine-readable JSON output")

    breach = sub.add_parser("breach", help="Opt-in leak check (k-anonymity; password never sent)")
    breach.add_argument("--json", action="store_true", help="Machine-readable JSON output")
    breach.add_argument("--timeout", type=float, default=10, help="Network timeout seconds")

    parser.add_argument("--version", action="version", version=f"PassForge {__version__}")
    args = parser.parse_args(argv)

    def emit(results, kind):
        if getattr(args, "json", False):
            print(json.dumps({"tool": "passforge", "version": __version__,
                              "type": kind, "results": results}))
        else:
            for item in results:
                print(item)
        if getattr(args, "copy", False) and results:
            copy_with_auto_clear(results[0], getattr(args, "clear_after", 0))

    try:
        if args.command == "generate":
            emit([generate_password(
                length=args.length,
                use_symbols=not args.no_symbols,
                use_digits=not args.no_digits,
                use_upper=not args.no_upper,
                avoid_ambiguous=args.avoid_ambiguous,
                exclude=args.exclude, no_repeat=args.no_repeat,
            ) for _ in range(args.count)], "password")
        elif args.command == "passphrase":
            wordlist = load_wordlist(args.wordlist) if args.wordlist else None
            emit([generate_passphrase(words=args.words, separator=args.separator,
                                      wordlist=wordlist)
                  for _ in range(args.count)], "passphrase")
        elif args.command == "pin":
            emit([generate_pin(length=args.length) for _ in range(args.count)], "pin")
        elif args.command == "audit":
            if args.file == "-":
                lines = sys.stdin.read().splitlines()
            else:
                with open(args.file, encoding="utf-8") as fh:
                    lines = fh.read().splitlines()
            report = audit_passwords([line.strip() for line in lines if line.strip()])
            if args.json:
                print(json.dumps({"tool": "passforge", "version": __version__, **report}))
            else:
                print(f"Batch audit: grade {report['grade']} "
                      f"({report['total']} passwords, average score {report['average_score']}/4)")
                print(f"  weak or worse: {report['weak_or_worse']}   fair: {report['fair']}   "
                      f"strong or better: {report['strong_or_better']}")
                print(f"  reused entries: {report['reused_entries']} of {report['total']} "
                      f"({report['unique_passwords']} unique)")
                print(f"  common/leet-common: {report['common_passwords']}   "
                      f"guessable patterns: {report['patterned']}")
                print("  (passwords themselves are never printed)")
        elif args.command == "breach":
            password = getpass.getpass("Password (hidden, never sent): ")
            if not password:
                raise ValueError("empty password")
            try:
                count = breach_count(password, timeout=args.timeout)
            except OSError as exc:
                print(f"error: breach check unavailable ({exc})", file=sys.stderr)
                return 3
            if args.json:
                print(json.dumps({"tool": "passforge", "version": __version__,
                                  "breached": count > 0, "breach_count": count,
                                  "method": "hibp-k-anonymity"}))
            elif count:
                print(f"BREACHED: seen {count:,} times in known leaks. Change it now, everywhere it was reused.")
            else:
                print("Not found in known breaches. Still use a unique password per site.")
        elif args.command == "check":
            score, label, tips = check_strength(args.password)
            bits = entropy_bits(args.password)
            crack = crack_time_estimate(args.password)
            if args.json:
                print(json.dumps({"tool": "passforge", "version": __version__,
                                  "score": score, "label": label,
                                  "entropy_bits": round(bits, 1),
                                  "crack_time_offline_fast_hash": crack,
                                  "tips": tips}))
            else:
                bar = "#" * (score + 1) + "-" * (4 - score)
                print(f"Strength: [{bar}] {label}  (~{bits:.0f} bits of entropy)")
                print(f"Offline crack time (fast hash): {crack}")
                for tip in tips:
                    print(f"  tip: {tip}")
    except (ValueError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
