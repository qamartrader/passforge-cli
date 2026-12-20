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
"""

import argparse
import math
import secrets
import string
import sys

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
                      use_upper=True, avoid_ambiguous=False):
    """Return a cryptographically secure random password."""
    if length < 4:
        raise ValueError("length must be at least 4")
    pools = [string.ascii_lowercase]
    if use_upper:
        pools.append(string.ascii_uppercase)
    if use_digits:
        pools.append(string.digits)
    if use_symbols:
        pools.append("!@#$%^&*()-_=+[]{}<>?")

    if avoid_ambiguous:
        ambiguous = set("lI1O0o")
        pools = ["".join(c for c in pool if c not in ambiguous) for pool in pools]

    # Guarantee at least one character from every selected pool.
    chars = [secrets.choice(pool) for pool in pools]
    alphabet = "".join(pools)
    chars += [secrets.choice(alphabet) for _ in range(length - len(chars))]
    secrets.SystemRandom().shuffle(chars)
    return "".join(chars)


def generate_passphrase(words=4, separator="-", capitalize=True, add_number=True):
    """Return a memorable passphrase like 'Amber-Falcon-River-42'."""
    if words < 2:
        raise ValueError("words must be at least 2")
    chosen = [secrets.choice(WORDS) for _ in range(words)]
    if capitalize:
        chosen = [w.capitalize() for w in chosen]
    phrase = separator.join(chosen)
    if add_number:
        phrase += separator + str(secrets.randbelow(90) + 10)
    return phrase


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

    bits = entropy_bits(password)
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


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="passforge",
        description="Generate strong passwords and passphrases, and check password strength. Runs fully offline.",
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

    phrase = sub.add_parser("passphrase", help="Generate a memorable passphrase")
    phrase.add_argument("--words", type=int, default=4, help="Number of words (default 4)")
    phrase.add_argument("--count", type=int, default=1, help="How many to generate (default 1)")
    phrase.add_argument("--separator", default="-", help="Word separator (default '-')")

    check = sub.add_parser("check", help="Check the strength of a password")
    check.add_argument("password", help="The password to check (quote it)")

    args = parser.parse_args(argv)

    if args.command == "generate":
        for _ in range(args.count):
            print(generate_password(
                length=args.length,
                use_symbols=not args.no_symbols,
                use_digits=not args.no_digits,
                use_upper=not args.no_upper,
                avoid_ambiguous=args.avoid_ambiguous,
            ))
    elif args.command == "passphrase":
        for _ in range(args.count):
            print(generate_passphrase(words=args.words, separator=args.separator))
    elif args.command == "check":
        score, label, tips = check_strength(args.password)
        bar = "#" * (score + 1) + "-" * (4 - score)
        print(f"Strength: [{bar}] {label}  (~{entropy_bits(args.password):.0f} bits of entropy)")
        for tip in tips:
            print(f"  tip: {tip}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
