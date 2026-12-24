"""Tell randomly generated DNS names from ordinary ones.

Real names are built from words, so most neighbouring letters are common pairs.
Random names are full of rare ones. Length says little: Active Directory and cloud
names are long and harmless.

Measured on the Tranco list of popular domains, with the letter pairs learned from
ranks 1 to 50,000: 0.44% of ranks 200,001 to 400,000 are flagged, many of which do
look random. Random names of 12 or more letters, or letters and digits, are caught
93 to 100% of the time. Names shorter than 12 characters and names built from real
words are not detected.
"""
import re
from typing import Literal, Optional

# For each letter, the letters that commonly follow it in domain names.
_COMMON_NEXT = {
    "a": "abcdfghiklmnprstuvwyz", "b": "aeilorsu", "c": "acdehiklnorstu", "d": "acdeginorsu",
    "e": "abcdefgiklmnoprstuvwxy", "f": "aefilortu", "g": "aehilorsu", "h": "aeiotu",
    "i": "abcdefgklmnoprstvxz", "j": "ao", "k": "aeiostu", "l": "adeilmostuy", "m": "abeimopsuy",
    "n": "acdefgiklnostuy", "o": "abcdfgiklmnoprstuvwx", "p": "acehiloprstu", "q": "u",
    "r": "abcdegiklmnoprstuvy", "s": "acdehiklmnopstuwy", "t": "abcehilmoprstuvwy",
    "u": "abcdeilmnprst", "v": "aeio", "w": "aeios", "x": "i", "y": "aenost", "z": "aeo",
}
_MIN_RARE_SHARE = 0.36
_MIN_PAIRS = 6

_MIN_GENERATED_LENGTH = 12
# Long enough that a random subdomain is more likely data than an identifier.
_MIN_ENCODED_LENGTH = 30

_GUID = re.compile(r"[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}")
# Second-level labels under country domains, as in "example.co.uk".
_COUNTRY_SECOND_LEVEL = {"ac", "co", "com", "edu", "go", "gob", "gov", "in", "ne", "net", "or", "org"}


def classify_name(name: str) -> Optional[Literal["generated", "encoded"]]:
    """Return why a DNS name looks machine-made, or None.

    "generated" means the registered domain looks random, as malware using a domain
    generation algorithm would pick. "encoded" means a long subdomain looks random,
    as when data is sent out inside DNS lookups.
    """
    labels = name.lower().rstrip(".").split(".")
    if len(labels) < 2 or labels[-1] == "arpa":
        return None

    registered = -2
    if len(labels) > 2 and len(labels[-1]) == 2 and labels[-2] in _COUNTRY_SECOND_LEVEL:
        registered = -3
    if len(labels[registered]) >= _MIN_GENERATED_LENGTH and _looks_random(labels[registered]):
        return "generated"
    if any(len(label) >= _MIN_ENCODED_LENGTH and _looks_random(label) for label in labels[:registered]):
        return "encoded"
    return None


def _looks_random(label: str) -> bool:
    if label.startswith("xn--") or _GUID.fullmatch(label):
        return False
    # Hyphens separate words and digit runs are common in real names, so neither
    # counts. Switching between letters and digits does.
    pairs = [a + b for a, b in zip(label, label[1:]) if "-" not in a + b and not (a + b).isdigit()]
    if len(pairs) < _MIN_PAIRS:
        return False
    rare = sum(1 for a, b in pairs if b not in _COMMON_NEXT.get(a, ""))
    return rare / len(pairs) >= _MIN_RARE_SHARE
