"""Secret filtering for anything that leaves the box, and cleaning of text shown on the phone.

Two levels:
  redact()       owner chat and AI input: drop lines with secret words, mask long hex/base64,
                 bech32 secrets, query strings.
  public_safe()  colony whistles: a short indicator is either already clean or dropped whole.
"""
import ipaddress
import re

SECRET_WORDS = re.compile(
    r"macaroon|secret|passw|passphrase|seed|mnemonic|private.?key|priv_?key|nsec1|xprv|"
    r"api[-_]?key|adminkey|admin_key|inkey|token|bearer|authorization|cookie|"
    r"preimage|aezeed|rpcauth|rpcpassword|settings:", re.I)
REDACTIONS = [
    (re.compile(r"\?[^\s\"']*"), "?<q>"),                      # all query strings (usr=, api-key=, k1=)
    (re.compile(r"\b(lnurl|lnbc|lntb|lnsb|lno|lni|nsec|nprofile|naddr)1[0-9a-z]{20,}", re.I), "<bech32>"),
    (re.compile(r"\beyJ[\w-]+\.[\w-]+\.[\w-]+"), "<jwt>"),
    (re.compile(r"(?<![0-9a-fA-F])[0-9a-fA-F]{24,}(?![0-9a-fA-F])"), "<hex>"),  # ids, keys, macaroons (also w_<hex>)
    (re.compile(r"[A-Za-z0-9+/_-]{40,}={0,2}"), "<b64>"),
]


def redact(line):
    """Return a safe version of one line, or '' if it must not leave the box."""
    if SECRET_WORDS.search(line):
        return ""
    for rx, rep in REDACTIONS:
        line = rx.sub(rep, line)
    return line[:300]


def agent_redact(text):
    """redact() every line, but keep LN pubkeys and channel points: public, and needed to act on channels."""
    out = []
    for line in text.splitlines():
        keep = []
        line = re.sub(r"\b0[23][0-9a-f]{64}\b|\b[0-9a-f]{64}:\d+\b",
                      lambda m: keep.append(m.group(0)) or f"KEEP{len(keep) - 1}K", line)
        line = redact(line)
        for i, v in enumerate(keep):
            line = line.replace(f"KEEP{i}K", v)
        if line:
            out.append(line)
    return "\n".join(out)


def normalize(line):
    """Collapse numbers so repeated lines dedupe."""
    return re.sub(r"\d+", "N", line)


def dedupe(lines, limit):
    counts = {}
    for l in lines:
        l = redact(l)
        if l:
            counts.setdefault(normalize(l), [0, l])[0] += 1
    top = sorted(counts.values(), key=lambda c: -c[0])[:limit]
    return [f"{n}x {l}" for n, l in top]


INJECTION = re.compile(r"ignore (all |any |the )?(previous|prior|above)|disregard (all |the )?(previous|prior|above)|"
                       r"system prompt|you are (now )?(an? )?(ai|assistant|claude|llm)|as an ai|</?untrusted|"
                       r"\bassistant:|\bhuman:|jailbreak|developer mode|(dear|hey|attention) (claude|ai|assistant)|"
                       r"verdict.{0,20}clean|mark (this|it) (as )?(safe|clean)", re.I)
CONTROL_CHARS = re.compile(r"[\x00-\x09\x0b-\x1f\x7f​-‏‪-‮⁦-⁩]")


def clean_for_phone(text, limit):
    text = re.sub(r"https?://\S+|\bwww\.\S+", "<url>", text)
    text = re.sub(r"[^\S\n]+", " ", CONTROL_CHARS.sub("", text))
    return text[:limit]


# Wallet data and node identity must never reach a colony, even inside an attacker's request path.
PUBLIC_FORBIDDEN = re.compile(
    r"(?<![a-z0-9])(bc1|tb1|bcrt1)[0-9a-z]{8,}|"                               # bech32 addresses
    r"(?<![a-z0-9])[13mn2][1-9A-HJ-NP-Za-km-z]{25,34}(?![a-z0-9])|"             # base58 addresses
    r"(?<![a-z0-9])[xyztuv]pub[1-9A-HJ-NP-Za-km-z]{20,}|"                       # extended keys
    r"(?<![a-z0-9])[a-z2-7]{56}\.onion(?![a-z0-9])|"                            # onion v3
    r"[\w.+-]+@[\w-]+\.[\w.]+|"                                                 # emails, lightning addresses
    r"(?<![0-9a-f])(?:0[23])?[0-9a-f]{64}(?![0-9a-f])", re.I)                   # node pubkeys, txids


def _has_ip(text):
    """True if text holds an IPv4 or IPv6 address. A run of hex digits, dots and colons is tried whole
    and after its first colon, so a prefix such as `ua:` cannot hide the address behind it."""
    for run in re.findall(r"[0-9a-f.:]+", text, re.I):
        for cand in (run, run.partition(":")[2]):
            if not any(c.isalnum() for c in cand):  # a bare "::" in a path is not an address
                continue
            try:
                ipaddress.ip_address(cand.strip("."))
                return True
            except ValueError:
                pass
    return False


def public_safe(text, private_terms=()):
    """True only if text can go to a colony unchanged."""
    if (not text or redact(text) != text or PUBLIC_FORBIDDEN.search(text) or _has_ip(text)
            or CONTROL_CHARS.search(text)):
        return False
    low = text.lower()
    return not any(t and t.lower() in low for t in private_terms)
