"""New releases of the software this node runs, told to the owner chat.

Hourly: the GitHub releases of releases.repos are read without a login. A tag not seen before is
sent to the owner once, with the version running here and a mark when the notes speak of security.
The first run of a repo only records what is there. Release notes are text from the internet: they
go to the owner chat, cleaned and cut, and never to the AI or the colony.
"""
import json
import re
import urllib.request

from . import notify
from .redact import clean_for_phone
from .util import load, log, save

API = "https://api.github.com/repos/{}/releases?per_page=15"
REPO_RX = re.compile(r"[\w.-]{1,60}/[\w.-]{1,60}")
TAG_RX = re.compile(r"[\w.+-]{1,60}")
URGENT = re.compile(r"security|vulnerab|CVE-\d|critical|urgent|strongly (recommend|advis|encourag)|"
                    r"as soon as possible|denial.of.service|loss of funds", re.I)
MAX_PER_RUN = 3  # per repo: a repo that publishes ten tags at once must not flood the chat


def fetch(repo):
    req = urllib.request.Request(API.format(repo), headers={"User-Agent": "burrowguard",
                                                            "Accept": "application/vnd.github+json"})
    with urllib.request.urlopen(req, timeout=20) as r:
        return json.loads(r.read(4 << 20))


def _urgent(r):
    return bool(URGENT.search(f"{r.get('name')} {r.get('body')}"))


def _published(rels, prereleases):
    """The releases of a GitHub answer that can be told: a plain tag, not a draft."""
    return [r for r in rels if isinstance(r, dict) and isinstance(r.get("tag_name"), str)
            and TAG_RX.fullmatch(r["tag_name"]) and not r.get("draft")
            and (prereleases or not r.get("prerelease"))] if isinstance(rels, list) else []


def _message(svc, repo, r, running):
    body = " ".join(str(r.get("body") or "").split())
    return "\n".join(x for x in (
        f"📦 {svc} {r['tag_name']} released" + (" ⚠️ the notes speak of security" if _urgent(r) else ""),
        f"You run {svc} {running}." if running else "",
        clean_for_phone(str(r.get("name") or ""), 100),
        clean_for_phone(body, 400) + ("…" if len(body) > 400 else ""),
        # No scheme: notify masks every http(s) URL, as it must for the links inside the notes.
        f"github.com/{repo}/releases/tag/{r['tag_name']}") if x)


def check(cfg, fetch=fetch, tr=None):
    """Look for new releases and tell the owner. Returns the messages sent."""
    c = cfg["releases"]
    if not c["enabled"]:
        return []
    st, local, out = load("releases.json", {}), load("versions.json", {}), []
    for svc, repo in c["repos"].items():
        if not (isinstance(repo, str) and REPO_RX.fullmatch(repo)):
            log(f"releases: {svc}: not an owner/name GitHub repo")
            continue
        try:
            rels = _published(fetch(repo), c["prereleases"])
        except Exception as e:  # noqa: BLE001 - one repo failing must not stop the others
            log(f"releases: {repo}: {e}")
            continue
        if not rels:
            continue
        first = svc not in st  # first sight of a repo: record what is there, tell nothing
        s = st.setdefault(svc, {"seen": []})
        new = [r for r in rels if r["tag_name"] not in s["seen"]]
        s["seen"] = (s["seen"] + [r["tag_name"] for r in new])[-200:]
        top = rels[0]["tag_name"]
        s["latest"] = {"tag": top, "url": f"https://github.com/{repo}/releases/tag/{top}",
                       "urgent": _urgent(rels[0])}
        for r in [] if first else new[:MAX_PER_RUN]:
            msg = _message(svc, repo, r, local.get(svc))
            notify.owner(cfg, msg, key=f"release-{svc}-{r['tag_name']}"[:64], tr=tr)
            log(f"release {svc} {r['tag_name']}")
            out.append(msg)
        save("releases.json", st)  # per repo: a later repo's failure must not make these tags new again
    return out
