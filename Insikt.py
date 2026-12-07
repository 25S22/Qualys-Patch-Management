#!/usr/bin/env python3
"""
Insikt research collector:  Outlook folder  ->  "Latest Threat Research from Recorded Future's Insikt Group"
                            ->  Recorded Future API (risk of the CVEs behind each report)  ->  ranked Excel history.

Outlook-only version: talks directly to the classic Outlook desktop app on Windows through pywin32 (COM).
No Microsoft Graph, no Azure app registration.

Each run:
  1. Reads the mails in your Outlook folder (under Inbox) whose subject matches, received in the last LOOKBACK_DAYS.
  2. Skips mails already recorded in the Excel file (re-running never duplicates anything).
  3. In each NEW mail, finds the "Latest Threat Research ..." heading and collects every research item under it
     (title, description, link) until the next section / footer of the mail.
  4. ENRICHES each item through the Recorded Future API (needs an API key):
        - finds the Insikt analyst note behind the item (note id in the link, else by title),
        - takes the CVEs the note references,
        - looks every CVE up in Recorded Future (risk score, criticality, risk rules hit, lifecycle stage, CVSS v3),
        - the item's RF Risk Score = the highest CVE risk score in the note.
     Without a key (or with RF_ENRICH = False) this step is skipped and the RF columns stay blank.
  5. APPENDS to the workbook (existing rows and any other sheets you added are untouched):
        Ranked_View      REBUILT every run: items of the last RANKED_DAYS days, highest RF risk at the TOP
        Insikt_Research  full history, one row per item (best-first inside each mail), date in the first column
        Mail_Log         one row per mail processed - this is also what prevents duplicates

Stand-alone: needs nothing but this file.
Run:    python insikt_research_collector.py              (normal run)
        python insikt_research_collector.py --debug      (dry run on the newest matching mail: shows what was found and
                                                          the RF enrichment, writes insikt_debug.txt, does NOT touch the workbook)
        python insikt_research_collector.py --check-rf   (tests your RF API key and both endpoints, nothing else)
Needs:  pip install requests openpyxl pywin32
Requires: CLASSIC Outlook for Windows (not "new Outlook"), running as the same Windows user as Python
          (neither of them "as administrator").
"""
from __future__ import annotations

import atexit
import difflib
import getpass
import hashlib
import html
import os
import re
import sys
import tempfile
import time
from datetime import date, datetime, timedelta
from datetime import time as dtime
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import quote, unquote, urlsplit

import requests

# ─────────────────────────── CONFIG ───────────────────────────
# --- Outlook (classic desktop app, via pywin32)
OUTLOOK_MAILBOX = ""          # Blank = your default mailbox. Otherwise part of the mailbox name, e.g. "secops@corp.com"
MAIL_FOLDER     = ""          # Folder INSIDE Inbox, e.g. "Recorded Future"  or  nested "Threat Intel/Recorded Future"
SUBJECT_FILTER  = ""          # Text the subject must match, e.g. "Recorded Future Premium"
SUBJECT_MATCH   = "contains"  # "contains" (case-insensitive) | "exact" | "regex"
LOOKBACK_DAYS   = 7           # Only look at mails received in the last N days (recorded mails are skipped).
                              # Use a bigger number on the first run to back-fill history.

# --- What to collect
SECTION_HEADING = "Latest Threat Research from Recorded Future's Insikt Group"   # matched ignoring case, quotes, ® etc.
SECTION_END_MARKERS = []      # OPTIONAL: headings that come AFTER this section, e.g. ["Top Vulnerabilities", "Upcoming Events"].
                              # The section is cut at the first line containing one of these (helps if the end is not detected).
MAX_ITEMS = 30                # safety cap per mail

# --- Recorded Future API (risk score + details)
RF_ENRICH = True              # False = never call the RF API (RF columns stay blank)
RF_API_KEY = ""               # Blank = env var RF_API_KEY (or RECORDED_FUTURE_API_KEY), else prompt (Enter = skip)
RF_BASE_URL = "https://api.recordedfuture.com"
RF_INSIKT_SOURCE = "source:VKz42X"  # RF entity id of the "Insikt Group" note source. Blank = search all note sources.
RF_NOTE_WINDOW_DAYS = 60      # how far back (days) to look for the analyst note behind a mail item
RF_MAX_CVES_PER_ITEM = 25     # safety cap: CVEs looked up per research item
CERT_PATH = ""                # Corporate TLS inspection? ""/True = default CAs | "C:\\certs\\corp-root.pem" = also trust this PEM
                              # | False = no verification (testing only). Used for the RF API calls.
APPEND_TO_DEFAULT_CAS = True  # True: CERT_PATH is added to the default CAs. False: trust ONLY that file.

# --- Output
REPORT_FILE = "Insikt_Research_RF.xlsx"       # relative paths are relative to THIS script's folder
LOG_FILE    = "Insikt_Research_RF.log"        # blank = no log file
DEBUG_FILE  = "insikt_debug.txt"              # written by --debug
RANKED_DAYS = 30              # Ranked_View shows items of the last N days (same title listed twice = newest kept)

RESEARCH_SHEET = "Insikt_Research"
LOG_SHEET = "Mail_Log"
RANKED_SHEET = "Ranked_View"

RF_COLS = ["RF Risk Score", "RF Risk Level", "CVEs Referenced", "CVEs Scored by RF", "Top CVEs by Risk",
           "Risk Rules (top CVE)", "Lifecycle (top CVE)", "CVSS v3 (top CVE)", "Topics", "Key Entities",
           "RF Note ID", "RF Note Published", "RF Match"]
RESEARCH_COLS = (["Date", "Received Time", "Mail Subject", "# in Mail", "Title", "Description", "Link", "Seen Before"]
                 + RF_COLS + ["Collected On", "Mail Key"])
LOG_COLS = ["Date", "Received Time", "Mail Subject", "Items Found", "Collected On", "Mail Key"]
RANKED_SRC = ["Date", "Title", "RF Risk Score", "RF Risk Level", "CVEs Referenced", "Top CVEs by Risk",
              "Risk Rules (top CVE)", "Lifecycle (top CVE)", "CVSS v3 (top CVE)", "Topics", "Key Entities",
              "Description", "Link", "RF Match"]
RANKED_COLS = ["Rank"] + RANKED_SRC

HERE = Path(__file__).resolve().parent


class MailError(RuntimeError):
    pass


# ─────────────────────────── helpers ───────────────────────────
def resolve_path(p: str) -> Path:
    path = Path(p).expanduser()
    return path if path.is_absolute() else HERE / path


def make_logger(path: Path | None):
    def log(msg: str = "") -> None:
        try:
            print(msg)
        except UnicodeEncodeError:
            print(str(msg).encode("ascii", "replace").decode())
        if path:
            try:
                with open(path, "a", encoding="utf-8") as fh:
                    fh.write(f"{datetime.now():%Y-%m-%d %H:%M:%S} {msg}\n")
            except OSError:
                pass
    return log


def subject_matches(subject: str, pattern: str, mode: str) -> bool:
    s = (subject or "").strip()
    if mode == "exact":
        return s.lower() == pattern.strip().lower()
    if mode == "regex":
        return re.search(pattern, s, re.IGNORECASE) is not None
    return pattern.strip().lower() in s.lower()


def mail_key(received: datetime, subject: str) -> str:
    # "k" prefix: the key can never look like a number to Excel (e.g. 0123... or 12e45...)
    return "k" + hashlib.sha1(f"{received:%Y-%m-%d %H:%M:%S}|{(subject or '').strip()}".encode("utf-8")).hexdigest()[:16]


def folder_parts(path: str) -> list[str]:
    parts = [p.strip() for p in re.split(r"[\\/]+", path or "") if p.strip()]
    if parts and parts[0].lower() == "inbox":  # people often type "Inbox/Reports"
        parts = parts[1:]
    return parts


def lookback_cutoff(days: int) -> datetime:
    return datetime.combine(date.today() - timedelta(days=days), dtime.min)


_ZW = re.compile("[\u200b-\u200d\u2060\ufeff\u00ad]")
_DASHES = re.compile("[\u2010-\u2015\u2212\ufe58\ufe63\uff0d]")
_CVE = re.compile(r"(?<![A-Za-z0-9])CVE-\d{4}-\d{4,7}(?!\d)", re.IGNORECASE)


def clean_text(s: str) -> str:
    return re.sub(r"\s+", " ", _ZW.sub("", (s or "").replace("\xa0", " "))).strip()


def norm_key(s: str) -> str:
    """Letters+digits only, lower-case: makes heading matching immune to quotes, ®, spacing, dashes."""
    return re.sub(r"[^a-z0-9]", "", html.unescape(s or "").lower())


def find_cves(*texts: str) -> list[str]:
    """Unique upper-cased CVE ids in order of first appearance."""
    seen: dict[str, None] = {}
    for t in texts:
        if not t:
            continue
        t = _DASHES.sub("-", _ZW.sub("", html.unescape(str(t))))
        for m in _CVE.finditer(t):
            seen.setdefault(m.group(0).upper(), None)
    return list(seen)


# ═════════════════════════ PART 1 - turning a mail body into lines ═════════════════════════
_VOID = {"br", "hr", "img", "meta", "link", "input", "area", "base", "col", "embed", "source", "track", "wbr", "param"}
_BLOCK = {"p", "div", "tr", "td", "th", "li", "ul", "ol", "table", "tbody", "thead", "tfoot", "section", "article",
          "header", "footer", "blockquote", "center", "form", "dl", "dt", "dd", "pre", "h1", "h2", "h3", "h4", "h5", "h6"}
_SKIP = {"script", "style", "head", "title", "noscript", "template"}
_HEAD_SIZE = {"h1": 32.0, "h2": 24.0, "h3": 19.0, "h4": 16.0, "h5": 13.0, "h6": 11.0}
_FONT_SIZE = {1: 10.0, 2: 13.0, 3: 16.0, 4: 18.0, 5: 24.0, 6: 32.0, 7: 48.0}


class _Ctx:
    __slots__ = ("tag", "bold", "size", "level", "skip", "link")

    def __init__(self, tag="", bold=False, size=None, level=0, skip=False, link=False):
        self.tag, self.bold, self.size, self.level, self.skip, self.link = tag, bold, size, level, skip, link


_DEFAULT_CTX = _Ctx()


class _LineParser(HTMLParser):
    """HTML -> list of lines. Each line: text, links [{text, href}], outside (text not in links), bold ratio, font size,
    heading level (1-6 for <hN>, else 0). Block tags / <br> / table cells start new lines."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.lines: list[dict] = []
        self._stack: list[_Ctx] = []
        self._skip = 0
        self._href = None
        self._link_id = 0
        self._reset()

    def _reset(self):
        self._parts, self._outside, self._pieces = [], [], []
        self._chars = self._bold = 0
        self._size = None
        self._level = 0

    def _top(self) -> _Ctx:
        return self._stack[-1] if self._stack else _DEFAULT_CTX

    def flush(self):
        text = clean_text("".join(self._parts))
        if text:
            links = []
            for p in self._pieces:
                t = clean_text(p["text"])
                if t and p["href"]:
                    links.append({"text": t, "href": p["href"]})
            self.lines.append({"text": text, "outside": clean_text("".join(self._outside)), "links": links,
                               "bold": (self._bold / self._chars) if self._chars else 0.0,
                               "size": self._size, "level": self._level})
        self._reset()

    def handle_starttag(self, tag, attrs):
        a = {k: (v or "") for k, v in attrs}
        if tag in _VOID:
            if tag in ("br", "hr"):
                self.flush()
            return
        parent = self._top()
        raw = a.get("style", "").lower()
        style = raw.replace(" ", "")
        skip = tag in _SKIP or "display:none" in style or "visibility:hidden" in style or "hidden" in a
        if skip:
            self._skip += 1
        bold = parent.bold or tag in ("b", "strong", "th") or tag in _HEAD_SIZE
        if re.search(r"font-weight:(bold|bolder|[6-9]00)", style):
            bold = True
        elif re.search(r"font-weight:(normal|lighter|[1-5]00)", style):
            bold = False
        size = _HEAD_SIZE.get(tag, parent.size)
        m = re.search(r"(?:^|;)\s*font\s*:\s*([^;]*)", raw)  # shorthand: font: bold 16px Arial
        if m:
            if re.search(r"\b(bold|bolder|[6-9]00)\b", m.group(1)):
                bold = True
            ms = re.search(r"(\d+(?:\.\d+)?)(px|pt)", m.group(1))
            if ms:
                size = float(ms.group(1)) * (1.333 if ms.group(2) == "pt" else 1.0)
        ms = re.search(r"font-size:(\d+(?:\.\d+)?)(px|pt)", style)
        if ms:
            size = float(ms.group(1)) * (1.333 if ms.group(2) == "pt" else 1.0)
        if tag == "font" and a.get("size", "").strip().isdigit():
            size = _FONT_SIZE.get(int(a["size"].strip()), size)
        level = int(tag[1]) if tag in _HEAD_SIZE else parent.level
        if tag in _BLOCK:
            self.flush()
        is_link = False
        if tag == "a" and a.get("href", "").strip() and not self._skip:
            self._link_id += 1
            self._href = a["href"].strip()
            is_link = True
        self._stack.append(_Ctx(tag, bold, size, level, skip, is_link))

    def handle_endtag(self, tag):
        if tag in _VOID:
            return
        idx = next((i for i in range(len(self._stack) - 1, -1, -1) if self._stack[i].tag == tag), None)
        if idx is None:
            return
        while len(self._stack) > idx:
            ctx = self._stack.pop()
            if ctx.skip:
                self._skip -= 1
            if ctx.link:
                self._href = None
        if tag in _BLOCK:
            self.flush()

    def handle_data(self, data):
        if self._skip:
            return
        text = re.sub(r"\s+", " ", data.replace("\xa0", " "))
        if not text.strip():
            if self._parts:  # keep a single space between inline elements
                self._parts.append(" ")
                (self._pieces[-1].__setitem__("text", self._pieces[-1]["text"] + " ")
                 if self._href and self._pieces and self._pieces[-1]["id"] == self._link_id else self._outside.append(" "))
            return
        ctx = self._top()
        k = len(text.replace(" ", ""))
        self._parts.append(text)
        self._chars += k
        if ctx.bold:
            self._bold += k
        if ctx.size and (self._size is None or ctx.size > self._size):
            self._size = ctx.size
        if ctx.level and (self._level == 0 or ctx.level < self._level):
            self._level = ctx.level
        if self._href:
            if not self._pieces or self._pieces[-1]["id"] != self._link_id:
                self._pieces.append({"id": self._link_id, "href": self._href, "text": ""})
            self._pieces[-1]["text"] += text
        else:
            self._outside.append(text)


def html_lines(html_body: str) -> list[dict]:
    p = _LineParser()
    try:
        p.feed(html_body or "")
        p.close()
    except Exception:  # malformed HTML must never kill a run - keep what was parsed so far
        pass
    p.flush()
    return p.lines


_URL = re.compile(r"https?://[^\s<>\"')\]]+")


def text_lines(plain: str) -> list[dict]:
    """Plain-text mails: 'Title <url>' on one line, or 'Title' followed by a URL-only line, become one line with a link."""
    raw = [clean_text(x) for x in (plain or "").splitlines()]
    raw = [x for x in raw if x]
    lines, i = [], 0
    while i < len(raw):
        t = raw[i]
        urls = _URL.findall(t)
        outside = clean_text(_URL.sub(" ", t).replace("<", " ").replace(">", " ")).strip(" []()-:|")
        if not urls and i + 1 < len(raw):  # title line + URL-only next line
            nxt = raw[i + 1]
            nu = _URL.findall(nxt)
            if nu and not clean_text(_URL.sub(" ", nxt)).strip(" <>[]()-:|"):
                lines.append({"text": t, "outside": "", "links": [{"text": t, "href": nu[0].rstrip(".,;")}],
                              "bold": 0.0, "size": None, "level": 0})
                i += 2
                continue
        if urls:
            link_text = outside if outside else "Read more"   # URL-only line = a call-to-action link
            lines.append({"text": outside or t, "outside": "", "links": [{"text": link_text, "href": urls[0].rstrip(".,;")}],
                          "bold": 0.0, "size": None, "level": 0})
        else:
            lines.append({"text": t, "outside": t, "links": [], "bold": 0.0, "size": None, "level": 0})
        i += 1
    return lines


# ═════════════════════════ PART 2 - finding the section and its items ═════════════════════════
FOOTER_MARKERS = ("unsubscribe", "manage preferences", "manage your preferences", "update your preferences",
                  "email preferences", "view in browser", "view this email", "view it in your browser", "privacy policy",
                  "all rights reserved", "\u00a9", "you are receiving this", "you received this", "recorded future, inc",
                  "follow us on")
_CTA = re.compile(r"^(read|learn|view|see|find out|download|click|continue reading|get|access|explore|watch|register|visit)"
                  r"( the| our| this| full| complete| latest)*( report| more| now| article| blog| here| analysis| research| details| it| summary)*"
                  r"[\s\u00bb\u203a\u2192>.!:]*$", re.IGNORECASE)
_CTA_ALL = re.compile(r"^(view|see|browse|explore|visit|read)\s+(all|more|the full|our)\b", re.IGNORECASE)
_SEPS = re.compile(r"[\s|\u2022\u00b7\u25aa\u25cf\-\u2013\u2014:;,/\u00bb\u203a>\u2192()\[\]]+")


def is_cta(text: str) -> bool:
    t = clean_text(text)
    words = t.split()
    return bool(t) and len(words) <= 7 and bool(_CTA.match(t) or _CTA_ALL.match(t))


def is_title_link(link: dict) -> bool:
    t = link["text"]
    return (link["href"].lower().startswith(("http://", "https://")) and not is_cta(t)
            and (len(t) >= 10 or len(t.split()) >= 3))


def find_heading(lines: list[dict], heading: str) -> list[tuple[int, int]]:
    """(first_line, line_after_last) for every place the heading text occurs - also when a <br> splits it over lines."""
    need = norm_key(heading)
    if not need:
        return []
    keys = [norm_key(l["text"]) for l in lines]
    spans = []
    for i in range(len(lines)):
        for w in (1, 2, 3):
            if i + w > len(lines):
                break
            joined = "".join(keys[i:i + w])
            pos = joined.find(need)
            if pos < 0:
                continue
            if w > 1 and (pos >= len(keys[i]) or pos + len(need) <= len("".join(keys[i:i + w - 1]))):
                continue  # the match must start in the first line and reach into the last one
            spans.append((i, i + w))
            break
    out, last = [], -1
    for a, b in spans:  # drop overlapping hits
        if a >= last:
            out.append((a, b))
            last = b
    return out


def _is_next_heading(ln: dict, head: dict, titles_are_links: bool) -> bool:
    if head["level"]:
        return 0 < ln["level"] <= head["level"]
    if 0 < ln["level"] <= 3:
        return True
    if head["size"] and head["size"] >= 16:
        return bool(ln["size"]) and abs(ln["size"] - head["size"]) <= 1 and (ln["bold"] >= 0.8) == (head["bold"] >= 0.8)
    if head["bold"] >= 0.8 and titles_are_links:
        return ln["bold"] >= 0.8
    return False


def section_lines(lines: list[dict], a: int, b: int, end_markers) -> tuple[list[dict], str]:
    head = lines[a]
    markers = [(norm_key(m), len(m)) for m in end_markers if norm_key(m)]
    out, titles_are_links, stop = [], False, "end of mail"
    for ln in lines[b:]:
        low = ln["text"].lower()
        if any(f in low for f in FOOTER_MARKERS):
            stop = "footer marker"
            break
        k = norm_key(ln["text"])
        if any(mk in k and len(ln["text"]) <= ml + 25 for mk, ml in markers):
            stop = "SECTION_END_MARKERS"
            break
        if not ln["links"] and len(ln["text"]) <= 100 and _is_next_heading(ln, head, titles_are_links):
            stop = f"next heading: {ln['text'][:50]}"
            break
        if any(is_title_link(l) for l in ln["links"]):
            titles_are_links = True
        out.append(ln)
    return out, stop


def collect_items(sec: list[dict], max_items: int) -> tuple[list[dict], str]:
    items: list[dict] = []
    cur = None

    def new(title: str, url: str = ""):
        nonlocal cur
        cur = {"title": clean_text(title).strip(" \u00bb\u203a>\u2192|-\u2013\u2014"), "url": url, "desc": []}
        items.append(cur)

    for ln in sec:
        links = [l for l in ln["links"] if l["href"].lower().startswith(("http://", "https://"))]
        good = [l for l in links if is_title_link(l)]
        outside = _SEPS.sub(" ", ln["outside"]).strip() if ln["outside"] else ""
        if good:
            if not outside and len(good) > 1:
                for g in good:
                    new(g["text"], g["href"])
            else:
                new(good[0]["text"], good[0]["href"])
                if outside and not is_cta(outside):
                    cur["desc"].append(clean_text(ln["outside"]))
            continue
        if links:  # call-to-action / short links ("Read more", "PDF"): give the item its URL if it has none
            if cur is not None and not cur["url"]:
                cur["url"] = links[0]["href"]
            if outside and cur is not None and not is_cta(outside):
                cur["desc"].append(clean_text(ln["outside"]))
            continue
        text = ln["text"]
        if is_cta(text):
            continue
        if ln["bold"] >= 0.8 and len(text) <= 200:
            if cur is not None and not cur["desc"] and not cur["url"]:
                cur["title"] = clean_text(cur["title"] + " " + text)   # a title wrapped over two lines
            else:
                new(text)                                             # plain bold title; its link may follow
        elif cur is not None:
            cur["desc"].append(text)

    note = ""
    if not items and sec:  # nothing looked like a title: take every line as an item rather than losing the section
        items = [{"title": l["text"], "url": (l["links"][0]["href"] if l["links"] else ""), "desc": []} for l in sec]
        note = "no links or bold titles recognised - each line was taken as an item"

    seen, out = {}, []
    for it in items:
        it["title"] = it["title"].strip()
        if not it["title"]:
            continue
        k = norm_key(it["title"])
        it["desc"] = clean_text(" ".join(d for d in it["desc"] if norm_key(d) != k))[:1500]
        if k in seen:  # same research listed twice in one mail (e.g. image link + title link)
            first = seen[k]
            first["url"] = first["url"] or it["url"]
            first["desc"] = first["desc"] or it["desc"]
            continue
        seen[k] = it
        out.append(it)
    return out[:max_items], note


def extract_section(plain: str, html_body: str, heading: str, end_markers, max_items: int) -> dict:
    """Returns {found, items, lines, span, stop, mode, note}. Tries the HTML first, then the plain text."""
    sources = []
    if html_body and "<" in html_body:
        sources.append(("html", html_lines(html_body)))
    if plain:
        sources.append(("text", text_lines(plain)))
    fallback = None
    for mode, lines in sources:
        for a, b in find_heading(lines, heading):
            sec, stop = section_lines(lines, a, b, end_markers)
            items, note = collect_items(sec, max_items)
            res = {"found": True, "items": items, "lines": lines, "span": (a, b), "sec_len": len(sec), "stop": stop,
                   "mode": mode, "note": note}
            if items:
                return res
            fallback = fallback or res
    if fallback:
        return fallback
    return {"found": False, "items": [], "lines": sources[0][1] if sources else [], "span": None, "sec_len": 0,
            "stop": "", "mode": sources[0][0] if sources else "", "note": ""}


# ═════════════════════════ PART 3 - reading Outlook (pywin32 / COM) ═════════════════════════
OL_FOLDER_INBOX = 6
OL_MAIL_CLASS = 43


def _com_inbox(ns, mailbox: str):
    if not mailbox:
        return ns.GetDefaultFolder(OL_FOLDER_INBOX)
    names = []
    for i in range(1, ns.Stores.Count + 1):
        store = ns.Stores.Item(i)
        names.append(store.DisplayName)
        if mailbox.lower() in (store.DisplayName or "").lower():
            return store.GetDefaultFolder(OL_FOLDER_INBOX)
    raise MailError(f"Mailbox '{mailbox}' not found in Outlook. Mailboxes available: {', '.join(names) or 'none'}")


def _com_walk(inbox, parts: list[str]):
    cur = inbox
    for part in parts:
        nxt, names = None, []
        for i in range(1, cur.Folders.Count + 1):
            sub = cur.Folders.Item(i)
            names.append(sub.Name)
            if (sub.Name or "").strip().lower() == part.lower():
                nxt = sub
                break
        if nxt is None:
            raise MailError(f"Folder '{part}' not found under '{cur.Name}'. Sub-folders there: {', '.join(names) or 'none'}")
        cur = nxt
    return cur


def fetch_mail_outlook(cfg: dict, log) -> list[dict]:
    try:
        import win32com.client  # type: ignore
    except ImportError as exc:
        raise MailError("pywin32 is not installed. Run:  pip install pywin32   "
                        "(this also needs classic Outlook for Windows, not 'new Outlook').") from exc
    try:
        ns = win32com.client.Dispatch("Outlook.Application").GetNamespace("MAPI")
        folder = _com_walk(_com_inbox(ns, cfg["mailbox"]), folder_parts(cfg["folder"]))
    except MailError:
        raise
    except Exception as exc:
        raise MailError(f"Could not open Outlook ({exc}). Is classic Outlook installed, and are Python and Outlook "
                        f"both running as the same Windows user (neither 'as administrator')?") from exc

    cutoff = lookback_cutoff(cfg["lookback_days"])
    items = folder.Items
    items.Sort("[ReceivedTime]", True)  # newest first
    log(f"  Outlook folder '{folder.Name}' opened; scanning mails received since {cutoff:%Y-%m-%d}")
    out, scanned, errors, older_streak = [], 0, 0, 0
    item = items.GetFirst()
    while item is not None:
        try:
            if getattr(item, "Class", None) == OL_MAIL_CLASS:
                scanned += 1
                # pywin32 may label Outlook's local wall-clock time with a tz; the wall-clock itself is local time.
                received = item.ReceivedTime.replace(tzinfo=None)
                if received < cutoff:
                    older_streak += 1
                    if older_streak >= 500:  # sorted newest-first, so everything further down is older too
                        break
                else:
                    older_streak = 0
                    subject = item.Subject or ""
                    if subject_matches(subject, cfg["subject"], cfg["subject_match"]):
                        out.append({"received": received, "subject": subject.strip(), "plain": item.Body or "",
                                    "html": getattr(item, "HTMLBody", "") or "", "key": mail_key(received, subject)})
        except Exception:
            errors += 1
        item = items.GetNext()
    if errors:
        log(f"  (skipped {errors} item(s) Outlook could not read)")
    log(f"  {scanned} mail(s) in range scanned, {len(out)} matched the subject")
    return out


# ═════════════════════════ PART 4 - Recorded Future API ═════════════════════════
def _safe_remove(path: str) -> None:
    try:
        os.remove(path)
    except OSError:
        pass


def resolve_verify(cfg: dict):
    """requests' `verify` value built from CERT_PATH / APPEND_TO_DEFAULT_CAS."""
    if not cfg.get("verify_ssl", True):
        return False
    cert = (cfg.get("ca_path") or "").strip().strip('"')
    if not cert:
        return True
    path = Path(cert).expanduser()
    if not path.exists():
        raise MailError(f"CA certificate path not found: {path}")
    if path.is_dir():
        return str(path)
    data = path.read_bytes()
    if b"BEGIN CERTIFICATE" not in data:
        raise MailError(f"{path} is not PEM (Base-64) encoded. Export it as 'Base-64 encoded X.509 (.CER/.PEM)'.")
    if cfg.get("append_ca", True):
        import certifi
        tmp = tempfile.NamedTemporaryFile(delete=False, suffix=".pem")
        tmp.write(Path(certifi.where()).read_bytes() + b"\n" + data)
        tmp.close()
        atexit.register(_safe_remove, tmp.name)
        return tmp.name
    return str(path)


class RFError(RuntimeError):
    """Fatal for the run (bad key, Recorded Future unreachable, unexpected error). Nothing gets recorded, so the next run retries."""


class RFDenied(RFError):
    """HTTP 403: the key works but is not entitled to this API. The feature is switched off instead of aborting the run."""


def _num(v):
    return v if isinstance(v, (int, float)) and not isinstance(v, bool) else None


def _first_text(v):
    """A field that is sometimes a string and sometimes an object: give back a readable string."""
    if isinstance(v, str):
        return v.strip()
    if isinstance(v, dict):
        for k in ("stage", "name", "label", "value", "text"):
            if isinstance(v.get(k), str) and v[k].strip():
                return v[k].strip()
        for x in v.values():
            if isinstance(x, str) and x.strip():
                return x.strip()
    return ""


def parse_vuln(data) -> dict | None:
    d = (data or {}).get("data") if isinstance(data, dict) else None
    if not isinstance(d, dict):
        return None
    risk = d.get("risk") if isinstance(d.get("risk"), dict) else {}
    cv3 = d.get("cvssv3")
    cvss3 = None
    if isinstance(cv3, dict):
        for k in ("score", "baseScore", "base_score"):
            if _num(cv3.get(k)) is not None:
                cvss3 = cv3[k]
                break
    elif _num(cv3) is not None:
        cvss3 = cv3
    rules = risk.get("rules")
    return {"score": _num(risk.get("score")), "label": _first_text(risk.get("criticalityLabel")),
            "risk_string": risk.get("riskString") or (f"{rules} rule(s)" if _num(rules) is not None else ""),
            "lifecycle": _first_text(d.get("lifecycleStage")), "cvss3": cvss3}


def _entity_name(e) -> str:
    return str(e.get("name") or e.get("id") or "").strip() if isinstance(e, dict) else ""


def parse_note(d: dict) -> dict:
    a = d.get("attributes") if isinstance(d.get("attributes"), dict) else {}

    def ents(key):
        return [e for e in (a.get(key) or []) if isinstance(e, dict)]
    return {"id": str(d.get("id") or ""), "title": clean_text(str(a.get("title") or "")), "text": str(a.get("text") or ""),
            "published": str(a.get("published") or "")[:10], "entities": ents("note_entities"),
            "context": ents("context_entities"), "topics": [n for n in (_entity_name(t) for t in ents("topic")) if n]}


def best_title_match(cands: list[dict], title: str):
    tk = norm_key(title)
    best, best_s = None, 0.0
    for n in cands:
        nk = norm_key(n["title"])
        if not nk or not tk:
            continue
        if nk == tk:
            s = 1.0
        elif min(len(nk), len(tk)) >= 20 and (nk in tk or tk in nk):
            s = 0.95
        else:
            s = difflib.SequenceMatcher(None, tk, nk).ratio()
        if s > best_s:
            best, best_s = n, s
    return best if best_s >= 0.88 else None


def doc_id_from_url(url: str) -> str:
    m = re.search(r"\bdoc:([A-Za-z0-9_-]{4,12})", unquote(unquote(url or "")))
    return f"doc:{m.group(1)}" if m else ""


class RFClient:
    def __init__(self, cfg: dict, log):
        self.base = cfg["rf_base"]
        self.log = log
        self.source = cfg["rf_source"]
        self.window = cfg["rf_window_days"]
        self.max_cves = cfg["rf_max_cves"]
        self.verify = resolve_verify(cfg)
        self.sess = requests.Session()
        self.sess.headers.update({"X-RFToken": cfg["rf_key"], "Accept": "application/json",
                                  "User-Agent": "insikt-research-collector/2.0"})
        self.notes_ok = True
        self.vuln_ok = True
        self._pool = None
        self._notes: dict[str, dict | None] = {}
        self._cves: dict[str, dict | None] = {}

    def _call(self, method: str, path: str, soft=(404,), **kw):
        url = self.base + path
        resp = None
        for attempt in range(5):
            try:
                resp = self.sess.request(method, url, timeout=60, verify=self.verify, **kw)
            except requests.exceptions.SSLError:
                raise
            except requests.exceptions.RequestException as exc:
                if attempt == 4:
                    raise RFError(f"Could not reach Recorded Future ({exc})") from exc
                time.sleep(3 * (attempt + 1))
                continue
            if resp.status_code in (429, 500, 502, 503, 504) and attempt < 4:
                wait = resp.headers.get("Retry-After", "")
                time.sleep(int(wait) if str(wait).isdigit() else 5 * (attempt + 1))
                continue
            break
        code = resp.status_code
        if code == 401:
            raise RFError("Recorded Future rejected the API key (HTTP 401). Check RF_API_KEY.")
        if code == 403:
            raise RFDenied(f"HTTP 403 on {path}: this API key is not entitled to that API")
        if code in soft:
            return None
        if code >= 400:
            raise RFError(f"Recorded Future returned HTTP {code} for {path}: {resp.text[:200]}")
        try:
            return resp.json()
        except ValueError as exc:
            raise RFError(f"Recorded Future sent a non-JSON answer for {path}: {resp.text[:120]}") from exc

    # ---- analyst notes
    def lookup_note(self, note_id: str):
        if note_id in self._notes:
            return self._notes[note_id]
        note = None
        try:
            data = self._call("POST", "/analyst-note/lookup/" + quote(note_id, safe=":"), json={"serialization": "full"})
            if isinstance(data, dict):
                d = data.get("data", data)
                d = d[0] if isinstance(d, list) and d else d
                if isinstance(d, dict) and d.get("attributes"):
                    note = parse_note(d)
        except RFDenied as exc:
            self._deny_notes(exc)
        self._notes[note_id] = note
        return note

    def _search_notes(self, body: dict) -> dict:
        try:
            return self._call("POST", "/analyst-note/search", soft=(400, 404, 422), json=body) or {}
        except RFDenied as exc:
            self._deny_notes(exc)
            return {}

    def _deny_notes(self, exc) -> None:
        if self.notes_ok:
            self.notes_ok = False
            self.log(f"  ! Analyst Notes API not available ({exc}). Falling back to the CVEs named in the mail text only.")

    def _pool_notes(self) -> list[dict]:
        """One windowed listing of recent Insikt notes (fallback when searching by title finds nothing). Capped."""
        if self._pool is None:
            self._pool = []
            body = {"published": f"-{self.window}d", "limit": 200, "serialization": "full"}
            if self.source:
                body["source"] = self.source
            for _ in range(5):
                data = self._search_notes(body)
                self._pool += [parse_note(d) for d in (data.get("data") or []) if isinstance(d, dict)]
                if not data.get("next_offset") or not data.get("data"):
                    break
                body = dict(body, **{"from": data["next_offset"]})
        return self._pool

    def find_note(self, title: str):
        body = {"title": title[:250], "published": f"-{self.window}d", "limit": 10, "serialization": "full"}
        if self.source:
            body["source"] = self.source
        data = self._search_notes(body)
        hit = best_title_match([parse_note(d) for d in (data.get("data") or []) if isinstance(d, dict)], title)
        if hit or not self.notes_ok:
            return hit
        return best_title_match(self._pool_notes(), title)

    # ---- vulnerabilities
    def cve(self, cve_id: str):
        if cve_id in self._cves:
            return self._cves[cve_id]
        info = None
        if self.vuln_ok:
            try:
                data = self._call("GET", "/v2/vulnerability/" + quote(cve_id),
                                  params={"fields": "risk,cvssv3,lifecycleStage"})
                info = parse_vuln(data)
            except RFDenied as exc:
                self.vuln_ok = False
                self.log(f"  ! Vulnerability API not available ({exc}). CVE risk scores cannot be fetched.")
        self._cves[cve_id] = info
        return info


def empty_rf(message: str) -> dict:
    r = {c: "" for c in RF_COLS}
    r["RF Risk Score"] = None
    r["CVEs Referenced"] = 0
    r["CVEs Scored by RF"] = 0
    r["RF Match"] = message
    return r


def enrich_item(rf: RFClient, item: dict) -> dict:
    """RF columns for one research item. Raises RFError only for run-level problems (bad key, RF down)."""
    note, how = None, ""
    if rf.notes_ok:
        doc = doc_id_from_url(item["url"])
        if doc:
            note = rf.lookup_note(doc)
            how = "note id from link" if note else ""
        if note is None and rf.notes_ok:
            note = rf.find_note(item["title"])
            how = "title match" if note else ""
    cves: list[str] = []
    if note:
        cves = find_cves(*[_entity_name(e) for e in note["entities"]], *[_entity_name(e) for e in note["context"]],
                         note["title"], note["text"])
    cves += [c for c in find_cves(item["title"], item["desc"]) if c not in cves]
    if not note and not cves:
        return empty_rf("note not found in RF Analyst Notes" if rf.notes_ok else "Analyst Notes API not available")

    shown = cves[:rf.max_cves]
    scored = []
    for c in shown:
        info = rf.cve(c)
        if info and info["score"] is not None:
            scored.append((c, info))
    r = empty_rf("")
    r["CVEs Referenced"] = len(cves)
    r["CVEs Scored by RF"] = len(scored)
    if scored:
        scored.sort(key=lambda t: -t[1]["score"])
        top_c, top = scored[0]
        r["RF Risk Score"] = int(top["score"])
        r["RF Risk Level"] = top["label"]
        r["Top CVEs by Risk"] = ", ".join(f"{c} ({int(i['score'])})" for c, i in scored[:3])
        r["Risk Rules (top CVE)"] = f"{top_c}: {top['risk_string']}" if top["risk_string"] else top_c
        r["Lifecycle (top CVE)"] = top["lifecycle"]
        r["CVSS v3 (top CVE)"] = top["cvss3"] if top["cvss3"] is not None else ""
    if note:
        r["Topics"] = ", ".join(note["topics"][:5])
        key_ents = []
        for e in note["entities"]:
            nm = _entity_name(e)
            if nm and not _CVE.fullmatch(nm) and nm not in [k.split(" (")[0] for k in key_ents]:
                key_ents.append(f"{nm} ({e.get('type', '?')})" if e.get("type") else nm)
            if len(key_ents) >= 8:
                break
        r["Key Entities"] = "; ".join(key_ents)
        r["RF Note ID"] = note["id"]
        r["RF Note Published"] = note["published"]
    if note and not cves:
        r["RF Match"] = f"{how}; note references no CVEs (no risk score)"
    elif note and cves and not scored:
        r["RF Match"] = f"{how}; CVEs found but RF returned no risk score"
    elif note:
        r["RF Match"] = how + (f"; scored first {len(shown)} of {len(cves)} CVEs" if len(cves) > len(shown) else "")
    else:
        r["RF Match"] = "note not found; CVEs taken from the mail text"
    return r


def score_of(v) -> float:
    return float(v) if _num(v) is not None else -1.0


def check_rf(cfg: dict, log) -> int:
    """--check-rf: proves the key, the network path and both endpoints work. Touches nothing else."""
    log("\nRecorded Future connectivity check")
    rf = RFClient(cfg, log)
    ok = True
    try:
        data = rf._call("GET", "/v2/vulnerability/CVE-2021-44228", soft=(), params={"fields": "risk,cvssv3,lifecycleStage"})
        info = parse_vuln(data)
        if info and info["score"] is not None:
            log(f"  PASS  Vulnerability lookup: CVE-2021-44228 risk score {int(info['score'])} ({info['label'] or 'no label'}), "
                f"lifecycle '{info['lifecycle'] or '-'}', CVSS v3 {info['cvss3'] if info['cvss3'] is not None else '-'}")
        else:
            ok = False
            log("  FAIL  Vulnerability lookup answered but had no risk score in data.risk.score")
    except RFError as exc:
        ok = False
        log(f"  FAIL  Vulnerability lookup: {exc}")
    body = {"published": "-14d", "limit": 3, "serialization": "min"}
    if cfg["rf_source"]:
        body["source"] = cfg["rf_source"]
    try:
        data = rf._call("POST", "/analyst-note/search", soft=(), json=body)
        counts = (data or {}).get("counts") or {}
        log(f"  PASS  Analyst Notes search: {counts.get('total', '?')} note(s) in the last 14 days"
            + ("" if cfg["rf_source"] else " (all sources)"))
    except RFError as exc:
        ok = False
        log(f"  FAIL  Analyst Notes search: {exc}")
    log("  All good." if ok else "  Something failed - see above. (HTTP 403 = key not entitled to that API; ask your RF admin.)")
    return 0 if ok else 1


# ═════════════════════════ PART 5 - the Excel history ═════════════════════════
_ILLEGAL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f]")


def xl_text(value, limit: int = 32000) -> str:
    value = _ILLEGAL.sub("", str(value))
    return value if len(value) <= limit else value[:limit] + " ...[truncated]"


def _put(ws, row: int, col: int, value):
    """Write one cell. Text from e-mails is ALWAYS stored as text, never as a formula (a title starting with '=' is safe)."""
    cell = ws.cell(row=row, column=col)
    if isinstance(value, str):
        cell.value = xl_text(value)
        cell.data_type = "s"
    else:
        cell.value = value
    return cell


def ensure_writable(path: Path) -> None:
    if path.exists():
        try:
            with open(path, "r+b"):
                pass
        except PermissionError as exc:
            raise MailError(f"{path} is open in Excel (or locked). Close it and run again.") from exc
    else:
        path.parent.mkdir(parents=True, exist_ok=True)


def _column_values(path: Path, sheet: str, column: str) -> set[str]:
    """All values of one column, read cell-by-cell (pandas would guess types and can mangle IDs)."""
    if not path.exists():
        return set()
    from openpyxl import load_workbook
    wb = load_workbook(path, read_only=True, data_only=True)
    try:
        if sheet not in wb.sheetnames:
            return set()
        rows = wb[sheet].iter_rows(values_only=True)
        header = list(next(rows, None) or ())
        if column not in header:
            return set()
        idx = header.index(column)
        return {str(r[idx]).strip() for r in rows if len(r) > idx and r[idx] not in (None, "")}
    finally:
        wb.close()


def load_processed_keys(path: Path) -> set[str]:
    return _column_values(path, LOG_SHEET, "Mail Key")


def load_seen_titles(path: Path) -> set[str]:
    return {norm_key(t) for t in _column_values(path, RESEARCH_SHEET, "Title")}


def _ensure_sheet(wb, name: str, cols: list[str]):
    if name in wb.sheetnames:
        ws = wb[name]
        if [c.value for c in ws[1]][:len(cols)] != cols:
            raise MailError(f"Sheet '{name}' in the report file has different columns than this script expects "
                            f"(files from the older version without the RF columns are not compatible). "
                            f"Point REPORT_FILE at a new file or rename that sheet - nothing was changed.")
        return ws
    ws = wb.create_sheet(name)
    for i, c in enumerate(cols, 1):
        _put(ws, 1, i, c)
    return ws


def _style(ws, widths: dict[str, int]):
    from openpyxl.styles import Alignment, Font, PatternFill
    fill = PatternFill("solid", fgColor="1F3864")
    for cell in ws[1]:
        if cell.value is not None:
            cell.font = Font(bold=True, color="FFFFFF")
            cell.fill = fill
            cell.alignment = Alignment(vertical="center", wrap_text=True)
    for cell in ws[1]:
        w = widths.get(str(cell.value))
        if w:
            ws.column_dimensions[cell.column_letter].width = w
    ws.freeze_panes = "A2"
    ws.auto_filter.ref = ws.dimensions


WIDTHS = {"Date": 12, "Received Time": 17, "Mail Subject": 38, "# in Mail": 8, "Title": 60, "Description": 70, "Link": 45,
          "Seen Before": 11, "RF Risk Score": 11, "RF Risk Level": 14, "CVEs Referenced": 11, "CVEs Scored by RF": 11,
          "Top CVEs by Risk": 38, "Risk Rules (top CVE)": 24, "Lifecycle (top CVE)": 18, "CVSS v3 (top CVE)": 11,
          "Topics": 30, "Key Entities": 45, "RF Note ID": 13, "RF Note Published": 13, "RF Match": 40,
          "Collected On": 17, "Mail Key": 19, "Rank": 7, "Items Found": 12}


def _link_cell(cell, v):
    from openpyxl.styles import Font
    if isinstance(v, str) and v.lower().startswith(("http://", "https://")) and len(v) <= 2000:
        cell.hyperlink = v
        cell.font = Font(color="0563C1", underline="single")


def _rebuild_ranked(wb, ws_r, days: int) -> int:
    """Ranked_View: items of the last `days` days, same title once (newest), highest RF risk score first."""
    from openpyxl.formatting.rule import CellIsRule
    from openpyxl.styles import Alignment, PatternFill
    head = [c.value for c in ws_r[1]]
    ix = {h: i for i, h in enumerate(head)}
    cutoff = date.today() - timedelta(days=days)
    best: dict[str, tuple] = {}
    for r in ws_r.iter_rows(min_row=2, values_only=True):
        d = r[ix["Date"]]
        if isinstance(d, datetime):
            d = d.date()
        k = norm_key(r[ix["Title"]]) if r[ix["Title"]] else ""
        if not isinstance(d, date) or d < cutoff or not k:
            continue
        cur = best.get(k)
        if cur is None or d >= cur[0]:
            best[k] = (d, r)

    def key(t):
        d, r = t
        return (-score_of(r[ix["RF Risk Score"]]), -score_of(r[ix["CVEs Scored by RF"]]), -d.toordinal(),
                score_of(r[ix["# in Mail"]]))
    ordered = sorted(best.values(), key=key)

    if RANKED_SHEET in wb.sheetnames:
        del wb[RANKED_SHEET]
    ws = wb.create_sheet(RANKED_SHEET, 0)
    for i, c in enumerate(RANKED_COLS, 1):
        _put(ws, 1, i, c)
    for n, (d, r) in enumerate(ordered, 1):
        row = n + 1
        _put(ws, row, 1, n)
        for i, col in enumerate(RANKED_SRC, 2):
            v = d if col == "Date" else r[ix[col]]
            cell = _put(ws, row, i, "" if v is None else v)
            if col == "Date":
                cell.number_format = "yyyy-mm-dd"
            elif col == "Link":
                _link_cell(cell, v)
            elif col in ("Title", "Description", "Key Entities", "Top CVEs by Risk"):
                cell.alignment = Alignment(wrap_text=True, vertical="top")
    _style(ws, WIDTHS)
    if ordered:  # traffic-light on the score column (visual aid only)
        col = ws.cell(row=1, column=RANKED_COLS.index("RF Risk Score") + 1).column_letter
        rng = f"{col}2:{col}{len(ordered) + 1}"
        for limit, color in ((90, "F4B6B6"), (65, "F8CBAD"), (25, "FFE699")):
            ws.conditional_formatting.add(rng, CellIsRule(operator="greaterThanOrEqual", formula=[str(limit)],
                                                          stopIfTrue=True, fill=PatternFill("solid", bgColor=color, fgColor=color)))
    return len(ordered)


def append_report(path: Path, research_rows: list[dict], log_rows: list[dict], ranked_days: int) -> int:
    from openpyxl import Workbook, load_workbook
    from openpyxl.styles import Alignment

    if path.exists():
        wb = load_workbook(path)
    else:
        wb = Workbook()
        wb.remove(wb.active)
    ws_r = _ensure_sheet(wb, RESEARCH_SHEET, RESEARCH_COLS)
    ws_l = _ensure_sheet(wb, LOG_SHEET, LOG_COLS)

    for r in research_rows:
        row = ws_r.max_row + 1
        for i, col in enumerate(RESEARCH_COLS, 1):
            v = r[col]
            cell = _put(ws_r, row, i, "" if v is None and col != "RF Risk Score" else v)
            if col == "Date":
                cell.number_format = "yyyy-mm-dd"
            elif col == "Link":
                _link_cell(cell, v)
            elif col in ("Title", "Description", "Key Entities", "Top CVEs by Risk"):
                cell.alignment = Alignment(wrap_text=True, vertical="top")
    for r in log_rows:
        row = ws_l.max_row + 1
        for i, col in enumerate(LOG_COLS, 1):
            cell = _put(ws_l, row, i, r[col])
            if col == "Date":
                cell.number_format = "yyyy-mm-dd"

    _style(ws_r, WIDTHS)
    _style(ws_l, WIDTHS)
    n_ranked = _rebuild_ranked(wb, ws_r, ranked_days)

    tmp = path.with_name(path.name + ".tmp")
    wb.save(tmp)
    try:
        os.replace(tmp, path)
    except PermissionError as exc:
        raise MailError(f"Could not save {path} - is it open in Excel?") from exc
    return n_ranked


# ═════════════════════════ PART 6 - main flow ═════════════════════════
def short_url(u: str) -> str:
    """Host + start of the path only: tracking links carry recipient tokens we do not want in a debug file."""
    p = urlsplit(u)
    return f"{p.scheme}://{p.netloc}{p.path[:25]}..." if len(p.path) > 25 else f"{p.scheme}://{p.netloc}{p.path}"


def write_debug(path: Path, mail: dict, res: dict) -> None:
    a, b = res["span"] if res["span"] else (-1, -1)
    end = b + res["sec_len"]
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(f"Mail      : {mail['received']:%Y-%m-%d %H:%M}  |  {mail['subject']}\n")
        fh.write(f"Parsed as : {res['mode'] or 'nothing'}   ({len(res['lines'])} lines)\n")
        fh.write(f"Heading   : {'found at line ' + str(a) if res['found'] else 'NOT FOUND'}\n")
        fh.write(f"Section   : lines {b}..{end - 1}   stopped because: {res['stop'] or '-'}\n")
        if res["note"]:
            fh.write(f"Note      : {res['note']}\n")
        fh.write(f"Items     : {len(res['items'])}\n\n")
        fh.write("LINE  S  LEVEL BOLD  SIZE  LINKS | TEXT          (S: H = heading, > = inside the section)\n")
        for i, ln in enumerate(res["lines"]):
            mark = "H" if a <= i < b else (">" if b <= i < end else " ")
            fh.write(f"{i:4d}  {mark}  h{ln['level']}   {ln['bold']:.1f}  {ln['size'] or 0:5.1f}  {len(ln['links']):2d}   | {ln['text'][:160]}\n")
            for l in ln["links"]:
                fh.write(f"                              link: {l['text'][:70]}  ->  {short_url(l['href'])}\n")
        fh.write("\n=== ITEMS COLLECTED ===\n")
        for n, it in enumerate(res["items"], 1):
            fh.write(f"{n}. {it['title']}\n   link: {short_url(it['url']) if it['url'] else '(none)'}\n   desc: {it['desc'][:200]}\n")
            rf = it.get("rf")
            if rf:
                fh.write(f"   RF  : score {rf['RF Risk Score']}  {rf['RF Risk Level']}  | {rf['Top CVEs by Risk'] or '-'}  | {rf['RF Match']}\n")


def make_rf(cfg: dict, log) -> RFClient | None:
    if not cfg["rf_enrich"]:
        log("  RF enrichment is switched off (RF_ENRICH = False) - RF columns stay blank.")
        return None
    if not cfg["rf_key"]:
        log("  ! No Recorded Future API key (RF_API_KEY / env RF_API_KEY) - RF columns stay blank.")
        return None
    return RFClient(cfg, log)


def run_debug(cfg: dict, log) -> int:
    log(f"\n[debug] Reading Outlook: folder '{cfg['folder']}', subject {cfg['subject_match']} '{cfg['subject']}'")
    mails = sorted(fetch_mail_outlook(cfg, log), key=lambda m: m["received"], reverse=True)
    if not mails:
        log("  No matching mail in the look-back window - check MAIL_FOLDER, SUBJECT_FILTER and LOOKBACK_DAYS.")
        return 1
    m = mails[0]
    res = extract_section(m["plain"], m["html"], cfg["heading"], cfg["end_markers"], cfg["max_items"])
    log(f"\n  Newest matching mail: {m['received']:%Y-%m-%d %H:%M}  {m['subject'][:70]}")
    if not res["found"]:
        log(f"  Heading NOT found. Parsed {len(res['lines'])} lines ({res['mode'] or 'no body'}).")
    else:
        log(f"  Heading found. Section stopped at: {res['stop']}.  {len(res['items'])} item(s):")
        rf = make_rf(cfg, log) if res["items"] else None
        for it in res["items"]:
            if rf:
                it["rf"] = enrich_item(rf, it)
        ordered = sorted(enumerate(res["items"], 1),
                         key=lambda t: (-score_of(t[1].get("rf", {}).get("RF Risk Score")), t[0]))
        for n, it in ordered:
            extra = ""
            if it.get("rf"):
                r = it["rf"]
                extra = f"  RF {r['RF Risk Score'] if r['RF Risk Score'] is not None else '-'} | {r['RF Match']}"
            log(f"   {n}. {it['title'][:80]}  [{short_url(it['url']) if it['url'] else 'no link'}]{extra}")
        if res["note"]:
            log(f"  Note: {res['note']}")
    out = resolve_path(DEBUG_FILE)
    write_debug(out, m, res)
    log(f"\n  Full line-by-line dump written to {out}")
    log("  (links are shortened to host + start of path; review the file before sharing it)")
    return 0


def run(cfg: dict, log=print) -> int:
    report = resolve_path(cfg["report_file"])
    ensure_writable(report)
    done = load_processed_keys(report)
    seen = load_seen_titles(report)

    log(f"\n[1/4] Reading Outlook: folder '{cfg['folder']}', subject {cfg['subject_match']} '{cfg['subject']}'")
    mails = fetch_mail_outlook(cfg, log)
    new = sorted((m for m in mails if m["key"] not in done), key=lambda m: m["received"])
    log(f"  {len(mails)} matching mail(s), {len(mails) - len(new)} already recorded, {len(new)} new")
    if not new:
        log("\nNothing new to record. Done.")
        return 0

    log(f"\n[2/4] Looking for '{cfg['heading']}' in {len(new)} mail(s)...")
    extracted, problems = [], []
    for m in new:
        res = extract_section(m["plain"], m["html"], cfg["heading"], cfg["end_markers"], cfg["max_items"])
        label = f"{m['received']:%Y-%m-%d %H:%M}  {m['subject'][:60]}"
        if not res["found"]:
            problems.append(f"{label}: section heading not found")
            log(f"  ! {label}: heading not found - not recorded (will be retried next run; use --debug to inspect)")
            continue
        if not res["items"]:
            problems.append(f"{label}: heading found but no items could be read")
            log(f"  ! {label}: heading found but no items could be read - not recorded (use --debug to inspect)")
            continue
        extracted.append((m, res))
        log(f"  + {label}  ->  {len(res['items'])} item(s)" + (f"  [{res['note']}]" if res["note"] else ""))
    if not extracted:
        log("\nNo new research items to record.")
        return 3 if problems else 0

    log("\n[3/4] Recorded Future lookups (risk score of the CVEs behind each report)...")
    rf = make_rf(cfg, log)
    for m, res in extracted:  # a run-level RF failure raises here, BEFORE anything is written, so the next run retries
        for it in res["items"]:
            it["rf"] = enrich_item(rf, it) if rf else empty_rf("RF enrichment off")
        if rf:
            scored = sum(1 for it in res["items"] if it["rf"]["RF Risk Score"] is not None)
            log(f"  {m['received']:%Y-%m-%d}: {scored} of {len(res['items'])} item(s) got an RF risk score")

    stamp = datetime.now().strftime("%Y-%m-%d %H:%M")
    research_rows, log_rows = [], []
    for m, res in extracted:
        rows = []
        for n, it in enumerate(res["items"], 1):
            k = norm_key(it["title"])
            row = {"Date": m["received"].date(), "Received Time": m["received"].strftime("%Y-%m-%d %H:%M"),
                   "Mail Subject": m["subject"], "# in Mail": n, "Title": it["title"], "Description": it["desc"],
                   "Link": it["url"], "Seen Before": "Yes" if k in seen else "No", "Collected On": stamp,
                   "Mail Key": m["key"]}
            row.update(it["rf"])
            rows.append(row)
            seen.add(k)
        rows.sort(key=lambda r: (-score_of(r["RF Risk Score"]), -score_of(r["CVEs Scored by RF"]), r["# in Mail"]))
        research_rows += rows
        log_rows.append({"Date": m["received"].date(), "Received Time": m["received"].strftime("%Y-%m-%d %H:%M"),
                         "Mail Subject": m["subject"], "Items Found": len(res["items"]), "Collected On": stamp,
                         "Mail Key": m["key"]})

    log(f"\n[4/4] Appending {len(research_rows)} item(s) from {len(log_rows)} mail(s) to {report} ...")
    n_ranked = append_report(report, research_rows, log_rows, cfg["ranked_days"])
    log(f"  Ranked_View rebuilt: {n_ranked} item(s) from the last {cfg['ranked_days']} day(s), highest RF risk first.")
    uniq: dict[str, dict] = {}
    for r in research_rows:  # the same report can sit in several mails: show it once
        uniq.setdefault(norm_key(r["Title"]), r)
    top = sorted(uniq.values(), key=lambda r: (-score_of(r["RF Risk Score"]), -score_of(r["CVEs Scored by RF"])))[:5]
    if top and top[0]["RF Risk Score"] is not None:
        log("  Top of this run:")
        for r in top:
            if r["RF Risk Score"] is None:
                break
            log(f"   {r['RF Risk Score']:>3}  {r['Title'][:70]}  [{r['Top CVEs by Risk']}]")
    log("Done.")
    return 3 if problems else 0


def build_cfg() -> dict:
    return {
        "mailbox": (OUTLOOK_MAILBOX or "").strip(),
        "folder": (MAIL_FOLDER or "").strip(),
        "subject": (SUBJECT_FILTER or "").strip(),
        "subject_match": (SUBJECT_MATCH or "contains").strip().lower(),
        "lookback_days": int(LOOKBACK_DAYS),
        "heading": (SECTION_HEADING or "").strip(),
        "end_markers": [m for m in (SECTION_END_MARKERS or []) if str(m).strip()],
        "max_items": int(MAX_ITEMS),
        "rf_enrich": bool(RF_ENRICH),
        "rf_key": (RF_API_KEY or os.environ.get("RF_API_KEY") or os.environ.get("RECORDED_FUTURE_API_KEY") or "").strip(),
        "rf_base": (RF_BASE_URL or "https://api.recordedfuture.com").strip().rstrip("/"),
        "rf_source": (RF_INSIKT_SOURCE or "").strip(),
        "rf_window_days": int(RF_NOTE_WINDOW_DAYS),
        "rf_max_cves": int(RF_MAX_CVES_PER_ITEM),
        "verify_ssl": CERT_PATH is not False,
        "ca_path": (CERT_PATH if isinstance(CERT_PATH, str) else "").strip().strip('"'),
        "append_ca": APPEND_TO_DEFAULT_CAS,
        "report_file": REPORT_FILE,
        "ranked_days": int(RANKED_DAYS),
    }


def prompt_missing(cfg: dict, need_outlook: bool = True, force_rf: bool = False) -> dict:
    if need_outlook:
        if not cfg["folder"]:
            cfg["folder"] = input("Outlook folder inside Inbox (e.g. Recorded Future): ").strip()
        if not cfg["subject"]:
            cfg["subject"] = input("Subject text to match: ").strip()
    if (cfg["rf_enrich"] or force_rf) and not cfg["rf_key"]:
        cfg["rf_key"] = getpass.getpass("Recorded Future API key (Enter = skip RF enrichment): ").strip()
    return cfg


def validate(cfg: dict, need_outlook: bool = True) -> list[str]:
    problems = []
    if need_outlook:
        for key, label in (("folder", "MAIL_FOLDER"), ("subject", "SUBJECT_FILTER"), ("heading", "SECTION_HEADING")):
            if not cfg[key]:
                problems.append(f"{label} is not set")
        if cfg["subject_match"] not in ("contains", "exact", "regex"):
            problems.append('SUBJECT_MATCH must be "contains", "exact" or "regex"')
        if cfg["subject_match"] == "regex" and cfg["subject"]:
            try:
                re.compile(cfg["subject"])
            except re.error as exc:
                problems.append(f"SUBJECT_FILTER is not a valid regex ({exc})")
        if cfg["lookback_days"] < 1:
            problems.append("LOOKBACK_DAYS must be at least 1")
        if cfg["max_items"] < 1:
            problems.append("MAX_ITEMS must be at least 1")
        if cfg["ranked_days"] < 1:
            problems.append("RANKED_DAYS must be at least 1")
    if cfg["rf_window_days"] < 1:
        problems.append("RF_NOTE_WINDOW_DAYS must be at least 1")
    if cfg["rf_max_cves"] < 1:
        problems.append("RF_MAX_CVES_PER_ITEM must be at least 1")
    if not cfg["rf_base"].lower().startswith("https://"):
        problems.append("RF_BASE_URL must start with https://")
    return problems


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    cfg = build_cfg()
    log = make_logger(resolve_path(LOG_FILE) if LOG_FILE else None)
    check = "--check-rf" in argv
    if sys.stdin is not None and sys.stdin.isatty():
        cfg = prompt_missing(cfg, need_outlook=not check, force_rf=check)
    problems = validate(cfg, need_outlook=not check)
    if check and not cfg["rf_key"]:
        problems.append("RF_API_KEY is not set (or env var RF_API_KEY)")
    if problems:
        log("Cannot start - fix these in the CONFIG block at the top of the script:")
        for p in problems:
            log(f"  - {p}")
        return 1
    log(f"\n===== Insikt research collector - {datetime.now():%Y-%m-%d %H:%M} =====")
    try:
        if check:
            return check_rf(cfg, log)
        return run_debug(cfg, log) if "--debug" in argv else run(cfg, log)
    except requests.exceptions.SSLError as exc:
        log(f"\nSSL error: {exc}\nSet CERT_PATH to your corporate root CA (Base-64 .pem/.crt).")
    except (MailError, RFError, requests.exceptions.RequestException) as exc:
        log(f"\nERROR: {exc}")
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
