#!/usr/bin/env python3
"""
Insikt research collector:  Outlook folder  ->  "Latest Threat Research from Recorded Future's Insikt Group"  ->  Excel.

Each run:
  1. Reads the mails in your Outlook folder (under Inbox) whose subject matches, received in the last LOOKBACK_DAYS.
  2. Skips mails already recorded in the Excel file (re-running never duplicates anything).
  3. In each NEW mail, finds the "Latest Threat Research ..." heading and collects every research item under it
     (title, description, link) until the next section / footer of the mail.
  4. APPENDS to the workbook (existing rows and any other sheets you added are untouched):
        Insikt_Research  one row per research item, with the mail's DATE in the first column
        Mail_Log         one row per mail processed (date, how many items) - this is also what prevents duplicates

Stand-alone: needs nothing but this file.
Run:    python insikt_research_collector.py            (normal run)
        python insikt_research_collector.py --debug    (dry run on the newest matching mail: shows what was found,
                                                        writes insikt_debug.txt, does NOT touch the workbook)
Needs:  pip install requests openpyxl pywin32          (pywin32 only for MAIL_BACKEND = "outlook")
"""
from __future__ import annotations

import atexit
import getpass
import hashlib
import html
import json
import os
import re
import sys
import tempfile
import time
from datetime import date, datetime, timedelta, timezone
from datetime import time as dtime
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import urlsplit

import requests

# ─────────────────────────── CONFIG ───────────────────────────
# --- Mail source
MAIL_BACKEND    = "outlook"   # "outlook" = classic Outlook desktop app on Windows (pywin32)
                              # "graph"   = Microsoft Graph (new Outlook / Outlook on the web; needs an Azure app registration)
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

# --- Microsoft Graph only (MAIL_BACKEND = "graph")
GRAPH_TENANT_ID   = ""        # Directory (tenant) ID of your Azure app registration
GRAPH_CLIENT_ID   = ""        # Application (client) ID. App must be a public client with delegated Mail.Read
GRAPH_USER        = "me"      # "me" or a mailbox address you have Mail.Read.Shared access to
GRAPH_TOKEN_CACHE = "~/.insikt_graph_token.json"   # keeps you signed in between runs. Blank = sign in every run
CERT_PATH = ""                # Graph only: ""/True = default CAs | "C:\\certs\\corp-root.pem" = also trust this PEM | False = no verification
APPEND_TO_DEFAULT_CAS = True

# --- Output
REPORT_FILE = "Insikt_Research_Daily.xlsx"    # relative paths are relative to THIS script's folder
LOG_FILE    = "Insikt_Research_Daily.log"     # blank = no log file
DEBUG_FILE  = "insikt_debug.txt"              # written by --debug

RESEARCH_SHEET = "Insikt_Research"
LOG_SHEET = "Mail_Log"
RESEARCH_COLS = ["Date", "Received Time", "Mail Subject", "#", "Title", "Description", "Link", "Seen Before",
                 "Collected On", "Mail Key"]
LOG_COLS = ["Date", "Received Time", "Mail Subject", "Items Found", "Collected On", "Mail Key"]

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


def clean_text(s: str) -> str:
    return re.sub(r"\s+", " ", _ZW.sub("", (s or "").replace("\xa0", " "))).strip()


def norm_key(s: str) -> str:
    """Letters+digits only, lower-case: makes heading matching immune to quotes, ®, spacing, dashes."""
    return re.sub(r"[^a-z0-9]", "", html.unescape(s or "").lower())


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


# ═════════════════════════ PART 3 - reading the mailbox ═════════════════════════
# --- classic Outlook (COM)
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
        raise MailError("pywin32 is not installed (pip install pywin32). The 'outlook' option also needs classic "
                        "Outlook for Windows - if you use new Outlook, set MAIL_BACKEND = \"graph\".") from exc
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


# --- Microsoft Graph
GRAPH_BASE = "https://graph.microsoft.com/v1.0"
GRAPH_SCOPE = "https://graph.microsoft.com/Mail.Read offline_access"
AUTH_URL = "https://login.microsoftonline.com/{tenant}/oauth2/v2.0/{ep}"


def _safe_remove(path: str) -> None:
    try:
        os.remove(path)
    except OSError:
        pass


def resolve_verify(cfg: dict):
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


def _http(method: str, url: str, verify, retries: int = 4, **kw) -> requests.Response:
    resp = None
    for attempt in range(retries + 1):
        resp = requests.request(method, url, verify=verify, timeout=60, **kw)
        if resp.status_code in (429, 502, 503, 504) and attempt < retries:
            wait = resp.headers.get("Retry-After", "")
            time.sleep(int(wait) if wait.isdigit() else 5 * (attempt + 1))
            continue
        break
    return resp


def _save_token(cache_path: Path | None, tenant: str, client_id: str, tok: dict, old_refresh: str = "") -> str:
    data = {"tenant": tenant, "client_id": client_id, "access_token": tok["access_token"],
            "refresh_token": tok.get("refresh_token") or old_refresh,
            "expires_at": time.time() + int(tok.get("expires_in", 3600))}
    if cache_path:
        try:
            cache_path.write_text(json.dumps(data), encoding="utf-8")
            os.chmod(cache_path, 0o600)
        except OSError:
            pass
    return data["access_token"]


def graph_token(cfg: dict, log, verify) -> str:
    tenant, client_id = cfg["graph_tenant"], cfg["graph_client"]
    cache_path = Path(cfg["graph_cache"]).expanduser() if cfg["graph_cache"] else None
    cache: dict = {}
    if cache_path and cache_path.exists():
        try:
            cache = json.loads(cache_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            cache = {}
        if cache.get("tenant") != tenant or cache.get("client_id") != client_id:
            cache = {}
    if cache.get("access_token") and cache.get("expires_at", 0) > time.time() + 120:
        return cache["access_token"]
    if cache.get("refresh_token"):
        r = _http("POST", AUTH_URL.format(tenant=tenant, ep="token"), verify, data={
            "grant_type": "refresh_token", "client_id": client_id,
            "refresh_token": cache["refresh_token"], "scope": GRAPH_SCOPE})
        if r.status_code == 200:
            return _save_token(cache_path, tenant, client_id, r.json(), cache["refresh_token"])
        log("  (saved Microsoft sign-in expired - starting a new sign-in)")
    r = _http("POST", AUTH_URL.format(tenant=tenant, ep="devicecode"), verify,
              data={"client_id": client_id, "scope": GRAPH_SCOPE})
    if r.status_code != 200:
        raise MailError(f"Microsoft sign-in could not start (HTTP {r.status_code}): {r.text[:200]}")
    dev = r.json()
    log("  " + (dev.get("message") or f"Open {dev.get('verification_uri')} and enter the code {dev.get('user_code')}"))
    deadline = time.time() + int(dev.get("expires_in", 900))
    interval = int(dev.get("interval", 5))
    while time.time() < deadline:
        time.sleep(interval)
        r = _http("POST", AUTH_URL.format(tenant=tenant, ep="token"), verify, data={
            "grant_type": "urn:ietf:params:oauth:grant-type:device_code", "client_id": client_id,
            "device_code": dev["device_code"]})
        try:
            body = r.json()
        except ValueError:
            body = {}
        if r.status_code == 200:
            return _save_token(cache_path, tenant, client_id, body)
        err = body.get("error", "")
        if err == "authorization_pending":
            continue
        if err == "slow_down":
            interval += 5
            continue
        raise MailError(f"Microsoft sign-in failed: {err} {str(body.get('error_description', ''))[:200]}")
    raise MailError("Microsoft sign-in timed out - run again and complete the code entry in time.")


def _graph_pages(url: str, headers: dict, verify, params: dict | None = None):
    while url:
        r = _http("GET", url, verify, headers=headers, params=params)
        if r.status_code != 200:
            raise MailError(f"Microsoft Graph returned HTTP {r.status_code}: {r.text[:300]}")
        data = r.json()
        yield from data.get("value", [])
        url, params = data.get("@odata.nextLink"), None


def fetch_mail_graph(cfg: dict, log) -> list[dict]:
    if not cfg["graph_tenant"] or not cfg["graph_client"]:
        raise MailError("GRAPH_TENANT_ID and GRAPH_CLIENT_ID are required for MAIL_BACKEND = \"graph\".")
    verify = resolve_verify(cfg)
    token = graph_token(cfg, log, verify)
    headers = {"Authorization": f"Bearer {token}", "Accept": "application/json"}
    user = "me" if cfg["graph_user"].lower() == "me" else f"users/{cfg['graph_user']}"
    folder_id, folder_name = "inbox", "Inbox"
    for part in folder_parts(cfg["folder"]):
        kids = list(_graph_pages(f"{GRAPH_BASE}/{user}/mailFolders/{folder_id}/childFolders", headers, verify,
                                 {"$top": "100", "$select": "id,displayName"}))
        hit = next((k for k in kids if (k.get("displayName") or "").strip().lower() == part.lower()), None)
        if hit is None:
            raise MailError(f"Folder '{part}' not found under '{folder_name}'. Sub-folders there: "
                            f"{', '.join(k.get('displayName', '?') for k in kids) or 'none'}")
        folder_id, folder_name = hit["id"], hit["displayName"]
    cutoff = lookback_cutoff(cfg["lookback_days"])
    cutoff_utc = cutoff.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    log(f"  Graph folder '{folder_name}' opened; reading mails received since {cutoff:%Y-%m-%d}")
    params = {"$select": "subject,receivedDateTime,body", "$filter": f"receivedDateTime ge {cutoff_utc}",
              "$orderby": "receivedDateTime desc", "$top": "50"}
    out, scanned = [], 0
    for msg in _graph_pages(f"{GRAPH_BASE}/{user}/mailFolders/{folder_id}/messages", headers, verify, params):
        scanned += 1
        subject = msg.get("subject") or ""
        if not subject_matches(subject, cfg["subject"], cfg["subject_match"]):
            continue
        stamp = (msg.get("receivedDateTime") or "").replace("Z", "+00:00")
        received = datetime.fromisoformat(stamp).astimezone().replace(tzinfo=None)  # UTC -> local wall-clock
        body = msg.get("body") or {}
        content = body.get("content") or ""
        is_html = (body.get("contentType") or "").lower() == "html" or "<" in content
        out.append({"received": received, "subject": subject.strip(), "plain": "" if is_html else content,
                    "html": content if is_html else "", "key": mail_key(received, subject)})
    log(f"  {scanned} mail(s) in range scanned, {len(out)} matched the subject")
    return out


def fetch_mail(cfg: dict, log) -> list[dict]:
    return fetch_mail_graph(cfg, log) if cfg["backend"] == "graph" else fetch_mail_outlook(cfg, log)


# ═════════════════════════ PART 4 - the Excel history ═════════════════════════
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
            raise MailError(f"Sheet '{name}' in the report file has different columns than this script expects. "
                            f"Rename that sheet (or the file) so a fresh one can be created - nothing was changed.")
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
    for col_idx, cell in enumerate(ws[1], 1):
        w = widths.get(str(cell.value))
        if w:
            ws.column_dimensions[cell.column_letter].width = w
    ws.freeze_panes = "A2"
    ws.auto_filter.ref = ws.dimensions


def append_report(path: Path, research_rows: list[dict], log_rows: list[dict]) -> None:
    from openpyxl import Workbook, load_workbook
    from openpyxl.styles import Alignment, Font

    if path.exists():
        wb = load_workbook(path)
    else:
        wb = Workbook()
        wb.remove(wb.active)
    ws_r = _ensure_sheet(wb, RESEARCH_SHEET, RESEARCH_COLS)
    ws_l = _ensure_sheet(wb, LOG_SHEET, LOG_COLS)

    link_font = Font(color="0563C1", underline="single")
    for r in research_rows:
        row = ws_r.max_row + 1
        for i, col in enumerate(RESEARCH_COLS, 1):
            v = r[col]
            cell = _put(ws_r, row, i, v)
            if col == "Date":
                cell.number_format = "yyyy-mm-dd"
            elif col == "Link" and isinstance(v, str) and v.lower().startswith(("http://", "https://")) and len(v) <= 2000:
                cell.hyperlink = v
                cell.font = link_font
            elif col in ("Title", "Description"):
                cell.alignment = Alignment(wrap_text=True, vertical="top")
    for r in log_rows:
        row = ws_l.max_row + 1
        for i, col in enumerate(LOG_COLS, 1):
            cell = _put(ws_l, row, i, r[col])
            if col == "Date":
                cell.number_format = "yyyy-mm-dd"

    _style(ws_r, {"Date": 12, "Received Time": 17, "Mail Subject": 38, "#": 5, "Title": 60, "Description": 70, "Link": 45,
                  "Seen Before": 11, "Collected On": 17, "Mail Key": 19})
    _style(ws_l, {"Date": 12, "Received Time": 17, "Mail Subject": 50, "Items Found": 12, "Collected On": 17, "Mail Key": 19})

    tmp = path.with_name(path.name + ".tmp")
    wb.save(tmp)
    try:
        os.replace(tmp, path)
    except PermissionError as exc:
        raise MailError(f"Could not save {path} - is it open in Excel?") from exc


# ═════════════════════════ PART 5 - main flow ═════════════════════════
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


def run_debug(cfg: dict, log) -> int:
    log(f"\n[debug] Reading Outlook ({cfg['backend']}): folder '{cfg['folder']}', subject {cfg['subject_match']} '{cfg['subject']}'")
    mails = sorted(fetch_mail(cfg, log), key=lambda m: m["received"], reverse=True)
    if not mails:
        log("  No matching mail in the look-back window - check MAIL_FOLDER, SUBJECT_FILTER and LOOKBACK_DAYS.")
        return 1
    m = mails[0]
    res = extract_section(m["plain"], m["html"], cfg["heading"], cfg["end_markers"], cfg["max_items"])
    out = resolve_path(DEBUG_FILE)
    write_debug(out, m, res)
    log(f"\n  Newest matching mail: {m['received']:%Y-%m-%d %H:%M}  {m['subject'][:70]}")
    if not res["found"]:
        log(f"  Heading NOT found. Parsed {len(res['lines'])} lines ({res['mode'] or 'no body'}).")
    else:
        log(f"  Heading found. Section stopped at: {res['stop']}.  {len(res['items'])} item(s):")
        for n, it in enumerate(res["items"], 1):
            log(f"   {n}. {it['title'][:90]}  [{short_url(it['url']) if it['url'] else 'no link'}]")
        if res["note"]:
            log(f"  Note: {res['note']}")
    log(f"\n  Full line-by-line dump written to {out}")
    log("  (links are shortened to host + start of path; review the file before sharing it)")
    return 0


def run(cfg: dict, log=print) -> int:
    report = resolve_path(cfg["report_file"])
    ensure_writable(report)
    done = load_processed_keys(report)
    seen = load_seen_titles(report)

    log(f"\n[1/3] Reading Outlook ({cfg['backend']}): folder '{cfg['folder']}', subject {cfg['subject_match']} '{cfg['subject']}'")
    mails = fetch_mail(cfg, log)
    new = sorted((m for m in mails if m["key"] not in done), key=lambda m: m["received"])
    log(f"  {len(mails)} matching mail(s), {len(mails) - len(new)} already recorded, {len(new)} new")
    if not new:
        log("\nNothing new to record. Done.")
        return 0

    log(f"\n[2/3] Looking for '{cfg['heading']}' in {len(new)} mail(s)...")
    stamp = datetime.now().strftime("%Y-%m-%d %H:%M")
    research_rows, log_rows, problems = [], [], []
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
        for n, it in enumerate(res["items"], 1):
            k = norm_key(it["title"])
            research_rows.append({
                "Date": m["received"].date(), "Received Time": m["received"].strftime("%Y-%m-%d %H:%M"),
                "Mail Subject": m["subject"], "#": n, "Title": it["title"], "Description": it["desc"],
                "Link": it["url"], "Seen Before": "Yes" if k in seen else "No", "Collected On": stamp, "Mail Key": m["key"]})
            seen.add(k)
        log_rows.append({"Date": m["received"].date(), "Received Time": m["received"].strftime("%Y-%m-%d %H:%M"),
                         "Mail Subject": m["subject"], "Items Found": len(res["items"]), "Collected On": stamp,
                         "Mail Key": m["key"]})
        log(f"  + {label}  ->  {len(res['items'])} item(s)" + (f"  [{res['note']}]" if res["note"] else ""))

    if not log_rows:
        log("\nNo new research items to record.")
        return 0 if not problems else 3
    log(f"\n[3/3] Appending {len(research_rows)} item(s) from {len(log_rows)} mail(s) to {report} ...")
    append_report(report, research_rows, log_rows)
    log("Done.")
    return 0 if not problems else 3


_PLACEHOLDERS = {"", "username", "password"}


def build_cfg() -> dict:
    return {
        "backend": (MAIL_BACKEND or "outlook").strip().lower(),
        "mailbox": (OUTLOOK_MAILBOX or "").strip(),
        "folder": (MAIL_FOLDER or "").strip(),
        "subject": (SUBJECT_FILTER or "").strip(),
        "subject_match": (SUBJECT_MATCH or "contains").strip().lower(),
        "lookback_days": int(LOOKBACK_DAYS),
        "heading": (SECTION_HEADING or "").strip(),
        "end_markers": [m for m in (SECTION_END_MARKERS or []) if str(m).strip()],
        "max_items": int(MAX_ITEMS),
        "graph_tenant": (GRAPH_TENANT_ID or "").strip(),
        "graph_client": (GRAPH_CLIENT_ID or "").strip(),
        "graph_user": (GRAPH_USER or "me").strip(),
        "graph_cache": (GRAPH_TOKEN_CACHE or "").strip(),
        "verify_ssl": CERT_PATH is not False,
        "ca_path": (CERT_PATH if isinstance(CERT_PATH, str) else "").strip().strip('"'),
        "append_ca": APPEND_TO_DEFAULT_CAS,
        "report_file": REPORT_FILE,
    }


def prompt_missing(cfg: dict) -> dict:
    if not cfg["folder"]:
        cfg["folder"] = input("Outlook folder inside Inbox (e.g. Recorded Future): ").strip()
    if not cfg["subject"]:
        cfg["subject"] = input("Subject text to match: ").strip()
    return cfg


def validate(cfg: dict) -> list[str]:
    problems = []
    for key, label in (("folder", "MAIL_FOLDER"), ("subject", "SUBJECT_FILTER"), ("heading", "SECTION_HEADING")):
        if not cfg[key]:
            problems.append(f"{label} is not set")
    if cfg["backend"] not in ("outlook", "graph"):
        problems.append('MAIL_BACKEND must be "outlook" or "graph"')
    if cfg["subject_match"] not in ("contains", "exact", "regex"):
        problems.append('SUBJECT_MATCH must be "contains", "exact" or "regex"')
    if cfg["subject_match"] == "regex" and cfg["subject"]:
        try:
            re.compile(cfg["subject"])
        except re.error as exc:
            problems.append(f"SUBJECT_FILTER is not a valid regex ({exc})")
    if cfg["backend"] == "graph" and not (cfg["graph_tenant"] and cfg["graph_client"]):
        problems.append("GRAPH_TENANT_ID and GRAPH_CLIENT_ID are required when MAIL_BACKEND = \"graph\"")
    if cfg["lookback_days"] < 1:
        problems.append("LOOKBACK_DAYS must be at least 1")
    if cfg["max_items"] < 1:
        problems.append("MAX_ITEMS must be at least 1")
    return problems


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    cfg = build_cfg()
    log = make_logger(resolve_path(LOG_FILE) if LOG_FILE else None)
    if sys.stdin is not None and sys.stdin.isatty():
        cfg = prompt_missing(cfg)
    problems = validate(cfg)
    if problems:
        log("Cannot start - fix these in the CONFIG block at the top of the script:")
        for p in problems:
            log(f"  - {p}")
        return 1
    log(f"\n===== Insikt research collector - {datetime.now():%Y-%m-%d %H:%M} =====")
    try:
        return run_debug(cfg, log) if "--debug" in argv else run(cfg, log)
    except requests.exceptions.SSLError as exc:
        log(f"\nSSL error: {exc}\nSet CERT_PATH to your corporate root CA (Base-64 .pem/.crt).")
    except (MailError, requests.exceptions.RequestException) as exc:
        log(f"\nERROR: {exc}")
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
