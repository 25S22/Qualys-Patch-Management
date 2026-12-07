#!/usr/bin/env python3
"""
Daily CVE tracker:  Outlook folder  ->  CVEs in the report e-mails  ->  Qualys VM  ->  Excel history.

Each run:
  1. Reads the mails in your Outlook folder (under Inbox) whose subject matches, received in the last LOOKBACK_DAYS.
  2. Skips mails already recorded in the Excel file (so re-running never duplicates anything).
  3. Pulls every CVE ID out of each NEW mail body.
  4. Looks those CVEs up in Qualys (CVE -> QIDs -> active detections on your assets) once for the whole run.
  5. APPENDS to the workbook (existing rows and any other sheets you added are left untouched):
        Daily_Summary  one row per report mail (by the date it arrived): how many CVEs it listed and how many are
                       present in your environment, not detected, or have no Qualys QID yet.
        CVE_Details    one row per CVE per report: status, affected-asset count, QIDs, scores, sample assets.

Needs qualys_cve_assets.py in the SAME folder (it holds the tested Qualys code).
Run:  python qualys_daily_cve_tracker.py        (schedule it once a day - see the notes in the reply)
Needs: pip install requests pandas openpyxl pywin32   (pywin32 only for MAIL_BACKEND = "outlook")
"""
from __future__ import annotations

import getpass
import hashlib
import html
import json
import os
import re
import sys
import time
from datetime import date, datetime, timedelta, timezone
from datetime import time as dtime
from pathlib import Path

import pandas as pd
import requests

try:
    import qualys_cve_assets as qc
except ImportError:  # pragma: no cover
    sys.exit("qualys_cve_assets.py must be in the same folder as this script (it contains the Qualys code).")

# ─────────────────────────── CONFIG ───────────────────────────
# --- Qualys
BASE_URL   = "https://qualysapi.xx.apps.qualys.in"  # Replace with your actual Qualys API URL
USERNAME   = ""     # Blank = use env var QUALYS_USERNAME, else prompt
PASSWORD   = ""     # Blank = use env var QUALYS_PASSWORD, else prompt (typing is hidden)
CERT_PATH  = ""     # ""/True = default CAs | "C:\\certs\\corp-root.pem" = also trust this PEM | False = no verification (testing only)
APPEND_TO_DEFAULT_CAS = True  # True: CERT_PATH is added to the default CAs. False: trust ONLY that file.
INCLUDE_POTENTIAL = True      # True: "Potential" detections count as present. False: Confirmed only.

# --- Mail source
MAIL_BACKEND    = "outlook"   # "outlook" = classic Outlook desktop app on Windows (pywin32)
                              # "graph"   = Microsoft Graph (new Outlook / Outlook on the web; needs an Azure app registration)
OUTLOOK_MAILBOX = ""          # Blank = your default mailbox. Otherwise part of the mailbox name, e.g. "secops@corp.com"
MAIL_FOLDER     = ""          # Folder INSIDE Inbox, e.g. "Recorded Future"  or  nested "Threat Intel/Recorded Future"
SUBJECT_FILTER  = ""          # Text the subject must match, e.g. "Recorded Future Premium"
SUBJECT_MATCH   = "contains"  # "contains" (case-insensitive) | "exact" | "regex"
LOOKBACK_DAYS   = 7           # Only look at mails received in the last N days (already-recorded mails are skipped).
                              # Use a bigger number on the first run to back-fill history.

# --- Microsoft Graph only (MAIL_BACKEND = "graph")
GRAPH_TENANT_ID   = ""        # Directory (tenant) ID of your Azure app registration
GRAPH_CLIENT_ID   = ""        # Application (client) ID. App must be a public client with delegated Mail.Read
GRAPH_USER        = "me"      # "me" or a mailbox address you have Mail.Read.Shared access to
GRAPH_TOKEN_CACHE = "~/.qualys_cve_graph_token.json"  # keeps you signed in between runs. Blank = sign in every run

# --- Output
REPORT_FILE = "Qualys_Daily_CVE_Report.xlsx"   # relative paths are relative to THIS script's folder
LOG_FILE    = "Qualys_Daily_CVE_Report.log"    # blank = no log file

SUMMARY_SHEET = "Daily_Summary"
DETAIL_SHEET = "CVE_Details"
ST_PRESENT = "Present in environment"
ST_ABSENT = "Not detected (QID exists)"
ST_NOQID = "No Qualys QID yet"

SUMMARY_COLS = ["Report Date", "Received Time", "Mail Subject", "CVEs in Report", "Present in Environment",
                "Not Detected (QID exists)", "No Qualys QID Yet", "Unique Affected Assets", "% Present",
                "Highest Risk Rating (present CVEs)", "Evaluated On", "Notes", "Mail Key"]
DETAIL_COLS = ["Report Date", "CVE", "Status", "Unique Affected Assets", "Assets with Confirmed Detection", "QIDs",
               "Highest Qualys Severity (1-5)", "CVSS v3 Base (max)", "QVS (1-100)", "Max QDS (1-100)", "Risk Rating",
               "Rating Basis", "Exploit Maturity", "EPSS", "CISA KEV", "Sample Assets (up to 5)", "Evaluated On", "Mail Key"]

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


# ─────────────────────────── CVE extraction ───────────────────────────
_ZERO_WIDTH = re.compile("[\u200b-\u200d\u2060\ufeff\u00ad]")
_DASHES = re.compile("[\u2010-\u2015\u2212\ufe58\ufe63\uff0d]")  # non-breaking hyphen, en/em dash, minus ...
_CVE_IN_TEXT = re.compile(r"(?<![A-Za-z0-9])CVE-\d{4}-\d{4,7}(?!\d)", re.IGNORECASE)
_TAGS = re.compile(r"<[^>]+>")


def extract_cves(*texts: str) -> list[str]:
    """Unique, upper-cased CVE IDs found in any of the texts (plain text and/or HTML)."""
    found: set[str] = set()
    for text in texts:
        if not text:
            continue
        text = html.unescape(text)
        text = _DASHES.sub("-", _ZERO_WIDTH.sub("", text))
        found.update(m.group(0).upper() for m in _CVE_IN_TEXT.finditer(text))
    return sorted(found)


def extract_cves_from_mail(plain: str, html_body: str) -> list[str]:
    # Plain text + raw HTML (also catches CVEs that only appear inside links) + HTML with tags replaced by a SPACE.
    # Tags are never removed without a space: "<td>CVE-2026-1234</td><td>9.8</td>" would otherwise glue the next
    # cell's digits onto the ID and report a CVE that does not exist.
    return extract_cves(plain, html_body, _TAGS.sub(" ", html_body or ""))


def subject_matches(subject: str, pattern: str, mode: str) -> bool:
    s = (subject or "").strip()
    if mode == "exact":
        return s.lower() == pattern.strip().lower()
    if mode == "regex":
        return re.search(pattern, s, re.IGNORECASE) is not None
    return pattern.strip().lower() in s.lower()


def mail_key(received: datetime, subject: str) -> str:
    # "k" prefix: the key can then never look like a number to Excel / pandas (e.g. 0123... or 12e45...)
    return "k" + hashlib.sha1(f"{received:%Y-%m-%d %H:%M:%S}|{(subject or '').strip()}".encode("utf-8")).hexdigest()[:16]


def folder_parts(path: str) -> list[str]:
    parts = [p.strip() for p in re.split(r"[\\/]+", path or "") if p.strip()]
    if parts and parts[0].lower() == "inbox":  # people often type "Inbox/Reports"
        parts = parts[1:]
    return parts


def lookback_cutoff(days: int) -> datetime:
    return datetime.combine(date.today() - timedelta(days=days), dtime.min)


# ─────────────────────────── mail source 1: classic Outlook (COM) ───────────────────────────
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
                        plain = item.Body or ""
                        html_body = getattr(item, "HTMLBody", "") or ""
                        out.append({"received": received, "subject": subject.strip(),
                                    "cves": extract_cves_from_mail(plain, html_body), "key": mail_key(received, subject)})
        except Exception:
            errors += 1
        item = items.GetNext()
    if errors:
        log(f"  (skipped {errors} item(s) Outlook could not read)")
    log(f"  {scanned} mail(s) in range scanned, {len(out)} matched the subject")
    return out


# ─────────────────────────── mail source 2: Microsoft Graph ───────────────────────────
GRAPH_BASE = "https://graph.microsoft.com/v1.0"
GRAPH_SCOPE = "https://graph.microsoft.com/Mail.Read offline_access"
AUTH_URL = "https://login.microsoftonline.com/{tenant}/oauth2/v2.0/{ep}"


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
    verify = qc.resolve_verify(cfg)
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
        content = (msg.get("body") or {}).get("content") or ""
        out.append({"received": received, "subject": subject.strip(),
                    "cves": extract_cves_from_mail(_TAGS.sub("", content), content), "key": mail_key(received, subject)})
    log(f"  {scanned} mail(s) in range scanned, {len(out)} matched the subject")
    return out


def fetch_mail(cfg: dict, log) -> list[dict]:
    if cfg["backend"] == "graph":
        return fetch_mail_graph(cfg, log)
    return fetch_mail_outlook(cfg, log)


# ─────────────────────────── Qualys evaluation (one pass for all new CVEs) ───────────────────────────
def evaluate_in_qualys(cfg: dict, cves: list[str], log):
    client = qc.QualysClient({k: cfg[k] for k in ("base_url", "username", "password", "verify_ssl", "ca_path", "append_ca")})
    log(f"  Logging in to {client.base_url} as {cfg['username']} ...")
    client.login()
    log("  Login successful.")
    try:
        log(f"  Looking up {len(cves)} unique CVE(s) in the Qualys KnowledgeBase...")
        kb, qid_cves, cve_to_qids, notes = qc.map_cves_to_qids(client, cves, [], log)
        qvs, qvs_note = qc.fetch_qvs(client, cves, log)
        log(f"  QVS: {qvs_note}")
        hosts, qds_ok = {}, True
        if kb:
            log(f"  Pulling active detections for {len(kb)} QID(s)...")
            hosts, qds_ok = qc.fetch_detections(client, sorted(kb, key=int), log)
        df_assets, _meta, df_cve, _vulns = qc.build_outputs(
            cves, kb, qid_cves, cve_to_qids, hosts, qvs, qvs_note, qds_ok,
            cfg["include_potential"], notes, client.base_url)
    finally:
        client.logout()
    return df_assets, df_cve, notes, qvs_note


def _py(value):
    """pandas/numpy value -> plain Python value that openpyxl accepts (NA -> blank)."""
    if value is None:
        return None
    try:
        if pd.isna(value):
            return None
    except (TypeError, ValueError):
        pass
    if hasattr(value, "item"):
        value = value.item()
    return qc.clean_cell(value)


RATING_RANK = {"Critical": 4, "High": 3, "Medium": 2, "Low": 1}


def build_rows(new_mails: list[dict], df_assets, df_cve, notes: list[str], evaluated_on: str):
    """Turns the Qualys result into Daily_Summary rows (one per mail) and CVE_Details rows (one per mail x CVE)."""
    info: dict[str, dict] = {}
    for _, r in df_cve.iterrows():
        n_assets = int(_py(r["Unique Affected Assets"]) or 0)
        n_qids = int(_py(r["# QIDs"]) or 0)
        info[r["CVE"]] = {
            "status": ST_NOQID if n_qids == 0 else ST_PRESENT if n_assets > 0 else ST_ABSENT,
            "assets": n_assets,
            "confirmed": int(_py(r["Assets with Confirmed Detection"]) or 0),
            "qids": _py(r["QIDs"]) or "",
            "severity": _py(r["Highest Qualys Severity (1-5)"]),
            "cvss3": _py(r["CVSS v3 Base (max)"]),
            "qvs": _py(r["QVS (1-100)"]),
            "qds": _py(r["Max QDS on assets (1-100)"]),
            "rating": _py(r["Risk Rating"]) or "",
            "basis": _py(r["Rating Basis"]) or "",
            "exploit": _py(r["Exploit Maturity"]) or "",
            "epss": _py(r["EPSS"]) or "",
            "kev": _py(r["CISA KEV"]) or "",
        }

    sample: dict[str, list[str]] = {c: [] for c in info}
    asset_cve_sets: list[set[str]] = []
    if df_assets is not None and len(df_assets):
        for _, a in df_assets.iterrows():  # already sorted most-critical first
            name = str(a["Server DNS"] or a["NetBIOS"] or a["IP Address"] or a["Host ID"])
            labels = {x.strip() for x in str(a["Affected CVEs"]).split(";") if x.strip()}
            asset_cve_sets.append(labels)
            for c in labels:
                if c in sample:
                    sample[c].append(name)

    summary_rows, detail_rows = [], []
    for m in new_mails:
        cves = m["cves"]
        rep = set(cves)
        counts = {ST_PRESENT: 0, ST_ABSENT: 0, ST_NOQID: 0}
        ratings = []
        for c in cves:
            st = info[c]["status"]
            counts[st] += 1
            if st == ST_PRESENT:
                ratings.append(info[c]["rating"])
        unique_assets = sum(1 for s in asset_cve_sets if s & rep)
        top = max(ratings, key=lambda x: RATING_RANK.get(x, 0), default="") if ratings else ""
        row_notes = list(notes)
        if not cves:
            row_notes.insert(0, "No CVE IDs found in the mail body")
        key = m["key"]
        day = m["received"].strftime("%Y-%m-%d")
        summary_rows.append({
            "Report Date": day, "Received Time": m["received"].strftime("%Y-%m-%d %H:%M"), "Mail Subject": m["subject"],
            "CVEs in Report": len(cves), "Present in Environment": counts[ST_PRESENT],
            "Not Detected (QID exists)": counts[ST_ABSENT], "No Qualys QID Yet": counts[ST_NOQID],
            "Unique Affected Assets": unique_assets,
            "% Present": (counts[ST_PRESENT] / len(cves)) if cves else None,
            "Highest Risk Rating (present CVEs)": top, "Evaluated On": evaluated_on,
            "Notes": "; ".join(row_notes), "Mail Key": key})
        order = {ST_PRESENT: 0, ST_ABSENT: 1, ST_NOQID: 2}
        for c in sorted(cves, key=lambda c: (order[info[c]["status"]], -info[c]["assets"], c)):
            i = info[c]
            names = sample.get(c, [])
            shown = ", ".join(names[:5]) + (f" (+{len(names) - 5} more)" if len(names) > 5 else "")
            detail_rows.append({
                "Report Date": day, "CVE": c, "Status": i["status"], "Unique Affected Assets": i["assets"],
                "Assets with Confirmed Detection": i["confirmed"], "QIDs": i["qids"],
                "Highest Qualys Severity (1-5)": i["severity"], "CVSS v3 Base (max)": i["cvss3"],
                "QVS (1-100)": i["qvs"], "Max QDS (1-100)": i["qds"], "Risk Rating": i["rating"],
                "Rating Basis": i["basis"], "Exploit Maturity": i["exploit"], "EPSS": i["epss"], "CISA KEV": i["kev"],
                "Sample Assets (up to 5)": shown, "Evaluated On": evaluated_on, "Mail Key": key})
    return summary_rows, detail_rows


def no_qualys_rows(new_mails: list[dict], evaluated_on: str):
    """Mails that contain no CVEs at all: recorded (so they are not re-read) without calling Qualys."""
    return build_rows(new_mails, pd.DataFrame(), pd.DataFrame(columns=[
        "CVE", "Unique Affected Assets", "# QIDs", "Assets with Confirmed Detection", "QIDs",
        "Highest Qualys Severity (1-5)", "CVSS v3 Base (max)", "QVS (1-100)", "Max QDS on assets (1-100)",
        "Risk Rating", "Rating Basis", "Exploit Maturity", "EPSS", "CISA KEV"]), [], evaluated_on)


# ─────────────────────────── workbook: read history, append, save ───────────────────────────
def ensure_writable(path: Path) -> None:
    if path.exists():
        try:
            with open(path, "r+b"):
                pass
        except PermissionError as exc:
            raise MailError(f"{path} is open in Excel (or locked). Close it and run again.") from exc
    else:
        path.parent.mkdir(parents=True, exist_ok=True)


def load_processed_keys(path: Path) -> set[str]:
    """Keys of mails already recorded. Read cell-by-cell (not via pandas, which guesses types and can mangle IDs)."""
    if not path.exists():
        return set()
    from openpyxl import load_workbook

    wb = load_workbook(path, read_only=True, data_only=True)
    try:
        if SUMMARY_SHEET not in wb.sheetnames:
            return set()
        rows = wb[SUMMARY_SHEET].iter_rows(values_only=True)
        header = next(rows, None) or ()
        if "Mail Key" not in header:
            return set()
        idx = list(header).index("Mail Key")
        return {str(r[idx]).strip() for r in rows if len(r) > idx and r[idx] not in (None, "")}
    finally:
        wb.close()


def _ensure_sheet(wb, name: str, cols: list[str]):
    if name in wb.sheetnames:
        ws = wb[name]
        existing = [c.value for c in ws[1]][:len(cols)]
        if existing != cols:
            raise MailError(f"Sheet '{name}' in the report file has different columns than this script expects. "
                            f"Rename that sheet (or the file) so a fresh one can be created - nothing was changed.")
        return ws
    ws = wb.create_sheet(name)
    ws.append(cols)
    return ws


def append_report(path: Path, summary_rows: list[dict], detail_rows: list[dict]) -> None:
    from openpyxl import Workbook, load_workbook

    if path.exists():
        wb = load_workbook(path)
    else:
        wb = Workbook()
        wb.remove(wb.active)
    ws_sum = _ensure_sheet(wb, SUMMARY_SHEET, SUMMARY_COLS)
    ws_det = _ensure_sheet(wb, DETAIL_SHEET, DETAIL_COLS)

    pct_col = SUMMARY_COLS.index("% Present") + 1
    for r in summary_rows:
        ws_sum.append([_py(r[c]) for c in SUMMARY_COLS])
        ws_sum.cell(row=ws_sum.max_row, column=pct_col).number_format = "0%"
    for r in detail_rows:
        ws_det.append([_py(r[c]) for c in DETAIL_COLS])

    for ws in (ws_sum, ws_det):
        qc._style_and_size(ws, [1])
        ws.freeze_panes = "A2"
        ws.auto_filter.ref = ws.dimensions

    tmp = path.with_name(path.name + ".tmp")
    wb.save(tmp)
    try:
        os.replace(tmp, path)
    except PermissionError as exc:
        raise MailError(f"Could not save {path} - is it open in Excel?") from exc


# ─────────────────────────── main flow ───────────────────────────
def run(cfg: dict, log=print) -> int:
    report = resolve_path(cfg["report_file"])
    ensure_writable(report)
    done = load_processed_keys(report)

    log(f"\n[1/4] Reading Outlook ({cfg['backend']}): folder '{cfg['folder']}', subject {cfg['subject_match']} '{cfg['subject']}'")
    mails = fetch_mail(cfg, log)
    new = sorted((m for m in mails if m["key"] not in done), key=lambda m: m["received"])
    log(f"  {len(mails)} matching mail(s), {len(mails) - len(new)} already recorded, {len(new)} new")
    if not new:
        log("\nNothing new to record. Done.")
        return 0
    for m in new:
        log(f"  + {m['received']:%Y-%m-%d %H:%M}  {m['subject'][:70]}  ->  {len(m['cves'])} CVE(s)")

    evaluated_on = datetime.now().strftime("%Y-%m-%d %H:%M")
    all_cves = sorted({c for m in new for c in m["cves"]})
    if all_cves:
        log(f"\n[2/4] Checking {len(all_cves)} unique CVE(s) from the new mail(s) in Qualys...")
        df_assets, df_cve, notes, _ = evaluate_in_qualys(cfg, all_cves, log)
        log("\n[3/4] Building the day-wise rows...")
        summary_rows, detail_rows = build_rows(new, df_assets, df_cve, notes, evaluated_on)
    else:
        log("\n[2/4] No CVE IDs in the new mail(s) - Qualys not queried.")
        log("\n[3/4] Building the day-wise rows...")
        summary_rows, detail_rows = no_qualys_rows(new, evaluated_on)

    log(f"\n[4/4] Appending {len(summary_rows)} summary row(s) and {len(detail_rows)} detail row(s) to {report} ...")
    append_report(report, summary_rows, detail_rows)
    log("")
    log(f"  {'Report date':<12}{'CVEs':>6}{'Present':>9}{'Not det.':>10}{'No QID':>8}{'Assets':>8}")
    for r in summary_rows:
        log(f"  {r['Report Date']:<12}{r['CVEs in Report']:>6}{r['Present in Environment']:>9}"
            f"{r['Not Detected (QID exists)']:>10}{r['No Qualys QID Yet']:>8}{r['Unique Affected Assets']:>8}")
    log("Done.")
    return 0


# ─────────────────────────── config + prompts ───────────────────────────
_PLACEHOLDERS = {"", "username", "password"}


def build_cfg() -> dict:
    user = (USERNAME or os.environ.get("QUALYS_USERNAME", "")).strip()
    pwd = PASSWORD or os.environ.get("QUALYS_PASSWORD", "")
    return {
        "base_url": (BASE_URL or "").strip().rstrip("/"),
        "username": "" if user.lower() in _PLACEHOLDERS else user,
        "password": "" if pwd.strip().lower() in _PLACEHOLDERS else pwd,
        "verify_ssl": CERT_PATH is not False,
        "ca_path": (CERT_PATH if isinstance(CERT_PATH, str) else "").strip().strip('"'),
        "append_ca": APPEND_TO_DEFAULT_CAS,
        "include_potential": INCLUDE_POTENTIAL,
        "backend": (MAIL_BACKEND or "outlook").strip().lower(),
        "mailbox": (OUTLOOK_MAILBOX or "").strip(),
        "folder": (MAIL_FOLDER or "").strip(),
        "subject": (SUBJECT_FILTER or "").strip(),
        "subject_match": (SUBJECT_MATCH or "contains").strip().lower(),
        "lookback_days": int(LOOKBACK_DAYS),
        "graph_tenant": (GRAPH_TENANT_ID or "").strip(),
        "graph_client": (GRAPH_CLIENT_ID or "").strip(),
        "graph_user": (GRAPH_USER or "me").strip(),
        "graph_cache": (GRAPH_TOKEN_CACHE or "").strip(),
        "report_file": REPORT_FILE,
    }


def prompt_missing(cfg: dict) -> dict:
    if not cfg["base_url"] or ".xx." in cfg["base_url"]:
        cfg["base_url"] = input(f"Qualys API URL ({qc.POD_URLS_HINT}): ").strip().rstrip("/")
    if not cfg["username"]:
        cfg["username"] = input("Qualys API Username: ").strip()
    if not cfg["password"]:
        cfg["password"] = getpass.getpass("Qualys API Password: ")
    if not cfg["folder"]:
        cfg["folder"] = input("Outlook folder inside Inbox (e.g. Recorded Future): ").strip()
    if not cfg["subject"]:
        cfg["subject"] = input("Subject text to match: ").strip()
    return cfg


def validate(cfg: dict) -> list[str]:
    problems = []
    for key, label in (("base_url", "BASE_URL"), ("username", "USERNAME"), ("password", "PASSWORD"),
                       ("folder", "MAIL_FOLDER"), ("subject", "SUBJECT_FILTER")):
        if not cfg[key] or (key == "base_url" and ".xx." in cfg[key]):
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
    return problems


def main() -> int:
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
    log(f"\n===== Qualys daily CVE tracker - {datetime.now():%Y-%m-%d %H:%M} =====")
    try:
        return run(cfg, log)
    except requests.exceptions.SSLError as exc:
        log(f"\nSSL error: {exc}\nSet CERT_PATH to your corporate root CA (Base-64 .pem/.crt).")
    except (MailError, qc.QualysError, requests.exceptions.RequestException) as exc:
        log(f"\nERROR: {exc}")
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
