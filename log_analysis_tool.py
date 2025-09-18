
#!/usr/bin/env python3
"""
log_analysis_tool.py (v1.2)

Now with:
- .json/.jsonl/.ndjson/.csv/.tsv/.log/.txt (+ .gz versions)
- .xlsx (first sheet)
- .zip (scans inside)
- Robust encoding auto-detection for text-based formats
"""

import argparse, csv, gzip, io, json, os, re, zipfile
from datetime import datetime
from pathlib import Path
from typing import Dict, Any, Iterable, List, Optional

import numpy as np
import pandas as pd
from dateutil import parser as dtparser

SUPPORTED_EXTS = (".log", ".txt", ".csv", ".tsv", ".jsonl", ".ndjson", ".json", ".xlsx")
COMPRESSED_EXT = ".gz"

# ---- heuristics ----
TIMESTAMP_KEYS = ["@timestamp","timestamp","time","event_time","date_time","datetime","Date","date"]
HOST_KEYS = ["host","hostname","computer","ComputerName","computer_name","dhost","dst_host"]
IP_KEYS = ["src_ip","source_ip","client_ip","ip","source","src","SourceIp","IpAddress","SourceIpAddress"]
USER_KEYS = ["user","username","account","account_name","SubjectUserName","user_name","User"]
PROC_KEYS = ["process","Image","process_name","exe","path","CommandLine","cmdline","ImageLoaded"]
PPROC_KEYS = ["ParentImage","parent_process","pprocess","ParentCommandLine"]
PID_KEYS = ["pid","ProcessId","Pid","process_id"]
PPID_KEYS = ["ppid","ParentProcessId","Ppid","parent_pid"]

IPV4_RE = re.compile(r"(?:\\b|^)((?:25[0-5]|2[0-4]\\d|1?\\d?\\d)(?:\\.(?:25[0-5]|2[0-4]\\d|1?\\d?\\d)){3})(?:\\b|$)")
USER_RE = re.compile(r"user(Name)?=([A-Za-z0-9_\\.-]+)", re.IGNORECASE)
HOST_RE = re.compile(r"(host(Name)?|computer(Name)?)=([A-Za-z0-9_\\.-]+)", re.IGNORECASE)
PID_RE = re.compile(r"\\bpid=(\\d+)\\b", re.IGNORECASE)
PPID_RE = re.compile(r"\\bppid=(\\d+)\\b", re.IGNORECASE)

def read_text_smart(path: Path, is_gzip: bool=False) -> str:
    if is_gzip:
        raw = gzip.open(path, "rb").read()
    else:
        raw = path.read_bytes()
    # try encodings
    for enc in ("utf-8","utf-8-sig","utf-16","utf-16-le","utf-16-be","cp1251","latin-1"):
        try:
            return raw.decode(enc)
        except UnicodeDecodeError:
            continue
    return raw.decode("latin-1","ignore")

def open_maybe_gzip(path: Path):
    if path.suffix == ".gz":
        return io.StringIO(read_text_smart(path, True))
    return io.StringIO(read_text_smart(path, False))

def parse_timestamp(val):
    if val is None or (isinstance(val, float) and np.isnan(val)):
        return None
    s = str(val).strip()
    if not s:
        return None
    try:
        return pd.to_datetime(dtparser.parse(s), utc=True)
    except Exception:
        return None

def first_present(d: Dict[str, Any], keys: List[str]) -> Optional[Any]:
    for k in keys:
        if k in d and d[k] not in (None, "", [], {}):
            return d[k]
    return None

def extract_from_free_text(line: str) -> Dict[str, Any]:
    out = {}
    try:
        ts = dtparser.parse(line, fuzzy=True, default=datetime(1970,1,1))
        out["timestamp"] = pd.to_datetime(ts, utc=True)
    except Exception:
        pass
    ipm = IPV4_RE.search(line)
    if ipm: out["src_ip"] = ipm.group(1)
    um = USER_RE.search(line)
    if um: out["user"] = um.group(2)
    hm = HOST_RE.search(line)
    if hm: out["host"] = hm.group(4)
    pm = PID_RE.search(line)
    if pm: out["pid"] = pm.group(1)
    ppm = PPID_RE.search(line)
    if ppm: out["ppid"] = ppm.group(1)
    return out

def normalize_record(rec: Dict[str, Any]) -> Dict[str, Any]:
    out = {}
    ts = first_present(rec, TIMESTAMP_KEYS)
    ts = parse_timestamp(ts) if ts is not None else None
    out["@ts"] = ts
    host = first_present(rec, HOST_KEYS)
    out["host"] = str(host).strip().lower() if host is not None else None
    ip = first_present(rec, IP_KEYS)
    if ip is None and "message" in rec:
        m = IPV4_RE.search(str(rec["message"]))
        if m: ip = m.group(1)
    out["src_ip"] = str(ip).strip() if ip is not None else None
    user = first_present(rec, USER_KEYS)
    out["user"] = str(user).strip() if user is not None else None
    proc = first_present(rec, PROC_KEYS)
    out["process"] = str(proc).strip() if proc is not None else None
    pproc = first_present(rec, PPROC_KEYS)
    out["parent_process"] = str(pproc).strip() if pproc is not None else None
    pid = first_present(rec, PID_KEYS)
    ppid = first_present(rec, PPID_KEYS)
    out["pid"] = int(pid) if pid is not None and str(pid).isdigit() else None
    out["ppid"] = int(ppid) if ppid is not None and str(ppid).isdigit() else None

    if ts is None or (out["src_ip"] is None and out["user"] is None and out["host"] is None):
        if "message" in rec:
            ft = extract_from_free_text(str(rec["message"]))
            out["@ts"] = out["@ts"] or ft.get("timestamp")
            out["src_ip"] = out["src_ip"] or ft.get("src_ip")
            out["user"] = out["user"] or ft.get("user")
            out["host"] = out["host"] or ft.get("host")
            out["pid"] = out["pid"] or ft.get("pid")
            out["ppid"] = out["ppid"] or ft.get("ppid")
    out["raw"] = rec.get("message") or rec.get("raw") or None
    return out

def read_csv_tsv(path: Path):
    f = open_maybe_gzip(path)
    text = f.read()
    # try to detect delimiter
    sep = "," if path.suffix.lower().endswith("csv") else "\t"
    if ";" in text.splitlines()[0]: sep=";"
    from io import StringIO
    rdr = csv.DictReader(StringIO(text), delimiter=sep)
    for row in rdr:
        row["raw"] = " ".join([f"{k}={v}" for k, v in row.items() if v is not None])
        yield normalize_record(row)

def read_json_file(path: Path):
    text = open_maybe_gzip(path).read()
    try:
        obj = json.loads(text)
        if isinstance(obj, list):
            for item in obj:
                yield normalize_record(item if isinstance(item, dict) else {"message": str(item)})
        elif isinstance(obj, dict):
            if "events" in obj and isinstance(obj["events"], list):
                for item in obj["events"]:
                    yield normalize_record(item if isinstance(item, dict) else {"message": str(item)})
            elif "records" in obj and isinstance(obj["records"], list):
                for item in obj["records"]:
                    yield normalize_record(item if isinstance(item, dict) else {"message": str(item)})
            else:
                yield normalize_record(obj)
        else:
            for line in text.splitlines():
                line=line.strip()
                if not line: continue
                try: yield normalize_record(json.loads(line))
                except Exception: yield normalize_record({"message": line})
    except Exception:
        for line in text.splitlines():
            line=line.strip()
            if not line: continue
            try: yield normalize_record(json.loads(line))
            except Exception: yield normalize_record({"message": line})

def read_xlsx(path: Path):
    df = pd.read_excel(path, engine=None)
    for _, row in df.fillna("").astype(str).iterrows():
        yield normalize_record({**row.to_dict(), "raw": " ".join([f"{k}={v}" for k,v in row.to_dict().items()])})

def read_text(path: Path):
    for line in open_maybe_gzip(path).read().splitlines():
        line = line.strip()
        if not line: continue
        yield normalize_record({"message": line})

def read_file(path: Path) -> Iterable[Dict[str, Any]]:
    suffixes = "".join(path.suffixes)
    gz = suffixes.endswith(".gz")
    base = suffixes[:-3] if gz else suffixes
    ext = base.lower()
    if ext in (".csv", ".tsv"):
        yield from read_csv_tsv(path)
    elif ext in (".jsonl", ".ndjson", ".json"):
        yield from read_json_file(path)
    elif ext == ".xlsx":
        yield from read_xlsx(path)
    else:
        yield from read_text(path)

def iter_all_files(root: Path) -> List[Path]:
    files = []
    for p in root.rglob("*"):
        if p.is_file():
            if any(p.name.lower().endswith(ext) for ext in SUPPORTED_EXTS) or \
               any(p.name.lower().endswith(ext + COMPRESSED_EXT) for ext in SUPPORTED_EXTS):
                files.append(p)
            elif p.suffix.lower() == ".zip":
                try:
                    with zipfile.ZipFile(p, "r") as z:
                        for info in z.infolist():
                            name = info.filename
                            if any(name.lower().endswith(ext) for ext in SUPPORTED_EXTS):
                                # extract to temp and include
                                from tempfile import NamedTemporaryFile
                                with z.open(info, "r") as fh, NamedTemporaryFile("wb", delete=False, suffix="."+name.split(".")[-1]) as tf:
                                    tf.write(fh.read())
                                    files.append(Path(tf.name))
                except Exception as e:
                    print("Zip read error:", p, e)
    return files

def load_events(root: Path) -> pd.DataFrame:
    files = iter_all_files(root)
    rows = []
    for p in files:
        try:
            for rec in read_file(p):
                rec["file"] = str(p)
                rows.append(rec)
        except Exception as e:
            print("Read error:", p, e)
    if not rows:
        return pd.DataFrame(columns=["@ts","host","src_ip","user","process","parent_process","pid","ppid","file","raw"])
    df = pd.DataFrame(rows)
    df = df[~df["@ts"].isna()].copy()
    if "host" in df.columns:
        df["host"] = df["host"].astype(str).str.strip().str.lower()
    return df

# -------- analytics --------
def q1_anomaly_days(df: pd.DataFrame) -> pd.DataFrame:
    daily = df.set_index("@ts").resample("D").size().rename("count").to_frame()
    if daily.empty:
        return daily.assign(is_anomaly=False, method="none")
    q1, q3 = daily["count"].quantile([0.25, 0.75])
    iqr = q3 - q1
    high_thr = q3 + 1.5 * iqr
    low_thr = max(0, q1 - 1.5 * iqr)
    iqr_mask = (daily["count"] > high_thr) | (daily["count"] < low_thr)
    mu = daily["count"].mean()
    sigma = daily["count"].std(ddof=0) or 1.0
    z = (daily["count"] - mu) / sigma
    z_mask = z.abs() >= 2.5
    daily["is_anomaly"] = iqr_mask | z_mask
    daily["method"] = np.where(daily["is_anomaly"],
                               np.where(iqr_mask & z_mask, "IQR+Z", np.where(iqr_mask, "IQR", "Z")),
                               "none")
    return daily

def q2_ip_most_hosts(df: pd.DataFrame) -> pd.DataFrame:
    tmp = df.dropna(subset=["src_ip", "host"]).copy()
    if tmp.empty:
        return pd.DataFrame(columns=["src_ip","unique_hosts"])
    m = tmp.groupby("src_ip")["host"].nunique().sort_values(ascending=False).rename("unique_hosts").to_frame()
    return m

def q3_suspicious_users(df: pd.DataFrame, business_hours=(8, 20)) -> pd.DataFrame:
    tmp = df.copy()
    tmp["date"] = tmp["@ts"].dt.date
    tmp["hour"] = tmp["@ts"].dt.hour
    by_user = tmp.groupby("user").agg(
        events=("user", "size"),
        hosts=("host", pd.Series.nunique),
        off_hours=("hour", lambda s: int(((s < business_hours[0]) | (s >= business_hours[1])).sum())),
        days=("date", pd.Series.nunique),
    ).fillna(0).sort_values("events", ascending=False)
    if by_user.empty:
        return by_user
    events = by_user["events"].astype(float)
    med = events.median()
    mad = np.median(np.abs(events - med)) or 1.0
    by_user["robust_z_events"] = 0.6745 * (events - med) / mad
    reasons = []
    for u, row in by_user.iterrows():
        r = []
        if row["robust_z_events"] >= 3: r.append("сильно больше событий, чем у других")
        if row["hosts"] >= max(5, by_user["hosts"].quantile(0.95)): r.append("доступ к необычно многим хостам")
        if row["off_hours"] >= max(10, by_user["off_hours"].quantile(0.95)): r.append("много активности вне рабочих часов")
        reasons.append("; ".join(r))
    by_user["reasons"] = reasons
    sus = by_user[by_user["reasons"] != ""].copy()
    return sus

def q4_process_chains(df: pd.DataFrame) -> pd.DataFrame:
    tmp = df.dropna(subset=["host", "pid"]).copy()
    if tmp.empty:
        return pd.DataFrame(columns=["host","chain_id","depth","pid","ppid","process","parent_process","@ts"])
    tmp = tmp.sort_values(["host","@ts"])
    out_rows = []
    chain_id = 0
    for host, g in tmp.groupby("host"):
        by_pid = {}
        for _, row in g.iterrows():
            pid = int(row["pid"]) if not pd.isna(row["pid"]) else None
            ppid = int(row["ppid"]) if not pd.isna(row["ppid"]) else None
            if ppid is None or ppid not in by_pid:
                chain_id += 1
                depth = 0
                out_rows.append({"host": host, "chain_id": chain_id, "depth": depth,
                                 "pid": pid, "ppid": ppid, "process": row.get("process"),
                                 "parent_process": row.get("parent_process"), "@ts": row["@ts"]})
                by_pid[pid] = (chain_id, depth)
            else:
                parent_chain, parent_depth = by_pid[ppid]
                depth = parent_depth + 1
                out_rows.append({"host": host, "chain_id": parent_chain, "depth": depth,
                                 "pid": pid, "ppid": ppid, "process": row.get("process"),
                                 "parent_process": row.get("parent_process"), "@ts": row["@ts"]})
                by_pid[pid] = (parent_chain, depth)
    return pd.DataFrame(out_rows)

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("log_dir", type=str)
    ap.add_argument("--tz", type=str, default=None)
    ap.add_argument("--out", type=str, default="log_report")
    args = ap.parse_args()

    outdir = Path(args.out); outdir.mkdir(parents=True, exist_ok=True)
    df = load_events(Path(args.log_dir))
    if df.empty:
        print("No events parsed. Ensure folder has .log/.txt/.csv/.tsv/.json/.jsonl/.ndjson/.xlsx (optionally .gz) or .zip with these inside.")
        return
    if args.tz:
        try: df["@ts"] = df["@ts"].dt.tz_convert(args.tz)
        except Exception: print(f"Warning: couldn't convert timezone to {args.tz}")
    df.to_csv(outdir/"normalized_events.csv", index=False)

    daily = q1_anomaly_days(df); daily.to_csv(outdir/"q1_anomaly_days.csv")
    try:
        import matplotlib.pyplot as plt
        plt.figure(); daily["count"].plot(title="Daily log counts"); plt.xlabel("Date"); plt.ylabel("Events"); plt.tight_layout()
        plt.savefig(outdir/"q1_daily_counts.png", dpi=150); plt.close()
    except Exception as e:
        print("Plot skipped:", e)

    ip_hosts = q2_ip_most_hosts(df); ip_hosts.to_csv(outdir/"q2_ip_hosts.csv")
    sus = q3_suspicious_users(df); sus.to_csv(outdir/"q3_suspicious_users.csv")
    chains = q4_process_chains(df); chains.to_csv(outdir/"q4_process_chains.csv", index=False)

    print("="*70); print("Q1) Anomaly days:")
    print(daily[daily["is_anomaly"]].sort_values("count", ascending=False).head(20).to_string())
    print("="*70)
    print("Q2) IP → unique hosts (top 10):")
    print(ip_hosts.head(10).to_string() if not ip_hosts.empty else "Not enough (src_ip, host) data.")
    print("="*70)
    print("Q3) Suspicious users (top 10):")
    print(sus.sort_values(["reasons","events"], ascending=[False, False]).head(10).to_string() if not sus.empty else "No suspicious users by heuristics.")
    print("="*70)
    if not chains.empty:
        longest = chains.groupby("host")["depth"].max().sort_values(ascending=False).to_frame(name="max_depth")
        print("Q4) Longest process chain depth per host (top 10):"); print(longest.head(10).to_string())
    else:
        print("Q4) No process chain data (need pid/ppid + host).")
    print("="*70); print(f"All CSVs are in: {outdir.resolve()}")

if __name__ == "__main__":
    main()
