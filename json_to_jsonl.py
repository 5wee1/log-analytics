
#!/usr/bin/env python3
"""
json_to_jsonl.py  — robust JSON → JSONL converter with encoding auto-detect.

Usage:
  python json_to_jsonl.py "C:\path\file.json" [-o out.jsonl]

- Detects encoding automatically (UTF-8/UTF-8-BOM/UTF-16/CP1251/etc).
- Accepts: array of objects, single object, or multi-line JSON (it will still try).
"""

import argparse, json, sys, pathlib

def read_text_smart(path: str) -> str:
    p = pathlib.Path(path)
    # try several common encodings
    encodings = ["utf-8", "utf-8-sig", "utf-16", "utf-16-le", "utf-16-be", "cp1251", "latin-1"]
    for enc in encodings:
        try:
            return p.read_text(encoding=enc)
        except UnicodeDecodeError:
            continue
    # last resort: binary->latin-1
    return p.read_bytes().decode("latin-1", errors="ignore")

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("input_json")
    ap.add_argument("-o", "--out", default=None)
    args = ap.parse_args()

    text = read_text_smart(args.input_json).strip()
    out_path = args.out or (str(args.input_json).rsplit(".", 1)[0] + ".jsonl")

    # Try normal JSON first
    try:
        obj = json.loads(text)
        items = []
        if isinstance(obj, list):
            items = obj
        elif isinstance(obj, dict):
            items = [obj]
        else:
            # fallback try to split by lines
            items = [json.loads(line) for line in text.splitlines() if line.strip()]
    except Exception:
        # fallback: per-line json
        items = []
        for line in text.splitlines():
            line=line.strip()
            if not line:
                continue
            try:
                items.append(json.loads(line))
            except Exception:
                items.append({"message": line})

    with open(out_path, "w", encoding="utf-8") as w:
        for it in items:
            w.write(json.dumps(it, ensure_ascii=False) + "\n")

    print(f"Written: {out_path}  ({len(items)} lines)")

if __name__ == "__main__":
    main()
