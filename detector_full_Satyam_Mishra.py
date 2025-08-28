#!/usr/bin/env python3
"""
PII Detector & Redactor
Filename: detector_full_Satyam_Mishra.py
Usage: python3 detector_full_Satyam_Mishra.py input.csv
Produces: redacted_output_Satyam_Mishra.csv
"""

import sys, csv, json, re

# --- Regex Patterns ---
PHONE_RE = re.compile(r"\b(?:\+91[-\s]?)?([6-9]\d{9})\b")
AADHAR_RE = re.compile(r"\b(\d{4}[-\s]?\d{4}[-\s]?\d{4})\b")
PASSPORT_RE = re.compile(r"\b([A-Z]\d{7})\b", re.IGNORECASE)
UPI_RE = re.compile(r"\b([a-zA-Z0-9.\-_]{2,64}@[a-zA-Z0-9.\-]{2,64})\b")
EMAIL_RE = re.compile(r"\b([a-zA-Z0-9.\-_+%]+)@([a-zA-Z0-9.\-]+\.[a-zA-Z]{2,})\b")
PINCODE_RE = re.compile(r"\b(\d{6})\b")
IP_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d{1,2})\.){3}(?:25[0-5]|2[0-4]\d|1?\d{1,2})\b")

# --- Maskers ---
def mask_phone(phone):
    s = re.sub(r'\D', '', str(phone))
    return s[:2] + "XXXXXX" + s[-2:] if len(s) >= 10 else "XXXX"

def mask_aadhar(a):
    s = re.sub(r'\D', '', str(a))
    return "XXXX-XXXX-" + s[-4:] if len(s) == 12 else "XXXX-XXXX-XXXX"

def mask_passport(p):
    p = str(p)
    return p[0] + "XXXXXXX" if len(p) >= 2 else "X"

def mask_upi(u):
    m = UPI_RE.search(u or "")
    return m.group(1)[0:2] + "XXX@" + m.group(1).split("@",1)[1] if m else "[REDACTED_UPI]"

def mask_email(e):
    m = EMAIL_RE.search(e or "")
    if not m: return "[REDACTED_EMAIL]"
    local, domain = m.group(1), m.group(2)
    local_mask = (local[:2] + "XXX") if len(local) > 2 else (local[0] + "XXX")
    return local_mask + "@" + domain

def mask_name(n):
    parts = str(n).split()
    return parts[0][0] + "XXX " + parts[-1][0] + "XXXX" if len(parts) >= 2 else n

def mask_ip(ip):
    parts = ip.split(".")
    return ".".join(parts[:2]) + ".X.X" if len(parts) == 4 else "X.X.X.X"

# --- Group B checks ---
def has_full_name(d):
    if d.get("name") and len(str(d["name"]).split()) >= 2: return True
    if d.get("first_name") and d.get("last_name"): return True
    return False

def has_email(d):
    if d.get("email") and EMAIL_RE.search(str(d.get("email"))): return True
    for v in d.values():
        if isinstance(v, str) and EMAIL_RE.search(v): return True
    return False

def has_physical_address(d):
    addr = d.get("address") or ""
    if isinstance(addr, str) and PINCODE_RE.search(addr): return True
    if d.get("city") and d.get("pin_code"): return True
    return False

def has_device_or_ip(d):
    if d.get("device_id"): return True
    if d.get("ip_address") and IP_RE.search(str(d.get("ip_address"))): return True
    return False

# --- Group A detection ---
def detect_group_a(d):
    found = {}
    for k, regex in {"phone": PHONE_RE, "aadhar": AADHAR_RE, "passport": PASSPORT_RE, "upi_id": UPI_RE}.items():
        for val in d.values():
            if isinstance(val, str):
                m = regex.search(val)
                if m: 
                    found[k] = m.group(1) if k != "passport" else m.group(1)
                    break
    return found

# --- Processing ---
def process_record(record_id, data_json):
    try:
        data = data_json if isinstance(data_json, dict) else json.loads(data_json)
    except:
        return {"record_id": record_id, "redacted_data_json": json.dumps(data_json), "is_pii": False}

    redacted = dict(data)
    group_a = detect_group_a(data)

    # Always redact group A
    for k,v in group_a.items():
        for kk in data:
            if isinstance(data[kk], str):
                if k == "phone" and PHONE_RE.search(data[kk]): redacted[kk] = mask_phone(v)
                if k == "aadhar" and AADHAR_RE.search(data[kk]): redacted[kk] = mask_aadhar(v)
                if k == "passport" and PASSPORT_RE.search(data[kk]): redacted[kk] = mask_passport(v)
                if k == "upi_id" and UPI_RE.search(data[kk]): redacted[kk] = mask_upi(data[kk])

    # Mask emails
    for kk, v in data.items():
        if isinstance(v, str) and EMAIL_RE.search(v):
            redacted[kk] = mask_email(v)

    # Group B combinatorial logic
    comb_count = sum([has_full_name(data), has_email(data), has_physical_address(data), has_device_or_ip(data)])
    is_pii = bool(group_a or comb_count >= 2)

    if is_pii:
        if has_full_name(data):
            if data.get("name"): redacted["name"] = mask_name(data["name"])
            if data.get("first_name"): redacted["first_name"] = data["first_name"][0] + "XXX"
            if data.get("last_name"): redacted["last_name"] = data["last_name"][0] + "XXXX"
        if has_physical_address(data):
            if data.get("address"): redacted["address"] = PINCODE_RE.sub("XXXXXX", data["address"])
            if data.get("pin_code"): redacted["pin_code"] = "XXXXXX"
        if data.get("ip_address"): redacted["ip_address"] = mask_ip(str(data["ip_address"]))
        if data.get("device_id"):
            did = str(data["device_id"])
            redacted["device_id"] = did[:4] + "..." if len(did) > 6 else "XXXX"

    # Final pass
    for kk,v in redacted.items():
        if isinstance(v, str):
            v = PHONE_RE.sub(lambda m: mask_phone(m.group(1)), v)
            v = AADHAR_RE.sub(lambda m: mask_aadhar(m.group(1)), v)
            v = PASSPORT_RE.sub(lambda m: mask_passport(m.group(1)), v)
            v = UPI_RE.sub(lambda m: mask_upi(m.group(1)), v)
            redacted[kk] = v

    return {"record_id": record_id, "redacted_data_json": json.dumps(redacted, ensure_ascii=False), "is_pii": is_pii}

# --- Main ---
def main():
    if len(sys.argv) < 2:
        print("Usage: python3 detector_full_Satyam_Mishra.py input.csv")
        sys.exit(1)
    infile = sys.argv[1]
    outfile = "redacted_output_Satyam_Mishra.csv"
    with open(infile, newline='', encoding='utf-8') as fin, open(outfile, 'w', newline='', encoding='utf-8') as fout:
        reader = csv.DictReader(fin)
        writer = csv.DictWriter(fout, fieldnames=["record_id", "redacted_data_json", "is_pii"])
        writer.writeheader()
        for row in reader:
            rid = row.get("record_id") or row.get("recordId") or ""
            data_json = row.get("Data_json") or row.get("data_json") or row.get("dataJson") or "{}"
            out = process_record(rid, data_json)
            writer.writerow(out)
    print("Wrote", outfile)

if __name__ == "__main__":
    main()