"""Rebuild data/kev_events.csv from the git history of CISA's KEV catalog.

Usage:  git clone https://github.com/cisagov/kev-data kev-data
        python scripts/extract_kev_history.py kev-data data

For every CVE it records: when it first appeared in the catalog history, its ransomware flag
at that moment, and (if the flag later changed from Unknown to Known) the time of that change.
"""
import io, subprocess, sys
import pandas as pd

repo, out = sys.argv[1], sys.argv[2]
FILE = "known_exploited_vulnerabilities.csv"
git = lambda *a: subprocess.check_output(["git", "-C", repo, *a], text=True, stderr=subprocess.DEVNULL)

lines = [l.split() for l in git("log", "--format=%H %cI", "--reverse", "--", FILE).splitlines() if l.strip()]
first_seen, first_flag, flip, last_flag, n_snap = {}, {}, {}, {}, {}
reversals = 0
for h, ts in lines:
    try:
        df = pd.read_csv(io.StringIO(git("show", f"{h}:{FILE}")))
    except Exception:
        continue
    if "knownRansomwareCampaignUse" not in df:
        continue
    t = pd.Timestamp(ts).tz_convert("UTC").tz_localize(None)
    for cve, flag in zip(df.cveID, df.knownRansomwareCampaignUse):
        first_seen.setdefault(cve, t); first_flag.setdefault(cve, flag)
        n_snap[cve] = n_snap.get(cve, 0) + 1
        prev = last_flag.get(cve)
        if prev == "Unknown" and flag == "Known":
            flip.setdefault(cve, t)
        if prev == "Known" and flag == "Unknown":
            reversals += 1
        last_flag[cve] = flag

events = pd.DataFrame({"cveID": list(first_seen),
                       "first_seen": [first_seen[c] for c in first_seen],
                       "flag_at_first_seen": [first_flag[c] for c in first_seen],
                       "flip_date": [flip.get(c) for c in first_seen],
                       "snapshots_seen": [n_snap[c] for c in first_seen]})
events.to_csv(f"{out}/kev_events.csv", index=False)
head = git("rev-parse", "HEAD").strip()
cur = git("show", f"HEAD:{FILE}")
open(f"{out}/kev_snapshot.csv", "w", encoding="utf-8").write(cur)
open(f"{out}/SOURCE.txt", "w").write(
    f"Source: https://github.com/cisagov/kev-data (public CISA data)\nCommit used: {head}\n"
    f"Snapshots read: {len(lines)}\nEntries: {len(events)}\nFlips Unknown->Known: {len(flip)}\n"
    f"Reversals Known->Unknown: {reversals}\n")
print(open(f"{out}/SOURCE.txt").read())
