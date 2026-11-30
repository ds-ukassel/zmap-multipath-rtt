"""Check the CSV outputs produced by multipath_lab.sh.

Usage: check_results.py <outdir> <r1-mac> <r2-mac>
"""
import csv
import os
import sys

MS = 1000


def load(outdir, name):
    path = os.path.join(outdir, name + ".csv")
    if not os.path.exists(path):
        return None
    with open(path, newline="") as f:
        return list(csv.DictReader(f))


def main():
    outdir, r1, r2 = sys.argv[1:4]
    # per-path RTT windows in microseconds: (r1 window, r2 window)
    normal = {r1: (5 * MS, 9 * MS), r2: (25 * MS, 29 * MS)}
    wrapped = {r1: (2500 * MS, 2504 * MS), r2: (2600 * MS, 2604 * MS)}

    def per_path(rows, classification, success, windows, retransmits=False):
        errs = []
        by_mac = {}
        for r in rows:
            by_mac.setdefault(r["eth_sent_payload_dst"], []).append(r)
        for mac, (lo, hi) in windows.items():
            got = by_mac.get(mac, [])
            if retransmits and got:
                # with multi-second delays the target retransmits its
                # SYN-ACK; keep the reply to the original probe
                got = [min(got, key=lambda r: int(r["rtt_us"] or 1 << 62))]
            if len(got) != 1:
                errs.append("expected 1 row via %s, got %d" % (mac, len(got)))
                continue
            r = got[0]
            if r["classification"] != classification:
                errs.append("%s: classification %r != %r"
                            % (mac, r["classification"], classification))
            if r["success"] != success:
                errs.append("%s: success %r != %r" % (mac, r["success"], success))
            rtt = int(r["rtt_us"]) if r["rtt_us"] else None
            if rtt is None or not lo <= rtt <= hi:
                errs.append("%s: rtt_us %s not in [%d, %d]" % (mac, rtt, lo, hi))
        extra = set(by_mac) - set(windows)
        if extra:
            errs.append("rows with unexpected egress MAC %s" % sorted(extra))
        return errs

    def no_rtt(rows, classification):
        if not rows:
            return ["no rows"]
        errs = []
        for r in rows:
            if r["classification"] != classification:
                errs.append("classification %r != %r"
                            % (r["classification"], classification))
            if r["rtt_us"] != "":
                errs.append("rtt_us should be empty, got %s" % r["rtt_us"])
            if r["success"] != "0":
                errs.append("success should be 0, got %s" % r["success"])
        return errs

    checks = [
        ("icmp", "ICMP echo, both paths", lambda r: per_path(r, "echoreply", "1", normal)),
        ("icmp_ttl1", "ICMP time-exceeded has no RTT", lambda r: no_rtt(r, "timxceed")),
        ("icmp_trunc", "ICMP truncated echo reply has no RTT",
         lambda r: no_rtt(r, "echoreply-truncated")),
        ("syn", "TCP SYN -> SYN-ACK", lambda r: per_path(r, "synack", "1", normal)),
        ("syn_icmp", "TCP SYN -> ICMP unreachable", lambda r: per_path(r, "icmp", "1", normal)),
        ("ack_rst", "TCP ACK -> RST", lambda r: per_path(r, "rst", "1", normal)),
        ("ack_icmp", "TCP ACK -> ICMP unreachable", lambda r: per_path(r, "icmp", "1", normal)),
        ("udp", "UDP -> ICMP port unreachable (no -s)", lambda r: per_path(r, "icmp", "1", normal)),
        ("wrap_syn", "TCP SYN across seconds wrap", lambda r: per_path(r, "synack", "1", wrapped, True)),
        ("wrap_ack", "TCP ACK/ICMP across seconds wrap", lambda r: per_path(r, "icmp", "1", wrapped)),
        ("wrap_udp", "UDP across seconds wrap", lambda r: per_path(r, "icmp", "1", wrapped)),
    ]
    failed = 0
    for name, desc, fn in checks:
        rows = load(outdir, name)
        if rows is None:
            print("SKIP  %-38s (%s.csv not produced)" % (desc, name))
            continue
        errs = fn(rows)
        print("%s  %s" % ("PASS" if not errs else "FAIL", desc))
        for e in errs:
            print("        - " + e)
        failed += bool(errs)
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
