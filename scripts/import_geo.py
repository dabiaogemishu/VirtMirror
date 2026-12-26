"""Offline conversion of non-overlapping cidr,country,asn,org CSV to geo.db."""
import argparse
import csv
import ipaddress
import os
from pathlib import Path
import sqlite3
import tempfile

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("csv", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    if args.output.name != "geo.db":
        parser.error("output must be named geo.db")
    fd, name = tempfile.mkstemp(dir=args.output.parent)
    os.close(fd)
    temp = Path(name)
    try:
        db = sqlite3.connect(temp)
        try:
            with db, args.csv.open(encoding="utf-8-sig", newline="") as f:
                db.execute("CREATE TABLE blocks(family INTEGER,start BLOB,finish BLOB,country TEXT,asn TEXT,org TEXT,PRIMARY KEY(family,start)) WITHOUT ROWID")
                for record in csv.DictReader(f):
                    net = ipaddress.ip_network(record["cidr"])
                    db.execute("INSERT INTO blocks VALUES(?,?,?,?,?,?)",
                               (net.version, net.network_address.packed, net.broadcast_address.packed,
                                record["country"][:60], record["asn"][:32], record["org"][:120]))
                prev = b""
                count = 0
                for start, end in db.execute("SELECT start,finish FROM blocks ORDER BY family,start"):
                    if len(prev) == len(start) and start <= prev:
                        raise ValueError("overlapping network ranges")
                    prev = end
                    count += 1
                if not count:
                    raise ValueError("no valid networks")
        finally:
            db.close()
        temp.chmod(0o644)
        temp.replace(args.output)
    finally:
        temp.unlink(missing_ok=True)

if __name__ == "__main__":
    main()
