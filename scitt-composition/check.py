#!/usr/bin/env python3
"""Checks every verdict record under verdicts/ offline, with the reference checker (../vrcheck.py).

Run from a clean checkout:  python3 scitt-composition/check.py --fetch [--anchors FILE] [--policy FILE] [--out FILE]
Needs Python 3 and the `cryptography` package. --fetch downloads, once, the evidence items too large to hold here
(FETCH.json: the publisher's digest lists, from the publisher's own repository at a pinned commit) and keeps them
only if their SHA-256 is the one named. After that the check reads nothing from the network. Without them, step 2 is
NOT RUN for the records that cite them, naming the item.

For each record it hands vrcheck.py: the record's exact bytes; every file under evidence/ as an item, by its digest;
the policy (policy.json, or yours); the trust anchors (anchors.json, or yours: they are the checker's own input,
-03 Section 4.2); held_figure_reliance.py as the held rule, formats and container; and the record's container, the
SCITT Signed Statement registered at sebbi.pro. The upper time bound is the time this run holds the bytes (-03
Section 3, the default), unless you hold an earlier one.

Beside each state it reports two things no step relies on: whether the Transparency Service receipt holds for the
statement (mmr_receipt.py), and the state of the version the record supersedes (-03 Section 4.4).
"""
import base64, datetime, glob, hashlib, json, os, sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)
import vrcheck, mmr_receipt


def arg(name, default):
    return sys.argv[sys.argv.index(name) + 1] if name in sys.argv else default


def fetch():
    """Downloads each item FETCH.json names into evidence-fetched/, keeping only bytes whose SHA-256 is the one named."""
    import urllib.request
    man = json.load(open(os.path.join(HERE, "FETCH.json")))
    d = os.path.join(HERE, "evidence-fetched")
    os.makedirs(d, exist_ok=True)
    for h, it in sorted(man["items"].items()):
        p = os.path.join(d, h)
        if os.path.exists(p) and hashlib.sha256(open(p, "rb").read()).hexdigest() == h:
            continue
        for u in it["urls"]:
            try:
                b = urllib.request.urlopen(u.split(" ")[0], timeout=60).read()
            except Exception as e:
                print("fetch", h[:16], "failed from", u, e)
                continue
            if hashlib.sha256(b).hexdigest() == h:
                open(p, "wb").write(b)
                print("fetched", h[:16], "from", u)
                break
            print("fetch", h[:16], "from", u, "gave other bytes; not kept")


def main():
    anchors = json.load(open(arg("--anchors", os.path.join(HERE, "anchors.json"))))
    policy = json.load(open(arg("--policy", os.path.join(HERE, "policy.json"))))
    held = vrcheck.load_held([os.path.join(HERE, "held_figure_reliance.py")])
    items = {}
    if "--fetch" in sys.argv:
        fetch()
    for p in glob.glob(os.path.join(HERE, "evidence", "*")) + glob.glob(os.path.join(HERE, "evidence-fetched", "*")):
        b = open(p, "rb").read()
        if p.endswith(".b64"):
            b = base64.b64decode(b)
        items[hashlib.sha256(b).hexdigest()] = {"bytes": b}
    ub = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    ts_x = bytes.fromhex(anchors["transparency_services"]["https://sebbi.pro"]["ed25519_x"])
    out, by_digest = {}, {}
    for rp in sorted(glob.glob(os.path.join(HERE, "verdicts", "*", "v*.record.json"))):
        rb = open(rp, "rb").read()
        by_digest[hashlib.sha256(rb).hexdigest()] = rp
    for rp in sorted(by_digest.values()):
        rb = open(rp, "rb").read()
        base = rp[:-len(".record.json")]
        cont = json.load(open(base + ".container.json"))
        stmt = base64.b64decode(cont["statement_b64"])
        rep = vrcheck.run(rb, policy, ub, items, held, anchors,
                          container={"kind": cont["kind"], "statement_b64": cont["statement_b64"]},
                          container_presented=True)
        rep.pop("held", None)
        rec = json.loads(rb)
        row = {"record_sha256": hashlib.sha256(rb).hexdigest(), "summary": rep["summary"], "state": rep["state"],
               "steps": rep["steps"], "reasons": rep["reasons"], "container": rep.get("container"),
               "upper_time_bound": ub, "upper_time_bound_set_by": "the time this run held the bytes (-03 Section 3)",
               "policy_sha256": rep["policy_sha256"], "trust_anchors_sha256": rep["trust_anchors_sha256"],
               "result": rec.get("check", {}).get("result")}
        if cont.get("receipt_b64"):
            try:
                ok, detail = mmr_receipt.verify(base64.b64decode(cont["receipt_b64"]), stmt, ts_x)
            except Exception as e:
                ok, detail = False, "the receipt does not parse: %s: %s" % (type(e).__name__, e)
            row["sebbi_receipt"] = {"holds": ok, "detail": detail, "entry_id": hashlib.sha256(stmt).hexdigest()}
        else:
            row["sebbi_receipt"] = "no receipt held"
        sup = rec.get("supersedes")
        if sup:
            if sup in by_digest:
                prev = vrcheck.run(open(by_digest[sup], "rb").read(), policy, ub, items, held, anchors)
                row["supersedes"] = {"digest": sup, "state": prev["state"], "summary": prev["summary"]}
            else:
                row["supersedes"] = {"digest": sup, "state": "supersedes not held"}
        out[os.path.relpath(rp, HERE)] = row
        print(os.path.relpath(rp, HERE), "|", rep["summary"], "| container:", rep.get("container"),
              "| receipt:", row["sebbi_receipt"]["holds"] if isinstance(row["sebbi_receipt"], dict) else row["sebbi_receipt"],
              "| result:", [(r["state"], r["receipt_before_next_revision"]) for r in row["result"]["relied"]])
        for s in ("1", "2", "3"):
            if rep["steps"] and rep["steps"][s] != "PASS":
                print("   step", s, rep["steps"][s], "-", rep["reasons"].get(s))
    p = arg("--out", None)
    if p:
        json.dump(out, open(p, "w"), indent=1, sort_keys=True)
    return out


if __name__ == "__main__":
    main()
