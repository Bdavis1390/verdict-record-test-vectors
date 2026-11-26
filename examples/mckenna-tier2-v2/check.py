"""Checks the twenty cases two ways.
1. The verdict-record reference checker (draft-wright-verdict-record-03) over each case: state as expected?
2. Her text: is each case's decided_by sentence in draft-mckenna-webbotauth-collection-attestation-03?
   Give the text with --draft <path to the .txt>, or let the script fetch it from the IETF archive with --fetch.
No checker for her formats exists other than ours. Her own text is what another author supplies here.
    python3 check.py --fetch
"""
import glob, json, os, re, sys, urllib.request
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", ".."))
import vrcheck as V  # noqa: E402
URL = "https://www.ietf.org/archive/id/draft-mckenna-webbotauth-collection-attestation-03.txt"
text = None
if "--draft" in sys.argv:
    text = open(sys.argv[sys.argv.index("--draft") + 1], encoding="utf-8").read()
elif "--fetch" in sys.argv:
    text = urllib.request.urlopen(URL, timeout=60).read().decode("utf-8")
if text is not None:  # join the plain-text pages: drop page headers and footers, collapse white space
    text = re.sub(r"\n\S.*\[Page \d+\]\n\f?\n?Internet-Draft.*\n", "\n", text)
    text = re.sub(r"\s+", " ", text)
ok = found = 0
paths = sorted(glob.glob(os.path.join(HERE, "cases", "*.json")))
for p in paths:
    v = json.load(open(p))
    st = V.run_vector(v)["state"]
    ok += st == v["expected"]["state"]
    infound = None if text is None else (re.sub(r"\s+", " ", v["decided_by"]) in text)
    found += bool(infound)
    print("%-40s expected %-8s checker %-8s decided_by in her -03: %s" % (v["name"], v["expected"]["state"], st,
          "not checked" if infound is None else ("yes" if infound else "NO")))
print("checker agrees with expected: %d of %d; decided_by sentences found in her -03: %s" % (
    ok, len(paths), "not checked" if text is None else "%d of %d" % (found, len(paths))))
