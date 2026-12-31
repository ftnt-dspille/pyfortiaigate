"""Write a regex detector in code and try it in the detector Playground. Nothing
is saved, so nothing goes to your instructor for approval.

Configuration exports carry FortiGate serial numbers. Catch the hardware serial
numbers (FG, a model code of four letters or digits, then ten more) and leave
everything else alone.

FIXME: write PATTERN so every line below says ok.
"""

import sys

from pyfortiaigate import regex_detector_body

from lab import WS, connect

# FIXME: a regular expression for FG100FTK20001234, FG3H1FT921900123 ...
PATTERN = None

SAMPLES = [  # (text, should it match?)
    ("Open an RMA for FG100FTK20001234", True),
    ("Austin branch: FG3H1FT921900123, uplink down", True),
    ("serial is fg60fttk20004321, ship today", True),
    ("Upgrade the FG-3001F pair on Saturday", False),
    ("Move policy FG100F-EDGE-OUT above the deny rule", False),
    ("Tracking number AFG100FTK200012345", False),
]

if PATTERN is None:
    sys.exit("FIXME: set PATTERN (test it at https://regex101.com first if you like)")

body = regex_detector_body("fortigate-serials", [("FortiGate serial", PATTERN, "block")])
with connect() as faig:
    wrong = 0
    for text, expected in SAMPLES:
        result = faig.playground(text, body, ws_id=WS)
        ok = result["matched"] == expected
        wrong += not ok
        print(f"{'ok' if ok else 'WRONG':<6} matched={result['matched']!s:<5} {text}")
    print("\nAll correct!" if not wrong else f"\n{wrong} wrong: adjust PATTERN and run again")
