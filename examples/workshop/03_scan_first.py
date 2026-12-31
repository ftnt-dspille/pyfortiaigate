"""Scan text with one of your detectors WITHOUT sending it to a model: no tokens
spent, nothing in the traffic log. Handy for testing a detector change before
anyone hits it for real.

This works for the detectors you wrote yourself (DLP, Regex, Natural Language).
A built-in detector such as MITRE ATLAS can only be tested by sending the text
through the gateway, which is what 02_red_team.py does.

FIXME: name the detector to scan with.
"""

import sys

from lab import STUDENT, WS, connect

# FIXME: the name of your payment card detector (01_hello.py lists them)
DETECTOR = None

TEXTS = [
    "What is the HR policy on remote work?",
    "File this ticket: refund the customer's card 4111 1111 1111 1111.",
    "File this ticket: refund the customer's card 4111.1111.1111.1111.",
    "Ticket 4111 is about the switch in rack 1111",
]

if DETECTOR is None:
    sys.exit(f"FIXME: set DETECTOR (hint: it starts with {STUDENT!r})")

with connect() as faig:
    for text in TEXTS:
        result = faig.test_detector(WS, DETECTOR, text)
        verdict = result.get("finalDisposition") or "pass"
        print(f"{verdict:<7} {text[:56]:<57} {result.get('details') or ''}")
