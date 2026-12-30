# Rule tests

`run_yara_tests.py` scans every file in `fixtures/` and compares the rules that match with the list in `expected.json`. It fails on a missing match **and** on an unexpected one. CI runs it on every push.

The fixtures are **synthetic**: hand-written text with the traits each rule looks for, using invented names and the reserved domain `example.com`. They contain no malware, no working kit code and no victim data. Results against real samples are in each report.

```
pip install yara-python
python detections/tests/run_yara_tests.py
```
