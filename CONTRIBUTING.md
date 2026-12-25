# Contributing

Thanks for helping. The most useful contributions are new protocol decoders, better role rules, and corrections from
people who run real OT networks.

## Ground rules

1. **Passive only.** pcap2inventory reads capture files. It never sends packets, scans or connects to devices.
2. **No real site data.** Never commit captures, IP plans, device names or reports from an employer, client or site.
   Test with the synthetic demo or with frames you build in a test. `.gitignore` blocks `*.pcap` for this reason.
3. **Explain every rule.** A new role rule or finding needs a plain-language reason and, for findings, the IEC 62443-3-3
   system requirement it relates to.
4. **Suggestions, not verdicts.** Roles and zones are suggestions with evidence. Keep that wording.

## Workflow

```bash
pip install -e ".[dev]"
pytest -q
ruff check .
python scripts/make_samples.py     # only if you changed the demo scenario
python scripts/build_examples.py   # regenerate examples/ and docs/images/
python scripts/build_web.py        # regenerate the browser page
```

CI fails if `examples/`, `samples/` or `web/` are out of date.

The pictures in `docs/images/` are real screenshots of the generated report, browser page and workbook, taken with
headless Chromium (and LibreOffice for the workbook). Retake them when the look of an output changes.

## Adding a protocol

1. Add it to `pcap2inventory/protocols/registry.py` with its ports, category and a one-sentence description.
2. If the payload tells you something useful (an operation or the device identity), add a decoder in
   `pcap2inventory/protocols/detect.py` and register it in `_DECODERS`.
3. Add a test in `tests/test_protocols.py` that builds a frame with the helpers in `scripts/make_samples.py`.
