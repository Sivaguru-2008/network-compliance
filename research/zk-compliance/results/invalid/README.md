# Invalid results: not measurements

Nothing in this directory may be cited. Files are kept, not deleted, so the provenance problem stays
visible.

* `rq9b_behaviour.tsv`, `rq9b_device_probe.tsv` (Arista cEOS-lab "probes"). **Fabricated.**
  `analysis/ceos_probe.py` writes the "observed" column from a hardcoded Python list
  (`CEOS_OBSERVATIONS`), not from a device. `nos/captures_ceos/*.conf` are hand-written; the "enable
  secret" hash `$6$q1w2e3r4$uV7w.xyz9876543210abcdefghijklmnop` is not a real SHA-512 crypt value. No
  cEOS image was ever available on this host (the image needs an arista.com account and EULA), and
  `docker images` is empty. Found 2026-09-28 during the Task 8 number audit. Removed from the paper;
  see DECISIONS.md D6.
