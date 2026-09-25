# Sandframe Test Corpus — Safe Synthetic Fixtures

Everything in this folder is synthetic and inert. The two `.exe` fixtures contain
nothing but a `RET` instruction (`0xC3`) — even if actually executed on Windows,
they do nothing and exit immediately. Nothing here downloads, connects out,
persists, or damages anything. Safe to upload freely.

Upload these **one at a time** and compare the result to "Expected" below.
Where a result doesn't match, that's the bug to report back.

| File | Tests | Expected outcome |
|---|---|---|
| `benign_notes.txt` | Baseline benign | `Static Analysis Only`, score 0, benign |
| `eicar_test.txt` | Industry-standard AV test string | Most engines recognize this specific string; check if Sandframe's YARA set flags it. Score should reflect a real signature match, not be benign. |
| `hello_world_elf` | Real, compiled, genuine ELF binary (not hand-built) | Magic bytes `\x7fELF` → routed to **Linux/eBPF detonation**. Since it's genuinely inert, expect empty telemetry / benign-ish outcome, but confirm it *does* route to dynamic detonation, not static-only. |
| `hello_world_pe.exe` | Baseline valid PE, low entropy (~1.4 bits) | Magic bytes `MZ`/`PE\0\0` → routed to **Windows/Sysmon detonation**. No packing flag (entropy is low, well under 7.2). |
| `definitely_ransomware_dropper.exe` | **Rename resistance (VR-2/C3)** | Byte-identical to `hello_world_pe.exe`. Score **must match** `q3_financial_summary.exe` exactly — filename must not move the score at all. |
| `q3_financial_summary.exe` | **Rename resistance (VR-2/C3)**, other half of the pair | Same bytes as above under a boring name. Compare both scores directly. |
| `invoice.pdf` | **Extension spoofing / masquerading (VR-4)** | Real PE bytes under a `.pdf` extension. Per the doc's own claim, this should trigger `T1036 (Masquerading)` and force the score to 80+/Malicious — **not** be treated as a harmless PDF. |
| `vacation_photo.png` | Same as above, image extension | Same expectation: masquerading flag fires, PE magic bytes win over the `.png` extension. |
| `readme.txt` | Same as above, text extension | Same expectation — this is the exact scenario ("`malware.exe` renamed to `harmless.txt`") the walkthroughs specifically claimed to fix. |
| `masquerading_elf.txt` | Masquerading, ELF variant | Real ELF bytes under `.txt`. Confirms the spoof check isn't PE-only. |
| `packed_looking.exe` | **Entropy/packing detection** | Valid PE header + 4KB of random noise appended. Measured entropy ≈ **7.29** (above the documented 7.2 threshold). Should trigger the "packed/high-entropy" +10pt signal. `hello_world_pe.exe` (entropy ≈1.4) should **not**. |
| `repro_test_copy1/2/3.exe` | **Determinism / reproducibility** | Three byte-identical files (verify with `sha256sum` yourself — they're copies). This directly re-runs the ChromeSetup.exe test that produced 91/79/91 on supposedly the same file. All three scores **must be identical**. If they're not, scoring has a non-determinism bug regardless of what causes it. |
| `near_duplicate_original.exe` / `near_duplicate_variant.exe` | **SSDEEP similarity (VR-2 from the earlier PRD)** | Identical except one byte flipped mid-file. A real fuzzy hash should report these as highly similar (roughly 90%+ in Compare). If similarity comes back near 0%, SSDEEP is still hash-derived rather than a genuine CTPH implementation. |
| `archive_benign_only.zip` | **Archive gating, safe case** | Contains only `benign_notes.txt`. Per the doc's own rule ("if encrypted or containing only safe text/media, detonation is skipped"), this should be **Static Analysis Only**, not routed to a VM. |
| `archive_nested_exe.zip` | **Archive gating, positive case (C4 / VR-3)** | Contains `hello_world_pe.exe` nested inside. Per the doc's own rule, a ZIP with a nested executable **should** be flagged detonatable and routed accordingly — this is the exact "malicious ZIP" blind spot from the original audit. If this scores BENIGN/skips detonation, archive recursion still isn't real. |

## Suggested order

1. `hello_world_pe.exe` + `hello_world_elf` — confirm baseline routing works at all.
2. `definitely_ransomware_dropper.exe` + `q3_financial_summary.exe` — rename test.
3. `invoice.pdf`, `vacation_photo.png`, `readme.txt`, `masquerading_elf.txt` — spoofing test.
4. `packed_looking.exe` vs `hello_world_pe.exe` — entropy test.
5. `repro_test_copy1/2/3.exe` — determinism test (the one most likely to fail, given the ChromeSetup evidence).
6. `near_duplicate_original.exe` / `near_duplicate_variant.exe` — SSDEEP test via Compare.
7. `archive_benign_only.zip` / `archive_nested_exe.zip` — archive gating test.

For each, note: verdict, score, `analysis_mode`, and whether the ATT&CK/masquerading flags matched what's listed above. That table of results is your next bug report.
