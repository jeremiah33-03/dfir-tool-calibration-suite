# Clean-Room Reproducer: `ExtractEdge.parseTimestamp()` Missing UTC TimeZone Assignment

**Reference Report:** `https://doi.org/10.5281/zenodo.25083852` (Concept DOI: `https://doi.org/10.5281/zenodo.25083851`)
**Custody Receipt SHA-256:** `3885c83546a2c1a04c7633b1942686c1b608d502c8cf7f2ef0ea34ef2a2111cc`
**Classification:** TLP:CLEAR — Zero Case Media Required

## Scope & Affected Component
- **Affected:** Ingest-time timestamp parsing strictly inside Autopsy's legacy ESE browser-history module (`ExtractEdge.parseTimestamp()`) when reading `WebCacheV01.dat` via `ESEDatabaseView`.
- **Not Affected:** Standard NTFS filesystem timestamps, Windows Event Log (`EVTX`) records, OS account artifacts, modern SQLite Chrome/Edge history, and Autopsy UI display timezone preferences (`Tools > Options > View > When displaying times`).

## 5-Step Zero-Case-Media Reproduction Procedure

1. **Intermediate Tool Configuration (`ESEDatabaseView.cfg`):**
   `ESEDatabaseView.cfg` specifies `ConvertGMTToLocalTime=0`, causing `ESEDatabaseView` to export bare UTC date-time strings lacking a timezone suffix (for example `MM/dd/yyyy hh:mm:ss a` without trailing `Z` or `UTC`).
2. **Static Bytecode Verification (`javap -c`):**
   Inspect `ExtractEdge.parseTimestamp()` using `javap -c` on the Autopsy module JAR. `SimpleDateFormat` is instantiated with pattern `"MM/dd/yyyy hh:mm:ss a"` and invoked directly to parse the bare UTC string **without** calling `.setTimeZone(TimeZone.getTimeZone("UTC"))`.
3. **Runtime Defect Mechanism:**
   Without an explicit UTC timezone assignment, Java's `SimpleDateFormat` interprets bare UTC strings as belonging to the **local JVM default timezone**, storing epoch seconds in the Blackboard database that are deterministically shifted by the JVM's local UTC offset.
4. **Synthetic Reproduction (Non-UTC Test JVM):**
   Run the module against any synthetic `WebCacheV01.dat` fixture containing a known UTC timestamp on a workstation launched with a synthetic non-UTC JVM offset (for example `-Duser.timezone=Etc/GMT-5`). Compare the stored Blackboard epoch seconds against the ground-truth UTC timestamp: the difference matches the synthetic JVM offset exactly.
5. **Recommended Remediation:**
   Explicitly anchor the parser to UTC whenever `ConvertGMTToLocalTime=0` is configured — either by calling `.setTimeZone(TimeZone.getTimeZone("UTC"))` on the `SimpleDateFormat` instance, or by migrating to `java.time.format.DateTimeFormatter` parsed with `ZoneOffset.UTC`.

## Notes
- Raw incident media are neither included nor required to reproduce or patch this behavior.
- Contact: `Jeremiah3303@proton.me` | OpenPGP: `7d494cbb3585b22345844954faa88695b34903f8` (`keys.openpgp.org`)
