# Bug and Review Findings

| ID      | Severity | Classification          | Summary                                                                                      | Resolution                                                                                                          |
| ------- | -------- | ----------------------- | -------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------- |
| BUG-001 | P1       | Confirmed defect        | Project license was incorrectly declared MIT in `LICENSE`, `pyproject.toml` and report text. | Resolved: LICENSE, package metadata and public documentation corrected to GPL-3.0-only; regression tests added.     |
| BUG-002 | P2       | Confirmed defect        | Package and CLI reported 0.1.0 instead of 0.0.1.                                             | Resolved: version authority module and metadata set to 0.0.1; CLI/package tests and validation confirm consistency. |
| BUG-003 | P1       | Review finding resolved | Required root governance files were not confirmed.                                           | Resolved: AGENTS.md and all required root-level governance documents restored or verified.                          |
| BUG-004 | P2       | Review finding resolved | Required repository structure was not confirmed.                                             | Resolved: required directories and tracked placeholder files are present.                                           |
| BUG-005 | P3       | Confirmed defect        | The original completion report contained incorrect licensing and version statements.         | Resolved: report corrected and replaced with current M00-001-FIX-001 evidence.                                      |
| BUG-006 | P2       | Confirmed defect        | Validation did not explicitly cover untracked-file whitespace.                               | Resolved: validation scans tracked and untracked text files for trailing whitespace and missing final newline.      |

## Resolution policy

Confirmed defects have reproduced or directly observed discrepancies. Review findings were initially unconfirmed and are marked resolved only after the repository inspection and validation evidence is complete.
