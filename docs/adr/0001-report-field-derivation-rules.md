# ADR 0001: Business rules for deriving report fields

Date: 2026-12-01
Status: Accepted

## Context
This community-maintained reporting tool (not an official Veracode product,
built on top of Veracode's Reporting/Applications APIs) derives several
report fields from raw API data using rules that are not obvious from the
field names alone:

- A finding that was reopened can still carry its old `fixed_date` from
  before the reopen. Only findings that are currently closed should be
  counted as fixed; an open finding's leftover `fixed_date` must be ignored
  when computing time-to-fix.
- An application's current overall policy-compliance status should win over
  the status implied by its last scan. Grace-period expirations, approved
  mitigations, and policy changes can all move compliance without triggering
  a new scan, so the current app-level status is the more accurate source of
  truth for `policy_compliance`.
- Date-range filters sent to the Reporting API use an exclusive end bound at
  `00:00:00`. To make a report's `end_date` inclusive of that whole day, the
  request must use `end_date + 1 day` as the exclusive boundary.

## Decision
Keep deriving these fields with the rules above: ignore stale `fixed_date`
on reopened findings, prefer app-level compliance status over scan-level
status, and push the Reporting API's end-date filter one day past the
report's nominal end date.

## Consequences
Anyone changing finding/status/date derivation logic should preserve these
three rules — getting any of them wrong silently skews fix-time, compliance,
or date-range numbers in the generated reports without raising an error.
