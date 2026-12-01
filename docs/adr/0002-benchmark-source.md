# ADR 0002: Benchmark figures sourced from Veracode State of Software Security 2025

Date: 2026-12-01
Status: Accepted

## Context
The portfolio report displays benchmark strings (`BENCH_PREVALENCE`,
`BENCH_CAPACITY`, `BENCH_HALF_LIFE`) comparing a tenant's own numbers against
"leading vs. lagging organizations." These figures are not derived from the
tenant's own data — they are fixed reference values taken from Veracode's
published *State of Software Security 2025* report, a genuinely useful
public benchmark that this community tool surfaces for context.

## Decision
Keep the benchmark constants as fixed strings sourced from the Veracode
State of Software Security 2025 report. If Veracode publishes an updated
edition, these constants should be refreshed to match.

## Consequences
The benchmarks will drift out of date as Veracode publishes newer editions
of the report; whoever updates them should re-pull the leaders-vs-laggards
figures for prevalence, capacity, and fix half-life from the current edition.
