### The decision model asks only about runtime code

The decision-model lane no longer asks about an undecided site outside
runtime code (dev_only, test_support, migration, backfill), the same scope
check every other lane makes. Such a site gets no `model.<control>` row.

- New: `decision_model.not_runtime` in `--out`, the count of those sites,
  and a COVERAGE line that says how many were skipped.
