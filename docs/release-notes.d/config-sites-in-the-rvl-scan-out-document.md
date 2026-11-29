### `config_sites` in the `rvl scan --out` document

**Minimum version to probe for: the first release after 1.6.0.** A document
from an earlier version has no `config_sites` key. Read that as "not
reported", not as "no config settings".

- `config_sites[]` has one row for each config setting the config lane read,
  whatever its verdict: `format`, `file`, `line`, `resource`, `key`,
  `value`, `verdict`, `control` and `rule`. These are the settings that
  `coverage.config.by_key` counts.
- `line` is `0` when the retriever records no line. Today only Dockerfile
  rows have a line.
- `value` and `rule` are cut at 200 characters.
- A scan lists at most 5000 rows. `config_sites_overflow` counts the
  settings that the cap left out.

The schema is still `rvl-scan/v1`; the fields are additive. See
[the `--out` contract](out-contract.md#field-semantics).
