### Named contexts in `~/.revelara/config.yaml`

**Minimum version to probe for: the first release after 1.6.0.**
`rvl config get-contexts --help` exits 0 on a version that has the feature
and exits 2 on an earlier one.

- The config file can hold named `contexts` and a `current_context`. A file
  with only the top-level `api_url`, `api_key` and `org_name` keys needs no
  change: `rvl` reads it as the context `default` and selects it. No command
  that only reads the file rewrites it. The first `login`, `config set`,
  `config set-context` or `config use-context` stores it in the contexts
  form, and after that `rvl` 1.6.0 and earlier read no credentials from it.
- `rvl login` and `rvl config set` with no context selected write the
  context `default`. A write into a context selects it when the file selects
  none.
- The global flag `--context <name>` and the variable `RVL_CONTEXT` select a
  context for any command. `RVL_API_KEY`, `RVL_API_URL` and `RVL_ORG_NAME`
  still win over the context's values.
- An unknown context name is an error:
  `unknown context "<name>"; known contexts: <names>`.
- New commands: `rvl config get-contexts`, `rvl config use-context <name>`
  and `rvl config set-context <name> --url --key --org`.
- `rvl status` prints `Context: <name>` on its second line when a context is
  selected.
- Changed: a malformed config file now fails `scan`, `sync` and the other
  scan commands with an error. Before, they ignored the file.
- Changed: `rvl status`, `rvl config show`, `rvl config set api_key` and
  `rvl login` no longer print any characters of the API key. They print
  `(set)` or `(not set)`. Before, they printed the first and last characters.

See [Configuration](configuration.md#named-contexts).
