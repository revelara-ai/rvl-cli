# Decision-model callee goldens

A test compares the callee name and block of each fixture line with
`callee-goldens.jsonl`, byte for byte, with no network. The fixture files are
synthetic. Each row is `{"file", "line", "name", "block"}`, from line 0 to two
past the last line of the file. An empty name is no callee block.
