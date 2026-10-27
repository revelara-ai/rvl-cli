# Decision-model render goldens

A test renders each input and compares the text and the token ids, byte for
byte, with no network:

- `render-goldens.jsonl`: synthetic inputs, each with its rendered text and
  its token ids.
- `tokenizer.json`: Hugging Face `jhu-clsp/ettin-encoder-32m` revision
  `1b8ba06455dd44f80fc9c1ca9e22806157a57379`, sha256
  `9fd55248d51d33976b324fc11592e28071da7d41e0e9401dfb7082e30574b7b1`. A test
  that reads it checks this sha256 first.
