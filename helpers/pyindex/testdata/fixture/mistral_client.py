"""The Mistral SDK shape: a constructed client whose chat calls are
`complete`/`stream` and their `_async` forms. `complete` is a common method
name, so an unresolved receiver (a parameter) must not emit."""
from mistralai import Mistral

API_KEY = "test-key"
MODEL = "mistral-large-latest"


def chat(msgs):
    client = Mistral(api_key=API_KEY)
    return client.chat.complete(model=MODEL, messages=msgs)


async def chat_async(msgs):
    client = Mistral(api_key=API_KEY)
    return await client.chat.complete_async(model=MODEL, messages=msgs)


async def chat_stream_async(msgs):
    client = Mistral(api_key=API_KEY)
    return await client.chat.stream_async(model=MODEL, messages=msgs)


def finish(job):
    job.complete()
