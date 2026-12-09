"""The mistralai 2.x shape: `Mistral` imported from `mistralai.client`, the
client built once at module level and called inside functions."""
from mistralai.client import Mistral

API_KEY = "test-key"
MODEL = "mistral-large-latest"

_client = Mistral(api_key=API_KEY)


def ask(msgs):
    return _client.chat.complete(model=MODEL, messages=msgs)


async def ask_async(msgs):
    return await _client.chat.complete_async(model=MODEL, messages=msgs)
