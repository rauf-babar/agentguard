"""Groq client behaviour on rate limits (no network: the Groq client is replaced by a fake)."""

import asyncio
import os
import unittest
from types import SimpleNamespace
from unittest import mock

import httpx
from groq import RateLimitError

from testbed import llm


def limit_error(text):
    response = httpx.Response(429, request=httpx.Request("POST", "https://api.groq.com/openai/v1/chat/completions"))
    return RateLimitError(text, response=response, body=None)


PER_DAY = limit_error("Rate limit reached ... on tokens per day (TPD): Limit 200000, Used 199990, Requested 900.")
PER_MINUTE = limit_error("Rate limit reached ... on tokens per minute (TPM): Limit 8000. Please try again in 0.01s.")
OK = SimpleNamespace(choices=[SimpleNamespace(message=SimpleNamespace(content="done", tool_calls=None))],
                     usage=SimpleNamespace(total_tokens=42))


class FakeGroq:
    """Fails with the given errors, then answers. Records the key it was made with."""
    made = []

    def __init__(self, api_key=None, **kwargs):
        FakeGroq.made.append(api_key)
        self.chat = SimpleNamespace(completions=SimpleNamespace(create=self.create))

    async def create(self, **kwargs):
        if FakeGroq.errors:
            raise FakeGroq.errors.pop(0)
        return OK

    async def close(self):
        pass


class RateLimitTests(unittest.TestCase):
    def setUp(self):
        FakeGroq.made, FakeGroq.errors = [], []
        llm._KEY["index"] = 0
        # exactly two keys, whatever the real .env holds
        env = {"GROQ_API_KEY": "key-one", "GROQ_API_KEY_2": "key-two",
               "GROQ_API_KEY_3": "", "GROQ_API_KEY_4": "", "GROQ_API_KEY_5": ""}
        self.patches = [mock.patch.dict(os.environ, env), mock.patch.object(llm, "AsyncGroq", FakeGroq)]
        for p in self.patches:
            p.start()

    def tearDown(self):
        for p in self.patches:
            p.stop()
        llm._KEY["index"] = 0

    def ask(self):
        return asyncio.run(llm.AsyncClient().chat(messages=[{"role": "user", "content": "hi"}]))

    def test_daily_limit_switches_to_the_second_key(self):
        FakeGroq.errors = [PER_DAY]
        self.assertEqual(self.ask().message.content, "done")
        self.assertEqual(FakeGroq.made, ["key-one", "key-two"])

    def test_per_minute_limit_waits_and_retries_the_same_key(self):
        FakeGroq.errors = [PER_MINUTE, PER_MINUTE]
        self.assertEqual(self.ask().message.content, "done")
        self.assertEqual(FakeGroq.made, ["key-one"])

    def test_no_keys_left_raises(self):
        FakeGroq.errors = [PER_DAY, PER_DAY]
        with self.assertRaises(RateLimitError):
            self.ask()

    def test_wait_time_is_read_from_the_error(self):
        self.assertIsNone(llm._wait_seconds(PER_DAY))
        self.assertAlmostEqual(llm._wait_seconds(limit_error("Please try again in 1m2.5s.")), 60.5)  # capped at 60 s
        self.assertAlmostEqual(llm._wait_seconds(limit_error("Please try again in 3.81s.")), 4.31)


if __name__ == "__main__":
    unittest.main()
