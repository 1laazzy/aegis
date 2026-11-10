import asyncio
import json
import os
import secrets
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

from pydantic import ValidationError
from websockets.asyncio.client import connect
from websockets.asyncio.server import serve
from websockets.exceptions import ConnectionClosed

os.environ.setdefault("JWT_SECRET_KEY", secrets.token_urlsafe(48))

from backend import server


class MessageValidationTests(unittest.TestCase):
    def test_valid_identifier_is_preserved(self):
        message = server.IncomingMessage.model_validate_json(json.dumps({
            "client_message_id": "msg_01-abc", "chat_id": 1, "text": "Привет",
        }))
        self.assertEqual(message.client_message_id, "msg_01-abc")

    def test_invalid_identifiers_are_rejected(self):
        for value in ("", "a" * 65, "with space", "строка", 123, None):
            with self.subTest(value=value), self.assertRaises(ValidationError):
                server.IncomingMessage.model_validate_json(json.dumps({
                    "client_message_id": value, "chat_id": 1, "text": "Привет",
                }))

    def test_missing_identifier_is_rejected(self):
        with self.assertRaises(ValidationError):
            server.IncomingMessage.model_validate_json('{"chat_id":1,"text":"Hi"}')


class MessageTransportTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.db_patch = patch.object(server, "DB_PATH", Path(self.temp.name) / "test.db")
        self.db_patch.start()
        self.addCleanup(self.db_patch.stop)
        self.lifespan = server.lifespan(server.aegis)
        await self.lifespan.__aenter__()
        self.addAsyncCleanup(self.lifespan.__aexit__, None, None, None)
        with closing(server.get_db()) as db, db:
            for account in ("alice", "bob", "eve"):
                db.execute(
                    "INSERT INTO users (account_id, login, password_hash) VALUES (?, ?, ?)",
                    (account, account, server.dummy_hash),
                )
            db.execute("INSERT INTO direct_chats (id, user_a, user_b) VALUES (1, 'alice', 'bob')")
        self.listener = await serve(server.handler, "127.0.0.1", 0)
        self.addAsyncCleanup(self.stop_listener)
        self.url = f"ws://127.0.0.1:{self.listener.sockets[0].getsockname()[1]}"

    async def stop_listener(self):
        self.listener.close()
        await self.listener.wait_closed()
        self.assertEqual(server.connections, {})

    async def open_socket(self, account):
        token = server.auth.create_access_token(uid=account)
        socket = await connect(
            self.url, additional_headers={"Authorization": f"Bearer {token}"},
        )
        self.addAsyncCleanup(socket.close)
        return socket

    async def receive(self, socket):
        return json.loads(await asyncio.wait_for(socket.recv(), timeout=3))

    def message(self, **overrides):
        return json.dumps({
            "client_message_id": "msg-001", "chat_id": 1, "text": "Привет",
            **overrides,
        }, ensure_ascii=False)

    async def test_acceptance_and_delivery_preserve_identifier(self):
        alice = await self.open_socket("alice")
        bob = await self.open_socket("bob")
        await alice.send(self.message())
        self.assertEqual(await self.receive(alice), {
            "type": "accepted", "client_message_id": "msg-001", "chat_id": 1,
        })
        expected = {
            "type": "message", "client_message_id": "msg-001",
            "chat_id": 1, "sender_id": "alice", "text": "Привет",
        }
        self.assertEqual(await self.receive(bob), expected)
        self.assertEqual(await self.receive(alice), expected)

    async def test_foreign_chat_returns_correlated_error(self):
        eve = await self.open_socket("eve")
        await eve.send(self.message())
        self.assertEqual(await self.receive(eve), {
            "error": "chat_unavailable", "client_message_id": "msg-001",
        })

    async def test_invalid_message_does_not_close_connection(self):
        alice = await self.open_socket("alice")
        await alice.send(self.message(client_message_id=""))
        self.assertEqual(await self.receive(alice), {"error": "invalid_message"})
        await alice.send(self.message())
        self.assertEqual((await self.receive(alice))["type"], "accepted")

    async def test_acceptance_does_not_require_online_recipient(self):
        alice = await self.open_socket("alice")
        await alice.send(self.message())
        self.assertEqual((await self.receive(alice))["type"], "accepted")
        self.assertEqual((await self.receive(alice))["type"], "message")

    async def test_unauthenticated_connection_is_closed(self):
        async with connect(self.url) as socket:
            with self.assertRaises(ConnectionClosed) as error:
                await socket.recv()
            self.assertEqual(error.exception.rcvd.code, 1008)


if __name__ == "__main__":
    unittest.main()
