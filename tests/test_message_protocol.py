import asyncio
import base64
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


WIRE = "AEGIS1." + base64.b64encode(bytes(1181)).decode()
OTHER_WIRE = "AEGIS1." + base64.b64encode(bytes([1]) * 1181).decode()


class MessageValidationTests(unittest.TestCase):
    def test_valid_identifier_is_preserved(self):
        message = server.IncomingMessage.model_validate_json(json.dumps({
            "client_message_id": "msg_01-abc", "chat_id": 1, "text": WIRE,
        }))
        self.assertEqual(message.client_message_id, "msg_01-abc")

    def test_invalid_identifiers_are_rejected(self):
        for value in ("", "a" * 65, "with space", "строка", 123, None):
            with self.subTest(value=value), self.assertRaises(ValidationError):
                server.IncomingMessage.model_validate_json(json.dumps({
                    "client_message_id": value, "chat_id": 1, "text": WIRE,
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
            "client_message_id": "msg-001", "chat_id": 1, "text": WIRE,
            **overrides,
        }, ensure_ascii=False)

    async def test_acceptance_and_delivery_preserve_identifier(self):
        alice = await self.open_socket("alice")
        bob = await self.open_socket("bob")
        await alice.send(self.message())
        accepted = await self.receive(alice)
        delivery_id = accepted.pop("delivery_id")
        self.assertEqual(accepted, {
            "type": "accepted", "client_message_id": "msg-001", "chat_id": 1,
        })
        expected = {
            "delivery_id": delivery_id,
            "type": "message", "client_message_id": "msg-001",
            "chat_id": 1, "sender_id": "alice", "text": WIRE,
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

    async def exchange(self):
        alice = await self.open_socket("alice")
        bob = await self.open_socket("bob")
        await alice.send(self.message())
        accepted = await self.receive(alice)
        await self.receive(alice)  # эхо сообщения отправителю
        message = await self.receive(bob)
        self.assertEqual(accepted["delivery_id"], message["delivery_id"])
        return alice, bob, message

    def ack(self, delivery_id, **extra):
        return json.dumps({"type": "ack", "delivery_id": delivery_id, **extra})

    async def test_recipient_ack_reaches_all_sender_devices(self):
        alice, bob, message = await self.exchange()
        second = await self.open_socket("alice")
        await bob.send(self.ack(message["delivery_id"]))
        status = await self.receive(alice)
        self.assertEqual(status, {
            "type": "delivered", "delivery_id": message["delivery_id"],
            "chat_id": 1, "client_message_id": "msg-001",
            "sender_id": "alice", "recipient_id": "bob",
        })
        self.assertEqual(await self.receive(second), status)
        # Повторный ack допустим: клиенты применяют статус идемпотентно.
        await bob.send(self.ack(message["delivery_id"]))
        self.assertEqual(await self.receive(alice), status)
        self.assertEqual(await self.receive(second), status)

    async def test_sender_cannot_confirm_own_message(self):
        alice, bob, message = await self.exchange()
        await alice.send(self.ack(message["delivery_id"]))
        self.assertEqual(await self.receive(alice), {"error": "ack_unavailable"})
        await bob.send(self.ack(message["delivery_id"]))
        self.assertEqual((await self.receive(alice))["type"], "delivered")

    async def test_outsider_cannot_confirm_message(self):
        alice, bob, message = await self.exchange()
        eve = await self.open_socket("eve")
        await eve.send(self.ack(message["delivery_id"]))
        self.assertEqual(await self.receive(eve), {"error": "ack_unavailable"})
        await bob.send(self.ack(message["delivery_id"]))
        self.assertEqual((await self.receive(alice))["recipient_id"], "bob")

    async def test_unknown_receipts_are_rejected(self):
        alice, bob, message = await self.exchange()
        await bob.send(self.ack("00000000-0000-0000-0000-000000000000"))
        self.assertEqual(await self.receive(bob), {"error": "ack_unavailable"})

    async def test_offline_delivery_survives_server_restart_and_clears_payload_on_ack(self):
        alice = await self.open_socket("alice")
        await alice.send(self.message())
        accepted = await self.receive(alice)
        await self.receive(alice)
        await self.stop_listener()
        async with server.lifespan(server.aegis), serve(server.handler, "127.0.0.1", 0) as listener:
            self.url = f"ws://127.0.0.1:{listener.sockets[0].getsockname()[1]}"
            bob = await self.open_socket("bob")
            first = await self.receive(bob)
            self.assertEqual(first["delivery_id"], accepted["delivery_id"])
            await bob.close()
            bob = await self.open_socket("bob")
            self.assertEqual(await self.receive(bob), first)
            await bob.send(self.ack(first["delivery_id"]))
            for _ in range(50):
                with closing(server.get_db()) as db:
                    row = db.execute("SELECT wire FROM message_queue").fetchone()
                if row["wire"] is None:
                    break
                await asyncio.sleep(.01)
            self.assertIsNone(row["wire"])
            alice = await self.open_socket("alice")
            self.assertEqual((await self.receive(alice))["type"], "delivered")
            await bob.close()
            bob = await self.open_socket("bob")
            with self.assertRaises(TimeoutError):
                await asyncio.wait_for(bob.recv(), timeout=.1)

    async def test_retry_reuses_delivery_id_and_rejects_changed_payload(self):
        alice = await self.open_socket("alice")
        await alice.send(self.message())
        accepted = await self.receive(alice)
        await self.receive(alice)
        await alice.send(self.message())
        self.assertEqual(await self.receive(alice), accepted)
        await self.receive(alice)
        await alice.send(self.message(text=OTHER_WIRE))
        self.assertEqual((await self.receive(alice))["error"], "message_id_conflict")
        with closing(server.get_db()) as db:
            self.assertEqual(db.execute("SELECT count(*) FROM message_queue").fetchone()[0], 1)

    async def test_plaintext_is_rejected_without_persisting_it(self):
        alice = await self.open_socket("alice")
        await alice.send(self.message(text="hello"))
        self.assertEqual((await self.receive(alice))["error"], "invalid_message")
        with closing(server.get_db()) as db:
            self.assertEqual(db.execute("SELECT count(*) FROM message_queue").fetchone()[0], 0)

    async def test_full_queue_preserves_previously_accepted_messages(self):
        alice = await self.open_socket("alice")
        with patch.object(server, "QUEUE_LIMIT", 1):
            await alice.send(self.message())
            accepted = await self.receive(alice)
            await self.receive(alice)
            await alice.send(self.message(client_message_id="msg-002"))
            self.assertEqual((await self.receive(alice))["error"], "queue_full")
        bob = await self.open_socket("bob")
        self.assertEqual((await self.receive(bob))["delivery_id"], accepted["delivery_id"])

    async def test_ack_cannot_override_sender(self):
        alice, bob, message = await self.exchange()
        await bob.send(self.ack(message["delivery_id"], sender_id="eve"))
        self.assertEqual(await self.receive(bob), {"error": "invalid_message"})
        await bob.send(self.ack(message["delivery_id"]))
        self.assertEqual((await self.receive(alice))["sender_id"], "alice")

    async def test_ack_checks_sender_is_still_active(self):
        alice, bob, message = await self.exchange()
        with closing(server.get_db()) as db, db:
            db.execute("UPDATE users SET is_active = 0 WHERE account_id = 'alice'")
        await bob.send(self.ack(message["delivery_id"]))
        self.assertEqual(await self.receive(bob), {"error": "ack_unavailable"})

    async def test_same_client_id_has_distinct_deliveries(self):
        alice, bob, first = await self.exchange()
        await bob.send(self.message())
        accepted = await self.receive(bob)
        await self.receive(bob)
        second = await self.receive(alice)
        self.assertNotEqual(first["delivery_id"], second["delivery_id"])
        self.assertEqual(accepted["delivery_id"], second["delivery_id"])
        await alice.send(self.ack(second["delivery_id"]))
        status = await self.receive(bob)
        self.assertEqual(status["sender_id"], "bob")
        self.assertEqual(status["recipient_id"], "alice")


if __name__ == "__main__":
    unittest.main()
