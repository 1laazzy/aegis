"""Graphical client service. The existing protocol and storage stay in use."""
import asyncio
from contextlib import closing
import json
import os
import re
import sqlite3
from uuid import uuid4

import aiohttp
from cryptography.exceptions import InvalidSignature

import api
import network_chat as messages
import secure
import storage
from tailnet import endpoints, find_servers


def database(operation, *args):
    with closing(sqlite3.connect(storage.DB_PATH)) as db:
        storage.initialize_network_database(db)
        return operation(db, *args)


def remember_dialog(db, account, chat, peer, name):
    storage.save_network_dialog(db, account, chat, peer)
    storage.rename_network_dialog(db, account, chat, name)
    storage.unhide_dialog(db, account, chat)


class Client:
    def __init__(self):
        self.session = None
        self.token = None
        self.account = None
        self.socket = None
        self.conversations = {}

    async def servers(self):
        if self.session is None:
            self.session = aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=15))
        if os.getenv("AEGIS_SERVER_URL") or os.getenv("AEGIS_WS_URL"):
            return [(api.SERVER_URL, None)]
        local = os.getenv("AEGIS_LOCAL_ONLY") == "1"
        return await find_servers(self.session, preferred=os.getenv("AEGIS_TAILSCALE_HOST") if not local else None,
                                  local_only=local)

    async def login(self, name, password, register, server):
        if server is not None:
            api.SERVER_URL, api.WS_URL = endpoints(server)
        if register and not await api.register(self.session, name, password):
            raise ValueError("Регистрация не удалась. Проверьте, свободен ли логин.")
        token = await api.login(self.session, name, password)
        if not token:
            raise ValueError("Не удалось войти. Проверьте логин и пароль.")
        account = await api.check_access(self.session, token)
        if not account:
            raise ValueError("Сервер не подтвердил вход.")
        bundle = await asyncio.to_thread(secure.publication, storage.DB_PATH, account["account_id"])
        if not await api.publish(self.session, token, bundle):
            raise ValueError("Сервер не принял ключ. Проверьте исходную базу и профиль Windows.")
        self.conversations.clear()
        self.token, self.account = token, account
        return account

    async def rename(self, login, password):
        async with self.session.patch(
            f"{api.SERVER_URL}/account/login", json={"login": login, "password": password},
            headers={"Authorization": f"Bearer {self.token}"}, allow_redirects=False,
        ) as response:
            errors = {403: "Неверный пароль.", 409: "Этот логин занят.",
                      404: "Обновите сервер Aegis для смены логина.",
                      422: "Логин должен содержать 3–32 символа: A–Z, a–z, 0–9 или _."}
            if response.status != 200:
                raise ValueError(errors.get(response.status, "Войдите в аккаунт заново."))
            self.account.update(await response.json())
            return self.account["login"]

    async def dialogs(self):
        account = self.account["account_id"]
        async with self.session.get(
            f"{api.SERVER_URL}/direct-chats", headers={"Authorization": f"Bearer {self.token}"},
            allow_redirects=False,
        ) as response:
            if response.status == 404:
                return await asyncio.to_thread(database, storage.get_network_dialogs, account)
            if response.status != 200:
                raise ValueError("Войдите заново для обновления диалогов.")
            rows = await response.json()
        local = await asyncio.to_thread(database, storage.get_network_dialogs, account)
        hidden = await asyncio.to_thread(database, storage.hidden_dialog_ids, account)
        order = {chat: i for i, (chat, _, _) in enumerate(local)}
        return sorted(((r["chat_id"], r["peer_id"], r["login"]) for r in rows if r["chat_id"] not in hidden),
                      key=lambda item: order.get(item[0], len(local)))

    async def delete_dialog(self, chat):
        await asyncio.to_thread(database, storage.delete_local_dialog, self.account["account_id"], chat)

    async def privacy_request(self, method, path, status=200, **kwargs):
        async with self.session.request(
            method, f"{api.SERVER_URL}{path}",
            headers={"Authorization": f"Bearer {self.token}"}, allow_redirects=False, **kwargs,
        ) as response:
            if response.status == status:
                return await response.json()
            if response.status == 404 and path == "/invites/redeem":
                raise ValueError("Код недоступен. Попросите новое приглашение и проверьте, что выбран нужный сервер.")
            if response.status == 404:
                raise ValueError("Для этой функции нужен обновлённый сервер Aegis.")
            if response.status == 422:
                raise ValueError("Проверьте код приглашения.")
            raise ValueError("Операция недоступна. Попробуйте войти в Aegis заново.")

    async def add_dialog(self, name):
        if name.startswith("aegis-"):
            result = await self.privacy_request("POST", "/invites/redeem", json={"code": name})
            item = result["chat_id"], result["peer_id"], result["login"]
            await asyncio.to_thread(database, remember_dialog, self.account["account_id"], *item)
            return item
        name = name.removeprefix("@")
        try:
            peer = await api.find_peer(self.session, self.token, name)
        except ValueError as exc:
            raise ValueError("Введите логин или ID собеседника.") from exc
        if not peer:
            raise ValueError("Такой пользователь не найден.")
        account = self.account["account_id"]
        if peer == account:
            raise ValueError("Введите логин другого пользователя.")
        chat = await api.create_direct_chat(self.session, self.token, peer)
        if not chat:
            raise ValueError("Не удалось создать диалог. Проверьте соединение и срок входа.")
        await asyncio.to_thread(database, remember_dialog, account, chat, peer, name)
        return chat, peer, name


    def conversation(self, chat, peer):
        key = (chat, peer)
        if key not in self.conversations:
            self.conversations[key] = Conversation(self, chat, peer)
        return self.conversations[key]

    async def listen(self, connection_changed, message_changed, notice):
        token = self.token
        account = self.account["account_id"]
        while self.token == token:
            try:
                async with self.session.ws_connect(
                    api.WS_URL, headers={"Authorization": f"Bearer {token}"},
                    heartbeat=20, max_msg_size=16 * 1024,
                ) as socket:
                    self.socket = socket
                    connection_changed(True)
                    outbox = asyncio.create_task(self.resend_pending(socket, account, notice))
                    try:
                        async for frame in socket:
                            if frame.type == aiohttp.WSMsgType.TEXT:
                                try:
                                    await self.receive(socket, account, json.loads(frame.data), message_changed, notice)
                                except (ValueError, KeyError, sqlite3.Error, InvalidSignature):
                                    notice("Не удалось проверить или сохранить входящее сообщение.")
                    finally:
                        outbox.cancel()
                        await asyncio.gather(outbox, return_exceptions=True)
                    if socket.close_code == 1008:
                        raise ValueError("Сеанс закончился. Войдите заново для получения сообщений.")
            except (aiohttp.ClientError, OSError, asyncio.TimeoutError):
                pass
            finally:
                self.socket = None
                connection_changed(False)
            await asyncio.sleep(2)

    async def resend_pending(self, socket, account, notice):
        try:
            rows = await asyncio.to_thread(database, storage.get_pending_messages, account)
            for chat, message_id, wire in rows:
                await socket.send_json({"type": "message", "chat_id": chat,
                                        "client_message_id": message_id, "text": wire})
        except (aiohttp.ClientError, OSError, RuntimeError, sqlite3.Error):
            notice("Неподтверждённые сообщения остались в локальной очереди.")

    async def receive(self, socket, account, event, changed, notice):
        if not isinstance(event, dict):
            return
        if "error" in event:
            if event["error"] == "queue_full":
                notice("У собеседника заполнена очередь. Сообщение сохранено у вас. Повторите отправку позже.")
            elif event["error"] != "ack_unavailable":
                notice("Сервер отклонил сообщение. Оно сохранено у вас.")
            return
        chat = event.get("chat_id")
        if type(chat) is not int or chat < 1:
            return
        kind = event.get("type")
        message_id = event.get("client_message_id")
        if kind == "message":
            messages.validate_incoming_message(event)
            peer = event["sender_id"]
            if peer == account:
                return
            channel = await self.conversation(chat, peer).prepare()
            event["text"] = channel.open(message_id, event["text"])
            inserted = await asyncio.to_thread(messages.persist_incoming_message, account, chat, event)
            if inserted:
                changed(chat, True)
            await socket.send_json({"type": "ack", "delivery_id": event["delivery_id"]})
        elif kind in ("accepted", "delivered"):
            if not isinstance(message_id, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", message_id):
                return
            await asyncio.to_thread(messages.persist_outgoing_status, account, chat, message_id, kind)
            changed(chat, False)


class Conversation:
    def __init__(self, client, chat, peer):
        self.client, self.chat, self.peer = client, chat, peer
        self.account = client.account["account_id"]
        self.channel = None
        self.channel_lock = asyncio.Lock()

    @property
    def socket(self):
        return self.client.socket

    async def prepare(self):
        async with self.channel_lock:
            if self.channel is None:
                bundle = await api.get_bundle(self.client.session, self.client.token, self.peer)
                if bundle is None:
                    raise ValueError("Ключ недоступен. Попросите собеседника войти в Aegis.")
                self.channel = await asyncio.to_thread(
                    secure.configure, storage.DB_PATH, self.account, self.peer, self.chat, bundle
                )
                if self.channel is None:
                    raise ValueError("Ключ собеседника изменился. Подключение заблокировано.")
            return self.channel

    async def transmit(self, socket, message_id, wire):
        await socket.send_json({"type": "message", "chat_id": self.chat,
                                "client_message_id": message_id, "text": wire})

    async def send(self, text):
        socket = self.socket
        if socket is None or socket.closed:
            raise ValueError("Диалог сейчас отключён.")
        message_id = str(uuid4())
        wire = self.channel.seal(message_id, text)
        await asyncio.to_thread(messages.persist_outgoing_message, self.account, self.chat, message_id, text, wire)
        try:
            await self.transmit(socket, message_id, wire)
        except (aiohttp.ClientError, OSError, RuntimeError):
            return False
        return True

    async def retry(self):
        socket = self.socket
        if socket is None or socket.closed:
            raise ValueError("Диалог сейчас отключён.")
        items = await asyncio.to_thread(messages.load_unconfirmed_messages, self.account, self.chat)
        for message_id, wire in items:
            await self.transmit(socket, message_id, wire)
        return len(items)
