import api
from api import get_bundle
from cryptography.exceptions import InvalidSignature
from secure import configure, MAX_BYTES
import asyncio
import json

import aiohttp
from prompt_toolkit import PromptSession
from prompt_toolkit.patch_stdout import patch_stdout
import re
import sqlite3
from uuid import UUID

from storage import (
    DB_PATH,
    initialize_network_database,
    save_incoming_message,
    get_network_history,
    save_outgoing_message,
    update_outgoing_status,
    get_unconfirmed_messages,
    search_network_messages,
)





def load_network_history(account_id, chat_id):
    db = sqlite3.connect(DB_PATH)

    try:
        initialize_network_database(db)
        return get_network_history(db, account_id, chat_id)
    finally:
        db.close()


def validate_incoming_message(event):
    sender_id = event.get("sender_id")
    message_id = event.get("client_message_id")
    delivery_id = event.get("delivery_id")
    text = event.get("text")

    if not isinstance(sender_id, str):
        raise ValueError("Некорректный отправитель.")

    if not isinstance(delivery_id, str):
        raise ValueError("Некорректный ID доставки.")

    for value in (sender_id, delivery_id):
        if str(UUID(value)) != value:
            raise ValueError("Некорректный формат UUID.")

    if (
        not isinstance(message_id, str)
        or re.fullmatch(r"[A-Za-z0-9_-]{1,64}", message_id) is None
    ):
        raise ValueError("Некорректный ID сообщения.")

    if (
        not isinstance(text, str)
        or not 1 <= len(text) <= 4000
        or not text.strip()
    ):
        raise ValueError("Некорректный текст сообщения.")


def persist_incoming_message(account_id, chat_id, event):
    db = sqlite3.connect(DB_PATH)

    try:
        initialize_network_database(db)

        return save_incoming_message(
            db,
            account_id,
            chat_id,
            event["sender_id"],
            event["client_message_id"],
            event["text"],
        )
    finally:
        db.close()


def persist_outgoing_message(
    account_id, chat_id, message_id, text, wire
):
    db = sqlite3.connect(DB_PATH)

    try:
        initialize_network_database(db)
        save_outgoing_message(
            db, account_id, chat_id, message_id, text, wire
        )
    finally:
        db.close()


def persist_outgoing_status(
    account_id, chat_id, message_id, status
):
    db = sqlite3.connect(DB_PATH)

    try:
        initialize_network_database(db)
        update_outgoing_status(
            db, account_id, chat_id, message_id, status
        )
    finally:
        db.close()


def load_unconfirmed_messages(account_id, chat_id):
    db = sqlite3.connect(DB_PATH)

    try:
        initialize_network_database(db)

        return get_unconfirmed_messages(
            db,
            account_id,
            chat_id,
        )
    finally:
        db.close()


def load_search_results(account_id, chat_id, query):
    db = sqlite3.connect(DB_PATH)

    try:
        initialize_network_database(db)

        return search_network_messages(
            db,
            account_id,
            chat_id,
            query,
        )
    finally:
        db.close()


async def open_network_chat(session, token, account_id, chat_id, peer_name, peer_id):
    from uuid import uuid4

    try:
        bundle = await get_bundle(session, token, peer_id)
        if bundle is None:
            return
        channel = configure(DB_PATH, account_id, peer_id, chat_id, bundle)
    except (ValueError, sqlite3.Error, InvalidSignature, KeyError, TypeError):
        print("Проверьте публичный ключ и доступ к локальному профилю.")
        return
    if channel is None:
        return
    prompt = PromptSession()

    async with session.ws_connect(
        api.WS_URL,
        headers={"Authorization": f"Bearer {token}"},
        heartbeat=20,
        max_msg_size=16 * 1024,
    ) as websocket:
        print(f"\n=== Диалог с {peer_name} | {chat_id} ===")
        print("/back — выйти из переписки")
        print("/retry — повторить до 100 неподтверждённых сообщений")
        print("/search текст — поиск в локальной истории диалога")
        print("E2EE · Сетевая история защищена профилем Windows.")

        try:
            history = await asyncio.to_thread(
                load_network_history,
                account_id,
                chat_id,
            )
        except sqlite3.Error:
            print("Не удалось загрузить историю.")
        else:
            if history:
                print("\n=== Последние сохранённые сообщения ===")

                labels = {
                    "pending": "отправка не подтверждена",
                    "accepted": "принято сервером",
                    "delivered": "подтверждено получателем",
                }

                for sender_id, body, created_at, status in history:
                    if sender_id == account_id:
                        label = labels.get(status, "статус неизвестен")
                        print(
                            f"[{created_at} UTC] Вы: {body} [{label}]"
                        )
                    else:
                        print(
                            f"[{created_at} UTC] {peer_name}: {body}"
                        )

                print("=== Конец истории ===\n")
            else:
                print("Сохранённых сообщений пока нет.")

        async def send_messages():
            while True:
                text = (await prompt.prompt_async("Вы: ")).strip()

                if text == "/back":
                    return

                if text == "/search" or text.startswith("/search "):
                    query = text[len("/search"):].strip()

                    if not query:
                        print("Пример: /search привет")
                        continue

                    try:
                        results = await asyncio.to_thread(
                            load_search_results,
                            account_id,
                            chat_id,
                            query,
                        )
                    except sqlite3.Error:
                        print("Не удалось выполнить поиск.")
                        continue

                    if not results:
                        print("Ничего не найдено.")
                        continue

                    labels = {
                        "pending": "отправка не подтверждена",
                        "accepted": "принято сервером",
                        "delivered": "подтверждено получателем",
                    }

                    print(
                        f"\nНайдено: {len(results)} "
                        "(показано не более 100 последних совпадений)"
                    )

                    for sender_id, body, created_at, status in results:
                        if sender_id == account_id:
                            label = labels.get(
                                status,
                                "статус неизвестен",
                            )
                            print(
                                f"[{created_at} UTC] "
                                f"Вы: {body} [{label}]"
                            )
                        else:
                            print(
                                f"[{created_at} UTC] "
                                f"{peer_name}: {body}"
                            )

                    print("=== Конец результатов ===\n")
                    continue

                if text == "/retry":
                    try:
                        messages = await asyncio.to_thread(
                            load_unconfirmed_messages,
                            account_id,
                            chat_id,
                        )
                    except sqlite3.Error:
                        print("Не удалось загрузить сообщения для повтора.")
                        continue

                    if not messages:
                        print("Нет сообщений для повторной отправки.")
                        continue

                    sent_count = 0

                    try:
                        for message_id, wire in messages:
                            await websocket.send_json({
                                "type": "message",
                                "client_message_id": message_id,
                                "chat_id": chat_id,
                                "text": wire,
                            })

                            sent_count += 1

                    except (
                        aiohttp.ClientError,
                        OSError,
                        asyncio.TimeoutError,
                    ):
                        print(
                            "Повтор прерван из-за ошибки соединения. "
                            "Сообщения остаются в локальной базе."
                        )
                        return

                    print(
                        f"Повторно передано в соединение: {sent_count}. "
                        "Ожидаем подтверждений."
                    )
                    continue

                if not text:
                    continue

                if len(text.encode()) > MAX_BYTES:
                    print("Максимум 1800 байт UTF-8.")
                    continue

                message_id = str(uuid4())
                wire = channel.seal(message_id, text)

                try:
                    await asyncio.to_thread(
                        persist_outgoing_message,
                        account_id,
                        chat_id,
                        message_id,
                        text,
                        wire,
                    )
                except sqlite3.Error:
                    print("Не удалось сохранить. Сообщение не отправлено.")
                    continue

                await websocket.send_json({
                    "type": "message",
                    "client_message_id": message_id,
                    "chat_id": chat_id,
                    "text": wire,
                })

        async def receive_messages():
            async for frame in websocket:
                if frame.type == aiohttp.WSMsgType.ERROR:
                    print("Ошибка WebSocket.")
                    return

                if frame.type != aiohttp.WSMsgType.TEXT:
                    continue

                try:
                    event = json.loads(frame.data)
                except ValueError:
                    print("Сервер прислал некорректный JSON.")
                    continue

                if not isinstance(event, dict):
                    continue

                if "error" in event:
                    print("Ошибка сервера:", event["error"])
                    continue

                event_chat_id = event.get("chat_id")

                if type(event_chat_id) is not int or event_chat_id != chat_id:
                    print("Получено событие другого или некорректного диалога.")
                    continue

                event_type = event.get("type")

                if event_type == "message":
                    try:
                        validate_incoming_message(event)
                    except ValueError:
                        print("Сообщение не прошло проверку.")
                        continue

                    if event["sender_id"] == account_id:
                        continue
                    if event["sender_id"] != peer_id:
                        continue
                    try:
                        event["text"] = channel.open(event["client_message_id"], event["text"])
                    except ValueError:
                        print("Пакет отклонён. Проверьте ключ собеседника.")
                        continue

                    try:
                        inserted = await asyncio.to_thread(
                            persist_incoming_message,
                            account_id,
                            chat_id,
                            event,
                        )
                    except sqlite3.Error:
                        print(
                            "Не удалось сохранить сообщение. "
                            "Подтверждение не отправлено."
                        )
                        continue
                    except ValueError:
                        print(
                            "Повтор сообщения содержит несовместимые данные. "
                            "Подтверждение не отправлено."
                        )
                        continue

                    if inserted:
                        print(f"{peer_name} ->", event["text"])

                    await websocket.send_json({
                        "type": "ack",
                        "delivery_id": event["delivery_id"],
                    })

                elif event_type in ("accepted", "delivered"):
                    message_id = event.get("client_message_id")

                    if (
                        not isinstance(message_id, str)
                        or re.fullmatch(
                            r"[A-Za-z0-9_-]{1,64}", message_id
                        ) is None
                    ):
                        print("Некорректное подтверждение.")
                        continue

                    try:
                        await asyncio.to_thread(
                            persist_outgoing_status,
                            account_id,
                            chat_id,
                            message_id,
                            event_type,
                        )
                    except sqlite3.Error:
                        print("Не удалось сохранить статус сообщения.")
                        continue

                    if event_type == "accepted":
                        print("Сообщение принято сервером.")
                    else:
                        print("Получатель подтвердил сообщение.")

            print("Соединение с сервером закрыто.")

        with patch_stdout():
            tasks = [
                asyncio.create_task(send_messages()),
                asyncio.create_task(receive_messages()),
            ]

            try:
                done, _ = await asyncio.wait(
                    tasks,
                    return_when=asyncio.FIRST_COMPLETED,
                )

                for task in done:
                    await task
            finally:
                for task in tasks:
                    task.cancel()

                await asyncio.gather(*tasks, return_exceptions=True)
