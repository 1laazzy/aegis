import asyncio
import json

import aiohttp
from prompt_toolkit import PromptSession
from prompt_toolkit.patch_stdout import patch_stdout


WS_URL = "ws://127.0.0.1:8765"



async def open_network_chat(session, token, account_id, chat_id):
    from uuid import uuid4

    prompt = PromptSession()

    async with session.ws_connect(
        WS_URL,
        headers={"Authorization": f"Bearer {token}"},
        heartbeat=20,
        max_msg_size=16 * 1024,
    ) as websocket:
        print(f"\n=== Серверный диалог {chat_id} ===")
        print("/back — выйти из переписки")
        print("В этой версии сетевые сообщения ещё не сохраняются в историю.")

        async def send_messages():
            while True:
                text = (await prompt.prompt_async("Вы: ")).strip()

                if text == "/back":
                    return

                if not text:
                    continue

                if len(text) > 4000:
                    print("Максимальная длина — 4000 символов.")
                    continue

                await websocket.send_json({
                    "type": "message",
                    "client_message_id": str(uuid4()),
                    "chat_id": chat_id,
                    "text": text,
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

                if event.get("chat_id") != chat_id:
                    print("Получено событие другого диалога.")
                    continue

                event_type = event.get("type")

                if event_type == "message":
                    if event.get("sender_id") == account_id:
                        print("Вы →", event.get("text", ""))
                    else:
                        print("Собеседник →", event.get("text", ""))

                elif event_type == "accepted":
                    print("Сообщение принято сервером.")

                elif event_type == "delivered":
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