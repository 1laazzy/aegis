from api import connect_to_server, find_peer, publish
from secure import publication
import asyncio
from getpass import getpass
import aiohttp
import sqlite3
from api import register, login, check_access, create_direct_chat
from network_chat import open_network_chat
from storage import (
    DB_PATH,
    initialize_database,
    get_messages_for_recipient,
    get_recipients,
    save_message,
    search_messages,
    get_dialogs,
    initialize_network_database,
    save_network_dialog,
    get_network_dialogs,
    rename_network_dialog,
    set_dialog_pinned,
    get_pinned_dialog_ids,
)


def open_chat_by_name():
    recipient = input("Получатель: ").strip()

    if not recipient:
        print("Введи получателя.")
        return

    db = sqlite3.connect(DB_PATH)

    try:
        initialize_database(db)
        open_local_chat(db, recipient)
    finally:
        db.close()


def open_local_chat(db, recipient):
    print(f"\n=== Диалог с {recipient} ===")
    print("Сообщения сохраняются локально.")
    print("Для возврата в меню введи /back.")
    print("Для поиска введи /search слово.")

    messages = get_messages_for_recipient(db, recipient)

    if not messages:
        print("История пока пуста.")
    else:
        for message_id, _, body, created_at in messages:
            print(f"{message_id}. [{created_at} UTC] Вы: {body}")

    while True:
        text = input("\nВы: ").strip()

        if text == "/back":
            return

        if text == "/search" or text.startswith("/search "):
            query = text[len("/search"):].strip()

            if not query:
                print("Укажи текст для поиска: /search привет")
                continue

            try:
                results = search_messages(db, recipient, query)
            except sqlite3.Error as error:
                print("Не удалось выполнить поиск:", error)
                continue

            if not results:
                print("Ничего не найдено.")
            else:
                print(f"\nНайдено сообщений: {len(results)}")

                for message_id, _, body, created_at in results:
                    print(
                        f"{message_id}. [{created_at} UTC] Вы: {body}"
                    )

            continue

        if not text:
            print("Сообщение не может быть пустым.")
            continue

        try:
            save_message(db, recipient, text)
        except ValueError as error:
            print("Не удалось сохранить сообщение:", error)
        except sqlite3.Error as error:
            print("Ошибка базы данных:", error)
        else:
            print("Сохранено локально.")


def show_recipients():
    while True:
        db = sqlite3.connect(DB_PATH)

        try:
            initialize_database(db)
            dialogs = get_dialogs(db)
            recipients = [recipient for recipient, _, _ in dialogs]

            print("\n=== Диалоги ===")

            if not recipients:
                print("Диалогов пока нет.")
            else:
                for number, (recipient, body, created_at) in enumerate(
                    dialogs, start=1
                ):
                    preview = " ".join(body.split())

                    if len(preview) > 50:
                        preview = preview[:47] + "..."

                    print(
                        f"{number}. {recipient} | "
                        f"[{created_at} UTC] {preview}"
                    )

            print("\n/new — начать новый диалог")
            print("Enter — вернуться в главное меню")

            choice = input("Номер диалога или команда: ").strip()

            if not choice:
                return

            if choice == "/new":
                open_chat_by_name()
                continue

            try:
                number = int(choice)
            except ValueError:
                print("Введи номер диалога или /new.")
                continue

            if not 1 <= number <= len(recipients):
                print("Диалога с таким номером нет.")
                continue

            recipient = recipients[number - 1]
            open_local_chat(db, recipient)

        finally:
            db.close()


def run_network_storage(operation, *args):
    db = sqlite3.connect(DB_PATH)

    try:
        initialize_network_database(db)
        return operation(db, *args)
    finally:
        db.close()


async def main():
    current_username = None
    access_token = None
    current_account_id = None

    timeout = aiohttp.ClientTimeout(total=10)

    async with aiohttp.ClientSession(timeout=timeout) as session:
        if not await connect_to_server(session):
            return
        while True:
            if current_username is None:
                print("\nАккаунт: вход не выполнен")
            else:
                print(f"\nАккаунт: {current_username}")

            print("1 — регистрация")
            print("2 — вход")
            print("3 — диалоги")
            print("4 — выйти из аккаунта")
            print("5 — открыть серверный диалог")
            print("0 — закрыть программу")

            action = input("Выбери действие: ").strip()

            if action == "0":
                print("До встречи!")
                return

            if action not in ("1", "2", "3", "4", "5"):
                print("Выбери 1, 2, 3, 4, 5 или 0.")
                continue

            if action == "3":
                if access_token is None or current_account_id is None:
                    print("Сначала войди в аккаунт.")
                    continue

                try:
                    dialogs = await asyncio.to_thread(
                        run_network_storage,
                        get_network_dialogs,
                        current_account_id,
                    )
                    pinned_ids = await asyncio.to_thread(
                        run_network_storage, get_pinned_dialog_ids,
                        current_account_id,
                    )
                except sqlite3.Error:
                    print("Не удалось загрузить диалоги.")
                    continue

                if not dialogs:
                    print(
                        "Сохранённых серверных диалогов пока нет. "
                        "Открой диалог через пункт 5."
                    )
                    continue

                print("\n=== Серверные диалоги ===")

                for number, (saved_chat_id, peer_id, peer_name) in enumerate(
                    dialogs,
                    start=1,
                ):
                    print(
                        f"{number}. {peer_name or peer_id} (ID: {peer_id}) "
                        f"| диалог {saved_chat_id}"
                        f"{' [закреплён]' if saved_chat_id in pinned_ids else ''}"
                    )

                choice = input(
                    "Номер, /pin номер, /unpin номер, /rename номер или Enter: "
                ).strip()

                if not choice:
                    continue

                command = choice.split(maxsplit=1)
                if command[0] in ("/pin", "/unpin"):
                    try:
                        if len(command) != 2:
                            raise ValueError
                        index = int(command[1]) - 1
                        if not 0 <= index < len(dialogs):
                            raise ValueError
                    except ValueError:
                        print("Укажи номер из списка: /pin 1 или /unpin 1.")
                        continue

                    try:
                        await asyncio.to_thread(
                            run_network_storage, set_dialog_pinned,
                            current_account_id, dialogs[index][0],
                            command[0] == "/pin",
                        )
                    except (sqlite3.Error, ValueError):
                        print("Не удалось изменить закрепление.")
                    else:
                        print("Диалог закреплён." if command[0] == "/pin" else "Диалог откреплён.")
                        print("Открой пункт 3 снова для обновления списка.")
                    continue

                try:
                    renaming = choice.startswith("/rename ")
                    index = int(choice[len("/rename "):] if renaming else choice) - 1
                except ValueError:
                    print("Введи номер диалога.")
                    continue

                if not 0 <= index < len(dialogs):
                    print("Такого номера нет.")
                    continue

                saved_chat_id, peer_id, peer_name = dialogs[index]

                if renaming:
                    new_name = input("Новое имя собеседника (Enter — отмена): ").strip()
                    if new_name:
                        try:
                            await asyncio.to_thread(
                                run_network_storage, rename_network_dialog,
                                current_account_id, saved_chat_id, new_name,
                            )
                            print("Имя собеседника изменено.")
                        except ValueError as error:
                            print(error)
                        except sqlite3.Error:
                            print("Не удалось сохранить имя.")
                    continue

                try:
                    actual_chat_id = await create_direct_chat(
                        session,
                        access_token,
                        peer_id,
                    )

                    if actual_chat_id is None:
                        continue

                    if actual_chat_id != saved_chat_id:
                        print(
                            "Сервер вернул другой ID диалога. "
                            "Открытие остановлено, чтобы не смешать историю."
                        )
                        continue

                    await open_network_chat(
                        session,
                        access_token,
                        current_account_id,
                        saved_chat_id,
                        peer_name or peer_id, peer_id,
                    )

                except asyncio.TimeoutError:
                    print("Сервер не ответил вовремя.")
                except aiohttp.ClientError:
                    print("Не удалось подключиться к серверу.")
                except ValueError:
                    print("Сервер вернул некорректные данные.")
                except (EOFError, KeyboardInterrupt):
                    print("\nВыход из переписки.")

                continue

            if action == "4":
                if current_username is None:
                    print("Вход ещё не выполнен.")
                else:
                    current_username = None
                    access_token = None
                    current_account_id = None
                    print("Ты вышел из аккаунта.")
                continue

            if action == "2" and current_username is not None:
                print("Сначала выйди из текущего аккаунта через пункт 4.")
                continue

            if action == "5":
                if access_token is None:
                    print("Сначала войди в аккаунт.")
                    continue

                peer_id = input("Логин или ID собеседника: ").strip()

                if not peer_id:
                    print("Введите логин или ID.")
                    continue

                if peer_id == current_account_id:
                    print("Выбери другого пользователя.")
                    continue

                try:
                    contact = peer_id
                    try:
                        peer_id = await find_peer(session, access_token, contact)
                    except ValueError:
                        print("Проверьте логин или ID.")
                        continue
                    if not peer_id:
                        continue
                    chat_id = await create_direct_chat(
                        session,
                        access_token,
                        peer_id,
                    )

                    if chat_id is not None:
                        try:
                            await asyncio.to_thread(
                                run_network_storage,
                                save_network_dialog,
                                current_account_id,
                                chat_id,
                                peer_id,
                            )
                        except (sqlite3.Error, ValueError):
                            print(
                                "Не удалось сохранить связь диалога "
                                "с собеседником."
                            )
                            continue

                        dialogs = await asyncio.to_thread(
                            run_network_storage, get_network_dialogs, current_account_id,
                        )
                        peer_name = next(name for cid, _, name in dialogs if cid == chat_id)
                        if not peer_name:
                            peer_name = contact
                            if contact != peer_id:
                                await asyncio.to_thread(
                                    run_network_storage, rename_network_dialog,
                                    current_account_id, chat_id, contact,
                                )

                        print(
                            f"Серверный диалог открыт. chat_id: {chat_id}"
                        )

                        await open_network_chat(
                            session,
                            access_token,
                            current_account_id,
                            chat_id,
                            peer_name or peer_id, peer_id,
                        )

                except sqlite3.Error:
                    print("Не удалось загрузить данные диалога.")

                except asyncio.TimeoutError:
                    print("Сервер не ответил за 10 секунд.")

                except (EOFError, KeyboardInterrupt):
                    print("\nВыход из переписки.")

                except aiohttp.ClientError:
                    print("Не удалось выполнить запрос к серверу.")

                except ValueError:
                    print("Сервер вернул некорректный JSON.")

                continue

            username = input("Логин: ").strip()
            password = getpass("Пароль: ")

            if not username or not password:
                print("Логин и пароль не могут быть пустыми.")
                continue

            try:
                if action == "1":
                    if not await register(session, username, password):
                        continue

                if action in ("1", "2"):
                    candidate_token = await login(
                        session, username, password
                    )

                    if candidate_token is None:
                        continue

                    user_info = await check_access(
                        session, candidate_token
                    )

                    if user_info is None:
                        print("Не удалось подтвердить доступ.")
                        continue

                    try:
                        bundle = publication(DB_PATH, user_info["account_id"])
                    except (ValueError, sqlite3.Error):
                        print("Не удалось открыть ключи профиля Windows.")
                        continue
                    if not await publish(session, candidate_token, bundle):
                        continue
                    current_username = user_info["login"]
                    current_account_id = user_info["account_id"]
                    access_token = candidate_token

                    print(f"Текущий аккаунт: {current_username}")
                    print(f"ID аккаунта: {current_account_id}")

            except asyncio.TimeoutError:
                print("Сервер не ответил за 10 секунд.")

            except aiohttp.ClientError as error:
                print("Ошибка соединения:", error)

            except ValueError:
                print("Сервер вернул некорректный JSON.")


if __name__ == "__main__":
    asyncio.run(main())
