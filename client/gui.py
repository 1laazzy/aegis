"""Native Windows interface for Aegis."""
import asyncio
import re
import sqlite3
from contextlib import closing
from datetime import datetime
import api
import storage
import tkinter as tk
from tkinter import messagebox, ttk

from cryptography.exceptions import InvalidSignature

import network_chat as messages
from gui_service import Client
from secure import MAX_BYTES, fingerprint, public_card


BG, PANEL, CARD = "#10191E", "#17252B", "#263940"
FG, MUTED, ACCENT, ERROR = "#f3f5ff", "#9CB2B7", "#66E1C0", "#ffacb8"
FONT = "Segoe UI"


def label(parent, text="", color=FG, size=11, bold=False, bg=BG, **kwargs):
    return tk.Label(parent, text=text, bg=bg, fg=color,
                    font=(FONT, size, "bold" if bold else "normal"), **kwargs)


def button(parent, text, action, primary=False):
    return tk.Button(parent, text=text, command=action, relief="flat", borderwidth=0,
                     font=(FONT, 10, "bold"), padx=14, pady=8, cursor="hand2",
                     bg=ACCENT if primary else CARD, fg=BG if primary else FG,
                     disabledforeground=MUTED, activebackground="#91EBD4", activeforeground=BG)


def entry(parent, variable, **kwargs):
    return tk.Entry(parent, textvariable=variable, bg=CARD, fg=FG, insertbackground=FG,
                    relief="flat", highlightthickness=1, highlightbackground=CARD,
                    highlightcolor=ACCENT, font=(FONT, 12), **kwargs)


class App:
    def __init__(self, root):
        self.root = root
        root.title("Aegis")
        root.geometry("1100x740")
        root.minsize(900, 650)
        root.configure(bg=BG)
        root.protocol("WM_DELETE_WINDOW", self.close)
        self.loop = asyncio.new_event_loop()
        self.client = Client()
        self.jobs = set()
        self.current = None
        self.connection = None
        self.chat_setup = None
        self.closing = False
        self.screen = None
        self.host_task = None
        self.login_screen()
        self.tick()

    def tick(self):
        if self.closing:
            return
        self.loop.call_soon(self.loop.stop)
        self.loop.run_forever()
        self.root.after(16, self.tick)

    def start(self, coroutine, done=None, failed=None):
        task = self.loop.create_task(coroutine)
        self.jobs.add(task)

        def finish(job):
            self.jobs.discard(job)
            if job.cancelled() or self.closing:
                return
            try:
                result = job.result()
            except Exception as exc:
                (failed or self.show_error)(exc)
            else:
                if done:
                    done(result)

        task.add_done_callback(finish)
        return task

    def show_error(self, exc):
        if isinstance(exc, ValueError):
            text = str(exc)
        elif isinstance(exc, InvalidSignature):
            text = "Подпись ключа собеседника не прошла проверку."
        else:
            text = "Операция не удалась. Проверьте соединение и доступ к локальной базе."
        self.notice.set(text)

    def clear(self):
        if self.screen:
            self.screen.destroy()
        self.notice = tk.StringVar()
        self.screen = tk.Frame(self.root, bg=BG)
        self.screen.pack(fill="both", expand=True)

    def login_screen(self):
        self.clear()
        form = tk.Frame(self.screen, bg=PANEL, padx=34, pady=28)
        form.place(relx=.5, rely=.5, anchor="center", width=490)
        badge = tk.Canvas(form, width=52, height=56, bg=PANEL, highlightthickness=0)
        badge.pack(anchor="w")
        badge.create_polygon(26,2,49,10,46,35,38,45,26,54,14,45,6,35,3,10,fill=ACCENT)
        badge.create_line(14,35,26,14,38,35,fill=BG,width=5,joinstyle="round")
        badge.create_oval(23,29,29,35,fill=BG,outline="")
        label(form, "Aegis Messenger", size=25, bold=True, bg=PANEL).pack(anchor="w", pady=(8, 20))
        username, password, selected = tk.StringVar(), tk.StringVar(), tk.StringVar()
        controls = []
        for title, variable, mask in (("Логин", username, ""), ("Пароль", password, "•")):
            label(form, title, MUTED, bg=PANEL).pack(anchor="w")
            field = entry(form, variable, show=mask)
            field.pack(fill="x", ipady=7, pady=(4, 12))
            controls.append(field)
        label(form, "Сервер", MUTED, bg=PANEL).pack(anchor="w")
        servers = ttk.Combobox(form, textvariable=selected, state="readonly", font=(FONT, 11))
        servers.pack(fill="x", pady=(4, 12))
        row = tk.Frame(form, bg=PANEL)
        row.pack(fill="x", pady=6)
        addresses = []

        def discover():
            refresh.configure(state="disabled")
            enter.configure(state="disabled")
            create.configure(state="disabled")
            self.notice.set("Ищу сервер Aegis…")

            def found(items):
                addresses[:] = items
                servers.configure(values=[f"{name} · {host}" if host else name for name, host in items])
                selected.set("")
                refresh.configure(state="normal")
                if items:
                    servers.current(0)
                    enter.configure(state="normal")
                    create.configure(state="normal")
                    self.notice.set("")
                else:
                    self.notice.set("Сервер не найден. Запустите Aegis и обновите список.")

            def failed(exc):
                refresh.configure(state="normal")
                self.show_error(exc)

            self.start(self.client.servers(), found, failed)

        async def host():
            from launch import start_server
            await start_server()

        def start_host():
            if self.host_task is None or self.host_task.done():
                self.host_task = self.start(host())
            self.notice.set("Запускаю сервер на этом компьютере…")
            self.root.after(1400, lambda: discover() if form.winfo_exists() else None)

        def submit(register=False):
            index = servers.current()
            name, secret = username.get().strip(), password.get()
            if index < 0 or enter["state"] == "disabled":
                return
            if re.fullmatch(r"[a-zA-Z0-9_]{3,32}", name) is None or not secret:
                self.notice.set("Введите логин (3–32 латинских буквы, цифры или _) и пароль.")
                return
            if register and not 8 <= len(secret) <= 128:
                self.notice.set("Пароль должен содержать от 8 до 128 символов.")
                return
            for control in (enter, create, refresh):
                control.configure(state="disabled")
            self.notice.set("Подключаюсь…")

            def failed(exc):
                for control in (enter, create, refresh):
                    control.configure(state="normal")
                self.show_error(exc)

            def authenticated(account):
                password.set("")
                self.chat_screen(account)

            self.start(self.client.login(name, secret, register, addresses[index][1]), authenticated, failed)

        enter = button(row, "Войти", submit, True)
        create = button(row, "Создать аккаунт", lambda: submit(True))
        refresh = button(row, "Обновить", discover)
        for control in (enter, create, refresh):
            control.pack(side="left", padx=(0, 6))
        button(form, "Запустить свой сервер", start_host).pack(fill="x", pady=(6, 0))
        label(form, color=ACCENT, bg=PANEL, textvariable=self.notice, wraplength=372,
              justify="left", anchor="w").pack(fill="x", pady=(8, 0))
        for control in controls:
            control.bind("<Return>", lambda event: submit())
        controls[0].focus_set()
        discover()

    def chat_screen(self, account):
        self.clear()
        self.account_id = account["account_id"]
        with closing(sqlite3.connect(storage.DB_PATH)) as db, db:
            db.execute("CREATE TABLE IF NOT EXISTS preferences(account TEXT PRIMARY KEY, size INTEGER, enter_send INTEGER)")
            prefs = db.execute("SELECT size, enter_send FROM preferences WHERE account=?", (self.account_id,)).fetchone()
        self.font_size, self.enter_send = prefs or (12, True)
        sidebar = tk.Frame(self.screen, bg=PANEL, width=260, padx=16, pady=18)
        sidebar.pack(side="left", fill="y")
        sidebar.pack_propagate(False)
        label(sidebar, "AEGIS", ACCENT, 17, True, PANEL).pack(anchor="w")
        self.profile = tk.StringVar(value="@" + account["login"])
        label(sidebar, color=FG, size=11, bg=PANEL, textvariable=self.profile, wraplength=220).pack(anchor="w", pady=(3, 18))
        button(sidebar, "+ Новый диалог", self.go_home, True).pack(fill="x")
        button(sidebar, "Создать приглашение", self.invite).pack(fill="x", pady=(6, 0))
        label(sidebar, "Диалоги", MUTED, 10, True, PANEL).pack(anchor="w", pady=(22, 7))
        self.dialogs = tk.Listbox(sidebar, bg=PANEL, fg=FG, selectbackground=CARD, selectforeground=FG,
                                  relief="flat", highlightthickness=0, font=(FONT, 12), activestyle="none",
                                  exportselection=False)
        self.dialogs.pack(fill="both", expand=True)
        self.dialogs.bind("<<ListboxSelect>>", self.pick_dialog)
        button(sidebar, "Настройки", self.settings).pack(fill="x")
        button(sidebar, "Выйти", self.logout).pack(fill="x", pady=(10, 0))

        area = tk.Frame(self.screen, bg=BG, padx=22, pady=16)
        area.pack(side="left", fill="both", expand=True)
        self.state = tk.StringVar()
        label(area, color=MUTED, textvariable=self.state).pack(side="bottom", anchor="w", pady=(5, 0))
        label(area, color=ERROR, textvariable=self.notice, wraplength=515, justify="left").pack(side="bottom", anchor="w")
        self.home = tk.Frame(area, bg=BG)
        card = tk.Frame(self.home, bg=PANEL, padx=28, pady=26)
        card.pack(fill="x", padx=12, pady=(42, 0))
        label(card, "Сообщения", size=22, bold=True, bg=PANEL).pack(anchor="w")
        label(card, "Юзернейм или код приглашения", color=MUTED, bg=PANEL).pack(anchor="w", pady=(16, 5))
        self.contact_query = tk.StringVar()
        self.contact_field = entry(card, self.contact_query)
        self.contact_field.pack(fill="x", ipady=8)
        self.contact_field.bind("<Return>", self.find_contact)
        self.contact_button = button(card, "Открыть чат", self.find_contact, True)
        self.contact_button.pack(anchor="e", pady=(12, 0))
        self.chat_view = tk.Frame(area, bg=BG)
        heading = tk.Frame(self.chat_view, bg=BG)
        heading.pack(fill="x")
        button(heading, "На главную", self.go_home).pack(side="left", padx=(0, 8))
        self.title = label(heading, "Сообщения", size=17, bold=True)
        self.title.configure(wraplength=180, justify="left")
        self.title.pack(side="left", anchor="w")
        self.keys = button(heading, "Ключи", self.show_keys)
        self.keys.pack(side="right")
        self.reconnect = button(heading, "Подключить", self.reopen)
        self.reconnect.pack(side="right", padx=(0, 6))
        self.delete_button = button(heading, "Удалить у себя", self.delete_dialog)
        self.delete_button.pack(side="right", padx=(0, 6))
        self.search = tk.StringVar()
        search_row = tk.Frame(self.chat_view, bg=BG)
        search_row.pack(fill="x", pady=(10, 10))
        label(search_row, "Поиск в чате", MUTED).pack(side="left", padx=(0, 12))
        entry(search_row, self.search).pack(side="left", fill="x", expand=True, ipady=4)
        button(search_row, "Сбросить", lambda: self.search.set("")).pack(side="left", padx=(6, 0))
        self.search.trace_add("write", self.schedule_search)
        self.search_timer = None
        self.history_job = None

        history = tk.Frame(self.chat_view, bg=PANEL)
        history.pack(fill="both", expand=True)
        scrollbar = ttk.Scrollbar(history)
        scrollbar.pack(side="right", fill="y")
        self.history = tk.Text(history, bg=PANEL, fg=FG, padx=16, pady=14, wrap="word",
                               font=(FONT, self.font_size), relief="flat", highlightthickness=0,
                               state="disabled", yscrollcommand=scrollbar.set)
        self.history.configure(height=4, width=20)
        self.history.pack(fill="both", expand=True)
        scrollbar.configure(command=self.history.yview)
        for tag, align, color in (("self", "right", ACCENT), ("meta", "left", MUTED)):
            self.history.tag_configure(tag, foreground=color, justify=align, font=(FONT, 9), spacing1=14)
        self.history.tag_configure("out", justify="right", background="#194F46", spacing1=6, spacing3=6, lmargin1=80, lmargin2=80)
        self.history.tag_configure("in", background=CARD, spacing1=6, spacing3=6, rmargin=80)
        self.history.tag_configure("empty", justify="center", foreground=MUTED, spacing1=95)
        composer = tk.Frame(self.chat_view, bg=BG)
        composer.pack(fill="x", pady=(8, 0))
        self.draft = tk.StringVar()
        self.field = entry(composer, self.draft)
        self.field.pack(side="left", fill="x", expand=True, ipady=8)
        self.field.bind("<Return>", lambda _event: self.send() if self.enter_send else "break")
        self.send_button = button(composer, "Отправить", self.send, True)
        self.send_button.pack(side="left", padx=6)
        self.retry_button = button(composer, "Повторить", self.retry)
        self.retry_button.pack(side="left")
        self.items = []
        self.unread = set()
        self.drafts = {}
        self.contact_job = None
        self.selected = None
        self.deleting = False
        self.dialog_job = None
        self.outgoing_job = None
        self.go_home()
        self.refresh_dialogs()
        self.poll_timer = self.root.after(6000, self.poll_dialogs)
        self.start_inbox()

    def poll_dialogs(self):
        if self.client.account:
            self.refresh_dialogs()
            self.poll_timer = self.root.after(6000, self.poll_dialogs)

    def settings(self):
        win = tk.Toplevel(self.root, bg=PANEL, padx=28, pady=24)
        win.title("Настройки Aegis")
        win.transient(self.root)
        win.grab_set()
        win.resizable(False, False)
        label(win, "Настройки аккаунта", FG, 19, True, PANEL).pack(anchor="w")
        label(win, api.SERVER_URL, MUTED, 10, bg=PANEL).pack(anchor="w", pady=(2, 12))
        login = tk.StringVar(value=self.client.account["login"])
        password = tk.StringVar()
        size = tk.IntVar(value=self.font_size)
        enter_send = tk.BooleanVar(value=self.enter_send)
        for caption, variable, mask in (("Никнейм и логин", login, ""), ("Пароль для смены логина", password, "•")):
            label(win, caption, MUTED, 10, bg=PANEL).pack(anchor="w", pady=(10, 4))
            entry(win, variable, show=mask, width=34).pack(fill="x", ipady=7)
        label(win, "Размер текста в чате", MUTED, 10, bg=PANEL).pack(anchor="w", pady=(18, 0))
        tk.Scale(win, variable=size, from_=10, to=18, orient="horizontal", bg=PANEL, fg=FG,
                 troughcolor=CARD, activebackground=ACCENT, highlightthickness=0).pack(fill="x")
        tk.Checkbutton(win, text="Отправлять по Enter", variable=enter_send, bg=PANEL, fg=FG,
                       activebackground=PANEL, activeforeground=FG, selectcolor=CARD,
                       font=(FONT, 11)).pack(anchor="w", pady=10)
        error = tk.StringVar()
        label(win, color=ERROR, bg=PANEL, textvariable=error, wraplength=360).pack(anchor="w")

        def failed(exc):
            if win.winfo_exists():
                error.set(str(exc) if isinstance(exc, ValueError) else "Проверьте соединение с сервером.")
                save_button.configure(state="normal")

        def saved(name):
            self.profile.set("@" + name)
            with closing(sqlite3.connect(storage.DB_PATH)) as db, db:
                db.execute("INSERT OR REPLACE INTO preferences VALUES (?, ?, ?)",
                           (self.account_id, size.get(), enter_send.get()))
            self.font_size, self.enter_send = size.get(), enter_send.get()
            self.history.configure(font=(FONT, self.font_size))
            win.destroy()

        def save():
            name = login.get().strip().removeprefix("@")
            if name == self.client.account["login"]:
                saved(name)
                return
            if not re.fullmatch(r"[a-zA-Z0-9_]{3,32}", name) or not password.get():
                error.set("Введите логин (3–32 латинских буквы, цифры или _) и текущий пароль.")
                return
            save_button.configure(state="disabled")
            self.start(self.client.rename(name, password.get()), saved, failed)
            password.set("")

        save_button = button(win, "Сохранить", save, True)
        save_button.pack(fill="x", pady=(8, 0))

        visible = tk.BooleanVar()
        privacy_error = tk.StringVar()

        def loaded(result):
            if win.winfo_exists():
                visible.set(result["discoverable"])
                toggle.configure(state="normal")
                privacy_error.set("")

        def privacy_failed(exc):
            if win.winfo_exists():
                privacy_error.set(str(exc) if isinstance(exc, ValueError) else "Ошибка соединения.")

        def change_visibility():
            toggle.configure(state="disabled")
            selected = visible.get()

            def rejected(exc):
                if win.winfo_exists():
                    visible.set(not selected)
                    toggle.configure(state="normal")
                privacy_failed(exc)

            self.start(self.client.privacy_request("PATCH", "/account/privacy",
                                                   json={"discoverable": selected}), loaded, rejected)

        toggle = tk.Checkbutton(win, text="Находить меня по логину", bg=PANEL, fg=FG,
                                activebackground=PANEL, activeforeground=FG, selectcolor=CARD,
                                font=(FONT, 11), variable=visible, command=change_visibility,
                                state="disabled")
        toggle.pack(anchor="w", pady=(16, 0))
        label(win, color=ERROR, bg=PANEL, textvariable=privacy_error, wraplength=360).pack(anchor="w")
        self.start(self.client.privacy_request("GET", "/account/privacy"), loaded, privacy_failed)

    def start_inbox(self):
        screen = self.screen

        def connection_changed(online):
            if self.screen is not screen:
                return
            self.update_chat_status()
            if online:
                self.refresh_dialogs()

        def message_changed(chat, incoming):
            if self.screen is not screen:
                return
            if self.current and self.current.chat == chat:
                self.refresh_history()
            elif incoming:
                self.unread.add(chat)
                self.refresh_dialogs()

        def notice(text):
            if self.screen is screen:
                self.notice.set(text)

        def disconnected(exc):
            if self.screen is screen:
                self.show_error(exc)

        self.connection = self.start(self.client.listen(connection_changed, message_changed, notice),
                                     failed=disconnected)

    def update_chat_status(self):
        socket = self.client.socket
        online = bool(socket and not socket.closed)
        ready = bool(online and self.current and self.current.channel)
        if ready:
            self.state.set("Подключено · сквозное шифрование")
        elif online and self.current:
            self.state.set("Проверяю ключ собеседника…")
        elif online:
            self.state.set("Приём сообщений работает")
        else:
            self.state.set("Нет соединения с сервером")
        self.set_online(ready)

    def set_online(self, online):
        writable = online and not self.deleting
        self.send_button.configure(state="normal" if writable else "disabled")
        self.retry_button.configure(state="normal" if writable else "disabled")
        self.keys.configure(state="normal" if online else "disabled")
        self.reconnect.configure(state="normal" if self.current and not online and not self.deleting else "disabled")
        self.delete_button.configure(state="normal" if self.current and not self.deleting else "disabled")
        self.field.configure(state="normal" if self.current and not self.deleting else "disabled")

    def refresh_dialogs(self):
        screen = self.screen
        if self.dialog_job and not self.dialog_job.done():
            self.dialog_job.cancel()

        def update(items):
            if screen is not self.screen:
                return
            self.items = items
            self.dialogs.delete(0, "end")
            for index, (chat, peer, name) in enumerate(items):
                marker = "● " if chat in self.unread else "  "
                self.dialogs.insert("end", marker + "@" + (name or peer))
                if self.selected and chat == self.selected[0]:
                    self.dialogs.selection_set(index)
                    if self.selected[1] == peer and self.selected[2] != name:
                        self.selected = (chat, peer, name)
                        self.title.configure(text="@" + name)
                        self.refresh_history()

        self.dialog_job = self.start(self.client.dialogs(), update)

    def delete_dialog(self):
        if self.current is None or self.deleting:
            return
        if self.outgoing_job and not self.outgoing_job.done():
            self.notice.set("Дождитесь окончания отправки.")
            return
        if not messagebox.askyesno(
            "Удалить чат у себя?",
            "История и неотправленные сообщения будут удалены на этом устройстве. "
            "У собеседника чат останется. Новое входящее вернёт диалог в список.",
            parent=self.root,
        ):
            return
        chat = self.current.chat
        screen = self.screen
        self.deleting = True
        self.update_chat_status()

        def deleted(_result):
            if self.screen is not screen:
                return
            self.deleting = False
            self.unread.discard(chat)
            self.drafts.pop(chat, None)
            if self.current and self.current.chat == chat:
                self.current = self.selected = None
                self.draft.set("")
                self.go_home()
            self.update_chat_status()
            self.notice.set("Чат удалён у вас на этом устройстве.")
            self.refresh_dialogs()

        def failed(exc):
            if self.screen is screen:
                self.deleting = False
                self.update_chat_status()
                self.show_error(exc)

        self.start(self.client.delete_dialog(chat), deleted, failed)

    def invite(self):
        screen = self.screen
        if not messagebox.askokcancel("Создать приглашение",
                                      "Код действует 24 часа. Создание нового кода отменит предыдущий.",
                                      parent=self.root):
            return

        def created(result):
            if screen is self.screen:
                self.root.clipboard_clear()
                self.root.clipboard_append(result["code"])
                self.notice.set("Код скопирован. Передайте его собеседнику для добавления диалога.")

        self.start(self.client.privacy_request("POST", "/invites", status=201), created)

    def find_contact(self, _event=None):
        if self.contact_job and not self.contact_job.done():
            return "break"
        name = self.contact_query.get().strip()
        if not name:
            self.notice.set("Введите юзернейм или код приглашения.")
            return "break"
        screen = self.screen
        self.notice.set("")
        self.contact_button.configure(state="disabled")

        def added(item):
            if screen is self.screen:
                self.contact_button.configure(state="normal")
                if self.current is None:
                    self.contact_query.set("")
                    self.open_dialog(item)
                self.refresh_dialogs()

        def failed(exc):
            if screen is self.screen:
                self.contact_button.configure(state="normal")
                self.show_error(exc)

        self.contact_job = self.start(self.client.add_dialog(name), added, failed)
        return "break"

    def pick_dialog(self, _event):
        indices = self.dialogs.curselection()
        if indices and self.items[indices[0]] != self.selected:
            self.open_dialog(self.items[indices[0]])

    def reopen(self):
        if self.connection is None or self.connection.done():
            self.start_inbox()
        if self.selected:
            self.open_dialog(self.selected)

    def go_home(self):
        if self.current:
            self.drafts[self.current.chat] = self.draft.get()
        for job in (self.chat_setup, self.history_job):
            if job:
                job.cancel()
        if self.search_timer:
            self.root.after_cancel(self.search_timer)
            self.search_timer = None
        self.current = self.selected = None
        self.dialogs.selection_clear(0, "end")
        self.chat_view.pack_forget()
        self.home.pack(fill="both", expand=True)
        self.notice.set("")
        self.update_chat_status()
        self.contact_field.focus_set()

    def open_dialog(self, item):
        if self.chat_setup:
            self.chat_setup.cancel()
        old_id = self.selected[0] if self.selected else None
        if old_id is not None:
            self.drafts[old_id] = self.draft.get()
        self.selected = item
        chat, peer, name = item
        was_unread = chat in self.unread
        self.unread.discard(chat)
        conv = self.current = self.client.conversation(chat, peer)
        if old_id != chat:
            self.draft.set(self.drafts.get(chat, ""))
            self.search.set("")
        self.home.pack_forget()
        self.chat_view.pack(fill="both", expand=True)
        self.title.configure(text="@" + (name or peer))
        self.notice.set("")
        self.render_history([])
        self.update_chat_status()
        self.refresh_history()
        if was_unread:
            self.refresh_dialogs()

        def ready(_channel):
            if self.current is conv:
                self.update_chat_status()

        def failed(exc):
            if self.current is conv:
                self.state.set("Диалог недоступен")
                self.show_error(exc)

        self.chat_setup = self.start(conv.prepare(), ready, failed)

    def schedule_search(self, *_):
        if self.search_timer:
            self.root.after_cancel(self.search_timer)
        def run_search():
            self.search_timer = None
            self.refresh_history()

        self.search_timer = self.root.after(220, run_search)

    def refresh_history(self):
        conv = self.current
        if not conv:
            return
        if self.history_job and not self.history_job.done():
            self.history_job.cancel()
        query = self.search.get().strip()
        operation = messages.load_search_results if query else messages.load_network_history
        args = (conv.account, conv.chat, query) if query else (conv.account, conv.chat)

        def render(rows):
            if self.current is conv and self.search.get().strip() == query:
                self.render_history(rows)

        self.history_job = self.start(asyncio.to_thread(operation, *args), render)

    def render_history(self, rows):
        self.history.configure(state="normal")
        follow = self.history.yview()[1] >= .99
        start = self.history.yview()[0]
        self.history.delete("1.0", "end")
        statuses = {"pending": "ожидает отправки", "accepted": "принято сервером", "delivered": "доставлено"}
        if not rows:
            if self.current is None:
                text = "Выберите диалог или начните переписку по логину"
            else:
                text = "Совпадений нет" if self.search.get().strip() else "В локальной истории пока нет сообщений"
            self.history.insert("end", text, "meta")
        for sender, text, when, status in rows:
            mine = sender == self.current.account
            author = "Вы" if mine else (self.selected[2] or self.selected[1])
            detail = f" · {statuses[status]}" if mine and status in statuses else ""
            when = datetime.fromisoformat(when + "+00:00").astimezone().strftime("%d.%m  %H:%M")
            self.history.insert("end", f"{author}   {when}{detail}\n", "self" if mine else "meta")
            self.history.insert("end", "  " + text + "  \n", "out" if mine else "in")
        self.history.configure(state="disabled")
        if follow:
            self.history.see("end")
        else:
            self.history.yview_moveto(start)

    def send(self):
        conv = self.current
        text = self.draft.get().strip()
        if not conv or self.send_button["state"] == "disabled" or not text:
            return "break"
        if self.outgoing_job and not self.outgoing_job.done():
            return "break"
        if len(text.encode()) > MAX_BYTES:
            self.notice.set(f"Сообщение должно занимать до {MAX_BYTES} байт UTF-8.")
            return "break"
        self.send_button.configure(state="disabled")
        self.notice.set("")

        def finished(sent):
            if self.drafts.get(conv.chat, "").strip() == text:
                self.drafts.pop(conv.chat, None)
            if self.current is conv:
                if self.draft.get().strip() == text:
                    self.draft.set("")
                self.set_online(bool(conv.socket and not conv.socket.closed))
                self.refresh_history()
                if not sent:
                    self.notice.set("Сообщение сохранено. Подключитесь и нажмите «Повторить».")

        def failed(exc):
            if self.current is conv:
                self.set_online(bool(conv.socket and not conv.socket.closed))
                self.show_error(exc)

        self.outgoing_job = self.start(conv.send(text), finished, failed)
        return "break"

    def retry(self):
        conv = self.current
        if self.outgoing_job and not self.outgoing_job.done():
            return
        self.retry_button.configure(state="disabled")

        def finished(count):
            if self.current is conv:
                self.set_online(bool(conv.socket and not conv.socket.closed))
                self.notice.set(f"Отправлено повторно: {count}" if count else "Нет сообщений для повтора.")

        def failed(exc):
            if self.current is conv:
                self.set_online(bool(conv.socket and not conv.socket.closed))
                self.show_error(exc)

        self.outgoing_job = self.start(conv.retry(), finished, failed)

    def show_keys(self):
        channel = self.current.channel
        own = fingerprint(public_card(channel.signing, channel.kem))
        remote = fingerprint(channel.remote)
        messagebox.showinfo("Отпечатки ключей",
                            f"Ваш ключ\n{own}\n\nКлюч собеседника\n{remote}\n\n"
                            "Сверьте отпечатки по независимому каналу.", parent=self.root)

    def logout(self):
        self.root.after_cancel(self.poll_timer)
        self.current = None
        if self.connection:
            self.connection.cancel()
        if self.chat_setup:
            self.chat_setup.cancel()
        if self.history_job:
            self.history_job.cancel()
        if self.search_timer:
            self.root.after_cancel(self.search_timer)
        self.client.account = self.client.token = None
        self.login_screen()

    def close(self):
        self.closing = True
        tasks = list(self.jobs)
        for task in tasks:
            task.cancel()

        async def shutdown():
            await asyncio.gather(*tasks, return_exceptions=True)
            if self.client.session:
                await self.client.session.close()

        self.loop.run_until_complete(shutdown())
        self.loop.close()
        self.root.destroy()


def main():
    root = tk.Tk()
    App(root)
    root.mainloop()
