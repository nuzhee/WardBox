# Documentation references:
# CustomTkinter: https://customtkinter.tomschimansky.com/documentation/
# datetime: https://docs.python.org/3.12/library/datetime.html
# pathlib: https://docs.python.org/3.12/library/pathlib.html
# secrets: https://docs.python.org/3.12/library/secrets.html
# shutil: https://docs.python.org/3.12/library/shutil.html
# string: https://docs.python.org/3.12/library/string.html
# tkinter: https://docs.python.org/3.12/library/tkinter.html
# urllib.parse: https://docs.python.org/3.12/library/urllib.parse.html
# uuid: https://docs.python.org/3.12/library/uuid.html
# webbrowser: https://docs.python.org/3.12/library/webbrowser.html

from datetime import date
from pathlib import Path
import secrets
import shutil
import string
import tkinter as tk
from tkinter import filedialog, messagebox
from urllib.parse import urlsplit
from uuid import uuid4
import webbrowser

import customtkinter as ctk

from vault import MIN_MASTER_PASSWORD_LENGTH, Vault, VaultError


VAULT_PATH = Path(__file__).resolve().with_name("vault.enc")
TITLE = "WardBox"
WHITE = "#ffffff"
BACKGROUND = "#f6f8fa"
LINE = "#dce2e7"
INK = "#18222c"
MUTED = "#596573"
GREEN = "#158447"
GREEN_LIGHT = "#eaf8ef"
COLORS = ("#3478e0", "#229954", "#d34545", "#6252a3", "#168aa9")
FONT = "Segoe UI"
CORNER_RADIUS = 2


class PasswordManager(ctk.CTk):
    def __init__(self, vault_path: Path):
        ctk.set_appearance_mode("light")
        ctk.ThemeManager.theme["CTkScrollbar"]["corner_radius"] = CORNER_RADIUS
        super().__init__(fg_color=BACKGROUND)
        self.title(TITLE)
        self.geometry("1100x640")
        self.minsize(800, 510)
        self.vault_path = vault_path
        self.allow_create = True
        self.vault = None
        self.selected_index = None
        self.editing = False
        self.clipboard_seconds = 30
        self.clipboard_timer = None
        self.copied_value = None
        self.bind("<Control-f>", self._focus_search)
        self.protocol("WM_DELETE_WINDOW", self._close)
        self._show_unlock()

    def _clear_frame(self, frame):
        for child in frame.winfo_children():
            child.destroy()

    def _label(self, parent, text, size=14, color=INK, bold=False, **kwargs):
        weight = "bold" if bold else "normal"
        return ctk.CTkLabel(parent, text=text, text_color=color, font=(FONT, size, weight), **kwargs)

    def _button(self, parent, text, command, style="plain", width=90):
        colors = {
            "plain": (WHITE, BACKGROUND, INK, LINE),
            "primary": (GREEN, "#11743d", WHITE, GREEN),
            "green": (WHITE, GREEN_LIGHT, "#116b39", "#a9d5bb"),
            "danger": ("#fff5f5", "#fbe6e6", "#aa2929", "#e9c4c4"),
        }
        fill, hover, text_color, border = colors[style]
        return ctk.CTkButton(
            parent, text=text, command=command, width=width, height=34,
            font=(FONT, 14), corner_radius=CORNER_RADIUS, border_width=1,
            fg_color=fill, hover_color=hover, text_color=text_color, border_color=border,
        )

    def _entry(self, parent, **kwargs):
        return ctk.CTkEntry(
            parent, height=37, corner_radius=CORNER_RADIUS, border_width=1, border_color=LINE,
            fg_color=WHITE, text_color=INK, placeholder_text_color=MUTED,
            font=(FONT, 14), **kwargs,
        )

    def _show_unlock(self):
        self._clear_frame(self)
        panel = ctk.CTkFrame(self, fg_color=WHITE, border_width=1, border_color=LINE, corner_radius=CORNER_RADIUS)
        panel.place(relx=0.5, rely=0.5, anchor="center")
        self.creating = self.allow_create and not self.vault_path.exists()
        title = "Create Vault" if self.creating else "Unlock Vault"
        self._label(panel, title, 24, bold=True).pack(padx=30, pady=(24, 2))
        self._label(panel, self.vault_path.name, 13, MUTED).pack(pady=(0, 16))
        self.master_input = self._entry(panel, width=300, show="*", placeholder_text="Master password")
        self.master_input.pack(padx=26, pady=5)
        self.master_input.bind("<Return>", self._unlock)
        if self.creating:
            self._label(panel, f"At least {MIN_MASTER_PASSWORD_LENGTH} characters", 12, MUTED).pack()
            self.confirm_input = self._entry(panel, width=300, show="*", placeholder_text="Confirm master password")
            self.confirm_input.pack(padx=26, pady=5)
            self.confirm_input.bind("<Return>", self._unlock)
        action = "Create" if self.creating else "Unlock"
        self._button(panel, action, self._unlock, "primary").pack(fill="x", padx=26, pady=(10, 6))
        self._button(panel, "Open file (.enc)", self._choose_file).pack(fill="x", padx=26, pady=(0, 24))
        self.master_input.focus_set()

    def _unlock(self, _event=None):
        password = self.master_input.get()
        if not password.strip():
            return self._error("Enter your master password.")
        if self.creating and len(password) < MIN_MASTER_PASSWORD_LENGTH:
            return self._error(f"Master password must be at least {MIN_MASTER_PASSWORD_LENGTH} characters.")
        if self.creating and self.confirm_input.get() != password:
            return self._error("The master passwords do not match.")
        self.master_input.delete(0, "end")
        if self.creating:
            self.confirm_input.delete(0, "end")
        vault = Vault(self.vault_path)
        try:
            if self.creating:
                vault.create(password)
            else:
                vault.open(password)
        except VaultError as error:
            return self._error(str(error))
        except OSError:
            return self._error("Check that you can access the selected vault file.")
        self.vault = vault
        self.selected_index = 0 if vault.entries else None
        self._show_vault()

    def _choose_file(self):
        path = filedialog.askopenfilename(
            parent=self, title="Open Vault File",
            filetypes=[("Encrypted vault", "*.enc"), ("All files", "*.*")],
        )
        if path and self._can_leave_editor():
            self.vault_path = Path(path)
            self.allow_create = False
            self._lock()

    def _show_vault(self):
        self._clear_frame(self)
        shell = ctk.CTkFrame(self, fg_color=LINE, corner_radius=0)
        shell.pack(fill="both", expand=True)
        sidebar = ctk.CTkFrame(shell, width=345, fg_color=WHITE, corner_radius=0)
        sidebar.pack(side="left", fill="y", padx=(0, 1))
        sidebar.pack_propagate(False)
        self.detail = ctk.CTkFrame(shell, fg_color=BACKGROUND, corner_radius=0)
        self.detail.pack(side="left", fill="both", expand=True)

        toolbar = ctk.CTkFrame(sidebar, fg_color=BACKGROUND, corner_radius=0)
        toolbar.pack(fill="x", pady=(0, 1))
        self.search_text = tk.StringVar(master=self)
        self.search_input = self._entry(toolbar, textvariable=self.search_text)
        self.search_input.pack(side="left", fill="x", expand=True, padx=(16, 6), pady=18)
        self._button(toolbar, "+ Add", self._edit_new, "primary", 66).pack(side="right", padx=(6, 16))
        self.search_hint = self._label(toolbar, "Search by title or login...", 13, MUTED, fg_color=WHITE)
        self.search_hint.bind("<Button-1>", lambda _event: self.search_input.focus_set())
        self.search_input.bind("<FocusOut>", self._show_search_hint)
        self.search_input.bind("<FocusIn>", self._show_search_hint)
        self._show_search_hint()

        footer = ctk.CTkFrame(sidebar, fg_color=BACKGROUND, corner_radius=0)
        footer.pack(side="bottom", fill="x")
        self._button(footer, "Open file (.enc)", self._choose_file).pack(
            side="left", fill="x", expand=True, padx=(14, 6), pady=14
        )
        self._button(footer, "Settings", self._settings).pack(
            side="left", fill="x", expand=True, padx=(6, 14), pady=14
        )
        self.entry_list = ctk.CTkScrollableFrame(sidebar, fg_color=WHITE, corner_radius=0)
        self.entry_list.pack(fill="both", expand=True)
        self.search_text.trace_add("write", self._search_changed)
        self._refresh_entries()
        self._show_details()

    def _show_search_hint(self, _event=None):
        focused = self.focus_get() in self.search_input.winfo_children()
        if self.search_text.get() or focused:
            self.search_hint.place_forget()
        else:
            self.search_hint.place(in_=self.search_input, x=8, rely=0.5, anchor="w")

    def _search_changed(self, *_args):
        self._show_search_hint()
        self._refresh_entries()

    def _focus_search(self, _event=None):
        if self.vault is not None:
            self.search_input.focus_set()
            return "break"

    def _icon(self, parent, service, size, color):
        initial = service[:1].upper() or "+"
        return self._label(
            parent, initial, size // 2, WHITE, True, width=size, height=size,
            corner_radius=CORNER_RADIUS, fg_color=color,
        )

    def _refresh_entries(self):
        self._clear_frame(self.entry_list)
        query = self.search_text.get().strip().casefold()
        matches = 0
        for index, entry in enumerate(self.vault.entries):
            title = entry["service"]
            username = entry["username"]
            if query not in title.casefold() and query not in username.casefold():
                continue
            matches += 1
            selected = index == self.selected_index
            fill = GREEN if selected else WHITE
            row = ctk.CTkFrame(self.entry_list, fg_color=fill, corner_radius=0)
            row.pack(fill="x", pady=(0, 1))
            row.configure(cursor="hand2")
            icon = self._icon(row, title, 28, COLORS[index % len(COLORS)])
            icon.pack(side="left", padx=(10, 8), pady=5)
            labels = ctk.CTkFrame(row, fg_color=fill, corner_radius=0)
            labels.pack(side="left", fill="x", expand=True, padx=(0, 8), pady=5)
            name = self._label(
                labels, title, 13, WHITE if selected else INK, bold=True,
                height=17, anchor="w", wraplength=245, justify="left",
            )
            name.pack(fill="x")
            login = self._label(
                labels, username, 11, WHITE if selected else MUTED,
                height=16, anchor="w", wraplength=245, justify="left",
            )
            if username:
                login.pack(fill="x")
            for widget in (row, icon, labels, name, login):
                widget.bind("<Button-1>", lambda _event, i=index: self._select_entry(i))
        if not matches:
            message = "No matching entries" if query else "No entries yet"
            self._label(self.entry_list, message, 14, MUTED).pack(padx=14, pady=26)

    def _select_entry(self, index):
        if self._can_leave_editor():
            self.selected_index = index
            self._refresh_entries()
            self._show_details()

    def _detail_shell(self, title, subtitle="", favorite=False):
        self._clear_frame(self.detail)
        header = ctk.CTkFrame(self.detail, fg_color=WHITE, corner_radius=0)
        header.pack(fill="x", pady=(0, 1))
        if title:
            color = COLORS[(self.selected_index or 0) % len(COLORS)]
            self._icon(header, title, 52, color).pack(side="left", padx=(22, 14), pady=20)
        self._button(header, "Lock", self._request_lock, "green", 66).pack(side="right", padx=22, pady=20)
        heading = ctk.CTkFrame(header, fg_color=WHITE, corner_radius=0)
        heading.pack(side="left", fill="x", expand=True, padx=(0 if title else 22, 8))
        self._label(heading, title or "Vault", 22, bold=True, anchor="w", wraplength=410).pack(fill="x")
        if subtitle:
            self._label(heading, subtitle, 13, MUTED).pack(side="left", padx=(0, 8))
        if favorite:
            self._label(
                heading, "Favorite", 11, "#116b39", fg_color=GREEN_LIGHT, corner_radius=CORNER_RADIUS, width=62,
            ).pack(side="left")

        self.actions = ctk.CTkFrame(self.detail, fg_color=WHITE, corner_radius=0)
        self.actions.pack(side="bottom", fill="x")
        self.status = self._label(self.actions, "", 12, MUTED, anchor="w", wraplength=285, justify="left")
        self.status.pack(side="left", fill="x", expand=True, padx=20, pady=10)
        body = ctk.CTkScrollableFrame(self.detail, fg_color=BACKGROUND, corner_radius=0)
        body.pack(fill="both", expand=True, padx=(20, 12), pady=(16, 8))
        return body

    def _card(self, body, label):
        card = ctk.CTkFrame(body, fg_color=WHITE, corner_radius=CORNER_RADIUS, border_width=1, border_color=LINE)
        card.pack(fill="x", pady=(0, 12), padx=(1, 6))
        card.grid_columnconfigure(0, weight=1)
        self._label(card, label, 13, MUTED, anchor="w").grid(row=0, column=0, sticky="ew", padx=14, pady=(11, 0))
        return card

    def _show_details(self):
        self.editing = False
        if self.selected_index is None:
            body = self._detail_shell("")
            self._label(body, "Add an entry to get started.", 16, MUTED).pack(pady=40)
            return
        entry = self.vault.entries[self.selected_index]
        updated = entry.get("updated_at")
        if updated:
            try:
                updated_date = date.fromisoformat(updated)
                updated = f"Updated: {updated_date:%b} {updated_date.day}, {updated_date.year}"
            except ValueError:
                updated = ""
        body = self._detail_shell(entry["service"], updated or "", entry.get("favorite", False))

        login = self._card(body, "Login / Email")
        self._label(login, entry["username"] or "-", anchor="w", wraplength=350, justify="left").grid(
            row=1, column=0, sticky="ew", padx=14, pady=(0, 12)
        )
        copy_login = self._button(login, "Copy", lambda: self._copy(entry["username"], "Login"), width=65)
        copy_login.grid(row=0, column=1, rowspan=2, padx=14)
        if not entry["username"]:
            copy_login.configure(state="disabled")

        password = self._card(body, "Password")
        self.password_display = self._label(password, "\u2022" * 12, anchor="w", wraplength=310, justify="left")
        self.password_display.grid(row=1, column=0, sticky="ew", padx=14, pady=(0, 12))
        self.password_visible = False
        self.show_button = self._button(password, "Show", self._toggle_password, "green", 64)
        self.show_button.grid(row=0, column=1, rowspan=2, padx=(5, 0))
        self._button(password, "Copy", lambda: self._copy(entry["password"], "Password"), width=65).grid(
            row=0, column=2, rowspan=2, padx=14
        )

        site = self._card(body, "Website")
        website = entry.get("website", "")
        self._label(site, website or "-", anchor="w", wraplength=350, justify="left").grid(
            row=1, column=0, sticky="ew", padx=14, pady=(0, 12)
        )
        open_button = self._button(site, "Open", lambda: self._open_website(website), width=65)
        open_button.grid(row=0, column=1, rowspan=2, padx=14)
        if not website:
            open_button.configure(state="disabled")

        notes = self._card(body, "Notes")
        self._label(notes, entry.get("notes") or "-", anchor="w", wraplength=525, justify="left").grid(
            row=1, column=0, sticky="ew", padx=14, pady=(0, 14)
        )
        self._button(self.actions, "Delete", self._delete, "danger", 75).pack(side="right", padx=(6, 20), pady=12)
        self._button(self.actions, "Edit", self._show_editor, "green", 66).pack(side="right")

    def _edit_new(self):
        if self._can_leave_editor():
            self._show_editor(adding=True)

    def _show_editor(self, adding=False):
        self.editing = True
        self.edit_index = None if adding else self.selected_index
        entry = {} if adding else self.vault.entries[self.edit_index]
        body = self._detail_shell("New Entry" if adding else "Edit Entry")
        self.inputs = {}
        for name, label in (("service", "Title"), ("username", "Login / Email"),
                            ("password", "Password"), ("website", "Website")):
            card = self._card(body, label)
            field = self._entry(card, show="*" if name == "password" else "")
            field.insert(0, entry.get(name, ""))
            field.grid(row=1, column=0, sticky="ew", padx=14, pady=(3, 12))
            self.inputs[name] = field
            if name == "password":
                self.editor_show_button = self._button(card, "Show", self._toggle_editor_password, "green", 64)
                self.editor_show_button.grid(row=1, column=1, padx=(0, 6), pady=(3, 12))
                self._button(card, "Generate", self._generate).grid(row=1, column=2, padx=(0, 14), pady=(3, 12))
        notes = self._card(body, "Notes")
        self.notes_input = ctk.CTkTextbox(
            notes, height=75, corner_radius=CORNER_RADIUS, border_width=1, border_color=LINE, fg_color=WHITE,
        )
        self.notes_input.grid(row=1, column=0, sticky="ew", padx=14, pady=(3, 12))
        self.notes_input.insert("1.0", entry.get("notes", ""))
        self.favorite_input = tk.BooleanVar(master=self, value=entry.get("favorite", False))
        ctk.CTkCheckBox(
            body, text="Favorite", variable=self.favorite_input, text_color=INK, fg_color=GREEN,
            hover_color=GREEN, corner_radius=CORNER_RADIUS,
        ).pack(anchor="w", padx=14, pady=(0, 12))
        self.original_form = self._form_values()
        self._button(self.actions, "Save", self._save, "primary", 75).pack(side="right", padx=(6, 20), pady=12)
        self._button(self.actions, "Cancel", self._show_details, width=75).pack(side="right")
        self.inputs["service"].focus_set()

    def _form_values(self):
        entry = {name: field.get() for name, field in self.inputs.items()}
        entry["notes"] = self.notes_input.get("1.0", "end-1c")
        entry["favorite"] = self.favorite_input.get()
        return entry

    def _can_leave_editor(self):
        if not self.editing or self._form_values() == self.original_form:
            return True
        return messagebox.askyesno("Discard Changes", "Discard your unsaved changes?", parent=self)

    def _generate(self):
        alphabet = string.ascii_letters + string.digits + "!@#$%^&*_-+="
        field = self.inputs["password"]
        field.delete(0, "end")
        field.insert(0, "".join(secrets.choice(alphabet) for _ in range(20)))
        self.status.configure(text="Password generated")

    def _save(self):
        entry = self._form_values()
        entry["service"] = entry["service"].strip()
        entry["username"] = entry["username"].strip()
        entry["website"] = entry["website"].strip()
        entry["updated_at"] = date.today().isoformat()
        entries = self.vault.entries.copy()
        index = self.edit_index
        if index is None:
            entry["id"] = uuid4().hex
            index = len(entries)
            entries.append(entry)
        else:
            entry["id"] = entries[index]["id"]
            entries[index] = entry
        if self._save_entries(entries):
            self._select_saved(index, "Entry saved")

    def _delete(self):
        if not messagebox.askyesno("Delete Entry", "Delete this entry from the vault?", parent=self):
            return
        entries = self.vault.entries.copy()
        entries.pop(self.selected_index)
        if self._save_entries(entries):
            index = min(self.selected_index, len(entries) - 1) if entries else None
            self._select_saved(index, "Entry deleted")

    def _select_saved(self, index, message):
        self.selected_index = index
        self._refresh_entries()
        self._show_details()
        self.status.configure(text=message)

    def _save_entries(self, entries):
        try:
            self.vault.save(entries)
        except (VaultError, ValueError) as error:
            self._error(str(error))
            return False
        except OSError:
            self._error("Could not save the vault. Check your access to its folder.")
            return False
        return True

    def _toggle_password(self):
        self.password_visible = not self.password_visible
        value = self.vault.entries[self.selected_index]["password"] if self.password_visible else "\u2022" * 12
        self.password_display.configure(text=value)
        self.show_button.configure(text="Hide" if self.password_visible else "Show")

    def _toggle_editor_password(self):
        field = self.inputs["password"]
        hidden = bool(field.cget("show"))
        field.configure(show="" if hidden else "*")
        self.editor_show_button.configure(text="Hide" if hidden else "Show")

    def _open_website(self, website):
        try:
            url = urlsplit(website)
            valid = url.scheme in ("http", "https") and bool(url.hostname)
        except ValueError:
            valid = False
        if not valid:
            return self._error("Enter a full website address starting with https:// or http://.")
        try:
            if not webbrowser.open(website):
                self._error("Could not open the website in your browser.")
        except webbrowser.Error:
            self._error("Could not open the website in your browser.")

    def _settings(self):
        dialog = ctk.CTkToplevel(self, fg_color=WHITE)
        dialog.title("Settings")
        dialog.geometry("430x290")
        dialog.transient(self)
        dialog.grab_set()
        self._label(dialog, "Vault file", bold=True).pack(anchor="w", padx=20, pady=(16, 0))
        self._label(dialog, str(self.vault_path), 12, MUTED, wraplength=385, justify="left").pack(anchor="w", padx=20)
        vault_actions = ctk.CTkFrame(dialog, fg_color=WHITE, corner_radius=0)
        vault_actions.pack(fill="x", padx=20, pady=(10, 0))
        self._button(vault_actions, "Export vault", lambda: self._export_vault(dialog), "green", 130).pack(
            side="left", padx=(0, 8)
        )
        self._button(vault_actions, "Change master password", lambda: self._change_master_password(dialog), "green", 185).pack(
            side="left"
        )
        self._label(dialog, "Clear clipboard after", bold=True).pack(anchor="w", padx=20, pady=(12, 3))
        options = ctk.CTkOptionMenu(
            dialog, values=["15 seconds", "30 seconds", "60 seconds"], fg_color=GREEN, corner_radius=CORNER_RADIUS,
            command=self._set_clipboard_delay,
        )
        options.set(f"{self.clipboard_seconds} seconds")
        options.pack(anchor="w", padx=20)
        self._button(dialog, "Done", dialog.destroy, "green").pack(side="bottom", pady=12)

    def _change_master_password(self, parent):
        dialog = ctk.CTkToplevel(parent, fg_color=WHITE)
        dialog.title("Change Master Password")
        dialog.geometry("430x365")
        dialog.transient(parent)
        dialog.grab_set()

        def close():
            dialog.destroy()
            parent.grab_set()
            parent.focus_set()

        dialog.protocol("WM_DELETE_WINDOW", close)
        self._label(dialog, "Current master password", bold=True).pack(anchor="w", padx=20, pady=(16, 3))
        current = self._entry(dialog, show="*")
        current.pack(fill="x", padx=20)
        self._label(dialog, "New master password", bold=True).pack(anchor="w", padx=20, pady=(12, 3))
        new = self._entry(dialog, show="*")
        new.pack(fill="x", padx=20)
        self._label(dialog, f"At least {MIN_MASTER_PASSWORD_LENGTH} characters", 12, MUTED).pack(anchor="w", padx=20)
        self._label(dialog, "Confirm new password", bold=True).pack(anchor="w", padx=20, pady=(12, 3))
        confirm = self._entry(dialog, show="*")
        confirm.pack(fill="x", padx=20)

        def change(_event=None):
            if not current.get():
                return messagebox.showerror(TITLE, "Enter your current master password.", parent=dialog)
            if new.get() != confirm.get():
                return messagebox.showerror(TITLE, "The new master passwords do not match.", parent=dialog)
            try:
                self.vault.change_master_password(current.get(), new.get())
            except VaultError as error:
                return messagebox.showerror(TITLE, str(error), parent=dialog)
            except OSError:
                return messagebox.showerror(TITLE, "Could not save the vault.", parent=dialog)
            messagebox.showinfo(TITLE, "Master password changed.", parent=dialog)
            close()

        actions = ctk.CTkFrame(dialog, fg_color=WHITE, corner_radius=0)
        actions.pack(side="bottom", fill="x", padx=20, pady=16)
        self._button(actions, "Change password", change, "primary", 145).pack(side="right")
        self._button(actions, "Cancel", close).pack(side="right", padx=8)
        confirm.bind("<Return>", change)
        current.focus_set()

    def _export_vault(self, parent):
        path = filedialog.asksaveasfilename(
            parent=parent, title="Export Vault", defaultextension=".enc",
            initialfile=f"{self.vault_path.stem}_backup.enc",
            filetypes=[("Encrypted vault", "*.enc")],
        )
        if not path:
            return
        try:
            shutil.copyfile(self.vault_path, path)
        except shutil.SameFileError:
            messagebox.showerror(TITLE, "Choose a different file.", parent=parent)
        except OSError:
            messagebox.showerror(TITLE, "Could not export the vault.", parent=parent)
        else:
            messagebox.showinfo(TITLE, "Encrypted vault exported.", parent=parent)

    def _set_clipboard_delay(self, option):
        self.clipboard_seconds = int(option.split()[0])

    def _copy(self, value, label):
        self._clear_clipboard()
        try:
            self.clipboard_clear()
            self.clipboard_append(value)
        except tk.TclError:
            return self._error("The clipboard is currently unavailable.")
        self.copied_value = value
        self.clipboard_timer = self.after(self.clipboard_seconds * 1000, self._clear_clipboard)
        self.status.configure(text=f"{label} copied for {self.clipboard_seconds} seconds")

    def _clear_clipboard(self):
        if self.clipboard_timer is not None:
            self.after_cancel(self.clipboard_timer)
            self.clipboard_timer = None
        if self.copied_value is not None:
            try:
                if self.clipboard_get() == self.copied_value:
                    self.clipboard_clear()
            except tk.TclError:
                pass
            self.copied_value = None

    def _request_lock(self):
        if self._can_leave_editor():
            self._lock()

    def _lock(self):
        self._clear_clipboard()
        self.vault = None
        self.selected_index = None
        self.editing = False
        self._show_unlock()

    def _close(self):
        if self._can_leave_editor():
            self._clear_clipboard()
            self.destroy()

    def _error(self, message):
        messagebox.showerror(TITLE, message, parent=self)


if __name__ == "__main__":
    PasswordManager(VAULT_PATH).mainloop()
