import os
import sys
import stat
import json
import hmac
import hashlib
import shutil
import platform
import threading
import queue
from dataclasses import dataclass
from datetime import datetime

import tkinter as tk
from tkinter import ttk, filedialog, messagebox
from tkinter.scrolledtext import ScrolledText


# ============================================================
#  Helpers: platform / paths / normalization
# ============================================================

def is_windows() -> bool:
    return platform.system().lower() == "windows"


def normpath_case(p: str) -> str:
    # Normalize, collapse .., convert slashes, remove trailing separators (except root)
    p = os.path.abspath(p)
    p = os.path.normpath(p)
    # Realpath helps with junctions/symlinks best-effort
    try:
        p = os.path.realpath(p)
    except Exception:
        pass
    return os.path.normcase(p) if is_windows() else p


def is_drive_root_windows(path: str) -> bool:
    # C:\ or D:\ etc
    p = normpath_case(path)
    drive, tail = os.path.splitdrive(p)
    if not drive:
        return False
    # For roots, normpath keeps "C:\"
    return p.rstrip("\\/") == (drive + "\\" ).rstrip("\\/")


# ============================================================
#  Admin / Elevation / Roles
# ============================================================

def is_admin() -> bool:
    """
    Windows: IsUserAnAdmin
    Unix: geteuid == 0
    """
    try:
        if is_windows():
            import ctypes
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        else:
            return hasattr(os, "geteuid") and os.geteuid() == 0
    except Exception:
        return False


def relaunch_as_admin_windows():
    import ctypes
    params = " ".join([f'"{a}"' for a in sys.argv])
    rc = ctypes.windll.shell32.ShellExecuteW(
        None, "runas", sys.executable, params, None, 1
    )
    if rc <= 32:
        raise RuntimeError(f"No se pudo elevar permisos (ShellExecute rc={rc}).")
    sys.exit(0)


class Role:
    USER = "user"
    ADMIN = "admin"
    SUPERADMIN = "superadmin"


def base_role() -> str:
    return Role.ADMIN if is_admin() else Role.USER


# ============================================================
#  Policy (JSON) + Defaults
# ============================================================

DEFAULT_POLICY = {
    "app": {
        "name": "Enterprise Folder Remover",
        "require_admin_for_delete": True,
        "enable_superadmin": True,
        "superadmin_requires_token": True,
        "superadmin_token_env": "FOLDER_NUKER_SUPER_TOKEN",
        "unsafe_env": "FOLDER_NUKER_UNSAFE",
        "allow_unsafe_with_superadmin_only": True,
    },
    "security": {
        "block_drive_roots": True,
        "block_windows_critical_paths": True,
        "extra_denylist": [],       # additional absolute paths (or prefixes) to block
        "allowlist_roots": [],      # if non-empty, target must be inside one of these roots
        "deny_if_contains": [],     # optional substring patterns to block (case-insensitive)
    },
    "audit": {
        "autosave_log_on_finish": False,
        "default_log_dir": "",  # empty means: next to target's parent
        "hmac_key_env": "FOLDER_NUKER_AUDIT_KEY",  # if present, audit logs are signed
        "write_signature_file": True
    }
}


def load_policy():
    """
    Loads policy from:
    1) env FOLDER_NUKER_POLICY
    2) ./policy.json (next to script/exe)
    """
    policy_path = os.environ.get("FOLDER_NUKER_POLICY", "").strip()

    if not policy_path:
        # next to script (or next to exe when bundled)
        base_dir = os.path.dirname(os.path.abspath(sys.argv[0]))
        candidate = os.path.join(base_dir, "policy.json")
        if os.path.exists(candidate):
            policy_path = candidate

    policy = json.loads(json.dumps(DEFAULT_POLICY))  # deep copy
    if policy_path and os.path.exists(policy_path):
        try:
            with open(policy_path, "r", encoding="utf-8") as f:
                custom = json.load(f)
            policy = deep_merge(policy, custom)
            policy["_policy_path"] = policy_path
        except Exception as e:
            policy["_policy_error"] = str(e)
    return policy


def deep_merge(base, override):
    if isinstance(base, dict) and isinstance(override, dict):
        out = dict(base)
        for k, v in override.items():
            if k in out:
                out[k] = deep_merge(out[k], v)
            else:
                out[k] = v
        return out
    return override


# ============================================================
#  Protected paths (Windows critical)
# ============================================================

def get_windows_critical_paths():
    """
    Uses environment variables to avoid hardcoding drive letters.
    Covers Windows installed on non-C drive as well.
    """
    paths = set()

    system_drive = os.environ.get("SystemDrive", "C:")
    system_root = os.environ.get("SystemRoot", os.path.join(system_drive, "Windows"))
    program_files = os.environ.get("ProgramFiles", os.path.join(system_drive, "Program Files"))
    program_files_x86 = os.environ.get("ProgramFiles(x86)", os.path.join(system_drive, "Program Files (x86)"))
    program_data = os.environ.get("ProgramData", os.path.join(system_drive, "ProgramData"))

    user_profile = os.environ.get("UserProfile", os.path.join(system_drive, "Users", "Default"))
    users_root = os.path.dirname(user_profile) if user_profile else os.path.join(system_drive, "Users")

    # Critical roots
    candidates = [
        system_drive + "\\",  # drive root (blocked separately if configured)
        system_root,
        program_files,
        program_files_x86,
        users_root,
        program_data,
        os.path.join(system_drive, "Recovery"),
        os.path.join(system_drive, "System Volume Information"),
        os.path.join(system_drive, "$Recycle.Bin"),
    ]

    for p in candidates:
        try:
            paths.add(normpath_case(p))
        except Exception:
            pass

    # Also block System32 / SysWOW64 explicitly (redundant but safe)
    try:
        paths.add(normpath_case(os.path.join(system_root, "System32")))
        paths.add(normpath_case(os.path.join(system_root, "SysWOW64")))
    except Exception:
        pass

    return sorted(paths)


def is_path_under(prefix: str, target: str) -> bool:
    """
    True if target == prefix OR target is inside prefix (as a directory tree).
    """
    prefix_n = normpath_case(prefix)
    target_n = normpath_case(target)

    if target_n == prefix_n:
        return True

    sep = "\\" if is_windows() else os.sep
    return target_n.startswith(prefix_n.rstrip(sep) + sep)


def is_protected_target(policy: dict, target_folder: str) -> (bool, str):
    """
    Returns (blocked, reason)
    """
    t = normpath_case(target_folder)

    # Block drive roots
    if is_windows() and policy["security"].get("block_drive_roots", True):
        if is_drive_root_windows(t):
            return True, "Bloqueado: raíz de unidad (por política)."

    # Allowlist roots (if configured)
    allow_roots = policy["security"].get("allowlist_roots", []) or []
    if allow_roots:
        ok = any(is_path_under(root, t) for root in allow_roots)
        if not ok:
            return True, "Bloqueado: fuera del allowlist_roots (por política)."

    # deny_if_contains
    deny_contains = policy["security"].get("deny_if_contains", []) or []
    for s in deny_contains:
        if s and s.lower() in t.lower():
            return True, f"Bloqueado: coincide deny_if_contains='{s}'."

    # Extra denylist (prefix deny)
    extra_deny = policy["security"].get("extra_denylist", []) or []
    for d in extra_deny:
        if d and is_path_under(d, t):
            return True, f"Bloqueado: coincide extra_denylist='{d}'."

    # Windows critical paths
    if is_windows() and policy["security"].get("block_windows_critical_paths", True):
        for p in get_windows_critical_paths():
            if is_path_under(p, t):
                return True, f"Bloqueado: ruta crítica de Windows: {p}"

    return False, ""


# ============================================================
#  Audit signing
# ============================================================

def get_audit_key(policy: dict) -> bytes | None:
    env_name = policy["audit"].get("hmac_key_env", "FOLDER_NUKER_AUDIT_KEY")
    v = os.environ.get(env_name, "").strip()
    if not v:
        return None
    return v.encode("utf-8")


def sign_lines_hmac_sha256(key: bytes, lines: list[str]) -> str:
    msg = ("\n".join(lines) + "\n").encode("utf-8")
    return hmac.new(key, msg, hashlib.sha256).hexdigest()


# ============================================================
#  Deletion Engine
# ============================================================

@dataclass
class WorkItem:
    kind: str  # 'file' or 'dir'
    path: str


def _force_writable(path: str):
    try:
        os.chmod(path, stat.S_IWRITE | stat.S_IREAD)
    except Exception:
        pass


def build_worklist(root_folder: str) -> list[WorkItem]:
    files = []
    dirs = []
    for cur_root, dirnames, filenames in os.walk(root_folder, topdown=False):
        for fn in filenames:
            files.append(WorkItem("file", os.path.join(cur_root, fn)))
        for dn in dirnames:
            dirs.append(WorkItem("dir", os.path.join(cur_root, dn)))
    dirs.append(WorkItem("dir", root_folder))  # finally the root
    return files + dirs


# ============================================================
#  GUI App
# ============================================================

class App(tk.Tk):
    def __init__(self):
        super().__init__()

        self.policy = load_policy()

        self.title(self.policy["app"].get("name", "Enterprise Folder Remover"))
        self.geometry("1020x680")
        self.minsize(920, 600)

        self.q = queue.Queue()
        self.worker = None
        self.cancel_event = threading.Event()

        self.selected_folder = tk.StringVar(value="")
        self.dry_run = tk.BooleanVar(value=False)
        self.autosave_log = tk.BooleanVar(value=self.policy["audit"].get("autosave_log_on_finish", False))
        self.theme = tk.StringVar(value="dark")

        # Role/session state
        self.role = base_role()
        self.superadmin_enabled = False  # session flag

        self.total_items = 0
        self.done_items = 0
        self.log_lines = []

        self._init_style()
        self._build_ui()
        self._apply_theme(self.theme.get())

        self.after(80, self._poll_queue)
        self._update_badges()

        # show policy load error (if any)
        if self.policy.get("_policy_error"):
            self.ui_log(f"ERROR leyendo policy.json: {self.policy['_policy_error']}", "WARN")

    # ---------- Styling / Themes ----------

    def _init_style(self):
        self.style = ttk.Style()
        try:
            self.style.theme_use("clam")
        except Exception:
            pass

        self.style.configure("Header.TLabel", font=("Segoe UI", 12, "bold"))
        self.style.configure("Subtle.TLabel", font=("Segoe UI", 9))
        self.style.configure("Danger.TButton", font=("Segoe UI", 10, "bold"))
        self.style.configure("Primary.TButton", font=("Segoe UI", 10, "bold"))

    def _apply_theme(self, theme: str):
        if theme == "dark":
            bg = "#15181d"
            panel = "#1b1f26"
            fg = "#e6e6e6"
            muted = "#a8b0bd"
            border = "#2b3240"
            danger_bg = "#c0392b"
            primary_bg = "#2d7ff9"
            log_bg = "#0f1115"
            log_fg = "#d6d6d6"
            log_ins = "#ffffff"
        else:
            bg = "#f5f7fb"
            panel = "#ffffff"
            fg = "#1b1f24"
            muted = "#5b6574"
            border = "#d8dee9"
            danger_bg = "#c0392b"
            primary_bg = "#2d7ff9"
            log_bg = "#ffffff"
            log_fg = "#1b1f24"
            log_ins = "#1b1f24"

        self.configure(bg=bg)
        self.style.configure("TFrame", background=bg)
        self.style.configure("Panel.TFrame", background=panel)
        self.style.configure("TLabel", background=bg, foreground=fg)
        self.style.configure("Header.TLabel", background=bg, foreground=fg)
        self.style.configure("Subtle.TLabel", background=bg, foreground=muted)
        self.style.configure("TCheckbutton", background=bg, foreground=fg)
        self.style.configure("TRadiobutton", background=bg, foreground=fg)
        self.style.configure("TEntry", fieldbackground=panel, foreground=fg)
        self.style.configure("TSeparator", background=border)

        self.style.configure("Danger.TButton",
                             background=danger_bg, foreground="white", bordercolor=danger_bg)
        self.style.map("Danger.TButton", background=[("active", "#e74c3c")])

        self.style.configure("Primary.TButton",
                             background=primary_bg, foreground="white", bordercolor=primary_bg)
        self.style.map("Primary.TButton", background=[("active", "#4b93ff")])

        for f in (getattr(self, "panel_top", None),
                  getattr(self, "panel_mid", None),
                  getattr(self, "panel_bottom", None)):
            if f:
                f.configure(style="Panel.TFrame")

        if hasattr(self, "log_box"):
            self.log_box.configure(bg=log_bg, fg=log_fg, insertbackground=log_ins)

    # ---------- UI ----------

    def _build_ui(self):
        self.panel_top = ttk.Frame(self, padding=14, style="Panel.TFrame")
        self.panel_top.pack(fill=tk.X, padx=14, pady=(14, 10))

        header_row = ttk.Frame(self.panel_top, style="Panel.TFrame")
        header_row.pack(fill=tk.X)

        ttk.Label(header_row, text=self.policy["app"].get("name", "Enterprise Folder Remover"),
                  style="Header.TLabel").pack(side=tk.LEFT)

        self.badges = ttk.Label(header_row, text="", style="Subtle.TLabel")
        self.badges.pack(side=tk.RIGHT)

        # policy hint
        policy_path = self.policy.get("_policy_path", "")
        if policy_path:
            ttk.Label(self.panel_top, text=f"Policy: {policy_path}", style="Subtle.TLabel").pack(anchor="w", pady=(6, 0))

        ttk.Separator(self).pack(fill=tk.X, padx=14)

        self.panel_mid = ttk.Frame(self, padding=14, style="Panel.TFrame")
        self.panel_mid.pack(fill=tk.X, padx=14, pady=(10, 10))

        ttk.Label(self.panel_mid, text="Carpeta objetivo:", style="Subtle.TLabel").pack(anchor="w")

        row1 = ttk.Frame(self.panel_mid, style="Panel.TFrame")
        row1.pack(fill=tk.X, pady=(6, 10))

        self.entry_folder = ttk.Entry(row1, textvariable=self.selected_folder)
        self.entry_folder.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=(0, 8))
        ttk.Button(row1, text="Seleccionar…", command=self.select_folder, style="Primary.TButton").pack(side=tk.LEFT)

        row2 = ttk.Frame(self.panel_mid, style="Panel.TFrame")
        row2.pack(fill=tk.X, pady=(4, 8))

        ttk.Checkbutton(row2, text="Modo simulación (dry-run)", variable=self.dry_run).pack(side=tk.LEFT)
        ttk.Checkbutton(row2, text="Auto-guardar LOG al terminar", variable=self.autosave_log).pack(side=tk.LEFT, padx=(16, 0))

        row2b = ttk.Frame(self.panel_mid, style="Panel.TFrame")
        row2b.pack(fill=tk.X)

        ttk.Label(row2b, text="Tema:", style="Subtle.TLabel").pack(side=tk.LEFT)
        ttk.Radiobutton(row2b, text="Oscuro", value="dark", variable=self.theme,
                        command=lambda: self._apply_theme(self.theme.get())).pack(side=tk.LEFT, padx=(8, 0))
        ttk.Radiobutton(row2b, text="Claro", value="light", variable=self.theme,
                        command=lambda: self._apply_theme(self.theme.get())).pack(side=tk.LEFT, padx=(8, 0))

        row3 = ttk.Frame(self.panel_mid, style="Panel.TFrame")
        row3.pack(fill=tk.X, pady=(12, 0))

        self.btn_run = ttk.Button(row3, text="ELIMINAR", style="Danger.TButton", command=self.run)
        self.btn_run.pack(side=tk.LEFT)

        self.btn_cancel = ttk.Button(row3, text="Cancelar", command=self.cancel, state="disabled")
        self.btn_cancel.pack(side=tk.LEFT, padx=(10, 0))

        self.btn_export = ttk.Button(row3, text="Exportar LOG…", command=self.export_log)
        self.btn_export.pack(side=tk.RIGHT)

        self.btn_super = ttk.Button(row3, text="Superadmin…", command=self.enable_superadmin)
        self.btn_super.pack(side=tk.RIGHT, padx=(10, 10))

        row4 = ttk.Frame(self.panel_mid, style="Panel.TFrame")
        row4.pack(fill=tk.X, pady=(12, 0))

        self.status_var = tk.StringVar(value="Listo")
        ttk.Label(row4, textvariable=self.status_var, style="Subtle.TLabel").pack(side=tk.LEFT)

        self.progress = ttk.Progressbar(row4, mode="determinate", length=360)
        self.progress.pack(side=tk.RIGHT)

        self.panel_bottom = ttk.Frame(self, padding=14, style="Panel.TFrame")
        self.panel_bottom.pack(fill=tk.BOTH, expand=True, padx=14, pady=(0, 14))

        ttk.Label(self.panel_bottom, text="LOG detallado (auditoría)", style="Subtle.TLabel").pack(anchor="w", pady=(0, 6))

        self.log_box = ScrolledText(
            self.panel_bottom,
            height=18,
            font=("Consolas", 10),
            state="disabled"
        )
        self.log_box.pack(fill=tk.BOTH, expand=True)

    def _update_badges(self):
        admin_txt = "ADMIN ✅" if is_admin() else "STD"
        role_txt = self.role.upper() + ("+SUPER" if self.superadmin_enabled else "")
        self.badges.configure(text=f"Permisos: {admin_txt} | Rol: {role_txt}")

    # ---------- Logging ----------

    def ui_log(self, msg: str, level: str = "INFO"):
        ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        line = f"[{ts}] [{level}] {msg}"
        self.log_lines.append(line)

        self.log_box.configure(state="normal")
        self.log_box.insert(tk.END, line + "\n")
        self.log_box.see(tk.END)
        self.log_box.configure(state="disabled")

    def export_log(self):
        if not self.log_lines:
            messagebox.showinfo("LOG vacío", "No hay registros para exportar.")
            return

        default_name = f"audit_{datetime.now().strftime('%Y%m%d_%H%M%S')}.txt"
        path = filedialog.asksaveasfilename(
            defaultextension=".txt",
            initialfile=default_name,
            filetypes=[("Text file", "*.txt"), ("All files", "*.*")]
        )
        if not path:
            return
        try:
            self._write_audit_files(path)
            messagebox.showinfo("Exportado", f"LOG guardado en:\n{path}")
        except Exception as e:
            messagebox.showerror("Error", str(e))

    def _default_audit_path(self, folder_target: str) -> str:
        base_dir = self.policy["audit"].get("default_log_dir", "").strip()
        if base_dir:
            os.makedirs(base_dir, exist_ok=True)
            out_dir = base_dir
        else:
            parent = os.path.dirname(folder_target.rstrip("/\\"))
            out_dir = parent if parent else os.getcwd()

        name = f"audit_delete_{datetime.now().strftime('%Y%m%d_%H%M%S')}.txt"
        return os.path.join(out_dir, name)

    def _write_audit_files(self, log_path: str):
        # Write log file
        with open(log_path, "w", encoding="utf-8") as f:
            for line in self.log_lines:
                f.write(line + "\n")

        # Sign if key exists
        key = get_audit_key(self.policy)
        if not key:
            return

        sig = sign_lines_hmac_sha256(key, self.log_lines)
        # append signature line into log as well (tamper-evident)
        with open(log_path, "a", encoding="utf-8") as f:
            f.write(f"AUDIT_HMAC_SHA256={sig}\n")

        if self.policy["audit"].get("write_signature_file", True):
            sig_path = log_path + ".sig"
            with open(sig_path, "w", encoding="utf-8") as f:
                f.write("ALGO=HMAC-SHA256\n")
                f.write(f"SIGNATURE={sig}\n")
                f.write(f"LOGFILE={os.path.basename(log_path)}\n")

    def _autosave_log_if_enabled(self, folder_target: str):
        if not self.autosave_log.get():
            return
        try:
            path = self._default_audit_path(folder_target)
            self._write_audit_files(path)
            self.ui_log(f"Auto-LOG guardado en: {path}", "SUCCESS")
        except Exception as e:
            self.ui_log(f"No se pudo auto-guardar auditoría: {e}", "WARN")

    # ---------- Role escalation ----------

    def enable_superadmin(self):
        if not self.policy["app"].get("enable_superadmin", True):
            messagebox.showinfo("No disponible", "Superadmin está deshabilitado por política.")
            return

        if self.role == Role.USER:
            messagebox.showwarning("Rol insuficiente", "Para superadmin necesitas al menos permisos de ADMIN.")
            return

        # token-based superadmin
        if self.policy["app"].get("superadmin_requires_token", True):
            env_name = self.policy["app"].get("superadmin_token_env", "FOLDER_NUKER_SUPER_TOKEN")
            expected = os.environ.get(env_name, "").strip()
            if not expected:
                messagebox.showerror("Token no configurado",
                                     f"No se encontró token en variable de entorno {env_name}.\n"
                                     "Configure el token para habilitar superadmin.")
                return
            if self._prompt_token(expected):
                self.superadmin_enabled = True
                self.ui_log("Superadmin habilitado en esta sesión.", "SECURITY")
            else:
                self.ui_log("Intento fallido de habilitar superadmin.", "SECURITY")
                messagebox.showerror("Denegado", "Token incorrecto.")
        else:
            self.superadmin_enabled = True
            self.ui_log("Superadmin habilitado (sin token por política).", "SECURITY")

        self._update_badges()

    def _prompt_token(self, expected: str) -> bool:
        dlg = tk.Toplevel(self)
        dlg.title("Superadmin")
        dlg.geometry("460x200")
        dlg.resizable(False, False)
        dlg.transient(self)
        dlg.grab_set()

        ttk.Label(dlg, text="Ingrese token de Superadmin", style="Header.TLabel").pack(pady=(18, 8))
        ttk.Label(dlg, text="Este token habilita operaciones avanzadas en esta sesión.", style="Subtle.TLabel").pack(pady=(0, 10))

        v = tk.StringVar()
        ent = ttk.Entry(dlg, textvariable=v, show="•")
        ent.pack(fill=tk.X, padx=18)
        ent.focus_set()

        ok = {"value": False}

        def accept():
            ok["value"] = (v.get().strip() == expected)
            dlg.destroy()

        def cancel():
            ok["value"] = False
            dlg.destroy()

        btns = ttk.Frame(dlg)
        btns.pack(pady=16)
        ttk.Button(btns, text="Cancelar", command=cancel).pack(side=tk.LEFT, padx=6)
        ttk.Button(btns, text="Confirmar", style="Primary.TButton", command=accept).pack(side=tk.LEFT, padx=6)

        self.wait_window(dlg)
        return ok["value"]

    # ---------- Folder selection / Cancel ----------

    def select_folder(self):
        folder = filedialog.askdirectory()
        if folder:
            self.selected_folder.set(folder)
            self.ui_log(f"Carpeta seleccionada: {folder}", "INFO")

    def cancel(self):
        self.cancel_event.set()
        self.ui_log("Cancelación solicitada por el usuario.", "WARN")
        self.status_var.set("Cancelando…")

    # ---------- Enterprise delete run ----------

    def run(self):
        folder = self.selected_folder.get().strip()
        if not folder:
            messagebox.showwarning("Falta carpeta", "Selecciona una carpeta primero.")
            return

        if not os.path.exists(folder) or not os.path.isdir(folder):
            messagebox.showerror("Ruta inválida", "La ruta no existe o no es una carpeta.")
            return

        # Policy security guardrail BEFORE confirmations
        blocked, reason = is_protected_target(self.policy, folder)
        if blocked:
            self.ui_log(f"INTENTO BLOQUEADO: {folder} | {reason}", "SECURITY")
            messagebox.showerror(
                "Operación bloqueada",
                "La carpeta seleccionada está protegida por políticas de seguridad.\n\n"
                f"Razón: {reason}\n\n"
                "Si necesitas operar sobre rutas protegidas, debes usar el flujo enterprise (superadmin + unsafe) "
                "y que la política lo permita."
            )
            return

        # Admin requirement (enterprise policy)
        if self.policy["app"].get("require_admin_for_delete", True) and not is_admin():
            if is_windows():
                go = messagebox.askyesno(
                    "Permisos requeridos",
                    "Esta política requiere ADMIN para eliminar.\n\n"
                    "¿Quieres relanzar la aplicación con permisos de administrador (UAC)?"
                )
                if go:
                    try:
                        relaunch_as_admin_windows()
                    except Exception as e:
                        messagebox.showerror("No se pudo elevar", str(e))
                return
            else:
                messagebox.showwarning(
                    "Permisos requeridos",
                    "Esta política requiere permisos elevados.\n\n"
                    "Ejecuta con:\n  sudo python3 folder_nuker_enterprise.py"
                )
                return

        # Unsafe mode?
        unsafe_env = self.policy["app"].get("unsafe_env", "FOLDER_NUKER_UNSAFE")
        unsafe_requested = os.environ.get(unsafe_env, "").strip() == "1"

        if unsafe_requested:
            # Only allow unsafe with superadmin if policy says so
            if self.policy["app"].get("allow_unsafe_with_superadmin_only", True):
                if not self.superadmin_enabled:
                    self.ui_log("Unsafe solicitado pero sin superadmin habilitado. Bloqueado.", "SECURITY")
                    messagebox.showerror(
                        "Unsafe bloqueado",
                        "Unsafe mode está activo, pero requiere superadmin habilitado en esta sesión."
                    )
                    return

        dry = self.dry_run.get()
        # Enterprise confirmation
        confirm_txt = "SIMULACIÓN (no se borrará nada)" if dry else "ELIMINACIÓN REAL (permanente)"
        if not messagebox.askokcancel(
            "Confirmación",
            f"{confirm_txt}\n\nCarpeta:\n{folder}\n\n"
            "Se procesarán todos los archivos/subcarpetas.\n"
            "¿Continuar?"
        ):
            return

        # Strong confirm for real deletion
        if not dry:
            if not self._confirm_type_delete():
                self.ui_log("Operación cancelada (confirmación fallida).", "WARN")
                return

        # Reset progress
        self.cancel_event.clear()
        self.progress["value"] = 0
        self.total_items = 0
        self.done_items = 0

        self.btn_run.configure(state="disabled")
        self.btn_cancel.configure(state="normal")
        self.status_var.set("Preparando…")

        # Log header (audit)
        self.ui_log("===== INICIO OPERACIÓN =====", "AUDIT")
        self.ui_log(f"Target={normpath_case(folder)}", "AUDIT")
        self.ui_log(f"DryRun={dry}", "AUDIT")
        self.ui_log(f"Role={self.role}{'+superadmin' if self.superadmin_enabled else ''}", "AUDIT")
        self.ui_log(f"UnsafeRequested={unsafe_requested}", "AUDIT")

        self.worker = threading.Thread(target=self._worker_run, args=(folder, dry), daemon=True)
        self.worker.start()

    def _confirm_type_delete(self) -> bool:
        dlg = tk.Toplevel(self)
        dlg.title("Confirmación adicional")
        dlg.geometry("440x190")
        dlg.resizable(False, False)
        dlg.transient(self)
        dlg.grab_set()

        ttk.Label(dlg, text="Para confirmar, escribe: DELETE", style="Header.TLabel").pack(pady=(18, 8))
        ttk.Label(dlg, text="Esto eliminará permanentemente la carpeta y su contenido.", style="Subtle.TLabel").pack(pady=(0, 8))

        v = tk.StringVar()
        ent = ttk.Entry(dlg, textvariable=v)
        ent.pack(fill=tk.X, padx=18, pady=(0, 10))
        ent.focus_set()

        ok = {"value": False}

        def accept():
            ok["value"] = (v.get().strip().upper() == "DELETE")
            dlg.destroy()

        def cancel():
            ok["value"] = False
            dlg.destroy()

        btns = ttk.Frame(dlg)
        btns.pack(pady=10)
        ttk.Button(btns, text="Cancelar", command=cancel).pack(side=tk.LEFT, padx=6)
        ttk.Button(btns, text="Confirmar", style="Danger.TButton", command=accept).pack(side=tk.LEFT, padx=6)

        self.wait_window(dlg)
        return ok["value"]

    # ---------- Worker thread ----------

    def _worker_run(self, folder: str, dry: bool):
        try:
            self.q.put(("status", "Escaneando… (contando archivos)"))
            work = build_worklist(folder)
            total = len(work)

            self.q.put(("set_total", total))
            self.q.put(("log", ("Plan de trabajo generado.", "INFO")))
            self.q.put(("log", (f"Total de elementos a procesar: {total}", "INFO")))

            for item in work:
                if self.cancel_event.is_set():
                    self.q.put(("log", ("Proceso cancelado antes de finalizar.", "WARN")))
                    self.q.put(("status", "Cancelado"))
                    return

                if item.kind == "file":
                    self._process_file(item.path, dry)
                else:
                    self._process_dir(item.path, dry)

                self.q.put(("tick", 1))

            self.q.put(("status", "Completado"))
            self.q.put(("log", ("Operación finalizada.", "SUCCESS")))

        except Exception as e:
            self.q.put(("log", (f"Error crítico: {e}", "ERROR")))
            self.q.put(("status", "Error"))

        finally:
            self.q.put(("done", folder))

    def _process_file(self, path: str, dry: bool):
        if dry:
            self.q.put(("log", (f"[DRY] Eliminar archivo: {path}", "INFO")))
            return
        try:
            _force_writable(path)
            os.remove(path)
            self.q.put(("log", (f"Archivo eliminado: {path}", "INFO")))
        except Exception as e:
            self.q.put(("log", (f"ERROR archivo: {path} -> {e}", "ERROR")))

    def _process_dir(self, path: str, dry: bool):
        if dry:
            self.q.put(("log", (f"[DRY] Eliminar carpeta: {path}", "INFO")))
            return
        try:
            os.rmdir(path)
            self.q.put(("log", (f"Carpeta eliminada: {path}", "INFO")))
        except OSError:
            # stubborn leftovers: force with rmtree
            try:
                shutil.rmtree(path, onerror=self._on_rm_error)
                self.q.put(("log", (f"Carpeta forzada (rmtree): {path}", "WARN")))
            except Exception as e:
                self.q.put(("log", (f"ERROR carpeta: {path} -> {e}", "ERROR")))

    def _on_rm_error(self, func, path, exc_info):
        try:
            _force_writable(path)
            func(path)
        except Exception as e:
            self.q.put(("log", (f"ERROR forzando permisos: {path} -> {e}", "ERROR")))

    # ---------- UI queue polling ----------

    def _poll_queue(self):
        try:
            while True:
                msg = self.q.get_nowait()
                kind = msg[0]

                if kind == "log":
                    text, level = msg[1]
                    self.ui_log(text, level)

                elif kind == "status":
                    self.status_var.set(msg[1])

                elif kind == "set_total":
                    self.total_items = msg[1]
                    self.done_items = 0
                    self.progress["maximum"] = max(1, self.total_items)
                    self.progress["value"] = 0

                elif kind == "tick":
                    self.done_items += msg[1]
                    self.progress["value"] = self.done_items
                    self.status_var.set(f"Procesando… {self.done_items}/{self.total_items}")

                elif kind == "done":
                    folder = msg[1]
                    self.btn_run.configure(state="normal")
                    self.btn_cancel.configure(state="disabled")
                    self._update_badges()

                    self.ui_log("===== FIN OPERACIÓN =====", "AUDIT")

                    # autosave audit
                    self._autosave_log_if_enabled(folder)

                    if self.cancel_event.is_set():
                        messagebox.showinfo("Cancelado", "La operación fue cancelada.")
                    else:
                        if self.dry_run.get():
                            messagebox.showinfo("Simulación completada", "Dry-run completado. No se borró nada.")
                        else:
                            messagebox.showinfo("Completado", "Operación completada (revisa el LOG por errores).")

        except queue.Empty:
            pass
        finally:
            self.after(80, self._poll_queue)


def main():
    app = App()
    app.mainloop()


if __name__ == "__main__":
    main()
