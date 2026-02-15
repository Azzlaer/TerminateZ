# Enterprise Folder Remover

Herramienta **enterprise** para eliminar carpetas de forma **segura, auditable y controlada** en Windows (y compatible con Linux/macOS), con interfaz gráfica profesional.

> ⚠️ **Advertencia**: esta herramienta elimina carpetas **de forma permanente**. Está diseñada para entornos corporativos con controles estrictos.

---

![Descripcion de la imagen](https://github.com/Azzlaer/TerminateZ/blob/main/imagen01.png?raw=true)

## ✨ Características principales

- 🛡️ **Protección de carpetas críticas del sistema**
  - Bloquea `C:\Windows`, `Program Files`, `Users`, raíces de disco, etc.
- 👥 **Roles**
  - `user` / `admin` / `superadmin`
- 🔐 **Superadmin con token**
  - Activación temporal por sesión
- ☠️ **Modo unsafe controlado**
  - Solo permitido con superadmin y política explícita
- 🎯 **Barra de progreso real**
  - Conteo exacto de archivos y carpetas
- 🧠 **Modo simulación (dry-run)**
  - No borra nada, solo registra acciones
- 📄 **Auditoría completa**
  - LOG detallado + firma HMAC-SHA256 opcional
- 🌙 **Tema claro / oscuro**
- 🧩 **Empaquetable como `.exe` enterprise**
  - Con UAC y metadatos corporativos

---

## 📦 Requisitos

- Python **3.9+**
- Librerías estándar (no requiere dependencias externas)

---

## 🚀 Ejecución

```bash
python folder_nuker_enterprise.py
```

En Linux/macOS (si la política requiere permisos elevados):

```bash
sudo python3 folder_nuker_enterprise.py
```

---

## 🪟 Windows – Ejecución como Administrador

La aplicación:
- Detecta si no es admin
- Ofrece **relanzarse automáticamente con UAC**

---

## 🔐 Roles y Superadmin

### Rol base
- `user`: usuario normal
- `admin`: si el proceso tiene permisos elevados

### Superadmin
Requiere token por variable de entorno:

```bat
set FOLDER_NUKER_SUPER_TOKEN=MiTokenSecreto
```

Luego, en la GUI:
**Botón → Superadmin…**

---

## ☠️ Unsafe Mode (opcional)

Permite operar sobre rutas normalmente bloqueadas **solo si**:
- Superadmin está habilitado
- La política lo permite

Activación:

```bat
set FOLDER_NUKER_UNSAFE=1
```

---

## 🧾 Auditoría y Firma

### LOG
- Exportable manualmente
- Auto-guardado si la política lo indica

### Firma HMAC (opcional)

```bat
set FOLDER_NUKER_AUDIT_KEY=ClaveHmacEmpresa123
```

Se generan:
- `audit_YYYYMMDD_HHMMSS.txt`
- `audit_YYYYMMDD_HHMMSS.txt.sig`

---

## 📜 Política (`policy.json`)

La aplicación puede configurarse sin tocar el código.

Ejemplo:

```json
{
  "security": {
    "block_drive_roots": true,
    "block_windows_critical_paths": true,
    "allowlist_roots": ["C:\\Temp", "D:\\Sandbox"]
  }
}
```

Ubicación:
- Junto al ejecutable, o
- Variable de entorno `FOLDER_NUKER_POLICY`

---

## 🧩 Empaquetar como EXE (Windows)

```bash
pip install pyinstaller
pyinstaller --onefile --windowed --uac-admin folder_nuker_enterprise.py
```

Opcional icono:

```bash
pyinstaller --onefile --windowed --uac-admin --icon app.ico folder_nuker_enterprise.py
```

---

## 🛑 Seguridad – Buenas prácticas

- Usa **allowlist_roots** siempre que sea posible
- Mantén el token de superadmin fuera del código
- Firma logs en entornos regulados
- Distribuye el `.exe` firmado digitalmente

---

## 📄 Licencia

Uso interno / corporativo.  
Adapta la licencia según tus políticas (MIT, privada, etc.).

---

## 👤 Autor

Herramienta diseñada como **ejemplo enterprise** con enfoque en:
- seguridad
- auditoría
- control operacional
