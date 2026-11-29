# Stream Dock Region-Lock Patcher

Point-and-click Windows GUI (`StreamDock-Patcher.cmd`) plus standalone **PowerShell** (`Patch-StreamDock.ps1`) and **Python** (`patch_streamdock.py`) scripts to check, apply, and revert a 1-byte patch in `StreamDock.exe` that lets you use English (or any other language) with mainland China Stream Dock / AJAZZ models.

---

## Quick Start (No Terminal Needed)

1. Download **`StreamDock-Region-Patch-v1.0.1.zip`** from the [GitHub Releases](https://github.com/Schrodingers-Neko/streamdock-region-patch/releases/latest) page and extract it.
2. Double-click **`StreamDock-Patcher.cmd`**.
   *(If Windows SmartScreen shows "Windows protected your PC", click **More info → Run anyway** — every file in the zip is readable plain text that you can inspect in Notepad.)*
3. Click **Patch (Enable English)** and approve the Administrator (UAC) prompt (if Stream Dock is running, the window will offer to close it for you).
4. Open Stream Dock, go to **Settings → Language**, and choose **English**.

To undo the patch at any time, open **`StreamDock-Patcher.cmd`** and click **Restore Original**.

---

## CLI Usage (PowerShell & Python)

> **Note:** Close Stream Dock before running `--apply` or `--revert`. Both scripts **automatically prompt for UAC Administrator elevation** when `--apply` / `-Mode Apply` or `--revert` / `-Mode Revert` is run from a non-elevated shell (passing `--no-elevate` / `-NoElevate` disables this for user-writable copies). `--check` / `-Mode Check` runs read-only without UAC.

### PowerShell (`Patch-StreamDock.ps1`, Windows PowerShell 5.1 & PowerShell 7+)

```powershell
# Read-only check (no UAC)
pwsh -NoProfile -ExecutionPolicy Bypass -File .\Patch-StreamDock.ps1 -Mode Check

# Read-only check including K1Pro
pwsh -NoProfile -ExecutionPolicy Bypass -File .\Patch-StreamDock.ps1 -Mode Check -IncludeK1Pro

# Apply patch (prompts for UAC if not elevated; creates StreamDock.exe.bak if absent)
pwsh -NoProfile -ExecutionPolicy Bypass -File .\Patch-StreamDock.ps1 -Mode Apply

# Revert patch (prompts for UAC if not elevated)
pwsh -NoProfile -ExecutionPolicy Bypass -File .\Patch-StreamDock.ps1 -Mode Revert

# Or revert directly from StreamDock.exe.bak
pwsh -NoProfile -ExecutionPolicy Bypass -File .\Patch-StreamDock.ps1 -Mode Revert -FromBackup

# Target a user-writable copy without triggering UAC
pwsh -NoProfile -ExecutionPolicy Bypass -File .\Patch-StreamDock.ps1 -Target D:\Temp\StreamDock.exe -Mode Apply -NoElevate
```

### Python (`patch_streamdock.py`, Python 3.10+ stdlib only)

```powershell
# Read-only check (default target: C:\Program Files (x86)\StreamDock\StreamDock.exe)
python patch_streamdock.py --check

# Read-only check including the optional K1Pro dropdown check
python patch_streamdock.py --check --include-k1pro

# Apply the 1-byte patch (prompts for UAC if not elevated; creates StreamDock.exe.bak if absent)
python patch_streamdock.py --apply

# Apply both region_gate and k1pro_dropdown patches
python patch_streamdock.py --apply --include-k1pro

# Revert the patch (prompts for UAC if not elevated; restores exact original binary & signature)
python patch_streamdock.py --revert

# Or revert directly from StreamDock.exe.bak
python patch_streamdock.py --revert --from-backup

# Target a user-writable copy without triggering UAC
python patch_streamdock.py --target D:\Temp\StreamDock.exe --apply --no-elevate
```

---

## What It Patches

1. **`region_gate` (always selected, 1 byte):**
   In `StreamDock::connectToDevice`, `StreamDock.exe` checks whether `SoftwareUUID` is `"Hotspot"` or `"AJAZZ"` (`mov r15b, 1` -> `41 b7 01`), and if so, blocks USB device connections when the app language mismatches the device's regional VID/PID list (mainland China devices reject English and force a switch to Chinese).
   Flipping `41 b7 01` (`0x01`) to `41 b7 00` (`0x00`) bypasses that region-lock check so the device connects normally in any language.

2. **`k1pro_dropdown` (optional via `--include-k1pro` / `-IncludeK1Pro`, 1 byte):**
   In `SDSetting::SDSetting`, if the active device is `"K1Pro"`, the Settings language dropdown is cleared to `"中文"` only (`84 db 74 ??` -> `je` after `K1Pro` comparison).
   Flipping `74` (`je`) to `eb` (`jmp`) skips that override.

---

## Safety Guarantees

- **PE32+ section parsing:** Dynamically locates `.text` and `.rdata` from the PE header instead of assuming hardcoded file offsets.
- **Masked pattern + string-xref anchors:** Every candidate byte pattern is only accepted if its surrounding RIP-relative `LEA` instructions resolve to the expected `.rdata` strings (`"AJAZZ"` and `"This device is %1 version..."` for `region_gate`; `"K1Pro"` and `"中文"` for `k1pro_dropdown`).
- **Fail-closed uniqueness:** If `0` or `>1` verified sites match (e.g., an unsupported future build), the script aborts without modifying disk.
- **Non-clobbering backup:** `StreamDock.exe.bak` is created only if it does not already exist, so repeated runs never overwrite the original signed backup.
- **Idempotent & verified writes:** Re-running `--apply` when already patched (or `--revert` when already unpatched) exits `0` without writing. When writing, the script verifies the exact byte-diff count and offsets, flushes to a sibling temp file, and replaces atomically.
- **Running-process guard:** Refuses to modify a binary that currently has a running `StreamDock.exe` process (and the GUI offers to close it first).

---

## Caveats

- **Code signature:** Modifying `StreamDock.exe` invalidates its Authenticode signature while patched. Reverting the byte change (or restoring `.bak`) restores the exact original file and valid signature.
- **App updates:** Updating Stream Dock will replace `StreamDock.exe`; re-run the patcher after updating.
- **Permissions:** Writing inside `C:\Program Files (x86)\StreamDock\` requires Administrator privileges, which both scripts and the GUI request automatically via UAC for mutating modes (`--apply` / `-Mode Apply`, `--revert` / `-Mode Revert`) unless `--no-elevate` / `-NoElevate` is passed.

---

## License

Licensed under the [MIT License](LICENSE).
