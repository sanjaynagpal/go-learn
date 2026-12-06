# SwisKey Execution – Lab Build & Test Runbook

For the package engineer. Follow it top to bottom on a **lab VM**, not a production or personal machine. It covers building and testing the WiX v3 MSI, the WiX v4/v5 MSI, and the PSADT package, then Install, Upgrade, Uninstall and Repair checks. Background is in [PACKAGING-GUIDE.md](PACKAGING-GUIDE.md).

## 0. What is already verified, and what is not

| Item | Status |
|---|---|
| WiX v4 source (`product-wix4.wxs`) built with WiX 5.0.2; MSI tables inspected; ICE validation clean except ICE61 warning | Done on a dev machine |
| WiX v3 source (`product-wix3.wxs`) | **Never compiled. Test in section 3.** |
| PSADT script (`Deploy-Application.ps1`) | **Never run. Test in section 5.** |
| Install / upgrade / uninstall / repair behaviour of any package | **Never run. Sections 4 to 7.** |
| Per-user behaviour (`gantry register` via Active Setup) | **Never run. Section 8.** |
| Intune detection and end-to-end deployment | **Never run. Section 9.** |

Templates were amended after generation (see `patches/ske-packaging-fixes.patch` (SKE repository)). A re-extract overwrites those amendments. If you find a defect, fix it in the file **and** regenerate the patch.

## 1. Lab VM requirements

* Windows 10 1809+ or Windows 11, **x64**, Pro/Enterprise (Home can't host Hyper-V or Sandbox, so use a VM on another host).
* A **snapshot/checkpoint** taken after the OS is patched and the tools below are installed, called `BASELINE`. **Revert to it before each test scenario** unless the scenario says otherwise. MSI and PSADT installs write the same locations and must never be layered on one another.
* Local administrator rights, plus [PsExec](https://learn.microsoft.com/sysinternals/downloads/psexec) to run as SYSTEM (what Intune/ConfigMgr do).
* At least two local test accounts in addition to the admin: `skeuser1` (log in **before** the install) and `skeuser2` (created **after** the install). Standard users, not admins.
* The AppLocker/WDAC policy of your target estate, if you can mirror it. Unsigned test builds are refused when a publisher rule is enforced. If the VM has no such policy, say so in your results.
* Outbound HTTPS to `swiskey-execution.ibb.ubs.com` for the launch tests (section 7, steps 6 and 7). Without it, those steps can only be checked up to the point of the network call.

Copy the whole `extract` folder to the VM, e.g. `C:\ske\extract`. Use short paths: the JRE tree is deep.

## 2. Tools to install on the VM

| Tool | Needed for | Install |
|---|---|---|
| WiX Toolset **3.14** | Section 3 | `winget install WiXToolset.WiXToolset` (3.14.1.8722), or the installer from wixtoolset.org. Needs the .NET Framework 3.5 Windows feature. Then make sure `candle.exe`, `light.exe`, `heat.exe` are on `PATH` (usually `C:\Program Files (x86)\WiX Toolset v3.14\bin`). |
| .NET SDK 8 + **WiX 5.0.2** | Section 4 (WiX v4 build) | `winget install Microsoft.DotNet.SDK.8`, then `dotnet tool install --global wix --version 5.0.2`. **Do not use WiX 6 or 7 without a decision from your organisation**: they require accepting the Open Source Maintenance Fee EULA (error WIX7015). |
| PSADT **v3.9.x** | Section 5 | Your organisation's approved PSADT v3 build. The script expects `AppDeployToolkit\AppDeployToolkitMain.ps1` and `Deploy-Application.exe` beside it. PSADT v4 is **not** compatible with this script. |
| `IntuneWinAppUtil.exe` | Section 9 | Microsoft Win32 Content Prep Tool. |
| `signtool` (Windows SDK) | If your test VM enforces publisher rules | Sign the MSI and, if needed, `Deploy-Application.exe` with your test certificate. |
| Orca or `wix msi validate` | Optional MSI inspection | Windows SDK / WiX. |

Take the `BASELINE` snapshot now.

## 3. Build and validate the WiX v3 MSI (never compiled before)

```
cd C:\ske\extract\wix
build-msi-wix3.cmd
```

The script runs `heat` (harvests the JRE into `jre.wxs`), `candle -arch x64`, then `light` with ICE38/43/57/90 suppressed. Output: `wix\PROD-EXTERNAL.msi`.

**Expected:** `Built ...PROD-EXTERNAL.msi`. A warning about ICE61 (same-version upgrade) is expected and acceptable.

If it fails, record the exact error, the line in `product-wix3.wxs` and `jre.wxs`, fix the source, and note the fix. Likely trouble spots, based on the v4 differences:
* `heat` component/group naming (`-cg JreComponents`, `-dr JAVAFOLDER`) must match the `ComponentGroupRef` and `JAVAFOLDER` in `product-wix3.wxs`.
* `Source="$(var.PayloadDir)\..\install-record-prod-external.json"` resolves relative to the `PayloadDir` define that `candle` receives; if the path is rejected, replace it with an explicit `-dRecordDir` define.
* A `Shortcut` whose `Icon="SkeIcon"` references the `<Icon>` element.

Then inspect: after a successful build, run section 4's table checks against this MSI (in Orca, or use the PowerShell snippet in appendix A). Compare the v3 and v4 MSIs: they should have the same registry values, shortcut, receipt file and `UpgradeCode`.

> `ProductCode` is `*` in v3 and auto-generated in v4, so it **changes every build**. That is intended: upgrades are matched through `UpgradeCode`.

Rename the results so they don't overwrite each other, e.g. `PROD-EXTERNAL-wix3.msi`, `PROD-EXTERNAL-wix4.msi`. Run the install tests (section 6) against **both**, each from a fresh `BASELINE`.

## 4. Build and validate the WiX v4/v5 MSI

```
cd C:\ske\extract\wix
build-msi-wix4.cmd
```

**Expected:** `Built ...PROD-EXTERNAL.msi`, ICE61 warning only. Verify the MSI contains `PackageVersion` = `2.0.0+ske2524.20261031`, the shortcut `SkeStartMenuShortcut`, the `install-record-prod-external.json` file, `UpgradeCode {DE7650D7-1B74-5EBF-8BFB-9B94254F88B9}` and `ProductVersion 2.0.0`.

## 5. Prepare the PSADT package

1. Create `C:\ske\psadt-pkg\`.
2. Copy into it: your approved PSADT v3 `AppDeployToolkit\` folder, `Deploy-Application.exe` (+ `.config`) from the toolkit, and `psadt\Deploy-Application.ps1` from the extract (replace the toolkit's sample script).
3. Create `Files\` and copy `payload\` and `install-record-prod-external.json` so the layout is:

```
C:\ske\psadt-pkg\
  AppDeployToolkit\
  Deploy-Application.exe
  Deploy-Application.ps1
  Files\
    install-record-prod-external.json
    payload\gantry.exe, ske.ico, jre\...
```

> The receipt is read from `<payload>\..\install-record-prod-external.json`, so it must sit **beside** `payload\` inside `Files\`. With the extract layout (`psadt\` next to `payload\`) it is already in the right place.

4. Run the script from an elevated prompt as SYSTEM, which is how Intune and ConfigMgr run it:
```
psexec -accepteula -s -i cmd.exe
cd /d C:\ske\psadt-pkg
Deploy-Application.exe -DeploymentType Install -DeployMode Silent
echo %ERRORLEVEL%
```
Use `-i` only when you want to see dialogs. Logs are in `C:\Windows\Logs\Software\` (PSADT's default `*_PSAppDeployToolkit_Install.log`).

**Do not run the script as your own admin account and call it tested.** SYSTEM has different environment variables (for example `%LOCALAPPDATA%`, `%TEMP%`), and that is the context the package runs in.

## 6. Install checks (apply to each of: WiX v3 MSI, WiX v4 MSI, PSADT)

Start from `BASELINE`. Log in once as `skeuser1` **before** installing, then log out.

### 6.1 Install

| Package | Command (as SYSTEM, from the psexec prompt) |
|---|---|
| MSI | `msiexec /i C:\ske\extract\wix\PROD-EXTERNAL.msi /qn /l*v C:\ske\install.log` |
| PSADT | `Deploy-Application.exe -DeploymentType Install -DeployMode Silent` |

Exit code must be `0` (or `3010`/`1641` if a reboot is flagged; the package should not require one).

### 6.2 Verify the machine-wide state

Run in an elevated PowerShell. Every line should print `OK`.

```powershell
$base='C:\Program Files\swiskey-execution'
$k='HKLM:\SOFTWARE\SwisKeyExecution\gantry\PROD-EXTERNAL'
$flat='HKLM:\SOFTWARE\SwisKeyExecution\gantry'
function T($n,$c){ "{0,-60} {1}" -f $n, $(if($c){'OK'}else{'FAIL'}) }
T 'gantry.exe present'            (Test-Path "$base\gantry\gantry.exe")
T 'ske.ico present'               (Test-Path "$base\ske.ico")
T 'java.exe present'              (Test-Path "$base\jre\jdk8u504-b01-jre\bin\java.exe")
T 'JRE sidecar present'           (Test-Path "$base\jre\OpenJDK8U-jre_x64_windows_hotspot_8u504b01.zip.ske.json")
T 'JRE fully copied (175 files)'  ((Get-ChildItem "$base\jre\jdk8u504-b01-jre" -Recurse -File).Count -eq 175)
$v=Get-ItemProperty $k
T 'InstallDir'      ($v.InstallDir.TrimEnd('\') -eq "$base\gantry")
T 'JavaDir'         ($v.JavaDir.TrimEnd('\')    -eq "$base\jre")
T 'Env/External'    ($v.Env -eq 'PROD' -and $v.External -eq 'true')
T 'InstallMode'     ($v.InstallMode -eq 'STATIC' -and $v.ModeReason -eq 'packaged')
T 'GantryURL/ManifestURL' ($v.GantryURL -like 'https://swiskey-execution.ibb.ubs.com/*' -and $v.ManifestURL -like '*gantryProtocolHandler.html')
T 'PackageVersion'  ($v.PackageVersion -eq '2.0.0+ske2524.20261031')
T 'Flat legacy key' ((Get-ItemProperty $flat).InstallDir -eq $v.InstallDir)
$h=(Get-ItemProperty 'Registry::HKEY_CLASSES_ROOT\ske-gantry\shell\open\command').'(default)'
T 'Protocol handler' ($h -like '"*gantry.exe" start manifest -url "%1"')
T 'URL Protocol value' ($null -ne (Get-ItemProperty 'Registry::HKEY_CLASSES_ROOT\ske-gantry').'URL Protocol')
$as=Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Active Setup\Installed Components\{2DEB8BE9-A9A7-5A3A-912C-28B58AB23910}'
T 'Active Setup StubPath' ($as.StubPath -like '"*gantry.exe" register')
T 'Active Setup Version'  ($as.Version -eq '1,0,0,0')
T 'Receipt in ProgramData' (Test-Path "$env:ProgramData\swiskey-execution\install-record-prod-external.json")
T 'Start Menu shortcut' (Test-Path "$env:ProgramData\Microsoft\Windows\Start Menu\Programs\SwisKey Execution\SwisKey Execution (EXTERNAL).lnk")
```

Also check:
* **ShortcutDir.** `$v.ShortcutDir` is the literal text `{SHORTCUTDIR}`. This is expected. Record it, and re-read it after section 8 to see whether gantry changed it.
* **Shortcut contents.** Target `...\gantry\gantry.exe`; arguments `start browser -url https://swiskey-execution.ibb.ubs.com/request/webstart/gantryProtocolHandler.html`; icon is `ske.ico`.
* **MSI only:** the product is listed in Apps & features with the SwisKey icon, and *Modify/Repair* are disabled. `Get-Package -Name 'SwisKey*'` returns it.
* **PSADT only:** no entry in Apps & features is expected (the script doesn't create one). Detection is by script/registry only.
* **gantry.exe signature:** `Get-AuthenticodeSignature "$base\gantry\gantry.exe"`. Record the Status and issuer (see gap 5 in the main guide: the issuer is a UAT CA).
* **Detection script:** `powershell -ExecutionPolicy Bypass -File C:\ske\extract\intune\Detect-SwisKeyExecution.ps1; $LASTEXITCODE`. It must print one line and exit `0`. Run it as SYSTEM and 64-bit (`C:\Windows\System32\...\powershell.exe`).
* **Locked file test (PSADT only).** Start `gantry.exe` from an interactive session, then run the install again in interactive mode. PSADT must offer to close `gantry`, not fail with a sharing violation.

### 6.3 Record the result

Save `install.log` / the PSADT log with the results table in section 11.

## 7. Per-user behaviour (Active Setup)

Continue on the same VM after 6.2.

1. Log in as **`skeuser1`** (existed before the install). Active Setup runs `gantry.exe register` at logon. Confirm in that user's session:
```powershell
Get-ChildItem HKCU:\Software\Microsoft\Active Setup\Installed Components -ErrorAction SilentlyContinue | Where-Object PSChildName -like '{2DEB8BE9*'
Get-ChildItem "$env:LOCALAPPDATA\swiskey-execution" -Recurse -Depth 2
Get-ChildItem HKCU:\Software -Recurse -Depth 2 | Where-Object Name -like '*SwisKey*'
```
   **Expected:** the HKCU Active Setup marker with version `1,0,0,0`; `%LOCALAPPDATA%\swiskey-execution` created, containing the receipt; a per-user installer context key. Note the exact paths in your results: they are not documented elsewhere.
2. Create and log in as **`skeuser2`** (didn't exist at install). The same state should appear on first logon. This is the "users created after deployment" case.
3. **Self-heal:** as `skeuser1`, delete `%LOCALAPPDATA%\swiskey-execution` and the HKCU marker, then launch the Start Menu shortcut. gantry should recreate the state. If it doesn't, report it. The package documentation claims it self-heals.
4. **Re-registration:** bump `Version` in the Active Setup key to `2,0,0,0` (as SYSTEM), log `skeuser1` off and on. `register` should run again.
5. **No shortcut from `register`:** confirm that `register` itself didn't create a shortcut (the Start Menu one is the package's).
6. **Shortcut and protocol handler:** with network access, click the shortcut, and run `start ske-gantry://test` from `cmd`. Record what happens. The handler runs `gantry.exe start manifest -url "ske-gantry://test"`. A real URL is needed for a full run. The key checks are that `gantry` starts, uses the packaged JRE and **does not download a JRE**. Check `%TEMP%\gantry-*.log` and `ske-launcher-*.log`; the install mode in the log should read `STATIC` / `packaged`.
7. **ShortcutDir.** Re-read `HKLM:\...\PROD-EXTERNAL\ShortcutDir`. Record whether it changed from `{SHORTCUTDIR}`. Raise the result with the SKE team either way.

## 8. Upgrade tests

Revert to `BASELINE`, install the **current** package, then upgrade it.

### 8.1 Make an "upgrade" build

Same-version reinstall alone is not enough. Create version `2.0.1` of each package:

| Package | Change |
|---|---|
| MSI (v3 and v4) | In the `.wxs`: `Version="2.0.1"` and the `PackageVersion` registry value `2.0.1+test`. Rebuild. Keep `UpgradeCode` **unchanged**. |
| PSADT | In `Deploy-Application.ps1`: `$appVersion = '2.0.1+test'`. |
| Detection script | Set `$expectedVersion = '2.0.1+test'`. |

To prove the payload is replaced, make a harmless change to the payload copy used by the new build (for example append a byte to a **copy** of `ske.ico`), or just check the file's timestamp.

### 8.2 Scenarios

| # | Scenario | Steps | Expected |
|---|---|---|---|
| U1 | Upgrade 2.0.0 → 2.0.1 (MSI) | `msiexec /i NEW.msi /qn /l*v upgrade.log` | One product in Apps & features (not two). `PackageVersion` = `2.0.1+test`. Files, shortcut, receipt, handler and Active Setup entry are all still present. Old product removed. |
| U2 | Same-version reinstall (MSI) | Install the 2.0.0 MSI again over 2.0.0 | Succeeds (`AllowSameVersionUpgrades`), no duplicates. |
| U3 | Downgrade (MSI) | Install 2.0.0 over 2.0.1 | **Blocked** with "A newer version ... is already installed". |
| U4 | Upgrade (PSADT) | Run the 2.0.1 script with `-DeploymentType Install` over a 2.0.0 install | `PackageVersion` updated; files overwritten; no error. |
| U5 | Detection across upgrade | Run `Detect-SwisKeyExecution.ps1` after each step | Old script version → exit 1 after upgrade; updated script → exit 0. |
| U6 | Upgrade while running | Start `gantry.exe`, then upgrade | MSI: a restart-required or files-in-use condition is reported, or it replaces on reboot; record what happens. PSADT: prompts to close `gantry`. |
| U7 | Per-user state survives | With `skeuser1` registered, upgrade, then log in | `%LOCALAPPDATA%\swiskey-execution` untouched; no data loss. Active Setup re-run only if you bumped its `Version`. |
| U8 | MSI over PSADT (or the reverse) | Install one, then the other | **Not supported.** Record what happens (conflict, duplicate Apps & features entry), and decide which one your estate standardises on. |

## 9. Uninstall and Repair tests

Start from a fresh install, with `skeuser1` registered (section 7).

### 9.1 Uninstall

| Package | Command |
|---|---|
| MSI | `msiexec /x C:\ske\extract\wix\PROD-EXTERNAL.msi /qn /l*v C:\ske\uninstall.log` (or `/x {ProductCode}`) |
| PSADT | `Deploy-Application.exe -DeploymentType Uninstall -DeployMode Silent` |

**Expected after uninstall (run as admin):**
```powershell
$gone = @(
 'C:\Program Files\swiskey-execution',
 'HKLM:\SOFTWARE\SwisKeyExecution\gantry\PROD-EXTERNAL',
 'Registry::HKEY_CLASSES_ROOT\ske-gantry',
 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Active Setup\Installed Components\{2DEB8BE9-A9A7-5A3A-912C-28B58AB23910}',
 "$env:ProgramData\swiskey-execution\install-record-prod-external.json",
 "$env:ProgramData\Microsoft\Windows\Start Menu\Programs\SwisKey Execution\SwisKey Execution (EXTERNAL).lnk"
)
$gone | % { "{0,-100} {1}" -f $_, $(if(Test-Path $_){'STILL THERE'}else{'gone'}) }
```
All six must be `gone`. Also check:
* The empty folders `%ProgramData%\swiskey-execution` and `...\Start Menu\Programs\SwisKey Execution` are removed (they should go when empty).
* `HKLM:\SOFTWARE\SwisKeyExecution\gantry` (the flat legacy key): the **MSI** removes it (it owns that component). **PSADT** leaves it unless it is the last identity: check and record. If PSADT leaves it behind on its own, the detection logic is unaffected, but note it.
* **Per-user state is intentionally left.** `skeuser1`'s `%LOCALAPPDATA%\swiskey-execution` and HKCU keys remain; the package does not touch them. To remove them: `gantry uninstall` as that user (run it **before** uninstalling the package, since `gantry.exe` will be gone afterwards). Test this once.
* **Detection after uninstall** returns exit 1 and prints nothing.
* **Uninstall while running** (`gantry.exe` open): PSADT should show the 60-second close-apps countdown. MSI reports files in use; record the behaviour.
* Reinstall after uninstall works and leaves a clean result (no leftover from the previous run).

### 9.2 Coexistence (optional, if you have a second SKE package such as UAT or INTERNAL)

Install `PROD-EXTERNAL`, then the second identity. Expected: both keys exist under `HKLM\SOFTWARE\SwisKeyExecution\gantry\`; one shared `InstallDir`; one `ske-gantry` handler. Uninstall `PROD-EXTERNAL` with PSADT: the launcher, JRE and `ske-gantry` handler must **stay** because the other identity is installed. Then uninstall the second: everything goes. (The MSI doesn't contain this "last one out" logic; record what it does to the shared handler and files in this case, since MSIs of two identities would own the same paths.)

### 9.3 Repair (PSADT)

Delete or corrupt `gantry.exe`, then run `Deploy-Application.exe -DeploymentType Repair -DeployMode Silent`. **Expected:** `gantry.exe` re-copied, nothing else changed. Detection returns exit 0 again.
For the MSI, `msiexec /fa PROD-EXTERNAL.msi` forces a reinstall of all files even though the Repair button is hidden in Apps & features.

## 10. Intune end-to-end (once sections 3 to 9 pass)

1. Build the package: place your PSADT `AppDeployToolkit\` in `intune\stage\` as the script instructs, then `intune\build-intunewin.cmd`. Output is under `intune\out\`.
2. Create a Win32 app from `intune\intune-app.json`: install and uninstall commands, **System** context, restart suppressed, x64, Windows 10 1809+, the return codes, and the detection script (**run as 64-bit**, not 32-bit).
3. Assign as **required to a pilot device group** (devices, not users).
4. On the device, check `C:\ProgramData\Microsoft\IntuneManagementExtension\Logs\IntuneManagementExtension.log` for the install result and detection.
5. Test: install, detection after install, upgrade by supersedence (publish 2.0.1 with "supersedes" set), uninstall by assignment removal ("uninstall" assignment).
6. Check a **new user logon** after the Intune install (Active Setup).
7. For VDI/FSLogix estates, repeat in the golden image process, and verify `%LOCALAPPDATA%\swiskey-execution` is in the profile container (see section 5.6 of the main guide).

## 11. Results template

| # | Package | Test | Expected | Actual | Pass/Fail | Evidence (log/file) |
|---|---|---|---|---|---|---|
| 3 | WiX v3 | Build | Built, ICE61 only | | | |
| 4 | WiX v4/v5 | Build | Built, ICE61 only | | | |
| 6.1 | MSI v3 | Install | exit 0 | | | |
| 6.2 | MSI v3 | State checks | All OK | | | |
| 6.1 | MSI v4 | Install | exit 0 | | | |
| 6.2 | MSI v4 | State checks | All OK | | | |
| 6.1 | PSADT | Install (SYSTEM) | exit 0 | | | |
| 6.2 | PSADT | State checks | All OK | | | |
| 7 | any | Active Setup, existing user | HKCU marker + `%LOCALAPPDATA%` state | | | |
| 7 | any | Active Setup, new user | same | | | |
| 7 | any | Self-heal | state recreated | | | |
| 7 | any | ShortcutDir after register | record value | | | |
| 7 | any | Launch: no JRE download | STATIC / packaged in log | | | |
| 8 | each | U1 to U8 | see table | | | |
| 9 | each | Uninstall: six items gone | all gone | | | |
| 9 | PSADT | Coexistence / last-one-out | as described | | | |
| 9 | PSADT | Repair | `gantry.exe` restored | | | |
| 10 | Intune | End to end | install, detect, upgrade, uninstall | | | |

## 12. Report back

Send the SKE team and the main guide's owner:
1. The completed results table and logs.
2. Any fix you made to a template, with the diff.
3. The answers to the open questions: what `ShortcutDir` became (section 7.7), whether self-heal works (7.3), whether upgrades while running behave acceptably (U6), and the signing issuer concern (the UAT CA on a PROD package).
4. Your decision on **MSI vs PSADT** as the standard for your estate. Don't deploy both.

---

## Appendix A – Inspect an MSI from PowerShell

```powershell
$msi='C:\ske\extract\wix\PROD-EXTERNAL.msi'
$i=New-Object -ComObject WindowsInstaller.Installer
$db=$i.GetType().InvokeMember('OpenDatabase','InvokeMethod',$null,$i,@($msi,0))
function Q($sql){ $v=$db.GetType().InvokeMember('OpenView','InvokeMethod',$null,$db,@($sql)); $v.GetType().InvokeMember('Execute','InvokeMethod',$null,$v,$null)
 while($r=$v.GetType().InvokeMember('Fetch','InvokeMethod',$null,$v,$null)){ $n=$r.GetType().InvokeMember('FieldCount','GetProperty',$null,$r,$null); (1..$n|%{$r.GetType().InvokeMember('StringData','GetProperty',$null,$r,$_)}) -join ' | ' } }
Q 'SELECT `Property`,`Value` FROM `Property`' | Select-String 'ProductVersion|UpgradeCode|ProductCode'
Q 'SELECT `Name`,`Value` FROM `Registry`' | Select-String 'PackageVersion|InstallMode'
Q 'SELECT `Shortcut`,`Target`,`Arguments` FROM `Shortcut`'
Q 'SELECT `File`,`FileName` FROM `File` WHERE `Component_`=''InstallRecordFile'''
```

## Appendix B – Reset between runs

Prefer reverting to the `BASELINE` snapshot. If you must clean by hand, uninstall the package, then delete `C:\Program Files\swiskey-execution`, `HKLM\SOFTWARE\SwisKeyExecution`, `HKCR\ske-gantry`, the Active Setup key `{2DEB8BE9-A9A7-5A3A-912C-28B58AB23910}`, `%ProgramData%\swiskey-execution`, the All Users Start Menu `SwisKey Execution` folder, and each test user's `%LOCALAPPDATA%\swiskey-execution` plus the HKCU Active Setup marker.
