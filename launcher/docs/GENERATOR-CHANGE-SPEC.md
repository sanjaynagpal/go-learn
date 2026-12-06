# wax Generator Change Specification

**Audience:** the SKE engineer who owns the wax generator (`wax extract`). **Goal:** make the templates and the extract output carry the fixes that were made by hand to one extract, add the signing metadata needed for the CA transition, and add automated checks so the output is built and validated, not just rendered.

**Reference material (in this repository):**
* `patches/ske-packaging-fixes.patch`: the exact hand edits, as a diff against the generated files. Each change below says which hunk it corresponds to.
* `bundle/PACKAGING-GUIDE.md`, `bundle/LAB-TEST-GUIDE.md`: the documents to generate or ship with each extract.
* `docs/SIGNING-TRANSITION.md`: the reason for changes C9 to C11.

> I did not have the wax source, only generated output. File names and function names below are therefore described by **what the output looks like**; map them to your template files. Every literal value shown for `PROD-EXTERNAL` must come from the spec or identity in the generator, not be hard-coded.

## 1. Summary of changes

| ID | Change | Output files affected | Priority |
|---|---|---|---|
| C1 | Write `PackageVersion` in MSI templates | `product-wix3.wxs`, `product-wix4.wxs` | P1 (breaks Intune detection for MSI) |
| C2 | Deploy the install receipt in PSADT and MSI | `Deploy-Application.ps1`, both `.wxs` | P2 |
| C3 | Create/remove the All Users Start Menu shortcut in PSADT and MSI | `Deploy-Application.ps1`, both `.wxs` | P2 |
| C4 | ICE suppression + validation step in build scripts | `build-msi-wix3.cmd`, `build-msi-wix4.cmd` | P1 (WiX 3 build fails otherwise) |
| C5 | Resolve the `ShortcutDir` question and document it | `package-spec.json`, templates | P2 |
| C6 | Reconcile the Active Setup GUID between spec and templates | `package-spec.json`, templates | P3 |
| C7 | Put the detection contract in the spec; make the detection script and Intune JSON consume it | `package-spec.json`, `Detect-*.ps1`, `intune-app.json` | P2 |
| C8 | Ship the guides with every extract, generated from the spec | new files | P2 |
| C9 | Add the `signing` block to `package-spec.json` from the real binary | `package-spec.json` | P1 |
| C10 | Signature checks at extract time (unsigned, expired, no timestamp, issuer) | generator | P1 |
| C11 | Update guide and template text for the transition | docs, template comments | P2 |
| C12 | CI: build and validate the generated output | pipeline | P1 |
| C13 | Version bookkeeping and remove "never compiled" text only once CI proves it | templates | P3 |
| C14 | Fix known wording/accuracy issues | templates | P3 |

## 2. Detailed changes

### C1. `PackageVersion` in the MSI

**Problem.** `Detect-SwisKeyExecution.ps1` and the Intune registry rule require `HKLM\SOFTWARE\SwisKeyExecution\gantry\<IDENTITY>\PackageVersion`. Only PSADT writes it, so an MSI install is never "detected".

**Change.** In both `.wxs` templates, in the per-identity registry component (the one with `Key="SOFTWARE\SwisKeyExecution\gantry\<IDENTITY>"`, not the legacy flat key), after the last `RegistryValue` add:

```xml
<!-- Not written by wax. Lets Intune/ConfigMgr tell an upgrade from a fresh install; same value PSADT writes. -->
<RegistryValue Type="string" Name="PackageVersion" Value="{{FullVersion}}" />
```

`{{FullVersion}}` is the same string PSADT uses for `$appVersion` and the detection script uses for `$expectedVersion` (here `2.0.0+ske2524.20261031`). Use **one** variable for all three so they can't drift.

**Patch reference:** both `product-wix*.wxs` hunks that add `PackageVersion`.
**Accept when:** an MSI built from the output contains the `Registry` row `PackageVersion = <FullVersion>`, and the detection script exits 0 after `msiexec /i`.

### C2. Install receipt

**Problem.** `package-spec.json` lists `install-record-<env>-<zone>.json` under `machineFiles` (destination `%PROGRAMDATA%\swiskey-execution\`), but neither template deploys it.

**Change.**
* **PSADT.** After the registry/Active Setup section, before the post-install log line:
```powershell
$recordFolder = Join-Path $envProgramData 'swiskey-execution'
New-Folder -Path $recordFolder
Copy-File -Path (Join-Path (Split-Path $payloadRoot -Parent) '{{RecordFileName}}') -Destination $recordFolder
```
  Uninstall: `Remove-File` of that file; remove the `swiskey-execution` folder only if empty.
* **MSI.** New directory `RECORDFOLDER` under `CommonAppDataFolder` (v3: nested `Directory`; v4: `StandardDirectory`), a component group with the JSON file (`Source="$(var.PayloadDir)\..\{{RecordFileName}}"`, `KeyPath="yes"`) and `RemoveFolder On="uninstall"`, referenced from the `Feature`.

**Generator work.** The generator already creates the record file at the extract root. Make sure the **file name is read from the spec's `machineFiles` entry** rather than rebuilt, and that PSADT and WiX derive the destination from it (so any future change to the spec flows through).
**Patch reference:** `InstallRecord` component group; PSADT "Install receipt" block.
**Accept when:** after install the file exists at `%ProgramData%\swiskey-execution\<file>`, after uninstall it's gone and the empty folder is removed.

### C3. Shortcut

**Problem.** `perUserShortcut` in the spec says the packaging solution owns the shortcut and must remove it on uninstall, but the templates create nothing. Every package engineer has to rediscover the arguments.

**Change.** Drive from the spec's `perUserShortcut` object (`fileName`, `targetPath`, `targetArguments`, `iconPath`, `description`), not literals.
* **PSADT.** Add two variables at the top (`$shortcutFolder = Join-Path $envCommonStartMenuPrograms '<folder from spec defaultShortcutDir>'`, `$shortcutPath = Join-Path $shortcutFolder '<fileName>'`) and in Install:
```powershell
New-Folder -Path $shortcutFolder
New-Shortcut -Path $shortcutPath -TargetPath $gantryExe `
    -Arguments '{{targetArguments}}' `
    -IconLocation (Join-Path $baseFolder 'ske.ico') -Description $appName -WorkingDirectory $installFolder
```
  In Uninstall: `Remove-File $shortcutPath`, then remove the folder only if empty (`Remove-Folder` is recursive in PSADT; guard with a `Get-ChildItem` check).
* **MSI.** Directory `SHORTCUTFOLDER` under `ProgramMenuFolder` named from the spec; a component with `Shortcut` (`Target="[INSTALLFOLDER]gantry.exe"`, `Arguments`, `WorkingDirectory="INSTALLFOLDER"`, `Icon="SkeIcon"`), `RemoveFolder On="uninstall"`, and a KeyPath `RegistryValue` under the identity key (`ShortcutInstalled`, integer 1).
* **Opt-out.** Add a generator option (for example `-no-shortcut`) that omits the block and the `ComponentGroupRef`. Some estates forbid shortcuts.
* If `defaultShortcutDir` is not under `%ProgramData%\Microsoft\Windows\Start Menu\Programs`, the `ProgramMenuFolder` mapping is wrong: fail the extract with a clear message or fall back to emitting a comment instead of a shortcut.

**Accept when:** the shortcut exists with the exact target/arguments from the spec after install, and is gone after uninstall; `wix msi validate` (with C4's suppressions) is clean.

### C4. Build scripts: ICE handling and validation

**Problem.** A shortcut in `ProgramMenuFolder` in a per-machine package raises ICE38, ICE43, ICE57, ICE90. WiX 3 `light` runs ICE and fails the build. WiX 4+ `wix build` doesn't run ICE, so the problem hides until someone validates.

**Change.**
* `build-msi-wix3.cmd`: `light -sice:ICE38 -sice:ICE43 -sice:ICE57 -sice:ICE90 -out ...`
* `build-msi-wix4.cmd`: after `wix build`, add:
```bat
wix msi validate -sice ICE38 -sice ICE43 -sice ICE57 -sice ICE90 "%OUTPUT%"
if errorlevel 1 exit /b 1
```
* Both: add a REM block explaining the suppression (shortcut resolves to All Users menu under ALLUSERS=1). Keep it in the template so it travels with the output.
* ICE61 (same-version upgrade, from `AllowSameVersionUpgrades="yes"`) is a **warning**. Either keep it with a comment, or change the template to compare on the full version. Decide and document: a re-signed release changes only the build metadata, which MSI ignores.

**Patch reference:** the two `.cmd` hunks.
**Accept when:** both scripts run clean (see C12) with only the ICE61 warning.

### C5. `ShortcutDir = {SHORTCUTDIR}`

**Observation.** The registry value `ShortcutDir` is written as the literal string `{SHORTCUTDIR}` by PSADT and both `.wxs` files. The string also exists as a constant inside `wax`/`gantry` next to the `register` command line and in the help text for `-shortcutdir`, so it is probably meant to be resolved by the launcher at `register` time. PSADT's own comment says the token is "deliberately NOT resolved".

**Change (generator).**
1. Confirm with the launcher owner what the launcher does with it (reads it as is? replaces it per user? treats it as "unset"?).
2. Document the answer once in `package-spec.json` `notes` and in `PACKAGING-GUIDE.md`, and put the same sentence in the template comments, so package engineers stop asking.
3. If the token is not resolved by the launcher, change the generator to write the real default (`defaultShortcutDir` from the spec) instead, in all three templates.

**Accept when:** a written answer is in the spec and guides, and a lab test (LAB-TEST-GUIDE section 7.7) shows the stated behaviour.

### C6. Active Setup GUID

**Problem.** The spec says `<YOUR-PACKAGE-GUID>` ("Choose your own GUID") while PSADT and the `.wxs` contain `{2DEB8BE9-A9A7-5A3A-912C-28B58AB23910}`. That GUID is name-based (UUID v5-looking), probably derived from the identity, like `UpgradeCode`.

**Change.** Pick one:
* **A (recommended).** Derive the GUID from the identity, state that in the spec (`activeSetup.keyPath` carries the real GUID, plus a `note` saying it is derived and stable), and keep the templates as they are. Add a generator unit test that the spec and the templates use the same value.
* **B.** Leave the placeholder in the spec and make the templates take a `-activesetup-guid` option.

Either way, the value must never change between releases of the same identity or the old key is orphaned.

### C7. Detection contract

**Change.** Add to `package-spec.json`:
```json
"detection": {
  "registryKey": "HKLM\\SOFTWARE\\SwisKeyExecution\\gantry\\PROD-EXTERNAL",
  "versionValueName": "PackageVersion",
  "packageVersion": "2.0.0+ske2524.20261031",
  "launcherPath": "{INSTALLDIR}\\gantry.exe",
  "javaRootPath": "{JAVADIR}\\jdk8u504-b01-jre",
  "writtenBy": "package"
}
```
and make `Detect-SwisKeyExecution.ps1`, `intune-app.json`, PSADT and both `.wxs` read these values from the same source. Keep `writtenBy: "package"` (wax itself records no version).

### C8. Ship the guides

Generate `PACKAGING-GUIDE.md` and `LAB-TEST-GUIDE.md` into every extract from templates, filling in every value that appears in the spec (identity, versions, URLs, GUIDs, paths, file counts such as the JRE file count, signer details). Hard-coded values in the current guides that must become variables: `PROD-EXTERNAL`, `2.0.0+ske2524.20261031`, `2.0.0`, the URLs, `{2DEB8BE9-...}`, `DE7650D7-...`, `jdk8u504-b01-jre`, "175 files", the signer block. Remove from the generated guides the sentences that describe **this** manual patch ("Local amendments") once C1 to C4 are in the generator.

### C9. `signing` block

Add the `signing` object defined in `docs/SIGNING-TRANSITION.md` section 5.

* **Source of truth:** read from the Authenticode signature of the `gantry.exe` actually placed in `payload\`, at extract time. Parse every signature (dual-signed binaries have two): subject, issuer, thumbprint, notBefore/notAfter, digest algorithm, whether a timestamp countersignature exists.
* **JRE:** record the vendor signer once (read `bin\java.exe`).
* **Transition fields** (`plannedIssuer`, `dualSignedFrom`, `primarySignerOnlyFrom`) come from the release configuration, not from the binary.
* Bump the spec minor schema version (additive change). Keep consumers tolerant of unknown fields.

### C10. Signature checks at extract time

Fail (exit non-zero) or warn, as shown:

| Condition | Action |
|---|---|
| `gantry.exe` unsigned | **Fail** (document an override flag for lab use) |
| Certificate expired | **Fail** |
| Certificate expires within 90 days | Warn |
| No timestamp countersignature | **Fail** for PROD, warn otherwise |
| Digest weaker than SHA-256 | Fail |
| Issuer name matches a UAT/TEST pattern while `env=PROD` | **Fail**, or warn with an explicit acknowledgement flag |
| Signer differs from the signer on the installer `.exe` | Warn |
| Chain not buildable | Warn only (the build machine may not have the CA) |

These make findings F1 and F2 in the transition document impossible to ship by accident.

### C11. Transition wording in templates and guides

* In the template comments that say "`gantry.exe` must be signed by a publisher your application whitelisting permits" (spec `notes`, both `.wxs`, PSADT), add: "see `signing` in `package-spec.json` for the signer(s); allow the JRE vendor too."
* In the guide, replace the hard-coded signing paragraph with the generated block and the text from `SIGNING-TRANSITION.md` section 7.
* Add to `intune-app.json` notes: "Requirement: the endpoint trusts the signer(s) listed in `package-spec.json`."

### C12. Continuous integration

New pipeline stage that runs on every change to the generator or templates, on a Windows agent:

1. `wax extract -out build\extract` for each environment and zone you support (at least one PROD and one non-PROD, internal and external; the output differs per identity).
2. **Static checks:** every JSON file parses; every `.wxs` parses as XML; PowerShell parses (`[System.Management.Automation.Language.Parser]::ParseFile`); no unresolved `{{...}}` template markers in the output; the spec's identity matches the file contents.
3. **WiX 5.0.2 build and validate** (pin the version; WiX 6 and 7 require accepting the OSMF EULA): run `build-msi-wix4.cmd`, then `wix msi validate`. Query the MSI and assert the properties listed in the table below.
4. **WiX 3.14 build** (`build-msi-wix3.cmd`) on an agent with the toolset. Assert the same table.
5. **PSADT smoke test** on an ephemeral VM or container-isolated Windows agent: run Install/Uninstall as SYSTEM using a pinned PSADT v3.9.x, then run the state assertions from `LAB-TEST-GUIDE.md` section 6.2 and 9.1 as a script. Optional first, required when a disposable Windows runner exists.
6. **Signature checks** (C10) against the real binary the extract was built from.
7. Publish the extract plus guides, spec, the build logs and the validation output as pipeline artefacts.

MSI assertions (use the `WindowsInstaller.Installer` COM API, or `wix msi` tooling):

| Table | Assertion |
|---|---|
| `Property` | `UpgradeCode` equals the value derived from the identity and **equals the one in the previous release** (store a golden value per identity); `ProductVersion` matches the spec; `ALLUSERS=1` |
| `Registry` | `PackageVersion` = `FullVersion`; all spec registry values present; `{SHORTCUTDIR}` handling as decided in C5 |
| `Shortcut` | One row, target and arguments equal to the spec |
| `File` | `gantry.exe`, `ske.ico`, the receipt, the JRE sidecar, and the expected JRE file count |
| `Directory` | `RECORDFOLDER` and `SHORTCUTFOLDER` present |

### C13. Version bookkeeping and the "never compiled" notes

* Keep the "NOT COMPILED / NOT EXECUTED BY THE GENERATOR" notes in the template headers **until** C12 stages 3 to 5 run in your pipeline. Then reword to state what CI verifies (for example "Built with WiX 5.0.2 and validated in CI; install behaviour verified in lab").
* Decide the MSI version rule. Today `2.0.0+ske2524.20261031` becomes `2.0.0`, so two builds can differ only in metadata. Either map the build number into the fourth version field (`2.0.0.<n>`, note Windows Installer ignores the 4th field for upgrade comparisons) or require a patch/minor bump for any release that must be seen as an upgrade. Record the rule in the guide.
* Bump `waxVersion` and the spec `schemaVersion` according to your versioning policy. The additive fields (C7, C9) justify a minor.

### C14. Wording and accuracy fixes found while testing

* The template notes say "gantry.exe must be signed ..." twice; remove the duplicate list entries (notes appear both from the spec and in a hard-coded template block).
* The spec describes `{BASEDIR}` as `%LOCALAPPDATA%\swiskey-execution`, while PSADT and MSI put `ske.ico` under `Program Files\swiskey-execution`. Add a note to the spec, or add a separate `{PKGBASEDIR}` token for packaged installs.
* The `perUserShortcut.description` is `SwisKey Execution PROD-gantry.lnk`, which looks like a file name. Fix it to a human description.
* `defaultBaseDir` in the spec contains the **build machine's** user name (`C:\Users\sanja\AppData\Local\swiskey-execution`). Replace with `%LOCALAPPDATA%\swiskey-execution` so the extract doesn't leak a user name and is portable.
* The spec's `timestamp` and `Description` fields use the build date; keep them out of anything that is compared between builds to allow reproducible output.
* The PSADT header says the receipt path is documented in the layout comment; update the layout comment to include `install-record-<id>.json`.

## 3. Backward compatibility

* All additions are additive. Existing consumers that read `package-spec.json` ignore unknown fields.
* Packages already deployed from an old extract detect as **not installed** under the new detection script only if `PackageVersion` isn't present: PSADT-installed machines already have it. MSI-installed machines from the old template don't, so they are reinstalled once. Tell package engineers.
* Never change `UpgradeCode`, the Active Setup GUID, or the identity key names. They are the upgrade and uninstall contract.

## 4. Release steps for the generator

1. Implement C1 to C4 and C12 first (they fix defects); release as a patch version. Keep `patches/ske-packaging-fixes.patch` as the expected diff: after the change, generating an extract and diffing it against the old output + the patch should be empty.
2. Implement C9, C10, C11 and the signing transition document; release as a minor version.
3. Implement C5 to C8, C13, C14.
4. Give package engineers the new extract, the two guides, the changelog and the diff against the previous extract.
5. Run the lab runbook against the first release candidate and attach the results.

## 5. Acceptance checklist (for the release owner)

- [ ] Output of `wax extract` contains no manual edits: regenerate and `diff` against the patched extract gives no semantic differences.
- [ ] CI is green for every supported identity.
- [ ] MSI `PackageVersion`, shortcut, receipt present; `UpgradeCode` unchanged from the previous release.
- [ ] `Detect-SwisKeyExecution.ps1` returns exit 0 after an MSI install and after a PSADT install, and exit 1 after uninstall.
- [ ] `signing` block present and equal to the actual signature; timestamp present.
- [ ] Extract fails for unsigned, expired, un-timestamped, or UAT-issued PROD binaries.
- [ ] `ShortcutDir` behaviour documented and verified in the lab.
- [ ] Guides generated, with no `PROD-EXTERNAL` or version literals left over in a non-PROD-EXTERNAL extract.
- [ ] Lab runbook results attached for MSI v3, MSI v4 and PSADT.
- [ ] Changelog and the signing dates communicated to package engineers.
