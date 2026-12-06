# SwisKey Execution (SKE) launcher: packaging and signing artefacts

Work products for repackaging the SKE launcher (`gantry.exe` plus JRE) with Intune/PSADT and WiX/MSI, and for the code-signing transition from the UBS CA to a public CA.

Only things that **cannot** be extracted from the installer executable are kept here. Anything `wax extract` produces (`payload\`, `psadt\`, `wix\`, `intune\`, `package-spec.json`, install record) is regenerated from the executable and is deliberately not committed.

| Path | What it is | Audience |
|---|---|---|
| `bundle/PACKAGING-GUIDE.md` | How a package engineer uses the extract (Intune, PSADT, WiX, ConfigMgr, VDI) | Package engineers. Copy into the extract root. |
| `bundle/LAB-TEST-GUIDE.md` | Runbook to build and test WiX v3, PSADT, install/upgrade/uninstall in a lab VM | Package engineers. Copy into the extract root. |
| `patches/ske-packaging-fixes.patch` | Hand fixes to the generated templates: MSI `PackageVersion`, install receipt, Start Menu shortcut, ICE handling. Made against wax `2.0.0+ske2524.20261031`, `-p1` from the extract root. | SKE engineers |
| `docs/GENERATOR-CHANGE-SPEC.md` | What to change in the wax generator (C1 to C14), CI, acceptance checklist | SKE engineers |
| `docs/SIGNING-TRANSITION.md` | Plan and findings for the move from the UBS CA to a public CA; section 7 is standalone for package engineers | SKE engineers, then package engineers |
| `scripts/Apply-PackagingFixes.ps1` | Applies the patch to a fresh extract and copies in the guides | SKE / package engineers |

## Workflow

1. Extract from the installer: `wax extract -out <dir>` (the executable's own `extract` command).
2. Apply the fixes: `scripts\Apply-PackagingFixes.ps1 -ExtractDir <dir>` (`-CheckOnly` to test first).
3. Follow `bundle/LAB-TEST-GUIDE.md` in a lab VM.

When the generator carries the fixes (GENERATOR-CHANGE-SPEC C1 to C4), the patch and the script become unnecessary and should be removed.

## Status (2026-12-06)

* WiX v4/v5 MSI built with WiX 5.0.2 and validated (ICE61 warning only).
* **Untested:** WiX v3 build, the PSADT script, install/upgrade/uninstall, per-user Active Setup, Intune end to end.
* Signing: no timestamp on `gantry.exe`; certificate expires 2027-08-17; issuer is a UAT CA. See `docs/SIGNING-TRANSITION.md`.
