# Code Signing Transition: UBS CA to a Publicly Trusted CA

**Owner:** SKE engineering team. **Readers:** SKE engineers (sections 1 to 6), package engineers and endpoint security (section 7, which can be sent on its own).
**Status:** draft for review. Items marked **[CONFIRM]** could not be verified from the extract and need an answer from the owner named.

## 1. Why this document exists

SwisKey Execution binaries are currently signed with a certificate issued by an internal UBS CA. This is a temporary arrangement until a publicly trusted CA is used. The change affects every estate that redistributes SKE, because application whitelisting (AppLocker, WDAC, or a third-party product) decides whether `gantry.exe` may run, and packages are STATIC: the launcher never updates itself, so a new signature reaches machines **only through a new package**.

## 2. Current state (measured on `swiskey-execution-prod-ext.exe` and `payload\gantry.exe`)

| Property | Value |
|---|---|
| Subject | `CN=SwisKey Execution, OU=Codesigner, OU=CA, O=UBS, L=London, S=Greater London, C=CH` |
| Issuer | `CN=UBS Server CA UAT 3, OU=CH 999, OU=CA, O=UBS, C=CH` |
| Thumbprint | `DDE2EA68E03385E3E81A9D5757839BC3E380E329` |
| Valid | 2026-08-17 to **2027-08-17** |
| Signature algorithm | sha512RSA, EKU Code Signing |
| Timestamp countersignature | **None** |
| Chain on an unmanaged machine | `UnknownError`: chain does not build to a trusted root |
| Same cert on installer and `gantry.exe` | Yes |
| JRE (`bin\java.exe`) | Signed by `Eclipse Foundation` (valid on the test machine); a second publisher in the package |

### Findings that need action regardless of the CA switch

| # | Finding | Impact |
|---|---|---|
| F1 | **No timestamp.** Without an RFC 3161 countersignature a signature stops validating when the certificate expires. | Every installed copy of `gantry.exe` fails strict validation after **2027-08-17**, including machines that installed it earlier. A timestamped signature remains valid. |
| F2 | **Issuer is a UAT CA** (`UBS Server CA UAT 3`) on a PROD/EXTERNAL package. | Engineers and auditors will question it. Their allow-list may need a UAT root in a PROD trust store. **[CONFIRM with PKI team: intended?]** |
| F3 | Package engineers are told to whitelist the publisher, but nothing machine-readable describes the signer. | They cannot write rules without extracting the certificate themselves. Fixed by the `signing` block (section 5). |
| F4 | The JRE has a different publisher. | A rule covering only the UBS signer will block `java.exe` and the launcher will fail when it starts the JVM. Rules must include the Eclipse Foundation publisher. |

## 3. Target state

* `gantry.exe` and the installer `.exe` carry **two** signatures during the transition (UBS CA and the public CA), each with an RFC 3161 timestamp, SHA-256 digest or stronger, then only the public-CA signature after the cut-over.
* `package-spec.json` publishes the signer identity (section 5), so package engineers' rules can be generated, not hand-built.
* The launcher's own trust configuration (what it verifies when it downloads application payloads, and what `TrustStoreType` selects) is confirmed to work with the new CA. **[CONFIRM with launcher owner]**

## 4. Plan

### Phase 0 – Immediately: fix what needs no new CA (release R1)

1. Re-sign `gantry.exe` and the installer with the **current** certificate **plus a timestamp**: `signtool sign /fd sha256 /td sha256 /tr <approved RFC3161 URL> ...`. The certificate's own algorithm is sha512RSA, which is fine. The point is the added timestamp. This removes the 2027-08-17 cliff for new installs.
2. Answer F2 with PKI: either confirm UAT-issued signing is acceptable for PROD (and document why), or obtain a PROD-issued code-signing certificate and use it in R1.
3. Add the `signing` block to `package-spec.json` (section 5) and the guides (section 6 of this document, plus `GENERATOR-CHANGE-SPEC.md`).
4. Publish R1 to the package engineers with a new version string. Installed estates running an un-timestamped `gantry.exe` must be repackaged before 2027-08-17. **Set an internal deadline of 2027-06-30**, which leaves room for estate change windows.

### Phase 1 – Dual signing (release R2, when the public-CA certificate is issued)

1. Obtain the public-CA code-signing certificate (EV or OV per UBS policy; HSM-backed key requirements mean a cloud or HSM signing service is likely). **[CONFIRM: which CA, key custody, signing service]**
2. Sign the binary with the first signature, then append the second:
```
signtool sign /fd sha256 /td sha256 /tr <tsa> /sha1 <UBS-thumbprint>   gantry.exe
signtool sign /as /fd sha256 /td sha256 /tr <tsa> /sha1 <PUBLIC-thumbprint> gantry.exe
signtool verify /pa /all /v gantry.exe
```
   `/as` appends. `verify /all` must show **both** signatures valid with timestamps. (`/tr` with `/td` is the RFC 3161 form; do not use the legacy `/t`.)
3. Release R2. Its signing block lists both signers. A machine whose rule trusts either CA continues to run it. This removes the need for a coordinated flag day.
4. Package engineers update their allow-list **before** or **together with** deploying R2. R2 is safe on estates that still only trust UBS, because the first signature remains.

### Phase 2 – Cut-over (release R3)

1. After the agreed notice period, ship R3 signed with the public CA only (timestamped).
2. Publish a deprecation date for the UBS signature. Recommended notice: at least two release cycles after R2, and not less than 90 days.
3. Remove the UBS signer from the signing block. Update the guides.
4. Revoke or let lapse the UBS code-signing certificate only after the last R1/R2-based estates have moved. Timestamped signatures stay valid after the certificate expires or is revoked **after** signing, unless the revocation date precedes signing.

### Phase 3 – Verify the launcher's own trust

Whatever the launcher does when it contacts `swiskey-execution.ibb.ubs.com`, downloads application payloads, or reads `TrustStoreType` may depend on the UBS CA. Before R2, test on a clean machine that trusts **only** the public CA: install R2 packaged, run `register`, and launch an application. Record the result. **[CONFIRM with launcher owner whether payload verification pins the UBS CA]**

## 5. The `signing` block (to add to `package-spec.json`)

```json
"signing": {
  "required": true,
  "note": "gantry.exe must be signed by a publisher your application whitelisting permits.",
  "signers": [
    {
      "role": "launcher",
      "files": ["payload/gantry.exe"],
      "subject": "CN=SwisKey Execution, OU=Codesigner, OU=CA, O=UBS, L=London, S=Greater London, C=CH",
      "issuer": "CN=UBS Server CA UAT 3, OU=CH 999, OU=CA, O=UBS, C=CH",
      "thumbprint": "DDE2EA68E03385E3E81A9D5757839BC3E380E329",
      "notBefore": "2026-08-17T09:16:59Z",
      "notAfter": "2027-08-17T09:26:59Z",
      "digest": "sha256",
      "timestamped": true,
      "status": "current",
      "retireAfter": null
    },
    {
      "role": "jre",
      "files": ["payload/jre/jdk8u504-b01-jre/bin/*.exe", "payload/jre/jdk8u504-b01-jre/bin/*.dll"],
      "subject": "CN=Eclipse Foundation, O=Eclipse Foundation, L=Bruxelles, C=BE",
      "status": "third-party",
      "note": "Signed by the JRE vendor. Do not re-sign. Not every file in the JRE is signed."
    }
  ],
  "transition": {
    "plannedIssuer": "<public CA name>",
    "dualSignedFrom": "<release>",
    "primarySignerOnlyFrom": "<release>"
  }
}
```

Rules for the generator: populate this from the actual certificate on `gantry.exe` at extract time (do not hard-code), set `timestamped` from the real signature, and fail the extract (or warn loudly) if the binary is unsigned, expired, or lacks a timestamp.

## 6. Verification checklist for each release (SKE engineering)

```powershell
# Run on the release artefacts before publishing
foreach ($f in 'swiskey-execution-<env>-<zone>.exe', 'payload\gantry.exe') {
  signtool verify /pa /all /v $f
  Get-AuthenticodeSignature $f | Format-List Status, SignerCertificate, TimeStamperCertificate
}
```

| Check | Required |
|---|---|
| Every signature has a timestamp (`TimeStamperCertificate` not empty) | Yes |
| Digest SHA-256 or stronger | Yes |
| Phase 1: exactly two signatures, both valid, and both listed in `signing.signers` | Yes |
| Thumbprints in `package-spec.json` match the binary | Yes |
| Chain builds on a machine with the CA(s) installed (not only on the build machine) | Yes |
| Installer and `gantry.exe` carry the same signers | Yes |
| Certificate has at least 12 months of validity left, or an issuance date is scheduled | Yes |
| `gantry.exe` runs under a **test AppLocker/WDAC policy** with the publisher rule from section 7 | Yes |

## 7. For package engineers and endpoint security (can be sent standalone)

### What is changing

SKE binaries are signed with a certificate from an internal UBS CA. A publicly trusted CA signature will be **added**, and later the UBS signature will be removed. You will be told the release numbers and dates. Until the final release, binaries carry both signatures.

### What you must do

1. **Identify the signers.** Read the `signing` block in `package-spec.json` of each package you receive. Do not rely on the certificate in this document alone: it describes the situation at the time of writing.
2. **Allow both signers during the transition.** For AppLocker or WDAC, use **publisher** (subject) rules, not file-hash rules (a hash breaks with every release). Allow:
   * the SKE launcher signer(s) listed in the block, for `gantry.exe`;
   * `CN=Eclipse Foundation, O=Eclipse Foundation, L=Bruxelles, C=BE` for the bundled JRE (`java.exe`, `javaw.exe` and its DLLs). A rule that omits it blocks the JVM.
3. **Make sure the CA chain is trusted on devices.** The UBS issuing and root CA certificates, and later the public root/intermediate, must be in the machine trust store. Signature validation fails on a device that doesn't trust the issuer even if the binary was signed correctly.
4. **Do not repackage with changes to the signature.** Do not re-sign `gantry.exe` yourself: that changes the publisher and breaks the support model. Sign your own wrapper (MSI, `Deploy-Application.exe`) with your own certificate.
5. **Plan a package refresh.** Installs are STATIC, so the launcher is only updated by deploying a new package version. Schedule a refresh before **2027-06-30**, and again at the cut-over release. Detection uses the `PackageVersion` value, so a re-signed release is a new version and Intune/ConfigMgr will treat it as an upgrade.
6. **Test before broad deployment.** The lab runbook (`LAB-TEST-GUIDE.md`) covers install, upgrade and uninstall. Add: the binary launches under your whitelisting policy, on a device that trusts only the new CA (after the cut-over release).

### Known dates (update as they are confirmed)

| Date | Event |
|---|---|
| 2027-08-17 | Current certificate expires. Un-timestamped signatures stop validating. |
| 2027-06-30 | Internal deadline to have repackaged estates on a timestamped build. |
| TBD | R2: dual-signed release |
| TBD | R3: public-CA only |

### Troubleshooting

| Symptom | Likely cause |
|---|---|
| `gantry.exe` does not start, no error; AppLocker event 8004/8007 or WDAC 3077 | Publisher not allowed. |
| `java.exe` blocked after allowing the SKE publisher | Eclipse Foundation publisher missing. |
| `Get-AuthenticodeSignature` returns `UnknownError` / "chain could not be built" | Issuer or root CA not trusted on that device. |
| Signature reported expired after 2027-08-17 | Binary has no timestamp: upgrade to R1 or later. |
| Installed OK but the app can't download its payload after the cut-over | Launcher trust store doesn't contain the new CA (see Phase 3). Escalate to SKE. |

## 8. Open questions (SKE owners to answer)

| # | Question | Who |
|---|---|---|
| Q1 | Is a UAT-issued code-signing cert acceptable on PROD binaries? Is a PROD-issued cert available now? | PKI |
| Q2 | Approved RFC 3161 timestamp authority URL(s) and whether they are reachable from the build network. | PKI / build |
| Q3 | Which public CA, EV or OV, and where does the key live (HSM, cloud signing)? | Security / procurement |
| Q4 | Does the launcher verify downloaded application payloads or TLS using the UBS CA? Does `TrustStoreType` pin it? | Launcher developers |
| Q5 | Is the installer `.exe` (not redistributed) signed by the same identity in all environments (DEV, UAT, PROD)? Do they use different CAs? | Release engineering |
| Q6 | Notice period for retiring the UBS signature. | Product owner |
