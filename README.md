# 🔐 Linux Certificate Viewer

**A Windows-style certificate viewer for Ubuntu. It reads certificates directly from USB smart cards and tokens, from certificate files, and from digitally signed PDFs.**

It was written for EU qualified electronic signature tokens, such as the ones Romanian engineers, architects and verifiers use to sign PDF drawings. On those tokens, information like professional qualifications sits in certificate extensions that Linux tools usually show only as raw bytes. This app decodes them and lays them out the way the Windows and Adobe certificate dialogs do.

![Details tab: Subject Directory Attributes decoded](docs/screenshot-details.png)

---

## ✨ Features

| | |
|---|---|
| 🔌 **Reads your USB token directly** | Uses the token's own PKCS#11 driver, the same one your signing software uses. It finds installed drivers automatically. **No PIN needed**, because certificates are public objects on the card. |
| 📄 **Opens files and signed PDFs** | Opens `.cer` `.crt` `.pem` `.der` `.p7b` `.p7c` `.p12` `.pfx`. For a signed **PDF** it extracts the signer's certificate and chain from every signature, like *Show Signer's Certificate* in Adobe. |
| 🪟 **Familiar layout** | **General**, **Details** (with *All / Extensions only / Critical only / Properties* filter), **Certification Path** and **ASN.1** tabs. |
| 🔍 **Decodes everything** | Subject Directory Attributes (2.5.29.9) · eIDAS QC Statements (QcCompliance, QcSSCD, QcType, QcPDS…) · Certificate Policies with QCP names · Key Usage · Enhanced Key Usage · CRL Distribution Points · Authority Information Access · Subject Alternative Name · Key identifiers · Basic Constraints. Unknown extensions are shown as an ASN.1 tree. |
| 🔗 **Builds the chain** | Checks signatures up the path. If the issuing CA certificates aren't on the token, it can download them from the certificate's AIA URL. |
| 💾 **Exports** | Saves the certificate as DER `.cer`, Base-64 PEM, or a full text dump. Can copy one value or all fields to the clipboard. |
| 🖥️ **Terminal mode** | `certviewer --text` prints every field without opening a window. |

<table>
<tr>
<td><img src="docs/screenshot-general.png" alt="General tab"></td>
<td><img src="docs/screenshot-path.png" alt="Certification Path tab"></td>
</tr>
<tr><td align="center"><i>General tab</i></td><td align="center"><i>Certification Path tab</i></td></tr>
</table>

> The screenshots show a demo certificate on a software token. All names are fictitious.

---

## 📦 Installation (Ubuntu / Debian)

```bash
git clone https://github.com/<your-user>/linux-cert-viewer.git
cd linux-cert-viewer
./install.sh
```

The installer:
1. installs the dependencies with `apt`: `python3-pyqt6` (or `python3-pyqt5`), `python3-pykcs11`, `python3-cryptography` and `pcscd` (the smart-card reader service),
2. copies the app to `~/.local/bin/certviewer`,
3. adds **Certificate Viewer** to the application menu and registers it as an opener for certificate files.

Developed on Ubuntu 24.04 (also runs with PyQt5 for older releases). Any distribution with Python ≥ 3.8 and Qt 5/6 should work.

<details>
<summary>Manual install / other distributions</summary>

```bash
pip install --user PyQt6 PyKCS11 cryptography
python3 certviewer.py
```
You also need the smart-card service running (`pcscd`) and your token's PKCS#11 driver installed.
</details>

<details>
<summary>Uninstall</summary>

```bash
rm ~/.local/bin/certviewer ~/.local/share/applications/certviewer.desktop
```
</details>

---

## 🚀 Usage

1. Plug in your token and start **Certificate Viewer**. Each token and its certificates appear in the tree on the left; your personal certificate is selected automatically. Click **Rescan tokens** after plugging a token in.
2. In **Details**, click any field to see its full value in the lower pane. Tick **Also show raw ASN.1 structure** to see the encoded data as well.
3. In **Certification Path**, **Download missing issuers (AIA)** fetches CA certificates that aren't on the token. Double-click any certificate in the path to open it.
4. Use **Open file…** or drag and drop to inspect a `.cer` file or a signed PDF.

### Command line

```bash
certviewer                                   # GUI, scans all tokens
certviewer drawing_signed.pdf cert.cer       # GUI, also loads these files
certviewer --module /usr/lib/libeTPkcs11.so  # use a specific token driver
certviewer --text                            # print all token certificates
certviewer --text drawing_signed.pdf         # print the signers of a PDF
```

---

## 🛠️ Troubleshooting: "No smart card / token detected"

The app looks for drivers registered with **p11-kit** and in the usual vendor locations:

| Token family | Driver (PKCS#11 library) |
|---|---|
| SafeNet / Thales eToken (SafeNet Authentication Client) | `/usr/lib/libeTPkcs11.so` |
| Thales / Gemalto IDPrime | `/usr/lib/libIDPrimePKCS11.so` |
| Bit4id | `/usr/lib/libbit4xpki.so` |
| Most other cards (OpenSC) | `/usr/lib/x86_64-linux-gnu/opensc-pkcs11.so` |

If your token still isn't listed:

- Make sure the reader service is running: `systemctl status pcscd`.
- Click **Add PKCS#11 driver…** and choose the `.so` file your signing app uses. To find its path in Firefox, go to *Settings → Privacy & Security → Security Devices*, select the device, and look at the *Module Filename*.
- The **About** dialog lists the drivers that were tried and any error messages.

---

## 🔒 Privacy & safety

- The app opens the token **read-only and without logging in**. It never asks for your PIN and cannot use or touch the private key.
- It never sends anything over the network, except when you click **Download missing issuers**, which fetches public CA certificates from the URL written in the certificate.

---

## 🧩 How it works

A single Python file (`certviewer.py`), split into these sections:

- **PKCS#11 access** through [PyKCS11](https://github.com/LudovicRousseau/PyKCS11): lists the slots, then reads every `CKO_CERTIFICATE` object.
- **Parsing** with [cryptography](https://cryptography.io). The app also has a small built-in DER decoder for extensions that `cryptography` doesn't interpret, such as Subject Directory Attributes and QC Statements, and for the ASN.1 tab.
- **Signed PDFs**: the PKCS#7/CMS blob is read from each signature's `/Contents`, and the embedded certificates are extracted.
- **GUI** in Qt (PyQt6, with automatic fallback to PyQt5).

Contributions are welcome. A useful one would be more friendly names in the `OID_NAMES` table.

## 📜 License

[MIT](LICENSE)
