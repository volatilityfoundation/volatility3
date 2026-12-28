# Security Policy

Volatility 3 parses memory images that may come from compromised systems. We treat the contents of
a memory image as untrusted input, and we want to hear about flaws that let an image harm the
analyst or the analysis host.

Not every bug is a vulnerability. Minor code weaknesses and parsing errors can be reported as
[regular issues](https://github.com/volatilityfoundation/volatility3/issues).

## Supported versions

Please check that the problem still exists in the latest release (the `stable` branch) or in the
`develop` branch before reporting it. Older releases do not receive separate security fixes.

## What is considered a vulnerability

A vulnerability is a flaw in Volatility 3 that lets an attacker cross a security boundary in
realistic use. Usually, the attacker controls the memory image or a file downloaded during
analysis, and the analyst runs Volatility 3 as documented.

Examples include:

- Running code or commands on the analysis host when an image or symbol file (ISF or PDB) is
  processed.
- Writing, overwriting or deleting files outside the output directory, for example through a
  process or file name taken from the image.
- Reading files from the analysis host that are unrelated to the analysis, or sending data from the
  host or image to an attacker.
- Tampering with symbol files downloaded by Volatility 3 in a way that leads to one of the impacts
  above.

## What is not considered a vulnerability

The following can be reported as regular issues or addressed with a pull request:

- Crashes, hangs, excessive memory or disk use, and unhandled exceptions caused by corrupt, smeared
  or crafted images, unless they lead to one of the impacts above.
- Missing, incomplete or misleading plugin results, including those caused by anti-forensic
  techniques.
- Issues that require an attacker who already has access to the analysis host, or who can already
  change the Volatility 3 installation, its cache or its configuration.
- Code run from a plugin directory (`--plugin-dirs`) or in `volshell`. Both run Python code by
  design, so only use plugins and scripts that you trust.
- Malicious content in files extracted from an image. Volatility 3 does not make extracted files
  safe to open.
- Vulnerabilities in dependencies, unless you can show that they are exploitable through
  Volatility 3. Otherwise, please report them to the dependency's maintainers.
- Issues in third-party plugins, which should be reported to their authors.

If you are not sure whether something is a vulnerability, please report it privately.

## Reporting a vulnerability

**Please do not open a public GitHub issue or pull request for a security vulnerability.**

We recommend reporting through GitHub Security Advisories:

1. Open the [new advisory form](https://github.com/volatilityfoundation/volatility3/security/advisories/new),
   or select **Report a vulnerability** on the repository's **Security** tab.
2. Fill in the form with the details listed below and submit it.

The report is visible only to you, the maintainers and anyone invited to collaborate on it. The
discussion, the fix and any CVE request can all be handled in the same advisory.

If you cannot use GitHub, email volatility (at) volatilityfoundation (dot) org with "Volatility 3
security" in the subject line. To encrypt your report, use the PGP key linked from the
[Volatility Foundation contact page](https://volatilityfoundation.org/contact/).

Please do not send real memory images. They can contain passwords, keys and personal data. Use a
synthetic or minimal sample, and ask us first if you need to share a large file.

### What to include

- A description of the vulnerability and its impact, including what the attacker must control. A
  CVSS score is not needed.
- The affected version or commit, and the operating system and Python version used to run
  Volatility 3.
- The full command line, the plugin involved and the operating system of the memory image.
- Step-by-step instructions to reproduce the issue, with a working proof of concept.
- SHA-256 hashes of any files you provide.
- Relevant output as text, not screenshots or videos.
- Any proposed fix or mitigation.

Findings from fuzzers, scanners or AI tools are welcome only if you have reproduced them yourself
and can explain why they are vulnerabilities.

## Disclosure

Please give the maintainers a reasonable opportunity to investigate and release a fix before you
publish details. Tell us in your report if you would like to be credited.

### CVE requests

Please request CVEs through the GitHub Security Advisory for the issue, not directly from MITRE or
another CVE Numbering Authority (CNA). Once the vulnerability is confirmed, the maintainers can
request a CVE ID from GitHub, which is a CNA, within the advisory. This keeps the affected versions,
impact and fix consistent between the advisory and the CVE record.

## Using Volatility 3 safely

- Analyze untrusted images in an isolated environment, such as a dedicated virtual machine, using an
  account without administrative privileges.
- Use a dedicated output directory (`--output-dir`), and handle extracted files as potentially
  malicious.
- Use `--offline` if Volatility 3 should not search online for symbol files.
