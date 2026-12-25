# Security

Please report a vulnerability through GitHub's private reporting: the repository's **Security** tab, then
**Report a vulnerability**. Do not open a public issue, and never include a real credential.

This is a personal proof of concept: there is no guaranteed response time and no supported release.

Known by design, so not a vulnerability: the servers do not authenticate their callers, and pod logs, custom resources
and repository files are returned without redaction. See
[How it works, and where it stops](README.md#how-it-works-and-where-it-stops).
