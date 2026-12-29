# Security policy

## Reporting a vulnerability

**Do not open a public issue for security vulnerabilities.**

Use GitHub private vulnerability reporting:

1. Go to the **Security** tab of this repository.
2. Choose **Report a vulnerability** ([direct link](https://github.com/shibdogcat/HashaGO-AI-Manager---Anti-AI-Activity-CyberSecurity-System-Monitor/security/advisories/new)).
3. Describe the problem, the affected version, how to reproduce it and the impact.

Only you and the maintainers can see the report. There is no reporting email address. If the button is missing, open a regular issue that says only "I want to report a vulnerability privately", with no details.

## What to expect

This is a volunteer project. We will try to acknowledge reports as soon as we can but cannot promise a fixed response time. We will coordinate disclosure timing with you and credit you if you wish.

## Supported versions

| Version | Supported |
|---|---|
| 3.2.x (latest developer preview) | Yes |
| Older than 3.2 | No |

## Scope

Examples of what we want to hear about: code execution through a model or config file the app reads, privilege escalation through the install or hardening scripts, forged cluster orders, ways around the Admin PIN, and the Cleaner deleting files outside its allowed folders.

The [known limitations](README.md#known-limitations), such as a local administrator being able to stop a user-mode app, are normally not treated as new vulnerabilities. Suggestions for improving them are still welcome.

## Status

HashaGO AI-Manager is a developer preview. It is **not security certified**, has had no independent penetration test, and its binary is not code-signed.
