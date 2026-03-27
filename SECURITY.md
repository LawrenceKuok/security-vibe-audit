# Security Policy

## Reporting a Vulnerability

If you discover a security vulnerability in the MCP server code (not a scanner pattern gap), please report it responsibly.

**Use GitHub Security Advisories:**
1. Go to the [Security tab](../../security/advisories) of this repository
2. Click "Report a vulnerability"
3. Provide a description and steps to reproduce

We will acknowledge reports within 48 hours and aim to provide a fix within 30 days.

## What Counts as a Security Issue

| Type | Report as |
| --- | --- |
| Vulnerability in MCP server code (e.g., path traversal, code execution) | **Security advisory** |
| Scanner fails to detect a known pattern | Regular issue |
| False positive in scanner output | Regular issue |
| Documentation error | Regular issue |

## Scope

This project is a security scanning tool. The scanner itself should not introduce vulnerabilities. If you find that the MCP server can be used to read files outside the target repo, execute arbitrary code, or otherwise escape its intended scope, that is a security issue.

## Supported Versions

| Version | Supported |
| --- | --- |
| 0.1.x | Yes |
