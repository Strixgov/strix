# Changelog

Versions follow semantic versioning. Before 1.0.0 the commands and the pack format may change in
a minor version; the change will be listed here.

## 0.1.1

- New design for `check.html` and `report.html`: the result is stated first and names the first
  call that failed or could not be verified, calls are marked in the table, and the page works on
  a phone. What is verified, and how, is unchanged.
- A `report.html` written by 0.1.0 is now reported as differing from what this version writes.
  Go by the check result.

## 0.1.0

First version. MIT licence.

- `report`, `check`, `compare`, `demo`, `stores`, `keys`: make, check and compare reports from
  the receipts of Strix Guard, Strix MCP Proxy and the tool gateway.
- `attest`, `issuer`: the signed check statement and the tools for outside issuers.
- Reads receipt formats 1 and 2, outcomes, and signing-key hand-over records.
- `check.html`, and `checker` to write a copy: the same check in a browser, offline.
