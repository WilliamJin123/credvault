---
title: "Many owners, one IAM role: an STS session tagged `owner`, scoped by the policy"
status: current
date: 2026-09-30
area: Trust
replaces: []
replaced_by: []
covers: [src/owner.ts]
verified: c69315d
sources: [commit 833fae6, README.md]
---
## Problem

One app serves many owners; one owner's code must not read another's secrets.

## Options

- A role per owner: IAM work for each new owner.
- One role; the session tag names the owner; the policy scopes by `aws:PrincipalTag/owner`. (picked)

## Choice

`ownerCredentials({ roleArn, owner, region })` assumes the role with tag `owner=<owner>` and renews before expiry. The policy allows only `/app/owners/${aws:PrincipalTag/owner}/*`; a session with no tag reaches nothing. `ownerPath("/myapp", "acme")` builds the path. `ssm:DescribeParameters` cannot be scoped: names show, values never.

## When to switch

Not recorded.
