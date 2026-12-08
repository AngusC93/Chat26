# Security policy

Chat26 is designed for sensitive and classified government information, so we take reports
seriously and welcome them.

## Reporting a vulnerability

Report privately through GitHub: open the repository's **Security** tab and
choose **Report a vulnerability**. Please don't open a public issue, pull
request or discussion about it.

Include what you can of:

- the component (server, admin console, web chat, widget, deployment files)
  and version or commit
- steps to reproduce, and what an attacker gains
- any proof of concept, logs or screenshots

## What to expect

**Customers with an active support contract** get the response times in
their contract. Unless it says otherwise:

- acknowledgement within **5 business days** (Australian Eastern time)
- an assessment and a planned fix date within **10 business days**
- updates at least every two weeks until it's fixed
- the fix and an advisory once it's released

**Everyone else:** we read every report, but we don't commit to replying,
assessing, fixing or publishing anything. Any fix goes only to customers with
an active support contract.

Please don't disclose a report publicly for **90 days**, so supported
customers can be fixed first. We credit you if you want to be.

## Scope

In scope: the code in this repository, its container image, and the example
deployment files (`deploy/`).

Out of scope: denial of service by volume, social engineering, physical
attacks, reports from automated scanners without a demonstrated impact, and
customer deployments, which are their operators' (report those to the operator,
using the `security.txt` their server publishes).

## Safe harbour

If you act in good faith (stay within scope, test only against an installation you are
authorised to test, avoid privacy violations and data destruction, don't use or keep
more data than you need to show the problem, and give us reasonable time to
fix it before telling others), we won't pursue or support legal action against
you for your research.

## Supported versions

Security fixes and advisories are provided only to customers with an active
support contract, as that contract sets out. Without one, no fixes or
updates are provided, for any version.

We welcome reports from anyone, whether or not they are a customer.
