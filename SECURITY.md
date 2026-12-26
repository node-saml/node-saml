# Security policy

## Supported versions

We fix only the latest major version. If you need a fix in an older version, open a pull
request that backports it after the fix is public.

## Reporting a vulnerability

[Report it privately](https://github.com/node-saml/node-saml/security/advisories/new). Do not open a public
issue or pull request.

Keep the report short. Describe one vulnerability in each report, and include:

- the version that you tested (test the latest release first)
- the smallest code, options, and SAML message that show the problem, after you run them yourself
- what an attacker gains, and what they need first, such as a message with a valid signature

Remove private keys and personal data.

## Denial of service

Report it privately only if a few small requests, without a valid signature, can crash or hang the
server. Open a normal issue for anything else that is slow or uses too much memory. Your
application must limit the size and rate of requests.
