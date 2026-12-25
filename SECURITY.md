# Security policy

## Supported versions

We fix only the latest major version. If you need a fix in an older one, open a pull request that
backports it once the fix is public.

## Reporting a vulnerability

[Report it privately](https://github.com/node-saml/node-saml/security/advisories/new). Don't open a public
issue or pull request.

Keep it brief, with one vulnerability per report, and include:

- the version you tested; check the latest release first
- the smallest code, options, and SAML message that show the problem, which you have run yourself
- what an attacker gains, and what they need to have first, such as a validly signed message

Remove private keys and personal data.

## Denial of service

Report it privately only if a few small requests, without a valid signature, can crash or hang the
server. Open a normal issue for anything else that is slow or uses too much memory. Limiting request
size and rate is up to the application.
