# Node SAML

[![Build Status](https://github.com/node-saml/node-saml/actions/workflows/workflow.yml/badge.svg?branch=master)](https://github.com/node-saml/node-saml/actions/workflows/workflow.yml)
[![npm version](https://badge.fury.io/js/@node-saml%2Fnode-saml.svg)](https://badge.fury.io/js/@node-saml%2Fnode-saml)
[![code style: prettier](https://img.shields.io/badge/code_style-prettier-ff69b4.svg?style=flat-square)](https://github.com/prettier/prettier)
[![codecov](https://codecov.io/gh/node-saml/node-saml/branch/master/graph/badge.svg?token=PQWCMBWBFB)](https://codecov.io/gh/node-saml/node-saml)
[![DeepScan grade](https://deepscan.io/api/teams/17569/projects/20921/branches/586237/badge/grade.svg)](https://deepscan.io/dashboard#view=project&tid=17569&pid=20921&bid=586237)

[![NPM](https://nodei.co/npm/@node-saml/node-saml.png?downloads=true&downloadRank=true&stars=true)](https://nodei.co/npm/@node-saml/node-saml)

A [SAML 2.0](https://en.wikipedia.org/wiki/SAML_2.0) implementation for Node.js. It is the service
provider (SP) side of a SAML exchange. It builds the `AuthnRequest` and logout messages that you
send to an identity provider (IdP). It also decides if you can trust the responses that come back.

This package does not depend on a transport or a framework. It takes strings and returns strings,
and you connect it to your own HTTP layer. If your application uses
[Passport](https://www.passportjs.org/), use
[`@node-saml/passport-saml`](https://github.com/node-saml/passport-saml) instead. It wraps this
library in a Passport strategy.

- [Sponsors](#sponsors)
- [Installation](#installation)
- [Usage](#usage)
  - [Create a `SAML` instance](#create-a-saml-instance)
  - [Start a login](#start-a-login)
  - [Validate the response](#validate-the-response)
  - [The profile](#the-profile)
  - [Single logout (SLO)](#single-logout-slo)
  - [Service provider metadata](#service-provider-metadata)
- [Config parameter details](#config-parameter-details)
- [Security and signatures](#security-and-signatures)
- [Response validation timestamps](#response-validation-timestamps)
- [InResponseTo validation](#inresponseto-validation)
- [Cache provider](#cache-provider)
- [Node support policy](#node-support-policy)
- [Contributing](#contributing)
- [Changelog](#changelog)

## Sponsors

We gratefully acknowledge support from our sponsors:

<div align="center">
  <a href="https://stytch.com">
    <picture>
      <source width="200px" media="(prefers-color-scheme: dark)" srcset="./sponsor/stytch-light.svg">
      <source width="200px" media="(prefers-color-scheme: light)" srcset="./sponsor/stytch-dark.svg">
      <img width="200px" alt="Stytch" src="./sponsor/stytch-dark.svg" />
    </picture>
  </a>
   <p align="center">
      <a href="https://stytch.com/?utm_source=oss-sponsorship&utm_medium=paid_sponsorship&utm_campaign=nodesaml">
        <b>The identity platform for humans & AI agents</b><br/>
        One integration for authentication, authorization, and security
      </a>
   </p>
</div>

- [RideAmigos](https://rideamigos.com/)

Does your company benefit from a secure and current Node-SAML? Ask it to sponsor the project, for
example with $25 each month. See the [GitHub Sponsors page](https://github.com/sponsors/cjbarth) for
more sponsorship levels. The cost appears as one more line on the company's GitHub bill.

## Installation

```shell
npm install @node-saml/node-saml
```

The package includes its TypeScript types. You do not need a separate `@types` package. See the
[Node support policy](#node-support-policy) for the supported versions of Node.

## Usage

### Create a `SAML` instance

```javascript
const fs = require("node:fs");
const { SAML } = require("@node-saml/node-saml");

const saml = new SAML({
  // Required
  callbackUrl: "https://sp.example.com/login/callback",
  issuer: "https://sp.example.com/metadata",
  idpCert: fs.readFileSync("./idp-signing-cert.pem", "utf-8"),

  // Accept only messages from this IdP. This is its entity ID, from its metadata.
  idpIssuer: "https://idp.example.com/metadata",

  // Where to send the user to authenticate
  entryPoint: "https://idp.example.com/sso",

  // Accept only responses to requests we made; see "InResponseTo".
  validateInResponseTo: "always",

  // Sign our own requests. Set the algorithms explicitly; see "Security and signatures".
  privateKey: fs.readFileSync("./sp-private-key.pem", "utf-8"),
  publicCert: fs.readFileSync("./sp-public-cert.pem", "utf-8"),
  signatureAlgorithm: "sha256",
  digestAlgorithm: "sha256",
});
```

`callbackUrl`, `issuer`, and `idpCert` are required. If you leave one out, the constructor throws a
`TypeError` that names the option. It also throws if you set an option that turns behavior on or off
to a value that is not a boolean, for example the string `"false"`. You see a configuration error
when the application starts, and not during a user's login.

The constructor reads each option one time. This includes an option that a config inherits from its
class, such as a getter. Versions before 5.3.0 ignored many inherited options. If your config
inherits `idpIssuer`, Node-SAML now checks the issuer. If it inherits `privateKey`, Node-SAML now
signs requests.

In TypeScript, the constructor takes a `SamlConstructorConfig`. It accepts any `SamlConfig`, and
also `idpIssuer: false`. `saml.options` is a `SamlOptions`. The package root exports these three
types, and every other type that the API uses:

- `Profile`, `AuthOptions`, `MandatorySamlOptions`, `NodeSamlError`, and `SamlStatusError`
- `CacheProvider`, `CacheItem`, `InMemoryCacheProvider`, and its `CacheProviderOptions`
- `ValidateInResponseTo`, `RacComparison`, `SignatureAlgorithm`, and `SamlSigningOptions`
- `SamlScopingConfig`, `SamlIDPListConfig`, `SamlIDPEntryConfig`, and `IdpCertCallback`
- `GenerateServiceProviderMetadataParams`
- the XML types that the protected methods of `SAML` use: `XMLOutput`, `XmlJsObject`,
  `AudienceRestrictionXML`, `XMLObject`, and `XMLValue`

Import from the package root only. The compiled modules under `lib/` are internal. Nothing there is
part of the API unless the root exports it. In the next major version, an import from `lib/` fails
with `ERR_PACKAGE_PATH_NOT_EXPORTED`. For anything that the root exports, change only the import
path:

```typescript
// deprecated: fails to load in the next major version
import { SAML } from "@node-saml/node-saml/lib/saml";
import type { Profile } from "@node-saml/node-saml/lib/types";

// use this instead
import { SAML, type Profile } from "@node-saml/node-saml";
```

The root does not export the XML helpers under `lib/`, such as `parseDomFromString`, `xpath`,
`signXml`, and `signSamlPost`. They wrap `@xmldom/xmldom`, `xpath`, and `xml-crypto`. Use those
packages directly instead.

### Start a login

The three login methods below need the `entryPoint` option.

**HTTP-Redirect binding** — build a URL and redirect to it:

```javascript
const url = await saml.getAuthorizeUrlAsync(relayState, options);
res.redirect(url);
```

`relayState` is a string that the IdP sends back to you. If it is an empty string, the request does
not contain it.

`options` is an `AuthOptions`. Its `additionalParams` override the `additionalParams` and
`additionalAuthorizeParams` from the constructor. None of these can set `SAMLRequest`,
`SAMLResponse`, `SigAlg`, or `Signature`, because those parameters carry the message and its
signature. If you name one of them, Node-SAML throws a `TypeError`.

The URL never contains an empty `RelayState`, because IdPs do not agree on whether a signature
covers one. A `RelayState` in `additionalParams` works like this:

- `""` means "send no `RelayState`", even if `entryPoint` contains one.
- `null` or `undefined` means "no value was given", the same as an empty `relayState` argument. If
  `entryPoint` contains a `RelayState`, that one is still sent. The TypeScript types do not allow
  these values, but JavaScript code can pass them.

In the next major version, an empty `relayState` argument also means "send no `RelayState`". `null`
or `undefined` means "no value was given".

The three login methods also accept a deprecated `host` argument between `relayState` and `options`.
They ignore it, and the next major version removes it. Pass `options` directly:

```javascript
await saml.getAuthorizeUrlAsync(relayState, host, options); // deprecated
await saml.getAuthorizeUrlAsync(relayState, options); // use this
```

If you override one of these methods in a subclass of `SAML`, update the override at the same time.
A call with two arguments goes directly to the override. An override that still expects `host` then
receives `options` as `host`.

**HTTP-POST binding** — return a form that submits itself:

```javascript
const html = await saml.getAuthorizeFormAsync(relayState, options);
res.send(html);
```

This returns a complete HTML document. When the page loads, it posts the form to `entryPoint`. For
browsers without JavaScript, the page has a `<noscript>` button.

To build the form yourself, use `getAuthorizeMessageAsync(relayState, options)`. It returns the form
fields as a plain object: `SAMLRequest` and any additional parameters. When you write a field into
HTML, escape its name and its value.

This version compresses the request with DEFLATE before it encodes it. The specification does not
allow this for the POST binding ([SAML bindings
§3.5.4](https://docs.oasis-open.org/security/saml/v2.0/saml-bindings-2.0-os.pdf)). The next major
version does not compress a request over the POST binding. If your IdP rejects the compressed form,
set `skipRequestCompression: true`. Before you upgrade, set it to test that your IdP accepts the
uncompressed form. This option also applies to the Redirect binding, where the request must be
compressed. If you use both bindings, use a different `SAML` instance for each one.

### Validate the response

The IdP posts the response to your `callbackUrl`, in a form field named `SAMLResponse`. The route
needs a body parser.

```javascript
app.post("/login/callback", express.urlencoded({ extended: false }), async (req, res, next) => {
  try {
    const { profile, loggedOut } = await saml.validatePostResponseAsync(req.body);
    // profile is the authenticated user; see "The profile" below
  } catch (err) {
    next(err);
  }
});
```

`validatePostResponseAsync` rejects with an `Error` if a check fails. The message says what failed,
such as an invalid signature, a wrong audience, an expired assertion, or a missing decryption key.
Most of these errors are a `NodeSamlError`, so you can use `instanceof` to tell them from the errors
of your own code. Some are not, such as an error from a dependency or from your cache provider. Treat
every rejection as a failed login, whatever its class is.
The method returns nothing from a document that did not verify. If other code hides the message from
you, set `NODE_DEBUG=node-saml` to log it. See [Troubleshooting](#troubleshooting).

In two cases, the method succeeds without a `profile`:

- **The IdP sent a `LogoutResponse`**, and not an authentication response. The result is
  `{ profile: null, loggedOut: true }`. The method rejects a `LogoutResponse` with an `Error`, such
  as `Bad status code: …`, if its status is not `Success`. It also rejects one if `idpIssuer` is set
  and the `Issuer` is not `idpIssuer`. The same rules apply over the Redirect binding.
- **The IdP sent a signed `Response` that says `NoPassive`**, because it could not authenticate the
  user without interaction. The result is `{ profile: null, loggedOut: false }`. The `NoPassive`
  status must be inside a `Responder` status, and the signature must be valid. An IdP normally sends
  this when you set `passive`, but Node-SAML does not check that option here.

For any other `Response` with a status that is not `Success`, the method rejects with a
`SamlStatusError`, which is a `NodeSamlError`. Its `xmlStatus` property contains the `Status` element
as XML, so you can show the IdP's reason to the user.

Node-SAML checks the signature first. Many IdPs do not sign their error responses. With the default
`wantAuthnResponseSigned: true`, Node-SAML rejects such a response because it has no signature, and
does not read its status.

### The profile

`profile` is a `Profile`. It contains the fields that Node-SAML knows, and every `AttributeValue` in
the assertion under the `Name` of its attribute. Different messages give different fields, so check
that a field is present before you use it.

| Field                              | Description                                                                                                                          |
| ---------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------ |
| `issuer`                           | The assertion's `Issuer`.                                                                                                            |
| `nameID`, `nameIDFormat`           | The subject's name identifier and its format.                                                                                        |
| `nameQualifier`, `spNameQualifier` | Name qualifiers, when the assertion carries them.                                                                                    |
| `sessionIndex`                     | The `SessionIndex` of the `AuthnStatement`. You need it to build a logout request.                                                   |
| `inResponseTo`                     | The `InResponseTo` that a signature covers. It is from the `Response` if that is signed, or else from the `SubjectConfirmationData`. |
| `mail`, `email`                    | Convenience aliases. `mail` falls back to `urn:oid:0.9.2342.19200300.100.1.3`, and `email` falls back to `mail`.                     |
| `attributes`                       | Every attribute as a `Name` → value map. An attribute with one value is a string. One with several values is an array.               |
| `getAssertionXml()`                | The assertion XML **that the signature covers**. This is the trustworthy copy.                                                       |
| `getAssertion()`                   | The same assertion, parsed into a JavaScript object.                                                                                 |
| `getSamlResponseXml()`             | **Deprecated.** The response XML as received, **not as verified**. See the warning below.                                            |

Node-SAML also copies the attributes to the top level of `profile`. An attribute never overwrites a
field that Node-SAML set.

For a `LogoutRequest`, `validatePostRequestAsync` and `validateRedirectAsync` return a smaller
profile. It contains `ID` (the ID of the logout request), `issuer`, `nameID`, `nameIDFormat`, and
`sessionIndex`. It has no attributes and none of the methods in the table, because there is no
assertion.

> **Warning:** `getSamlResponseXml()` returns the response document as it arrived. If the IdP signs
> only the assertion, no signature covers the rest of the response, such as its `Issuer`, `Status`,
> and timestamps. The method does not tell you if that is the case. Never treat what you read from
> it as authenticated.

`getSamlResponseXml()` is deprecated, and the next major version removes it. Until then, a call
shows a [deprecation warning](#deprecation-warnings). Read the verified assertion instead:

```javascript
profile.getSamlResponseXml(); // deprecated
profile.getAssertionXml(); // use this, or getAssertion() for the parsed form
```

#### Attributes with no value

If an attribute has no usable value, Node-SAML either leaves it out of the profile or gives it the
value `undefined`:

```xml
<Attribute Name="roles"/>                                            <!-- left out -->
<Attribute Name="team"><AttributeValue/></Attribute>                 <!-- undefined -->
<Attribute Name="team"><AttributeValue xsi:nil="true"/></Attribute>  <!-- undefined -->
```

The first attribute is left out, so it looks the same as an attribute that the IdP did not send. The
other two are present with the value `undefined`. `JSON.stringify` removes them, and code often
treats them as absent.

The next major version follows [SAML core
§2.7.3.1.1](https://docs.oasis-open.org/security/saml/v2.0/saml-core-2.0-os.pdf) instead:

- An attribute with no `AttributeValue` is `null`.
- An empty `AttributeValue` is an empty string.
- An `AttributeValue` marked `xsi:nil` is `null`.

Set `NODE_DEBUG=node-saml` to log which attributes in a response are affected.

Your code can work with both versions. Test for a missing value with `== null`, and read a value
that can be empty with `?? ""`:

```javascript
// an attribute with no AttributeValue, or one marked xsi:nil, is undefined now and null in the
// next major version, so this test stops matching it
if (profile.roles === undefined) {
  /* ... */
}

// this test matches it in both
if (profile.roles == null) {
  /* ... */
}

// an empty AttributeValue is undefined now and "" in the next major version; `team` is "" in both
const team = profile.team ?? "";
```

### Single logout (SLO)

Node-SAML supports SP-initiated and IdP-initiated logout, over the Redirect and POST bindings. It
validates signatures and decrypts encrypted name identifiers.

**SP-initiated.** Build a `LogoutRequest` URL for a user who logged in earlier. The `profile` that
you pass needs `nameID` and `nameIDFormat`. It also needs `sessionIndex` if the IdP expects it:

```javascript
const url = await saml.getLogoutUrlAsync(profile, relayState, options);
res.redirect(url);
```

The request goes to `logoutUrl`. The default is `entryPoint`.

**IdP-initiated over POST.** Validate the `LogoutRequest` that you receive, then answer it:

```javascript
const { profile } = await saml.validatePostRequestAsync(req.body);
const url = await saml.getLogoutResponseUrlAsync(profile, relayState, options, true);
res.redirect(url);
```

`getLogoutResponseUrl(profile, relayState, options, success, callback)` does the same as
`getLogoutResponseUrlAsync`, but takes a callback.

`validatePostRequestAsync` also accepts a deprecated second argument. It is an object with the
functions `_parseDomFromString`, `_parseXml2JsFromString`, and `_validateSignature`. Node-SAML
ignores it. In earlier versions, `_validateSignature` could replace the signature verification. The
next major version removes the argument. Until then, a call that passes it shows a [deprecation
warning](#deprecation-warnings):

```javascript
await saml.validatePostRequestAsync(req.body, { _validateSignature }); // deprecated, and ignored
await saml.validatePostRequestAsync(req.body); // use this
```

**Over the Redirect binding.** The signature covers the exact bytes of these parameters, as they
arrived:

- `SAMLRequest` or `SAMLResponse`
- `RelayState`, if there is one
- `SigAlg`

It covers nothing else in the query string. Pass the raw query string without changes, and without
the `?` at the start:

```javascript
const originalQuery = req.url.slice(req.url.indexOf("?") + 1);
const { profile, loggedOut, relayState } = await saml.validateRedirectAsync(originalQuery);
```

Node-SAML reads `SAMLRequest` or `SAMLResponse`, `RelayState`, `SigAlg`, and `Signature` from that
string. It verifies the signature, and returns the `RelayState` that was signed. Use that
`relayState`. Do not use the one in a parsed query object such as `req.query`. A query parser can
read a parameter that the signature does not cover as `RelayState`.

Node-SAML rejects a query string that:

- contains one of those five parameters more than once
- contains both a `SAMLRequest` and a `SAMLResponse`
- has no `Signature`

> **Note:** The Redirect binding allows a message without a signature. But the [Single Logout
> profile](https://docs.oasis-open.org/security/saml/v2.0/saml-profiles-2.0-os.pdf) (§4.4.4)
> requires the sender of a logout message to authenticate it. Over this binding, that needs a
> signature. If your IdP does not sign its logout messages, configure it to sign them.
>
> Until it does, `allowUnsignedRedirectLogout: true` accepts an unsigned message. **Nothing in an
> unsigned message is authenticated:**
>
> - The sender wrote the issuer, so `idpIssuer` checks only a value that the sender chose.
> - The sender also wrote the timestamps, and the `relayState` that Node-SAML returns.
>
> If you use this option:
>
> - Set `maxRedirectMessageBytes` too, because anyone can then send a small message that
>   decompresses to a very large one.
> - Node-SAML shows a [deprecation warning](#deprecation-warnings) when it accepts an unsigned
>   message.
>
> A message that has a `Signature`, even an empty one, must still verify. The checks above still
> apply. The next major version removes this option, and rejects every unsigned logout message.
>
> The POST binding is not affected. `validatePostRequestAsync` and `validatePostResponseAsync`
> always require a signed logout message.

`validateRedirectAsync` also accepts a deprecated first argument, the parsed query object, before
the query string. The next major version removes that form. Until then, it shows a [deprecation
warning](#deprecation-warnings):

```javascript
await saml.validateRedirectAsync(req.query, originalQuery); // deprecated
await saml.validateRedirectAsync(originalQuery); // use this, and the `relayState` it returns
```

The deprecated form does not return a `relayState`. It handles messages like this:

- **Signed messages:** if either argument has a `Signature`, even an empty one, Node-SAML treats the
  message as signed and reads it from `originalQuery`. Your code still reads the parsed object, so
  Node-SAML does two more checks:
  - It rejects a query string that names one of the five parameters in bracket notation, such as
    `RelayState[]` or `[RelayState]`. The `qs` parser reads those as `RelayState`.
  - It rejects the message if the parsed object has a `RelayState` that is not the one in
    `originalQuery`. This can happen if the parser splits or nests the query string by other rules. For
    example, a parser that also splits on `;` reads `x=1;RelayState=...` as a `RelayState`.
- **Unsigned messages:** Node-SAML accepts a message with no `Signature` parameter, unless you set
  `allowUnsignedRedirectLogout: false`. It reads the message from the parsed object. It does not
  check for a repeated parameter, or for both a `SAMLRequest` and a `SAMLResponse`.

If your IdP signs its logout messages, set `allowUnsignedRedirectLogout` to `false`. If it does not
sign them yet, set the option to `true` when you change to the new form. Unsigned messages are then
still accepted.

On the POST binding, Node-SAML builds the profile only from the bytes that the signature covers. The
`ds:Signature` must be a child of the `LogoutRequest` element that it references. [SAML core
§5.4](https://docs.oasis-open.org/security/saml/v2.0/saml-core-2.0-os.pdf) and the protocol schema
require this. If the signature is in another place in the document, Node-SAML rejects the request,
even if that signature verifies.

### Service provider metadata

Most IdPs can read a metadata document. You then do not have to type the same values into a form.

```javascript
const metadata = saml.generateServiceProviderMetadata(decryptionCert, publicCerts);
```

- `decryptionCert` — the public certificate that matches `decryptionPvk`. It is required if the
  instance has a `decryptionPvk`. If not, pass `null`.
- `publicCerts` — the public certificate that matches `privateKey`. It is required if the instance
  has a `privateKey`. To rotate certificates, pass an array. The first entry must match the current
  `privateKey`. The other entries publish future certificates to the IdP before you change to them.

Each value can be PEM or Base64, and follows the rules under
[`privateKey`](#configuration-option-privatekey). The metadata contains it as one line of Base64.
`decryptionCert`, and each entry of `publicCerts`, must contain exactly one certificate. If a value
contains several certificates, or a public key and not a certificate, Node-SAML rejects it with an
error that names it.

The package also exports the function itself. With it, you can generate metadata without a `SAML`
instance:

```javascript
const { generateServiceProviderMetadata } = require("@node-saml/node-saml");

const metadata = generateServiceProviderMetadata({
  issuer: "https://sp.example.com/metadata",
  callbackUrl: "https://sp.example.com/login/callback",
});
```

It accepts `issuer`, `callbackUrl`, and these options from the tables below: `logoutCallbackUrl`,
`identifierFormat`, `wantAssertionsSigned`, `decryptionPvk`, `decryptionCert`, `privateKey`,
`publicCerts`, `signatureAlgorithm`, `digestAlgorithm`, `xmlSignatureTransforms`, `signMetadata`,
`metadataContactPerson`, `metadataOrganization`, `metadataAttributeConsumingServices`, and
`generateUniqueId`.

If you call this function directly, it signs the metadata when `signMetadata` is `true` and
`privateKey` is set. In that case, choose both algorithms:

- `signatureAlgorithm` has no default here. If you leave it out, the function throws an error.
- `digestAlgorithm` defaults to `sha1`. But if `signatureAlgorithm` is `"sha256-mgf1"`, it has no
  default, and the function throws an error if you leave it out.

The note under [`signatureAlgorithm`](#configuration-option-signaturealgorithm) also applies to this
function. It shows the same warnings.

## Config parameter details

### Required

| Option        | Type                                    | Description                                                                                                                                                                   |
| ------------- | --------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `callbackUrl` | `string`                                | The SP endpoint that the IdP posts the response to. Sent as `AssertionConsumerServiceURL`, unless `assertionConsumerServiceIndex` is set or `disableRequestAcsUrl` is `true`. |
| `issuer`      | `string`                                | The issuer string that identifies this SP to the IdP.                                                                                                                         |
| `idpCert`     | `string \| string[] \| IdpCertCallback` | The IdP's signing certificate(s) or public key(s), used to validate incoming signatures. See [Security and signatures](#security-and-signatures).                             |

The next major version compares each response with `callbackUrl`:

- An assertion must have a bearer `SubjectConfirmation` whose `Recipient` is `callbackUrl` ([SAML
  profiles §4.1.4.3](https://docs.oasis-open.org/security/saml/v2.0/saml-profiles-2.0-os.pdf)).
- A signed `Response` must have a `Destination` that is `callbackUrl` ([SAML bindings
  §3.5.5.2](https://docs.oasis-open.org/security/saml/v2.0/saml-bindings-2.0-os.pdf)).

Node-SAML parses the URLs before it compares them. It ignores the case of the scheme and host, and
an explicit default port. It does not ignore a difference in the path, such as a slash at the end.

Until then, Node-SAML accepts a response that fails either check, and shows a [deprecation
warning](#deprecation-warnings). Set `callbackUrl` to the URL that your IdP posts to, and configure
the IdP to send that same URL as the `Recipient` and the `Destination`.

### Core

| Option                   | Default                        | Description                                                                                                                                                                                       |
| ------------------------ | ------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `entryPoint`             | —                              | The IdP's SSO endpoint. Required to generate any authentication request, and required by the specification when the request is signed.                                                            |
| `audience`               | `issuer`                       | Expected `Audience` in the response. Set to `false` to skip the check. This removes a security control. See the note under [Security and signatures](#security-and-signatures).                   |
| `privateKey`             | —                              | SP private key in PEM format, used to sign outgoing messages. See [Security and signatures](#security-and-signatures).                                                                            |
| `publicCert`             | —                              | SP public signing certificate, embedded in the `AuthnRequest` so the IdP can verify it. Must match `privateKey`.                                                                                  |
| `decryptionPvk`          | —                              | Private key used to decrypt encrypted assertions and encrypted name identifiers. See [Configuration option `decryptionPvk`](#configuration-option-decryptionpvk).                                 |
| `signatureAlgorithm`     | `"sha1"`                       | `"sha1"`, `"sha256"`, `"sha256-mgf1"`, or `"sha512"`. **Set this explicitly** if you set `privateKey`; see [Configuration option `signatureAlgorithm`](#configuration-option-signaturealgorithm). |
| `digestAlgorithm`        | `"sha1"`                       | Digest algorithm for the signed data object: `"sha1"`, `"sha256"`, or `"sha512"`. **Set this explicitly** too, if you set `privateKey`. Required with `"sha256-mgf1"`.                            |
| `xmlSignatureTransforms` | enveloped-signature + exc-c14n | Signature transforms used in HTTP-POST signatures. The default is `["http://www.w3.org/2000/09/xmldsig#enveloped-signature", "http://www.w3.org/2001/10/xml-exc-c14n#"]`.                         |
| `generateUniqueId`       | built-in                       | Function that returns the unique IDs for outgoing SAML messages.                                                                                                                                  |

### Response validation

| Option                     | Default | Description                                                                                                                                                                                                                                         |
| -------------------------- | ------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `wantAssertionsSigned`     | `true`  | Require the assertion itself to be signed, and advertise `WantAssertionsSigned="true"` in the metadata.                                                                                                                                             |
| `wantAuthnResponseSigned`  | `true`  | Require a signature on the response itself, and not only on the assertion.                                                                                                                                                                          |
| `acceptedClockSkewMs`      | `0`     | Allowed clock difference in milliseconds for the `NotBefore` and `NotOnOrAfter` checks. `-1` turns those checks off.                                                                                                                                |
| `maxAssertionAgeMs`        | `0`     | Reject an assertion that is older than this, measured from its `IssueInstant`. `0` means no limit other than `NotOnOrAfter`. If you set this and it is stricter than `NotOnOrAfter`, it applies.                                                    |
| `rejectReplayedAssertions` | `false` | Reject an assertion whose ID has been received before. See [Replayed assertions](#replayed-assertions).                                                                                                                                             |
| `idpIssuer`                | —       | The IdP's entity ID. It must match the `Issuer` of the assertion, of logout messages, and of a signed `Response` that has one. `false` turns this check off. See the note below. For ADFS, it looks like `https://acme_tools.windows.net/deadbeef`. |

> **Set `idpIssuer`.** Some IdPs sign for more than one issuer with the same key. Without
> `idpIssuer`, Node-SAML accepts a message from any of them. The next major version requires this
> option. Until then, Node-SAML shows a [deprecation warning](#deprecation-warnings) when it is not
> set. Use `false` only if the IdP uses its key for one issuer only.

If you turn off both `wantAssertionsSigned` and `wantAuthnResponseSigned`, Node-SAML still checks
signatures. The response or the assertion must have a valid signature. If neither has one, Node-SAML
rejects the document.

### AuthnRequest content

| Option                           | Default                                                                 | Description                                                                                                                                                                                                         |
| -------------------------------- | ----------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `identifierFormat`               | `urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress`                | `NameID` format to request. Set to `null` to leave out the `Format` attribute of the `NameIDPolicy`, and the `NameIDFormat` element of the metadata.                                                                |
| `allowCreate`                    | `true`                                                                  | Let the IdP create a new subject identifier.                                                                                                                                                                        |
| `spNameQualifier`                | —                                                                       | Ask the IdP to return or create the subject identifier in the namespace of another SP, or of an affiliation of SPs.                                                                                                 |
| `authnContext`                   | `["urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport"]` | Requested authentication context classes. Must be an array, even for a single value. Not checked in the response. See below.                                                                                        |
| `racComparison`                  | `"exact"`                                                               | How the IdP compares the requested context: `"exact"`, `"minimum"`, `"maximum"`, or `"better"`.                                                                                                                     |
| `disableRequestedAuthnContext`   | `false`                                                                 | Leave `RequestedAuthnContext` out of the request.                                                                                                                                                                   |
| `forceAuthn`                     | `false`                                                                 | Ask the IdP to re-authenticate the user even if the user has a valid session.                                                                                                                                       |
| `passive`                        | `false`                                                                 | Ask the IdP not to take visible control of the user interface. See the `NoPassive` case in [Validate the response](#validate-the-response).                                                                         |
| `providerName`                   | —                                                                       | Human-readable name of the requester, for the presenter's user agent or the IdP.                                                                                                                                    |
| `attributeConsumingServiceIndex` | —                                                                       | Tells the IdP which attribute set to attach to the response ([background](http://blog.aniljohn.com/2014/01/data-minimization-front-channel-saml-attribute-requests.html)).                                          |
| `assertionConsumerServiceIndex`  | —                                                                       | Tells the IdP which registered ACS endpoint to send the response to. See below.                                                                                                                                     |
| `disableRequestAcsUrl`           | `false`                                                                 | Leave the optional `AssertionConsumerServiceURL` out of the request.                                                                                                                                                |
| `skipRequestCompression`         | `false`                                                                 | Send the request uncompressed instead of DEFLATE-compressed.                                                                                                                                                        |
| `authnRequestBinding`            | `"HTTP-Redirect"`                                                       | For consumers such as `passport-saml`, which read it from the instance. In this library, the method that you call decides the binding: `getAuthorizeUrlAsync` uses Redirect, and `getAuthorizeFormAsync` uses POST. |
| `additionalParams`               | `{}`                                                                    | Query parameters added to every outgoing request. Cannot set `SAMLRequest`, `SAMLResponse`, `SigAlg`, or `Signature`.                                                                                               |
| `additionalAuthorizeParams`      | `{}`                                                                    | Query parameters added to authorize requests only. Cannot set `SAMLRequest`, `SAMLResponse`, `SigAlg`, or `Signature`.                                                                                              |
| `scoping`                        | —                                                                       | Contents of the `Scoping` element. See below.                                                                                                                                                                       |

> **Node-SAML does not check that the IdP used the authentication context that you requested.** An IdP
> can ignore `authnContext`, and an IdP-initiated login has no request. A user can also remove
> `authnContext` from a request, unless the request is signed and the IdP requires the signature. If
> you need a specific context, such as multi-factor authentication, compare the context in the
> verified assertion with the values that you accept:
>
> ```javascript
> const accepted = ["https://refeds.org/profile/mfa"]; // the values that your IdP documents
> const { Assertion } = profile.getAssertion();
> const context = Assertion.AuthnStatement?.[0].AuthnContext?.[0].AuthnContextClassRef?.[0]._;
> if (!accepted.includes(context?.trim())) {
>   throw new Error("The IdP did not use an accepted authentication context");
> }
> ```
>
> SAML does not define a general value for multi-factor authentication, so IdPs use different ones.

Set `assertionConsumerServiceIndex` to select an ACS endpoint that is already registered with the
IdP. Use an integer from `0` to `65535`. The constructor throws a `TypeError` for any other value,
which includes a string such as `"1"`.

The request then contains `AssertionConsumerServiceIndex`. It does not contain
`AssertionConsumerServiceURL` or `ProtocolBinding`, because [SAML core
§3.4.1](https://docs.oasis-open.org/security/saml/v2.0/saml-core-2.0-os.pdf#page=49) does not permit
them together.

Select an endpoint that is registered with the HTTP-POST binding, and set `callbackUrl` to its URL.
The metadata that this library generates always gives `callbackUrl` the index `1`.

`scoping` implements [SAML core §3.4.1.2, `<Scoping>`](https://docs.oasis-open.org/security/saml/v2.0/saml-core-2.0-os.pdf):

```javascript
scoping: {
  idpList: [ // optional
    {
      entries: [ // required
        {
          providerId: "yourProviderId", // required for each entry
          name: "yourName", // optional
          loc: "yourLoc", // optional
        },
      ],
      getComplete: "URI to your complete IDP list", // optional
    },
  ],
  proxyCount: 2, // optional
  requesterId: "requesterId", // optional; a string or an array of strings
}
```

### InResponseTo

| Option                        | Default         | Description                                                                                                                                       |
| ----------------------------- | --------------- | ------------------------------------------------------------------------------------------------------------------------------------------------- |
| `validateInResponseTo`        | `"never"`       | `"always"`, `"ifPresent"`, or `"never"`. **Set this explicitly.** The trade-offs are below. The `ValidateInResponseTo` enum is exported for this. |
| `requestIdExpirationPeriodMs` | `28800000` (8h) | How long Node-SAML accepts a generated request ID in an `InResponseTo`.                                                                           |
| `cacheProvider`               | in-memory       | Where request IDs are stored. See [Cache provider](#cache-provider).                                                                              |

> **Set `validateInResponseTo` explicitly.** The default is `"never"`. The next major version
> requires this option. Until then, Node-SAML shows a [deprecation warning](#deprecation-warnings)
> when it is not set. The right value depends on how logins reach you:
>
> - `"always"` accepts only a response to a request that Node-SAML recorded. It removes the request
>   ID when it accepts the response. It rejects an unsolicited response, and a response that is
>   presented again later. If the cache provider removes IDs atomically with `consumeAsync`, two
>   copies that arrive at the same moment cannot both be accepted. The built-in provider does this.
>   This value rejects IdP-initiated logins. With more than one server or process, it needs a shared
>   [cache provider](#cache-provider).
> - `"ifPresent"` validates `InResponseTo` if a response has one, and accepts a response that does
>   not. IdP-initiated logins still work. An unsolicited response is accepted, and can be replayed
>   until its timestamps expire, unless you set [`rejectReplayedAssertions`](#replayed-assertions).
> - `"never"` skips the check. Any captured response can be replayed until its timestamps expire,
>   unless you set [`rejectReplayedAssertions`](#replayed-assertions).

See [InResponseTo validation](#inresponseto-validation) for what this protects against, and when
Node-SAML removes the IDs.

### Logout

| Option                        | Default      | Description                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                        |
| ----------------------------- | ------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `logoutUrl`                   | `entryPoint` | Address to send logout requests to.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                |
| `additionalLogoutParams`      | `{}`         | Query parameters added to logout requests only. Cannot set `SAMLRequest`, `SAMLResponse`, `SigAlg`, or `Signature`.                                                                                                                                                                                                                                                                                                                                                                                                                                                |
| `logoutCallbackUrl`           | —            | The `Location` for the `SingleLogoutService` elements in the generated service provider metadata.                                                                                                                                                                                                                                                                                                                                                                                                                                                                  |
| `allowUnsignedRedirectLogout` | —            | Whether to accept an unsigned `LogoutRequest` or `LogoutResponse` over the Redirect binding. Nothing in such a message is authenticated. If this is not set, `validateRedirectAsync(originalQuery)` rejects one, and the deprecated form accepts one. The next major version removes this option. See [Single logout](#single-logout-slo).                                                                                                                                                                                                                         |
| `maxRedirectMessageBytes`     | —            | The largest `LogoutRequest` or `LogoutResponse` to accept over the Redirect binding, in bytes after decompression. Use a value from `1` to `buffer.constants.MAX_LENGTH`. That constant depends on the Node version, and is the limit if this is not set. Logout messages are usually much smaller than a few kilobytes, so `65536` is more than enough. If the limit is too low, Node-SAML rejects real messages. Node-SAML checks a signature before decompression, so this limits what your IdP can send. It also limits unsigned messages, if you accept them. |

The next major version also compares the `Destination` of a signed `LogoutRequest` or
`LogoutResponse` with `logoutCallbackUrl`, in the same way as for `callbackUrl` above. Until then,
Node-SAML accepts a message that fails this check. If you set `logoutCallbackUrl`, Node-SAML shows a
[deprecation warning](#deprecation-warnings) when a `Destination` is different or missing. Set
`logoutCallbackUrl` to the URL that your IdP sends logout messages to, and configure the IdP to send
that same URL as the `Destination`.

### Metadata

| Option                               | Default | Description                                                                                                                            |
| ------------------------------------ | ------- | -------------------------------------------------------------------------------------------------------------------------------------- |
| `signMetadata`                       | `false` | Sign the generated service provider metadata. Requires `privateKey`.                                                                   |
| `metadataContactPerson`              | —       | `ContactPerson` entries to include in the generated metadata. An array, because metadata can have more than one.                       |
| `metadataOrganization`               | —       | `Organization` details to include in the generated metadata.                                                                           |
| `metadataAttributeConsumingServices` | —       | `AttributeConsumingService` entries to include in the generated metadata. Each one lists the attributes that this SP asks the IdP for. |

```javascript
metadataContactPerson: [
  {
    "@contactType": "support", // "technical" | "support" | "administrative" | "billing" | "other"
    GivenName: "test",
    EmailAddress: ["mailto:test@node-saml"], // an array of `mailto:` URIs
  },
],
metadataOrganization: {
  OrganizationName: [{ "@xml:lang": "en", "#text": "node-saml" }],
  OrganizationDisplayName: [{ "@xml:lang": "en", "#text": "node-saml" }],
  OrganizationURL: [{ "@xml:lang": "en", "#text": "https://github.com/node-saml/node-saml" }],
},
metadataAttributeConsumingServices: [
  {
    "@index": "0",
    "@isDefault": true,
    ServiceName: [{ "@xml:lang": "en", "#text": "My Service" }],
    ServiceDescription: [{ "@xml:lang": "en", "#text": "Needs the user's name and email" }],
    RequestedAttribute: [
      {
        "@Name": "urn:oid:2.5.4.42",
        "@NameFormat": "urn:oasis:names:tc:SAML:2.0:attrname-format:uri",
        "@FriendlyName": "givenName",
        "@isRequired": true,
      },
      {
        "@Name": "urn:oid:0.9.2342.19200300.100.1.3",
        "@NameFormat": "urn:oasis:names:tc:SAML:2.0:attrname-format:uri",
        "@FriendlyName": "mail",
        "@isRequired": false,
      },
    ],
  },
],
```

A contact and the organization can each have `Extensions`. This is an xmlbuilder object of
namespace-qualified elements, like the options under [Extensions](#extensions) below. A string there
cannot produce valid metadata.

Both can also have namespace-qualified attributes. Write each attribute with its prefix, and put the
`@xmlns:` declaration of that prefix next to it.

The elements and the attributes must come from a namespace that SAML does not define. Do not use the
SAML 2.0 metadata, assertion, or protocol namespace. For example, this marks a REFEDS security
contact:

```javascript
metadataContactPerson: [
  {
    "@contactType": "other",
    "@xmlns:remd": "http://refeds.org/metadata",
    "@remd:contactType": "http://refeds.org/metadata/contactType/security",
    EmailAddress: ["mailto:security@example.com"],
  },
],
```

The `SamlOptions` types do not declare such attributes until the next major version. In TypeScript,
build the entry outside the config literal, or cast it.

Each `metadataAttributeConsumingServices` entry must have:

- an `@index` from `"0"` to `"65535"` that no other entry uses
- at least one `ServiceName`
- at least one `RequestedAttribute`

No more than one entry can set `@isDefault` to `true`. Node-SAML rejects an entry with a `TypeError`
if it breaks these rules, has a key that is not shown above, or has a malformed value. For example,
an `@xml:lang` that is not a language tag is malformed. This check runs when you construct the
`SAML` instance or generate the metadata.

To make an `AuthnRequest` select an entry, set `attributeConsumingServiceIndex` to its `@index`.

The `SamlOptions` type definitions show the full shapes.

Node-SAML does not reject an invalid `metadataContactPerson` or `metadataOrganization` yet. It
writes any other shape into the metadata as given, which can make the metadata invalid. Node-SAML
shows a [deprecation warning](#deprecation-warnings) when that happens. The next major version
rejects it.

### Extensions

`samlAuthnRequestExtensions` and `samlLogoutRequestExtensions` add an `Extensions` element to the
generated `AuthnRequest` and `LogoutRequest`. You can use them for extensions such as the [requested
attributes protocol
extension](https://docs.oasis-open.org/security/saml-protoc-req-attr-req/v1.0/saml-protoc-req-attr-req-v1.0.html).
Each option takes an [xmlbuilder](https://www.npmjs.com/package/xmlbuilder) object of
namespace-qualified elements.

```javascript
samlAuthnRequestExtensions: {
  "req-attr:RequestedAttributes": {
    "@xmlns:req-attr": "urn:oasis:names:tc:SAML:protocol:ext:req-attr",
    "md:RequestedAttribute": {
      "@xmlns:md": "urn:oasis:names:tc:SAML:2.0:metadata",
      "@isRequired": "true",
      "@Name": "LastName",
    },
  },
  vetuma: {
    "@xmlns": "urn:vetuma:SAML:2.0:extensions",
    LG: { "#text": "sv" },
  },
},

samlLogoutRequestExtensions: {
  vetuma: {
    "@xmlns": "urn:vetuma:SAML:2.0:extensions",
    LG: { "#text": "sv" },
  },
},
```

Each element directly inside `Extensions` must come from a namespace that SAML does not define. Do
not use the SAML 2.0 assertion, protocol, or metadata namespace. For this reason, the requested
attributes above are inside the extension's own `RequestedAttributes` element, and not directly in
`Extensions`.

Node-SAML does not reject other shapes yet. It writes them into the request as given. Node-SAML
shows a [deprecation warning](#deprecation-warnings) when that happens. The next major version
rejects them.

## Security and signatures

Node-SAML sends its `AuthnRequest` over the HTTP-Redirect binding, or over HTTP-POST if you call
`getAuthorizeFormAsync`. It expects the response over the HTTP-POST binding.

Response validation always follows three rules. They explain why Node-SAML rejects some messages
that can look acceptable:

- **Only signed bytes are trusted.** Verification returns the content that the signature covers, and
  Node-SAML processes that content. It does not read the original document again after verification,
  because an attacker controls the difference between the two. An XML signature wrapping attack uses
  that difference.
- **Ambiguity is rejected, not resolved.** Node-SAML does not choose between different ways to read
  a message, even if one of them verifies. It rejects:
  - a response with more than one assertion
  - an assertion, a logout message, or a signed `Response` with more than one `Issuer`
  - an element with more than one signature
  - an `ID` that refers to more than one element
  - a signature reference to anything other than the parent of the signature
  - a signature with more than two transforms
- **Validation fails closed.** If a check fails, Node-SAML rejects the message. Decrypted content is
  not trusted content: Node-SAML decrypts an `EncryptedAssertion`, and its signature must then still
  verify. The checks of timestamps, audience, issuer, and `InResponseTo` are security controls. An
  option that turns one off, such as `audience: false`, `idpIssuer: false`, or
  `acceptedClockSkewMs: -1`, removes a control. Make that choice with care.

There is one exception to the second rule until the next major version. If a signature has more than
one reference, Node-SAML ignores the signature and treats the element as unsigned. This matters only
for a `Response` with `wantAuthnResponseSigned: false`. Node-SAML then accepts that response if its
assertion has a separate valid signature, and shows a [deprecation warning](#deprecation-warnings).
The next major version rejects such a message.

Configure the IdP to sign with one reference, to the element that it signs, as [SAML core
§5.4.2](https://docs.oasis-open.org/security/saml/v2.0/saml-core-2.0-os.pdf) requires.

### Subclassing `SAML`

It is deprecated to override a `protected` method of `SAML` that validates an incoming message. An
override can turn off a check that the rules above depend on, so the next major version makes those
methods private. This applies to every `protected` method except `signRequest` and
`generateAuthorizeRequestAsync`.

Check the result of the public method instead. To relax a check, use only its option under [Response
validation](#response-validation):

```javascript
// deprecated
class TenantSaml extends SAML {
  async processValidlySignedAssertionAsync(...args) {
    const result = await super.processValidlySignedAssertionAsync(...args);
    assertKnownTenant(result.profile);
    return result;
  }
}

// use this instead
const { profile } = await saml.validatePostResponseAsync(req.body);
if (profile) {
  assertKnownTenant(profile);
}
```

To choose at run time which certificates verify a signature, pass a function as
[`idpCert`](#configuration-option-idpcert). Do not override `getKeyInfosAsPem`.

To check the `Issuer` of a logout message, set [`idpIssuer`](#response-validation). Do not override
`verifyIssuer`. A `LogoutResponse` resolves with `profile: null`, so its result has no issuer that
you can check.

### Verifying a signature outside `SAML`

`lib/xml` exports `getVerifiedXml()`, which follows the first rule above. It also exports the
deprecated `validateSignature()`, which does not. Neither is part of the API, like everything under
`lib/`. The next major version prevents imports of both, and removes `validateSignature()`.

To validate a SAML message, use `validatePostResponseAsync`, `validatePostRequestAsync` or
`validateRedirectAsync`. Each one applies the checks for its binding and message type. See [Validate
the response](#validate-the-response) and [Single logout](#single-logout-slo).

```javascript
// deprecated: `dom` is the document as received, not the part the signature covered
if (validateSignature(xml, dom.documentElement, pemFiles)) {
  readTheProfileFrom(dom);
}

// use this instead
const { profile } = await saml.validatePostResponseAsync(req.body);
```

These methods build the profile from the content that a signature covers. The one exception is an
unsigned logout message that you accept over the Redirect binding (see [Single
logout](#single-logout-slo)).

The deprecated `Profile.getSamlResponseXml()` is different: it returns the response as received.
After a successful login, read the verified assertion with `getAssertionXml()` or `getAssertion()`
of the profile. A logout has no assertion.

`validateSignature()` tells you only that a signature verified. You must then find the signed
content yourself. An attacker controls the difference between what verified and what you then read.
That is an XML signature wrapping attack.

Node-SAML has no replacement for signed XML that is not a SAML message.

### Configuration option `signatureAlgorithm`

Node-SAML can sign its requests with RSA and SHA-1, SHA-256, or SHA-512.

```javascript
signatureAlgorithm: "sha256"; // preferred — your IdP should support it; if not, consider upgrading the IdP
signatureAlgorithm: "sha512"; // strongest — check that your IdP supports it
signatureAlgorithm: "sha256-mgf1"; // SHA-256 with RSASSA-PSS padding — only if your IdP asks for it
signatureAlgorithm: "sha1"; // legacy; SHA-1 is no longer considered collision-resistant
```

`"sha1"`, `"sha256"`, and `"sha512"` use PKCS #1 v1.5 padding, which most IdPs expect.

`"sha256-mgf1"` uses RSASSA-PSS padding, with a salt of the same length as the digest. Its
identifier is `http://www.w3.org/2007/05/xmldsig-more#sha256-rsa-MGF1` ([RFC 9231
§2.3.10](https://www.rfc-editor.org/rfc/rfc9231#section-2.3.10)). Choose it if your IdP requires PSS
signatures. An IdP that does not know the identifier rejects the request.

This option applies to everything that Node-SAML signs: requests and logout responses over the
Redirect binding, `AuthnRequest`s over the POST binding, and metadata.

You do not need an option for what your IdP signs. Node-SAML verifies a message that is signed with
`sha256-rsa-MGF1` on both bindings.

On the Redirect binding, the next major version verifies a signature only when `SigAlg` is exactly
one of these identifiers:

- `http://www.w3.org/2000/09/xmldsig#rsa-sha1`
- `http://www.w3.org/2001/04/xmldsig-more#rsa-sha256`
- `http://www.w3.org/2001/04/xmldsig-more#rsa-sha384`
- `http://www.w3.org/2001/04/xmldsig-more#rsa-sha512`
- `http://www.w3.org/2007/05/xmldsig-more#sha256-rsa-MGF1`

Other values verify today, such as `http://www.w3.org/2001/04/xmldsig-more#rsa-sha224`, or
`RSA-SHA256` without a URI. The next major version rejects them. Node-SAML shows a [deprecation
warning](#deprecation-warnings) when your IdP sends one.

`digestAlgorithm` sets the digest of the signed data object: `"sha1"`, `"sha256"`, or `"sha512"`. It
does not accept `"sha256-mgf1"`, because that is a signature padding and not a digest. With
`signatureAlgorithm: "sha256-mgf1"`, use `digestAlgorithm: "sha256"`.

> **If you sign, set both options explicitly, and check the spelling.** If `privateKey` is set, and
> `signatureAlgorithm` or `digestAlgorithm` is not, Node-SAML uses `sha1` for the one that is not
> set. SHA-1 is no longer considered safe for signatures. The next major version requires both
> options when `privateKey` is set.
>
> A value that is not listed above is not an error today. This includes a difference in case, such
> as `"SHA256"`. Node-SAML uses SHA-1 instead, so a spelling error gives you a weaker signature and
> no error. The next major version rejects such a value. TypeScript does not find a spelling error
> in `digestAlgorithm`, because its type is `string`.
>
> Node-SAML shows a [deprecation warning](#deprecation-warnings) in each of these cases, for `SAML`
> and for `generateServiceProviderMetadata`.
>
> There is one exception. With `signatureAlgorithm: "sha256-mgf1"`, a `digestAlgorithm` that is not
> set or not listed is already an error.

### Configuration option `privateKey`

To sign authentication requests, set `privateKey` to the private key in PEM format. Node-SAML reads
it with the `toPem()` function of xml-crypto, and uses the result. The result is canonical [RFC
7468](https://www.rfc-editor.org/rfc/rfc7468) PEM: `\n` line endings, lines of 64 characters, and
one message after another.

It accepts more than the `stricttextualmsg` format of RFC 7468:

- whitespace around the value, and a UTF-8 byte order mark at the start, in a string or a `Buffer`
- any of the three line-ending conventions
- encoded data with lines of any length, or on one line, with spaces or tabs anywhere in it
- a blank line after the `-----BEGIN ...-----` boundary
- several PEM messages in one value, with or without blank lines between them

Signing and verification each use only one key from a value with several messages. You can use such
a value for a private key and its certificate, but not for a set of keys. To trust several IdP
certificates, give `idpCert` an array.

It rejects the following, with an error that names the option and gives the reason:

- encoded data that is not valid Base64, as [RFC 4648](https://www.rfc-editor.org/rfc/rfc4648)
  section 4 defines it. Examples are `=` padding that is not at the end, and a last group that is
  not complete. Node-SAML does not decode only a part of such data.
- a message whose `-----BEGIN` and `-----END` labels are different
- a `CERTIFICATE` whose data is not exactly one X.509 certificate
- a `PRIVATE KEY` or `RSA PRIVATE KEY` whose data Node cannot read as a private key with that label.
  An example is PKCS #1 data with the label `PRIVATE KEY`.
- text before, after, or between the messages, or on the same line as a boundary

For the complete rules, see [What the parser
accepts](https://github.com/node-saml/xml-crypto#what-the-parser-accepts) in the xml-crypto
documentation.

Node-SAML reads a `Buffer` as the text of a PEM or Base64 file, the same as a string. It does not
accept DER. Convert DER to PEM first, as shown under [`idpCert`](#configuration-option-idpcert).

```javascript
privateKey: fs.readFileSync("./privateKey.pem", "latin1");
```

Accepted formats:

1. RFC 7468 PEM, with either label:

   ```text
   -----BEGIN PRIVATE KEY-----
   <private key contents here delimited at 64 characters per row>
   -----END PRIVATE KEY-----
   ```

   ```text
   -----BEGIN RSA PRIVATE KEY-----
   <private key contents here delimited at 64 characters per row>
   -----END RSA PRIVATE KEY-----
   ```

2. A single-line or multi-line private key in Base64, without the delimiter lines. See the
   [single-line private key](test/static/single_line_acme_tools_com.key) that the tests use. Base64
   has no label. Node-SAML reads it as a PKCS #8 key (`PRIVATE KEY`). If that fails, it reads it as a
   PKCS #1 RSA key (`RSA PRIVATE KEY`). If the data is neither, such as a certificate or a public key,
   Node-SAML rejects it with an error that names `privateKey`.

This version reads `privateKey` only when it needs the key. The next major version reads it when you
construct the `SAML` instance. It then rejects a value that is not an unencrypted RSA private key,
even if nothing uses the key.

#### Encrypted private keys

Node-SAML does not decrypt a private key. If your key file is encrypted, decrypt the key in memory
when your application starts. Do not save the decrypted key to disk.

```javascript
const { createPrivateKey } = require("node:crypto");
const fs = require("node:fs");

const privateKey = createPrivateKey({
  key: fs.readFileSync("./encrypted-private-key.pem"),
  passphrase: process.env.PRIVATE_KEY_PASSPHRASE,
}).export({ type: "pkcs8", format: "pem" });

const saml = new SAML({
  ...options,
  privateKey,
  signatureAlgorithm: "sha256",
  digestAlgorithm: "sha256",
});
```

Keep the passphrase in a different place from the key file, such as a secrets manager. If the
passphrase is missing or wrong, `createPrivateKey` throws an error, so the application does not
start.

### Configuration option `decryptionPvk`

To decrypt encrypted assertions and encrypted name identifiers, set `decryptionPvk` to the private
key of the SP. The IdP encrypts with the matching certificate, `decryptionCert`. See [Service
provider metadata](#service-provider-metadata).

```javascript
decryptionPvk: "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQCXJP47MTKaFpkU ... ==";
```

Accepted formats:

1. PEM. Node-SAML passes it to the `crypto` module of Node without changes. The rules of Node apply,
   and not the rules under [`privateKey`](#configuration-option-privatekey). For example, Node
   ignores text before or after the message, such as the `Bag Attributes` lines that
   `openssl pkcs12` writes.
2. A single-line or multi-line private key in Base64, without the delimiter lines. Node-SAML reads
   it in the same way as for `privateKey`: as PKCS #8 or PKCS #1. If the data is neither, Node-SAML
   rejects it with an error that names `decryptionPvk`, before it tries to decrypt anything.

If your key file is encrypted, decrypt the key as shown under
[Encrypted private keys](#encrypted-private-keys). Then set `decryptionPvk` to the result.

This version reads `decryptionPvk` only when it needs the key. The next major version reads it when
you construct the `SAML` instance. It then rejects a value that is not an unencrypted RSA private
key, even if nothing uses the key.

#### Preparing for the next major version

This version still decrypts the older forms below, but the next major version does not. Node-SAML
shows a [deprecation warning](#deprecation-warnings) when it accepts an `EncryptedAssertion` that
uses one of them, or decrypts an `EncryptedID` that does. There is a different warning for each of
the three. A warning does not change whether Node-SAML accepts a message.

- **Content encryption:** the next major version rejects `aes128-cbc`, `aes256-cbc`, and
  `tripledes-cbc`. Configure the IdP to use `aes128-gcm` or `aes256-gcm` instead.
- **Key transport:** the next major version rejects `rsa-1_5`. It already fails to decrypt on Node
  18 and Node 20. Other runtimes may still accept it in 5.x. Configure the IdP to wrap encryption
  keys with `rsa-oaep-mgf1p` and its default SHA-1 digest instead.
- **OAEP digest:** the next major version decrypts an `rsa-oaep-mgf1p` key in a different way if it
  has one of these `DigestMethod` values:
  - `http://www.w3.org/2001/04/xmlenc#sha256`
  - `http://www.w3.org/2001/04/xmlenc#sha512`
  - `http://www.w3.org/2000/09/xmldsig#sha256`
  - `http://www.w3.org/2000/09/xmldsig#sha512`

  The next major version uses that digest for OAEP and SHA-1 for MGF1, as [XML Encryption 1.1
  §5.5.2](https://www.w3.org/TR/xmlenc-core1/#sec-RSA-OAEP) requires. If this version decrypts a key
  with one of these values, that key was wrapped in another way, and the next major version does not
  decrypt it.

  For now, configure the IdP to use **SHA-1** (the default) with `rsa-oaep-mgf1p`. Both versions
  decrypt that form. After the upgrade, the IdP can change to SHA-256 with
  `http://www.w3.org/2001/04/xmlenc#sha256`, if it uses SHA-1 for MGF1.

If your IdP cannot use AES-GCM or `rsa-oaep-mgf1p`, you can turn off assertion encryption at the
IdP. Do this only if your deployment does not require confidential assertions. Node-SAML accepts an
unencrypted assertion even when `decryptionPvk` is set, and still verifies the required signatures.

A signature protects integrity, not confidentiality. The browser, and any other system that handles
the response, can read the NameID and attributes of an unencrypted assertion.

The same applies to an encrypted NameID in a logout message. Turn off NameID encryption at the IdP
only if the NameID does not have to be confidential. Node-SAML still validates the signature of the
logout message.

### Configuration option `idpCert`

Node-SAML uses `idpCert` to validate the signatures of incoming responses. This is the most
important task of the library. Set `idpCert` to the public X.509 signing certificate or public key
of the IdP. The rules under [`privateKey`](#configuration-option-privatekey) for what is accepted
and rejected also apply here.

```javascript
idpCert: "MIICizCCAfQCCQCY8tKaMc0BMjANBgkqh ... W==";
```

An IdP can have several valid signing certificates or public keys, for example during a certificate
rotation. Responses that are signed with any of those keys are then valid. In that case, pass an
array:

```javascript
idpCert: ["MIICizCCAfQCCQCY8tKaMc0BMjANBgkqh ... W==", "MIIEOTCCAyGgAwIBAgIJAKZgJdKdCdL6M ... g="];
```

`idpCert` can also be a function that takes a Node-style callback. The function can get the current
keys from the IdP, so that a key rotation does not need a restart. Node-SAML does not cache the
result, and calls the function for every validation:

```javascript
idpCert: (callback) => {
  callback(null, polledCertificates);
};
```

Accepted formats:

1. RFC 7468 PEM, as a certificate or a public key:

   ```text
   -----BEGIN CERTIFICATE-----
   <certificate contents here delimited at 64 characters per row>
   -----END CERTIFICATE-----
   ```

   ```text
   -----BEGIN PUBLIC KEY-----
   <public key contents here delimited at 64 characters per row>
   -----END PUBLIC KEY-----
   ```

2. A single-line or multi-line **certificate** in Base64, without the delimiter lines.

#### If the certificate is in the binary DER encoding

Convert it to PEM:

```shell
openssl x509 -inform der -in my_certificate.cer -out my_certificate.pem
```

### Configuration option `publicCert`

Some IdPs require the public signing certificate of the SP in the `AuthnRequest`. They use it to
verify the request, to match the subject DN, and to confirm that the certificate was signed.

Set `publicCert` to that certificate. It must match `privateKey`, and it must contain at least one
certificate. Node-SAML rejects a public key alone, because the signature would then have no
`KeyInfo`. It accepts the same two formats:

```text
-----BEGIN CERTIFICATE-----
<X.509 certificate contents here delimited at 64 characters per row>
-----END CERTIFICATE-----
```

or

```javascript
publicCert: "MIICizCCAfQCCQCY8tKaMc0BMjANBgkqh ... W==";
```

## Response validation timestamps

If a response has `NotBefore` or `NotOnOrAfter`, Node-SAML checks it against the current time.
`acceptedClockSkewMs` allows for a difference between the clock of your server and the clock of the
IdP. The default is `0`.

Node-SAML checks both attributes on the `SubjectConfirmation` element and in `Assertion/Conditions`.
`maxAssertionAgeMs` adds a separate limit, measured from the `IssueInstant` of the assertion. It
applies when it is stricter than `NotOnOrAfter`. If all `SubjectConfirmation` elements of an
assertion are outside their time limits, Node-SAML rejects the assertion. The value of
`validateInResponseTo` does not change this.

## InResponseTo validation

`InResponseTo` connects a response to a request that you made. With this check, an attacker cannot
capture a response somewhere else and replay it at your callback URL. To turn it on, set
`validateInResponseTo: "always"`.

Node-SAML then records the ID of every request that it generates. A response is valid only if its
`InResponseTo` matches one of those IDs. Node-SAML checks the attribute on the top-level `Response`
or `LogoutResponse` element, and in `SubjectConfirmation`.

You can trust the top-level attribute only if a signature covers it. If the IdP signs the assertion
but not the `Response`, `"always"` requires an `InResponseTo` in the assertion. It must be on one of
the `SubjectConfirmationData` elements that is within its time limits. If not, Node-SAML rejects the
response. An IdP that follows the specification already puts it there ([SAML profiles
§4.1.4.2](https://docs.oasis-open.org/security/saml/v2.0/saml-profiles-2.0-os.pdf)). If yours does
not, configure it to sign the `Response`.

With `"ifPresent"`, this version accepts two kinds of response that the next major version can
reject:

- **Only the unsigned `Response` has an `InResponseTo`, and the assertion has none.** Configure the
  IdP to sign the `Response`, or to put the `InResponseTo` in the assertion.
- **Only the assertion has an `InResponseTo`, and it is not the ID of a recorded request.** An IdP
  can send this for a login that started at the IdP. In that case, configure the IdP to leave out
  the `InResponseTo`. This can also occur if your servers or processes do not share a [cache
  provider](#cache-provider).

Node-SAML shows a [deprecation warning](#deprecation-warnings) when only one of the two has an
`InResponseTo`, unless a signed `Response` has it. There is a different warning for each case.

Recorded IDs expire after `requestIdExpirationPeriodMs`, which is 8 hours by default. Node-SAML
rejects a response if its `InResponseTo` has expired or is unknown.

When Node-SAML accepts a response, it removes the request ID. If someone presents the same response
again later, it fails. Two copies that arrive at the same moment can both be accepted, unless the
cache provider removes the ID atomically. The built-in provider does this. A custom provider does
this if it implements `consumeAsync`, as described below.

**When Node-SAML removes a request ID.** This happens only while it validates `InResponseTo`. With
`"always"`, it always does. With `"ifPresent"`, it does if the `Response` or `LogoutResponse`
element has an `InResponseTo`.

Node-SAML removes a request ID when a verified signature covers an `InResponseTo` that names it. The
`InResponseTo` can be on the `Response` or `LogoutResponse` element, or on a
`SubjectConfirmationData` in the assertion. Node-SAML removes the ID even if it then rejects the
response. There is one exception. A copy that is rejected as a [replayed
assertion](#replayed-assertions) does not remove the ID, because the validation of the first copy
may not be complete.

**An unsigned `InResponseTo` does not remove a request ID.** Node-SAML still checks it against the
recorded IDs. But anyone who learns a request ID can put it in a response. If that removed the ID,
the real response from the IdP would then fail. This applies to:

- a rejected response in which nothing that is signed names the request
- an unsigned `Response` that `"ifPresent"` accepts only because of its assertion
- an unsigned `LogoutResponse` over the Redirect binding

An attacker gains nothing new if they present one of these again. They can already delete an
unsigned `InResponseTo`, which makes the response unsolicited. They can also forge a complete
unsigned logout message.

**What a signature does not show.** A signature shows that the IdP answered a request. It does not
show that the person who presents the response started that request. For example, an attacker can
have an account at your IdP:

1. The attacker gets the IdP to answer a request that contains the request ID of another user.
2. The IdP signs a real response and gives it to the attacker.
3. The attacker presents that response, and Node-SAML removes the request ID of the other user.

If your `AuthnRequest`s are unsigned, the attacker needs only the ID to build such a request. To
limit this, set `privateKey` to sign them, and configure the IdP to require signed requests. The
attacker can then only replay the `AuthnRequest` of that user, and some IdPs reject a replay.

## Replayed assertions

`InResponseTo` validation cannot stop someone who presents an unsolicited response twice. Such a
response has no `InResponseTo`, and an attacker can delete an unsigned one.

To stop this, set `rejectReplayedAssertions: true`. Node-SAML then stores the ID of each assertion
that it receives in the [cache provider](#cache-provider). It rejects an assertion if it already has
the ID ([SAML profiles
§4.1.4.5](https://docs.oasis-open.org/security/saml/v2.0/saml-profiles-2.0-os.pdf)). The second copy
fails with `The assertion <ID> has already been received`.

This protects IdP-initiated logins, with `"ifPresent"` or `"never"`. `InResponseTo` gives the same
protection to logins that your application starts.

- **What Node-SAML stores:** the ID of the verified assertion, together with its `Issuer`. IdPs that
  share a cache therefore do not conflict. Node-SAML stores the ID as soon as the signature of the
  assertion verifies, before the other checks. For example, if an assertion is rejected because it
  is not valid yet, it cannot be presented again when it becomes valid.
- **For how long:** until the last moment when Node-SAML could still accept the assertion. That is
  the earlier of two times: the `NotOnOrAfter` of the `Conditions`, and the latest `NotOnOrAfter` of
  the `SubjectConfirmationData` elements. `maxAssertionAgeMs` can make this time earlier.
  `acceptedClockSkewMs` is then added.
- **Assertions with no `NotOnOrAfter`:** Node-SAML could accept these forever, so it rejects them.
  An IdP that follows the specification puts one on every bearer `SubjectConfirmationData` ([SAML
  profiles §4.1.4.2](https://docs.oasis-open.org/security/saml/v2.0/saml-profiles-2.0-os.pdf)). For
  the same reason, you cannot use this option with `acceptedClockSkewMs: -1`.
- **With more than one server or process:** you need a shared cache provider. In one process, use
  the same `InMemoryCacheProvider` for every `SAML` instance, as described below. In both cases, the
  provider must implement `saveIfAbsentAsync`.

This option is off by default in this version. It rejects responses that were accepted before, and
it writes to the cache provider on every login. If it is not set, Node-SAML shows a [deprecation
warning](#deprecation-warnings). The next major version rejects replayed assertions.

## Cache provider

The `cacheProvider` stores the request IDs that `InResponseTo` validation needs. If
`rejectReplayedAssertions` is on, it also stores the IDs of the assertions received.

The default is an `InMemoryCacheProvider`, which keeps the IDs in the memory of one process. This is
not enough for several servers or processes. One instance can generate the request ID, and another
can receive the response. Validation then fails for a valid login. In that case, use shared storage,
such as Redis, a database, or your session store. Implement this interface:

```typescript
interface CacheProvider {
  /** Store an item in the cache, using the specified key and value. */
  saveAsync(key: string, value: string): Promise<CacheItem | null>;
  /** Returns the value of the specified key in the cache. */
  getAsync(key: string): Promise<string | null>;
  /** Removes an item from the cache if the key exists. */
  removeAsync(key: string | null): Promise<string | null>;
  /** Optional. Removes the key and returns its value, or null if it was absent, atomically. */
  consumeAsync?(key: string): Promise<string | null>;
  /** Needed by rejectReplayedAssertions. Saves the key until expiresAtMs, if absent, atomically. */
  saveIfAbsentAsync?(key: string, value: string, expiresAtMs: number): Promise<boolean>;
}
```

**`consumeAsync`** removes a key and returns its value in one step. Use an operation of your store
that does this, such as Redis `GETDEL` or SQL `DELETE … RETURNING`. Node-SAML uses it to remove
request IDs. If two copies of one response are validated at the same moment, only one is accepted.

Without `consumeAsync`, Node-SAML reads the ID and removes it in separate calls, so both copies can
be accepted. It also shows a [deprecation warning](#deprecation-warnings) if `InResponseTo`
validation is on. The next major version requires `consumeAsync`. The built-in provider implements
it.

**`saveIfAbsentAsync`** saves a key with an expiry time, only if the key is absent, in one step. Use
an operation of your store that does this, such as Redis `SET key value NX PXAT expiresAtMs` or SQL
`INSERT … ON CONFLICT DO NOTHING`. It resolves to `true` if it saved the key, and to `false` if the
key was already there.

Node-SAML uses it to store assertion IDs when `rejectReplayedAssertions` is on. If two copies of one
assertion are validated at the same moment, only one is accepted. If that option is on and the
provider has no `saveIfAbsentAsync`, the constructor throws a `TypeError`. The built-in provider
implements it.

**Give each IdP its own cache.** In a shared store, use one provider for each IdP, and start every
key with the name of the IdP. Node-SAML finds a request ID by the ID alone. If several IdPs share
one cache, a response that one IdP signed can answer a request that you sent to another IdP. It can
also remove the ID of that request.

**In one process**, `InMemoryCacheProvider` is enough. But a `SAML` instance without a
`cacheProvider` creates its own, which exists only as long as that instance. Some code constructs a
`SAML` for each request, for example the `MultiSamlStrategy` of passport-saml. That code would
record a request ID in one cache and look for it in another. Node-SAML would then reject the
response with `InResponseTo is not valid`.

To prevent this, create one `InMemoryCacheProvider` for each IdP, one time, and pass it every time:

```javascript
const { InMemoryCacheProvider, SAML } = require("@node-saml/node-saml");

// One time, when the application starts, for each IdP:
const cacheProvider = new InMemoryCacheProvider();

// For each request to that IdP:
const saml = new SAML({ ...idpOptions, cacheProvider });
```

It keeps a request ID for `keyExpirationPeriodMs`, which is 8 hours by default. If you change
`requestIdExpirationPeriodMs`, pass the same value as
`new InMemoryCacheProvider({ keyExpirationPeriodMs })`. The `SAML` constructor does this for a
provider that it creates, but not for a provider that you supply.

The package root exports `CacheProvider`, `CacheItem`, `InMemoryCacheProvider`, and the
`CacheProviderOptions` of its constructor.

## Troubleshooting

Node-SAML writes debug output with
[`util.debuglog`](https://nodejs.org/api/util.html#utildebuglogsection-callback) from Node. It
writes nothing until you turn it on. To do this, set `NODE_DEBUG=node-saml` in the environment that
the process starts with:

```shell
NODE_DEBUG=node-saml node server.js
```

Node reads `NODE_DEBUG` one time, when it starts. If your application sets `process.env.NODE_DEBUG`,
this has no effect. If you already use other sections, add `node-saml` to the comma-separated list.
Each line goes to stderr, and starts with `NODE-SAML` and the process ID.

When `validatePostResponseAsync` rejects a response, Node-SAML logs the error. This helps if other
code, such as a Passport `failureRedirect`, tells you only that the login failed. It also logs which
attributes have [no value](#attributes-with-no-value).

Version 5.1.0 and earlier used the `debug` package, and you turned it on with `DEBUG=node-saml`.
That variable no longer has any effect. Use `NODE_DEBUG=node-saml` instead.

### Deprecation warnings

Some configuration, calls, and messages work today, but the next major version rejects them or
handles them differently. The first time that Node-SAML finds one, it shows a warning on stderr:

```text
(node:1234) [NODE_SAML_IDP_ISSUER_NOT_SET] DeprecationWarning: `idpIssuer` is not set, ...
```

Each warning says what to change, and links to the section of this document that explains it. Node
shows each warning one time in each process, so other SAML messages or `SAML` instances can have the
same problem.

If a library such as passport-saml calls Node-SAML for you, that library may be the cause. To find
the call, start Node with `--trace-deprecation`. To hide all deprecation warnings, start Node with
`--no-deprecation`.

## Node support policy

We support only [Long-Term Support](https://github.com/nodejs/Release) (LTS) versions of Node. Our
time is limited, and support for LTS versions helps the most users.

This package may also work on newer versions of Node. It is less likely to work on older versions,
because we use the features of the oldest LTS version that we support.

The `engines` field in [`package.json`](package.json) is the definitive statement of what we
support. When an LTS version of Node reaches its end of life, we remove it from that field. This is
a breaking change, so we publish a new major version of this package.

We do not accept requests to support an end-of-life version of Node. We close any issue or pull
request that asks for this. We accept code that makes this package run on newer versions of Node
that are not LTS.

## Contributing

Issues and pull requests are welcome. If a change affects how a document is accepted, rejected, or
trusted, it needs a test that fails without the change. [`AGENTS.md`](AGENTS.md) describes the
standards of this repository. The [pull request template](.github/pull_request_template.md) lists
what a review looks for. To ask a question, use
[Discussions](https://github.com/node-saml/node-saml/discussions).

When a change follows the SAML specification, link the relevant part. Start from the
[OASIS SAML 2.0 standards](https://www.oasis-open.org/standard/saml/).

## Changelog

See [CHANGELOG.md](https://github.com/node-saml/node-saml/blob/master/CHANGELOG.md).
