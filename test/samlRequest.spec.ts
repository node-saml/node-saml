import * as crypto from "crypto";
import * as fs from "fs";
import * as sinon from "sinon";
import { SAML } from "../src/saml";
import { FAKE_CERT } from "./types";
import * as zlib from "zlib";
import { expect } from "chai";
import { parseStringPromise } from "xml2js";
import { assertRequired } from "../src/utility";
import { SamlConfig } from "../src/types";
import * as assert from "assert";
import { getVerifiedXml, parseDomFromString } from "../src/xml";

const pkcs1Base64 = (pem: string) =>
  crypto.createPrivateKey(pem).export({ type: "pkcs1", format: "der" }).toString("base64");

describe("SAML request", function () {
  describe("Config with Extensions", function () {
    const config: SamlConfig = {
      callbackUrl: "http://localhost/saml/consume",
      entryPoint: "https://wwwexampleIdp.com/saml",
      idpCert: FAKE_CERT,
      samlAuthnRequestExtensions: {
        "md:RequestedAttribute": {
          "@isRequired": "true",
          "@Name": "LastName",
          "@xmlns:md": "urn:oasis:names:tc:SAML:2.0:metadata",
        },
        vetuma: {
          "@xmlns": "urn:vetuma:SAML:2.0:extensions",
          LG: {
            "#text": "sv",
          },
        },
      },
      issuer: "onelogin_saml",
    };

    const result = {
      "samlp:AuthnRequest": {
        $: {
          "xmlns:samlp": "urn:oasis:names:tc:SAML:2.0:protocol",
          Version: "2.0",
          ProtocolBinding: "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST",
          AssertionConsumerServiceURL: "http://localhost/saml/consume",
          Destination: "https://wwwexampleIdp.com/saml",
        },
        "saml:Issuer": [
          { _: "onelogin_saml", $: { "xmlns:saml": "urn:oasis:names:tc:SAML:2.0:assertion" } },
        ],
        "samlp:Extensions": [
          {
            $: {
              "xmlns:samlp": "urn:oasis:names:tc:SAML:2.0:protocol",
            },
            "md:RequestedAttribute": [
              {
                $: {
                  isRequired: "true",
                  Name: "LastName",
                  "xmlns:md": "urn:oasis:names:tc:SAML:2.0:metadata",
                },
              },
            ],
            vetuma: [
              {
                $: { xmlns: "urn:vetuma:SAML:2.0:extensions" },
                LG: ["sv"],
              },
            ],
          },
        ],
        "samlp:NameIDPolicy": [
          {
            $: {
              "xmlns:samlp": "urn:oasis:names:tc:SAML:2.0:protocol",
              Format: "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress",
              AllowCreate: "true",
            },
          },
        ],
        "samlp:RequestedAuthnContext": [
          {
            $: { "xmlns:samlp": "urn:oasis:names:tc:SAML:2.0:protocol", Comparison: "exact" },
            "saml:AuthnContextClassRef": [
              {
                _: "urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport",
                $: { "xmlns:saml": "urn:oasis:names:tc:SAML:2.0:assertion" },
              },
            ],
          },
        ],
      },
    };

    const oSAML = new SAML(config);

    it("getAuthorizeMessageAsync", async function () {
      return oSAML
        .getAuthorizeMessageAsync("http://localhost/saml/consume")
        .then((samlMessage) => {
          assertRequired(samlMessage.SAMLRequest);
          const encodedSamlRequest = samlMessage.SAMLRequest as string;

          const decoded = Buffer.from(encodedSamlRequest, "base64");
          const inflated = zlib.inflateRawSync(decoded);

          return parseStringPromise(inflated.toString("utf8"));
        })
        .then((doc) => {
          delete doc["samlp:AuthnRequest"]["$"]["ID"];
          delete doc["samlp:AuthnRequest"]["$"]["IssueInstant"];
          expect(doc).to.deep.equal(result);
        });
    });

    it("getAuthorizeFormAsync", async function () {
      return oSAML
        .getAuthorizeFormAsync("http://localhost/saml/consume")
        .then((formBody) => {
          expect(formBody).to.match(/<!DOCTYPE html>[^]*<input.*name="SAMLRequest"[^]*<\/html>/);
          const samlRequestMatchValues = formBody.match(
            /<input.*name="SAMLRequest" value="([^"]*)"/,
          );
          assertRequired(samlRequestMatchValues?.[1]);
          const encodedSamlRequest = samlRequestMatchValues?.[1];

          const decoded = Buffer.from(encodedSamlRequest, "base64");
          const inflated = zlib.inflateRawSync(decoded);

          return parseStringPromise(inflated.toString("utf8"));
        })
        .then((doc) => {
          delete doc["samlp:AuthnRequest"]["$"]["ID"];
          delete doc["samlp:AuthnRequest"]["$"]["IssueInstant"];
          expect(doc).to.deep.equal(result);
        });
    });
  });

  describe("AllowCreate defaults to true", function () {
    const config: SamlConfig = {
      callbackUrl: "http://localhost/saml/consume",
      entryPoint: "https://wwwexampleIdp.com/saml",
      idpCert: FAKE_CERT,
      issuer: "onelogin_saml",
    };

    const result = {
      "samlp:AuthnRequest": {
        $: {
          "xmlns:samlp": "urn:oasis:names:tc:SAML:2.0:protocol",
          Version: "2.0",
          ProtocolBinding: "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST",
          AssertionConsumerServiceURL: "http://localhost/saml/consume",
          Destination: "https://wwwexampleIdp.com/saml",
        },
        "saml:Issuer": [
          { _: "onelogin_saml", $: { "xmlns:saml": "urn:oasis:names:tc:SAML:2.0:assertion" } },
        ],
        "samlp:NameIDPolicy": [
          {
            $: {
              "xmlns:samlp": "urn:oasis:names:tc:SAML:2.0:protocol",
              Format: "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress",
              AllowCreate: "true",
            },
          },
        ],
        "samlp:RequestedAuthnContext": [
          {
            $: { "xmlns:samlp": "urn:oasis:names:tc:SAML:2.0:protocol", Comparison: "exact" },
            "saml:AuthnContextClassRef": [
              {
                _: "urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport",
                $: { "xmlns:saml": "urn:oasis:names:tc:SAML:2.0:assertion" },
              },
            ],
          },
        ],
      },
    };

    const oSAML = new SAML(config);

    it("getAuthorizeMessageAsync", async function () {
      return oSAML
        .getAuthorizeMessageAsync("http://localhost/saml/consume")
        .then((samlMessage) => {
          assertRequired(samlMessage.SAMLRequest);
          const encodedSamlRequest = samlMessage.SAMLRequest as string;

          const decoded = Buffer.from(encodedSamlRequest, "base64");
          const inflated = zlib.inflateRawSync(decoded);

          return parseStringPromise(inflated.toString("utf8"));
        })
        .then((doc) => {
          delete doc["samlp:AuthnRequest"]["$"]["ID"];
          delete doc["samlp:AuthnRequest"]["$"]["IssueInstant"];
          expect(doc).to.deep.equal(result);
        });
    });

    it("getAuthorizeFormAsync", async function () {
      return oSAML
        .getAuthorizeFormAsync("http://localhost/saml/consume")
        .then((formBody) => {
          expect(formBody).to.match(/<!DOCTYPE html>[^]*<input.*name="SAMLRequest"[^]*<\/html>/);
          const samlRequestMatchValues = formBody.match(
            /<input.*name="SAMLRequest" value="([^"]*)"/,
          );
          assertRequired(samlRequestMatchValues?.[1]);
          const encodedSamlRequest = samlRequestMatchValues?.[1];

          const decoded = Buffer.from(encodedSamlRequest, "base64");
          const inflated = zlib.inflateRawSync(decoded);

          return parseStringPromise(inflated.toString("utf8"));
        })
        .then((doc) => {
          delete doc["samlp:AuthnRequest"]["$"]["ID"];
          delete doc["samlp:AuthnRequest"]["$"]["IssueInstant"];
          expect(doc).to.deep.equal(result);
        });
    });
  });

  describe("Config with NameIDPolicy options", function () {
    const config: SamlConfig = {
      callbackUrl: "http://localhost/saml/consume",
      entryPoint: "https://wwwexampleIdp.com/saml",
      idpCert: FAKE_CERT,
      issuer: "onelogin_saml",
      identifierFormat: "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent",
      allowCreate: false,
      spNameQualifier: "https://exampleaffiliation.com/saml",
    };

    const result = {
      "samlp:AuthnRequest": {
        $: {
          "xmlns:samlp": "urn:oasis:names:tc:SAML:2.0:protocol",
          Version: "2.0",
          ProtocolBinding: "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST",
          AssertionConsumerServiceURL: "http://localhost/saml/consume",
          Destination: "https://wwwexampleIdp.com/saml",
        },
        "saml:Issuer": [
          { _: "onelogin_saml", $: { "xmlns:saml": "urn:oasis:names:tc:SAML:2.0:assertion" } },
        ],
        "samlp:NameIDPolicy": [
          {
            $: {
              "xmlns:samlp": "urn:oasis:names:tc:SAML:2.0:protocol",
              Format: "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent",
              AllowCreate: "false",
              SPNameQualifier: "https://exampleaffiliation.com/saml",
            },
          },
        ],
        "samlp:RequestedAuthnContext": [
          {
            $: { "xmlns:samlp": "urn:oasis:names:tc:SAML:2.0:protocol", Comparison: "exact" },
            "saml:AuthnContextClassRef": [
              {
                _: "urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport",
                $: { "xmlns:saml": "urn:oasis:names:tc:SAML:2.0:assertion" },
              },
            ],
          },
        ],
      },
    };

    const oSAML = new SAML(config);

    it("getAuthorizeMessageAsync", async function () {
      return oSAML
        .getAuthorizeMessageAsync("http://localhost/saml/consume")
        .then((samlMessage) => {
          assertRequired(samlMessage.SAMLRequest);
          const encodedSamlRequest = samlMessage.SAMLRequest as string;

          const decoded = Buffer.from(encodedSamlRequest, "base64");
          const inflated = zlib.inflateRawSync(decoded);

          return parseStringPromise(inflated.toString("utf8"));
        })
        .then((doc) => {
          delete doc["samlp:AuthnRequest"]["$"]["ID"];
          delete doc["samlp:AuthnRequest"]["$"]["IssueInstant"];
          expect(doc).to.deep.equal(result);
        });
    });

    it("getAuthorizeFormAsync", async function () {
      return oSAML
        .getAuthorizeFormAsync("http://localhost/saml/consume")
        .then((formBody) => {
          expect(formBody).to.match(/<!DOCTYPE html>[^]*<input.*name="SAMLRequest"[^]*<\/html>/);
          const samlRequestMatchValues = formBody.match(
            /<input.*name="SAMLRequest" value="([^"]*)"/,
          );
          assertRequired(samlRequestMatchValues?.[1]);
          const encodedSamlRequest = samlRequestMatchValues?.[1];

          const decoded = Buffer.from(encodedSamlRequest, "base64");
          const inflated = zlib.inflateRawSync(decoded);

          return parseStringPromise(inflated.toString("utf8"));
        })
        .then((doc) => {
          delete doc["samlp:AuthnRequest"]["$"]["ID"];
          delete doc["samlp:AuthnRequest"]["$"]["IssueInstant"];
          expect(doc).to.deep.equal(result);
        });
    });
  });

  describe("Config with forceAuthn and passive", function () {
    const config: SamlConfig = {
      callbackUrl: "http://localhost/saml/consume",
      entryPoint: "https://wwwexampleIdp.com/saml",
      idpCert: FAKE_CERT,
      issuer: "onelogin_saml",
      forceAuthn: true,
      passive: true,
    };

    const result = {
      "samlp:AuthnRequest": {
        $: {
          "xmlns:samlp": "urn:oasis:names:tc:SAML:2.0:protocol",
          Version: "2.0",
          ProtocolBinding: "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST",
          AssertionConsumerServiceURL: "http://localhost/saml/consume",
          Destination: "https://wwwexampleIdp.com/saml",
          ForceAuthn: "true",
          IsPassive: "true",
        },
        "saml:Issuer": [
          { _: "onelogin_saml", $: { "xmlns:saml": "urn:oasis:names:tc:SAML:2.0:assertion" } },
        ],
        "samlp:NameIDPolicy": [
          {
            $: {
              "xmlns:samlp": "urn:oasis:names:tc:SAML:2.0:protocol",
              Format: "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress",
              AllowCreate: "true",
            },
          },
        ],
        "samlp:RequestedAuthnContext": [
          {
            $: { "xmlns:samlp": "urn:oasis:names:tc:SAML:2.0:protocol", Comparison: "exact" },
            "saml:AuthnContextClassRef": [
              {
                _: "urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport",
                $: { "xmlns:saml": "urn:oasis:names:tc:SAML:2.0:assertion" },
              },
            ],
          },
        ],
      },
    };

    const oSAML = new SAML(config);

    it("getAuthorizeMessageAsync", async function () {
      return oSAML
        .getAuthorizeMessageAsync("http://localhost/saml/consume")
        .then((samlMessage) => {
          assertRequired(samlMessage.SAMLRequest);
          const encodedSamlRequest = samlMessage.SAMLRequest as string;

          const decoded = Buffer.from(encodedSamlRequest, "base64");
          const inflated = zlib.inflateRawSync(decoded);

          return parseStringPromise(inflated.toString("utf8"));
        })
        .then((doc) => {
          delete doc["samlp:AuthnRequest"]["$"]["ID"];
          delete doc["samlp:AuthnRequest"]["$"]["IssueInstant"];
          expect(doc).to.deep.equal(result);
        });
    });

    it("getAuthorizeFormAsync", async function () {
      return oSAML
        .getAuthorizeFormAsync("http://localhost/saml/consume")
        .then((formBody) => {
          expect(formBody).to.match(/<!DOCTYPE html>[^]*<input.*name="SAMLRequest"[^]*<\/html>/);
          const samlRequestMatchValues = formBody.match(
            /<input.*name="SAMLRequest" value="([^"]*)"/,
          );
          assertRequired(samlRequestMatchValues?.[1]);
          const encodedSamlRequest = samlRequestMatchValues?.[1];

          const decoded = Buffer.from(encodedSamlRequest, "base64");
          const inflated = zlib.inflateRawSync(decoded);

          return parseStringPromise(inflated.toString("utf8"));
        })
        .then((doc) => {
          delete doc["samlp:AuthnRequest"]["$"]["ID"];
          delete doc["samlp:AuthnRequest"]["$"]["IssueInstant"];
          expect(doc).to.deep.equal(result);
        });
    });
  });

  describe("With additional run-time parameters", function () {
    const config: SamlConfig = {
      callbackUrl: "http://localhost/saml/consume",
      entryPoint: "https://wwwexampleIdp.com/saml",
      idpCert: FAKE_CERT,
      issuer: "onelogin_saml",
    };

    const oSAML = new SAML(config);

    it("getAuthorizeMessageAsync", async function () {
      const samlMessage = await oSAML.getAuthorizeMessageAsync(
        "http://localhost/saml/consume",
        undefined,
        { additionalParams: { foo: "bar" } },
      );

      assertRequired(samlMessage.SAMLRequest);
      expect(samlMessage.foo).to.equal("bar");
    });

    it("getAuthorizeFormAsync", async function () {
      const formBody = await oSAML.getAuthorizeFormAsync(
        "http://localhost/saml/consume",
        undefined,
        { additionalParams: { foo: "bar" } },
      );

      expect(formBody).to.match(/<!DOCTYPE html>[^]*<input.*name="SAMLRequest"[^]*<\/html>/);
      expect(formBody).to.match(/<input.*name="foo" value="bar"/);
    });

    it("getAuthorizeFormAsync with empty options", async function () {
      const formBody = await oSAML.getAuthorizeFormAsync(
        "http://localhost/saml/consume",
        undefined,
        {},
      );

      expect(formBody).to.match(/<!DOCTYPE html>[^]*<input.*name="SAMLRequest"[^]*<\/html>/);
      expect(formBody).to.not.match(/<input.*name="foo" value="bar"/);
    });
  });

  describe("Config with disableRequestedAuthnContext, skipRequestCompression, disableRequestAcsUrl", function () {
    const config: SamlConfig = {
      callbackUrl: "http://localhost/saml/consume",
      entryPoint: "https://wwwexampleIdp.com/saml",
      idpCert: FAKE_CERT,
      issuer: "onelogin_saml",
      disableRequestedAuthnContext: true,
      skipRequestCompression: true,
      disableRequestAcsUrl: true,
    };

    const result = {
      "samlp:AuthnRequest": {
        $: {
          "xmlns:samlp": "urn:oasis:names:tc:SAML:2.0:protocol",
          Version: "2.0",
          ProtocolBinding: "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST",
          Destination: "https://wwwexampleIdp.com/saml",
        },
        "saml:Issuer": [
          { _: "onelogin_saml", $: { "xmlns:saml": "urn:oasis:names:tc:SAML:2.0:assertion" } },
        ],
        "samlp:NameIDPolicy": [
          {
            $: {
              "xmlns:samlp": "urn:oasis:names:tc:SAML:2.0:protocol",
              Format: "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress",
              AllowCreate: "true",
            },
          },
        ],
      },
    };

    const oSAML = new SAML(config);

    it("getAuthorizeMessageAsync", async function () {
      return oSAML
        .getAuthorizeMessageAsync("http://localhost/saml/consume")
        .then((samlMessage) => {
          assertRequired(samlMessage.SAMLRequest);
          const encodedSamlRequest = samlMessage.SAMLRequest as string;
          const buffer = Buffer.from(encodedSamlRequest, "base64");

          return parseStringPromise(buffer.toString("utf8"));
        })
        .then((doc) => {
          delete doc["samlp:AuthnRequest"]["$"]["ID"];
          delete doc["samlp:AuthnRequest"]["$"]["IssueInstant"];
          expect(doc).to.deep.equal(result);
        });
    });

    it("getAuthorizeFormAsync", async function () {
      return oSAML
        .getAuthorizeFormAsync("http://localhost/saml/consume")
        .then((formBody) => {
          expect(formBody).to.match(/<!DOCTYPE html>[^]*<input.*name="SAMLRequest"[^]*<\/html>/);
          const samlRequestMatchValues = formBody.match(
            /<input.*name="SAMLRequest" value="([^"]*)"/,
          );
          assertRequired(samlRequestMatchValues?.[1]);
          const encodedSamlRequest = samlRequestMatchValues?.[1];
          const buffer = Buffer.from(encodedSamlRequest, "base64");

          return parseStringPromise(buffer.toString("utf8"));
        })
        .then((doc) => {
          delete doc["samlp:AuthnRequest"]["$"]["ID"];
          delete doc["samlp:AuthnRequest"]["$"]["IssueInstant"];
          expect(doc).to.deep.equal(result);
        });
    });
  });

  describe("Config with assertionConsumerServiceIndex", function () {
    const certificate = fs.readFileSync(`${__dirname}/static/acme_tools_com.cert`, "utf-8");
    const config: SamlConfig = {
      callbackUrl: "https://sp.example.com/acs",
      entryPoint: "https://idp.example.com/saml",
      issuer: "https://sp.example.com",
      idpCert: FAKE_CERT,
      privateKey: fs.readFileSync(`${__dirname}/static/acme_tools_com.key`, "utf-8"),
      signatureAlgorithm: "sha256",
      digestAlgorithm: "sha256",
      attributeConsumingServiceIndex: "3",
    };

    const requests = {
      "HTTP-Redirect": async (saml: SAML) => {
        const url = new URL(await saml.getAuthorizeUrlAsync("relay-state", {}));
        const signature = url.searchParams.get("Signature");
        const encoded = url.searchParams.get("SAMLRequest");
        assertRequired(signature);
        assertRequired(encoded);
        url.searchParams.delete("Signature");
        assert.ok(
          crypto.verify(
            "RSA-SHA256",
            Buffer.from(url.searchParams.toString()),
            certificate,
            Buffer.from(signature, "base64"),
          ),
        );
        return zlib.inflateRawSync(Buffer.from(encoded, "base64")).toString("utf8");
      },
      "HTTP-POST": async (saml: SAML) => {
        const form = await saml.getAuthorizeFormAsync("relay-state");
        const encoded = form.match(/<input.*name="SAMLRequest" value="([^"]*)"/)?.[1];
        assertRequired(encoded);
        const xml = zlib.inflateRawSync(Buffer.from(encoded, "base64")).toString("utf8");
        const dom = await parseDomFromString(xml);
        const verified = getVerifiedXml(xml, dom.documentElement, [certificate]);
        assertRequired(verified);
        return verified;
      },
    };

    for (const [binding, getRequest] of Object.entries(requests)) {
      describe(binding, function () {
        for (const [assertionConsumerServiceIndex, disableRequestAcsUrl] of [
          [0, false],
          [65535, true],
        ] as const) {
          it(`selects ACS index ${assertionConsumerServiceIndex} without a URL or binding, with disableRequestAcsUrl=${disableRequestAcsUrl}`, async function () {
            const options = { ...config, assertionConsumerServiceIndex, disableRequestAcsUrl };
            const doc = await parseStringPromise(await getRequest(new SAML(options)));
            const attributes = doc["samlp:AuthnRequest"].$;
            expect(attributes.AssertionConsumerServiceIndex).to.equal(
              String(assertionConsumerServiceIndex),
            );
            expect(attributes).not.to.have.property("AssertionConsumerServiceURL");
            expect(attributes).not.to.have.property("ProtocolBinding");
            expect(attributes.AttributeConsumingServiceIndex).to.equal("3");
          });
        }

        for (const disableRequestAcsUrl of [false, true]) {
          it(`keeps the existing request when no ACS index is supplied, with disableRequestAcsUrl=${disableRequestAcsUrl}`, async function () {
            const saml = new SAML({ ...config, disableRequestAcsUrl });
            const doc = await parseStringPromise(await getRequest(saml));
            const attributes = doc["samlp:AuthnRequest"].$;
            expect(attributes).not.to.have.property("AssertionConsumerServiceIndex");
            expect(attributes.ProtocolBinding).to.equal(
              "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST",
            );
            if (disableRequestAcsUrl) {
              expect(attributes).not.to.have.property("AssertionConsumerServiceURL");
            } else {
              expect(attributes.AssertionConsumerServiceURL).to.equal(config.callbackUrl);
            }
          });
        }
      });
    }

    for (const value of [-1, 65536, 1.5, NaN, Infinity, "", "0", "1", true, false, null, {}, []]) {
      it(`rejects an ACS index of ${JSON.stringify(value)} (${String(value)}, ${typeof value}) at construction`, function () {
        const options = { ...config, assertionConsumerServiceIndex: value as unknown as number };
        expect(() => new SAML(options)).to.throw(
          TypeError,
          "assertionConsumerServiceIndex must be an integer from 0 to 65535",
        );
      });
    }
  });

  describe("should throw error when samlAuthnRequestExtensions is not a object", function () {
    const config: SamlConfig = {
      callbackUrl: "http://localhost/saml/consume",
      entryPoint: "https://wwwexampleIdp.com/saml",
      idpCert: FAKE_CERT,
      samlAuthnRequestExtensions: "anyValue" as unknown as Record<string, unknown>,
      issuer: "onesaml_login",
    };

    const oSAML = new SAML(config);

    it("getAuthorizeMessageAsync", async function () {
      await assert.rejects(oSAML.getAuthorizeMessageAsync("http://localhost/saml/consume"), {
        message: "samlAuthnRequestExtensions should be Object",
      });
    });

    it("getAuthorizeFormAsync", async function () {
      await assert.rejects(oSAML.getAuthorizeFormAsync("http://localhost/saml/consume"), {
        message: "samlAuthnRequestExtensions should be Object",
      });
    });
  });

  describe("signing with the HTTP-POST binding", function () {
    const readStatic = (name: string) => fs.readFileSync(`${__dirname}/static/${name}`, "utf-8");
    const privateKey = readStatic("acme_tools_com.key");
    const certificate = readStatic("acme_tools_com.cert");

    const signedRequest = async (signing: Pick<SamlConfig, "privateKey" | "publicCert">) => {
      const saml = new SAML({
        callbackUrl: "http://localhost/saml/consume",
        entryPoint: "https://idp.example.com/saml",
        issuer: "http://sp.example.com",
        idpCert: FAKE_CERT,
        authnRequestBinding: "HTTP-POST",
        skipRequestCompression: true,
        signatureAlgorithm: "sha256",
        digestAlgorithm: "sha256",
        ...signing,
      });
      const form = await saml.getAuthorizeFormAsync("");
      const encoded = form.match(/<input.*name="SAMLRequest" value="([^"]*)"/)?.[1];
      assertRequired(encoded);
      return Buffer.from(encoded, "base64").toString("utf8");
    };

    it("signs with a private key given as Base64", async function () {
      const request = await signedRequest({
        privateKey: readStatic("single_line_acme_tools_com.key"),
      });
      const dom = await parseDomFromString(request);
      assert.ok(getVerifiedXml(request, dom.documentElement, [certificate]));
    });

    it("signs with a PKCS #1 private key given as Base64", async function () {
      const request = await signedRequest({ privateKey: pkcs1Base64(privateKey) });
      const dom = await parseDomFromString(request);
      assert.ok(getVerifiedXml(request, dom.documentElement, [certificate]));
    });

    it("should throw if privateKey is a certificate given as Base64, naming it", async function () {
      const base64 = readStatic("acme_tools_com_without_header_and_footer.cert");
      await assert.rejects(signedRequest({ privateKey: base64 }), {
        message: /^privateKey is neither valid PEM nor a valid Base64 private key: /,
      });
    });

    it("publishes a certificate given as Base64 in KeyInfo", async function () {
      const base64 = readStatic("acme_tools_com_without_header_and_footer.cert").replace(/\s/g, "");
      const request = await signedRequest({ privateKey, publicCert: base64 });
      expect(request).to.contain(`<X509Certificate>${base64}</X509Certificate>`);
    });

    it("should throw if publicCert is neither PEM nor Base64, naming it", async function () {
      await assert.rejects(signedRequest({ privateKey, publicCert: "not a certificate" }), {
        message: /^publicCert is neither valid PEM nor a valid Base64 certificate: /,
      });
    });

    it("should throw if publicCert is a public key rather than omit KeyInfo", async function () {
      await assert.rejects(signedRequest({ privateKey, publicCert: readStatic("pub.pem") }), {
        message: "publicCert must hold at least one certificate",
      });
    });
  });

  describe("signing with the HTTP-Redirect binding", function () {
    const privateKey = fs.readFileSync(`${__dirname}/static/acme_tools_com.key`, "utf-8");
    let clock: sinon.SinonFakeTimers;

    beforeEach(function () {
      clock = sinon.useFakeTimers({ now: Date.parse("2026-01-01T00:00:00Z"), toFake: ["Date"] });
    });

    afterEach(function () {
      clock.restore();
    });

    const signature = async (key: string) => {
      const saml = new SAML({
        callbackUrl: "http://localhost/saml/consume",
        entryPoint: "https://idp.example.com/saml",
        issuer: "http://sp.example.com",
        idpCert: FAKE_CERT,
        signatureAlgorithm: "sha256",
        generateUniqueId: () => "_request0",
        privateKey: key,
      });
      return new URL(await saml.getAuthorizeUrlAsync("", {})).searchParams.get("Signature");
    };

    it("signs with a PKCS #1 private key given as Base64 as with its PEM", async function () {
      expect(await signature(pkcs1Base64(privateKey))).to.equal(await signature(privateKey));
    });

    it("should throw if privateKey is a certificate given as Base64, naming it", async function () {
      const base64 = fs.readFileSync(
        `${__dirname}/static/acme_tools_com_without_header_and_footer.cert`,
        "utf-8",
      );
      await assert.rejects(signature(base64), {
        message: /^privateKey is neither valid PEM nor a valid Base64 private key: /,
      });
    });
  });
});
