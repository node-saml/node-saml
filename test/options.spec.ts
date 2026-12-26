import * as crypto from "crypto";
import * as fs from "fs";
import * as path from "path";
import * as zlib from "zlib";
import * as assert from "assert";
import { expect } from "chai";
import { InMemoryCacheProvider, SAML, SamlConfig, SamlOptions, ValidateInResponseTo } from "../src";

const readStatic = (name: string) => fs.readFileSync(path.join(__dirname, "static", name), "utf-8");
const cert = readStatic("cert.pem");
const key = readStatic("key.pem");

const mandatory: SamlConfig = {
  callbackUrl: "https://sp.example.com/callback",
  issuer: "sp",
  idpCert: cert,
};

const values: { [Name in keyof Required<SamlOptions>]: SamlOptions[Name] } = {
  callbackUrl: "https://sp.example.com/other-callback",
  issuer: "other-sp",
  idpCert: [cert],
  entryPoint: "https://idp.example.com/sso",
  decryptionPvk: key,
  additionalParams: { a: "1" },
  additionalAuthorizeParams: { b: "2" },
  identifierFormat: null,
  allowCreate: false,
  spNameQualifier: "qualifier",
  acceptedClockSkewMs: 1,
  attributeConsumingServiceIndex: "1",
  assertionConsumerServiceIndex: 2,
  disableRequestedAuthnContext: true,
  authnContext: ["urn:oasis:names:tc:SAML:2.0:ac:classes:X509"],
  forceAuthn: true,
  skipRequestCompression: true,
  authnRequestBinding: "HTTP-POST",
  racComparison: "minimum",
  providerName: "provider",
  passive: true,
  idpIssuer: "idp",
  audience: false,
  scoping: { proxyCount: 1 },
  wantAssertionsSigned: false,
  wantAuthnResponseSigned: false,
  maxAssertionAgeMs: 1,
  rejectReplayedAssertions: true,
  generateUniqueId: () => "_id",
  signMetadata: true,
  validateInResponseTo: ValidateInResponseTo.always,
  requestIdExpirationPeriodMs: 1,
  cacheProvider: new InMemoryCacheProvider(),
  allowUnsignedRedirectLogout: true,
  maxRedirectMessageBytes: 65536,
  logoutUrl: "https://idp.example.com/slo",
  additionalLogoutParams: { c: "3" },
  logoutCallbackUrl: "https://sp.example.com/slo",
  disableRequestAcsUrl: true,
  samlAuthnRequestExtensions: {},
  samlLogoutRequestExtensions: {},
  metadataAttributeConsumingServices: [],
  metadataContactPerson: [],
  metadataOrganization: { OrganizationName: [], OrganizationDisplayName: [], OrganizationURL: [] },
  privateKey: key,
  publicCert: cert,
  signatureAlgorithm: "sha512",
  digestAlgorithm: "sha512",
  xmlSignatureTransforms: ["http://www.w3.org/2001/10/xml-exc-c14n#"],
};

function withGetter(name: string, get: () => unknown, where: "config" | "class"): SamlConfig {
  const rest: Record<string, unknown> = { ...mandatory };
  delete rest[name];
  const descriptor = { get, enumerable: where === "config" };
  const config =
    where === "config"
      ? Object.defineProperty(rest, name, descriptor)
      : Object.assign(Object.create(Object.defineProperty({}, name, descriptor)), rest);
  return config as SamlConfig;
}

describe("options read from a getter", function () {
  for (const where of ["config", "class"] as const) {
    describe(`on the ${where}`, function () {
      for (const [name, value] of Object.entries(values)) {
        it(`keeps ${name} and reads it once`, function () {
          let reads = 0;
          const config = withGetter(
            name,
            () => {
              reads += 1;
              return value;
            },
            where,
          );

          expect(new SAML(config).options[name as keyof SamlOptions]).to.equal(value);
          expect(reads).to.equal(1);
        });
      }
    });
  }

  it("uses the config's own undefined over a value from its class, and reads it once", function () {
    let reads = 0;
    const config = Object.defineProperty(
      withGetter("idpIssuer", () => "idp", "class"),
      "idpIssuer",
      {
        get: () => {
          reads += 1;
          return undefined;
        },
        enumerable: true,
      },
    );

    expect(new SAML(config).options.idpIssuer).to.equal(undefined);
    expect(reads).to.equal(1);
  });

  it("rejects a message from another issuer when the config's class has the idpIssuer", async function () {
    const message = zlib.deflateRawSync(
      '<samlp:LogoutRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ' +
        `ID="_logout_request" Version="2.0" IssueInstant="${new Date().toISOString()}">` +
        "<saml:Issuer>another-idp</saml:Issuer><saml:NameID>alice</saml:NameID></samlp:LogoutRequest>",
    );
    const signed =
      `SAMLRequest=${encodeURIComponent(message.toString("base64"))}` +
      `&SigAlg=${encodeURIComponent("http://www.w3.org/2001/04/xmldsig-more#rsa-sha256")}`;
    const signature = crypto.sign("sha256", Buffer.from(signed), key).toString("base64");
    const saml = new SAML(withGetter("idpIssuer", () => "idp", "class"));

    await assert.rejects(
      saml.validateRedirectAsync(`${signed}&Signature=${encodeURIComponent(signature)}`),
      { message: "Unknown SAML issuer. Expected: idp Received: another-idp" },
    );
  });

  it("signs a login request when the config's class has the privateKey", async function () {
    const config = Object.assign(
      withGetter("privateKey", () => key, "class"),
      {
        entryPoint: "https://idp.example.com/sso",
        signatureAlgorithm: "sha256",
        digestAlgorithm: "sha256",
      },
    );

    const url = new URL(await new SAML(config).getAuthorizeUrlAsync("", {}));
    expect(url.searchParams.get("Signature")).to.be.a("string").that.is.not.empty;
  });
});
