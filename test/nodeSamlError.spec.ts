import { strict as assert } from "assert";
import * as fs from "fs";
import * as nodeSaml from "../src";
import { SAML, SamlConfig, SamlStatusError, generateServiceProviderMetadata } from "../src";
import { signXmlResponse } from "../src/utility";

const { NodeSamlError } = nodeSaml;
const options: SamlConfig = {
  callbackUrl: "http://localhost/saml/consume",
  idpCert: fs.readFileSync(__dirname + "/static/cert.pem", "utf-8"),
  issuer: "onesaml_login",
};

const statusResponse =
  '<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" ID="_response" Version="2.0">' +
  '<samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Responder"/></samlp:Status>' +
  "</samlp:Response>";

const rejectionOf = (xml: string): Promise<unknown> =>
  new SAML(options)
    .validatePostResponseAsync({ SAMLResponse: Buffer.from(xml).toString("base64") })
    .then(
      () => assert.fail("the response must be rejected"),
      (err: unknown) => err,
    );

describe("NodeSamlError", function () {
  it("is the class of the error for a response without a valid signature", async function () {
    const rejection = await rejectionOf(statusResponse);

    assert.ok(rejection instanceof NodeSamlError);
    assert.ok(rejection instanceof Error);
    assert.equal(rejection.message, "Invalid document signature");
  });

  it("is the class of the error for a response that is not XML", async function () {
    assert.ok((await rejectionOf("not xml")) instanceof NodeSamlError);
  });

  it("is a base class of SamlStatusError", async function () {
    const signed = signXmlResponse(statusResponse, {
      privateKey: fs.readFileSync(__dirname + "/static/key.pem"),
      signatureAlgorithm: "sha256",
      digestAlgorithm: "sha256",
    });
    const rejection = await rejectionOf(signed);

    assert.ok(rejection instanceof SamlStatusError);
    assert.ok(rejection instanceof NodeSamlError);
  });

  it("is the class of the error for metadata that lacks a needed certificate", function () {
    assert.throws(
      () =>
        generateServiceProviderMetadata({
          issuer: options.issuer,
          callbackUrl: options.callbackUrl,
          decryptionPvk: fs.readFileSync(__dirname + "/static/key.pem"),
          wantAssertionsSigned: true,
        }),
      NodeSamlError,
    );
  });

  it("is not the class of the error for an invalid option", function () {
    const construct = () => new SAML({ ...options, racComparison: "invalid" as "exact" });

    assert.throws(construct, { constructor: TypeError });
  });
});
