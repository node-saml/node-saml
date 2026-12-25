import * as assert from "assert";
import { constants } from "buffer";
import * as fs from "fs";
import * as path from "path";
import * as sinon from "sinon";
import * as zlib from "zlib";
import { SAML } from "../src/saml";
import { SamlConfig } from "../src/types";

const cert = fs.readFileSync(path.join(__dirname, "static/acme_tools_com.cert"), "utf8");
const fixture = JSON.parse(
  fs.readFileSync(path.join(__dirname, "static/idp_slo_redirect.json"), "utf8"),
) as { SAMLRequest: string; originalQuery: string };
const inflatedFixture = zlib.inflateRawSync(Buffer.from(fixture.SAMLRequest, "base64"));

function makeSaml(options: Partial<SamlConfig> = {}): SAML {
  return new SAML({
    callbackUrl: "http://localhost/saml/consume",
    issuer: "onesaml_login",
    idpCert: cert,
    idpIssuer: "http://localhost:20000/saml2/idp/metadata.php",
    ...options,
  });
}

function unsignedQuery(data: Buffer): { encoded: string; query: string } {
  const encoded = zlib.deflateRawSync(data).toString("base64");
  return { encoded, query: `SAMLRequest=${encodeURIComponent(encoded)}` };
}

describe("HTTP-Redirect decompression limits", function () {
  it("rejects a limit that decompression can't use", function () {
    const tooLarge = constants.MAX_LENGTH + 1;
    for (const limit of [0, -1, 1.5, tooLarge, Infinity, NaN, "1024" as unknown as number]) {
      assert.throws(() => makeSaml({ maxRedirectMessageBytes: limit }), {
        name: "TypeError",
        message: `maxRedirectMessageBytes must be an integer from 1 to ${constants.MAX_LENGTH}`,
      });
    }
  });

  it("enforces a limit that comes from a getter on the config's class", async function () {
    class Config {
      callbackUrl = "http://localhost/saml/consume";
      issuer = "onesaml_login";
      idpCert = cert;
      get maxRedirectMessageBytes() {
        return 1024;
      }
    }
    const { encoded, query } = unsignedQuery(Buffer.alloc(128 * 1024, 0x41));

    await assert.rejects(
      new SAML(new Config()).validateRedirectAsync({ SAMLRequest: encoded }, query),
      { message: "The message is larger than maxRedirectMessageBytes (1024)" },
    );
  });

  it("rejects invalid signatures before decoding invalid DEFLATE data", async function () {
    const query =
      "SAMLRequest=" +
      encodeURIComponent(Buffer.from("invalid DEFLATE").toString("base64")) +
      "&SigAlg=" +
      encodeURIComponent("http://www.w3.org/2001/04/xmldsig-more#rsa-sha256") +
      "&Signature=not-valid";
    await assert.rejects(makeSaml().validateRedirectAsync(query), {
      message: "Invalid query signature",
    });
  });

  it("rejects a missing signature before decoding when allowUnsignedRedirectLogout is false", async function () {
    await assert.rejects(
      makeSaml({ allowUnsignedRedirectLogout: false }).validateRedirectAsync(
        { SAMLRequest: "not-deflate" },
        "SAMLRequest=not-deflate",
      ),
      { message: "The query string has no Signature parameter" },
    );
  });

  it("bounds unsigned messages through the deprecated API", async function () {
    const { encoded, query } = unsignedQuery(Buffer.alloc(128 * 1024, 0x41));
    await assert.rejects(
      makeSaml({ maxRedirectMessageBytes: 1024 }).validateRedirectAsync(
        { SAMLRequest: encoded },
        query,
      ),
      { message: "The message is larger than maxRedirectMessageBytes (1024)" },
    );
  });

  for (const [name, maxRedirectMessageBytes] of [
    ["exactly at the limit", inflatedFixture.length],
    ["under the largest limit allowed", constants.MAX_LENGTH],
  ] as const) {
    it(`accepts a signed message ${name}`, async function () {
      const clock = sinon.useFakeTimers({
        now: Date.parse("2018-04-11T14:08:00Z"),
        toFake: ["Date"],
      });
      try {
        const result = await makeSaml({ maxRedirectMessageBytes }).validateRedirectAsync(
          fixture.originalQuery,
        );
        assert.strictEqual(result.profile?.ID, "_8f0effde308adfb6ae7f1e29b414957fc320f5636f");
      } finally {
        clock.restore();
      }
    });
  }

  it("rejects the same signed message one byte below its inflated size", async function () {
    const limit = inflatedFixture.length - 1;
    await assert.rejects(
      makeSaml({ maxRedirectMessageBytes: limit }).validateRedirectAsync(fixture.originalQuery),
      { message: `The message is larger than maxRedirectMessageBytes (${limit})` },
    );
  });
});
