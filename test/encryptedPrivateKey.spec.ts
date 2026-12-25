import * as crypto from "crypto";
import * as fs from "fs";
import * as path from "path";
import { expect } from "chai";
import { SAML } from "../src";
import { assertRequired } from "../src/utility";
import { getVerifiedXml, parseDomFromString } from "../src/xml";

const readStatic = (name: string) => fs.readFileSync(path.join(__dirname, "static", name), "utf-8");
const cert = readStatic("cert.pem");
const passphrase = "correct horse battery staple";
const encryptedKey = crypto.createPrivateKey(readStatic("key.pem")).export({
  type: "pkcs8",
  format: "pem",
  cipher: "aes-256-cbc",
  passphrase,
});

describe("an encrypted private key, decrypted as README.md shows", function () {
  const newSaml = (authnRequestBinding?: string) =>
    new SAML({
      callbackUrl: "https://sp.example.com/callback",
      issuer: "sp",
      idpCert: cert,
      entryPoint: "https://idp.example.com/sso",
      privateKey: crypto
        .createPrivateKey({ key: encryptedKey, passphrase })
        .export({ type: "pkcs8", format: "pem" }),
      publicCert: cert,
      signatureAlgorithm: "sha256",
      digestAlgorithm: "sha256",
      signMetadata: true,
      skipRequestCompression: true,
      authnRequestBinding,
    });

  const verifiedXml = async (xml: string) => {
    const { documentElement } = await parseDomFromString(xml);
    assertRequired(documentElement);
    return getVerifiedXml(xml, documentElement, [cert]);
  };

  it("signs a login request over the Redirect binding", async function () {
    const { search } = new URL(await newSaml().getAuthorizeUrlAsync("", {}));
    const [signed, signature] = search.slice(1).split("&Signature=");

    expect(
      crypto.verify(
        "sha256",
        Buffer.from(signed),
        cert,
        Buffer.from(decodeURIComponent(signature), "base64"),
      ),
    ).to.equal(true);
  });

  it("signs a login request over the POST binding", async function () {
    const { SAMLRequest } = await newSaml("HTTP-POST").getAuthorizeMessageAsync("");
    const request = Buffer.from(String(SAMLRequest), "base64").toString();

    expect(await verifiedXml(request)).to.include("AuthnRequest");
  });

  it("signs metadata", async function () {
    const metadata = newSaml().generateServiceProviderMetadata(null, cert);

    expect(await verifiedXml(metadata)).to.include("EntityDescriptor");
  });
});
