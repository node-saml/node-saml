"use strict";
import * as fs from "fs";
import * as sinon from "sinon";
import { URL } from "url";
import { expect } from "chai";
import * as assert from "assert";
import { SAML } from "../src/saml";
import { AuthOptions, IdpCertCallback, ValidateInResponseTo } from "../src/types";
import { assertRequired } from "../src/utility";
import { FAKE_CERT, RequestWithUser, TEST_CERT_MULTILINE } from "./types";
import * as xml from "../src/xml";
import type * as querystring from "querystring";

describe("saml.ts", function () {
  it("should throw when instantiating a SAML object with a string instead of a boolean", function () {
    expect(
      () =>
        new SAML({
          passive: "false" as unknown as boolean,
          idpCert: FAKE_CERT,
          issuer: "issuer",
          callbackUrl: "callback",
        }),
    ).to.throw("value is set but not boolean");
  });

  it("should throw when allowUnsignedRedirectLogout is a string instead of a boolean", function () {
    expect(
      () =>
        new SAML({
          allowUnsignedRedirectLogout: "false" as unknown as boolean,
          idpCert: FAKE_CERT,
          issuer: "issuer",
          callbackUrl: "callback",
        }),
    ).to.throw("value is set but not boolean");
  });

  describe("resolveAndParseKeyInfosToPem", function () {
    let getKeyInfosAsPemSpy: sinon.SinonSpy;

    beforeEach(async function () {
      const emptyRequest = await xml.parseDomFromString("<LogoutRequest/>");
      getKeyInfosAsPemSpy = sinon.spy(SAML.prototype, "getKeyInfosAsPem" as never);
      sinon
        .stub(SAML.prototype, "processValidlySignedPostRequestAsync" as unknown as keyof SAML)
        .resolves(null);
      // The second argument is ignored now, so stub the module: this test only has to reach
      // `getKeyInfosAsPem`, and the empty request would not survive real parsing.
      sinon.stub(xml, "parseDomFromString").resolves(emptyRequest);
      sinon.stub(xml, "parseXml2JsFromString").resolves({});
      sinon.stub(xml, "getVerifiedXml").returns("<LogoutRequest/>");
    });

    afterEach(function () {
      sinon.restore();
    });

    async function testResolveAndParseKeyInfosPemAsync(
      idpCert: string | string[] | IdpCertCallback,
    ): Promise<string[]> {
      const samlObj = new SAML({
        callbackUrl: "http://localhost/saml/consume",
        idpCert,
        issuer: "onesaml_login",
        audience: false,
      });

      await samlObj.validatePostRequestAsync({ SAMLRequest: "" });

      const pendingResult = getKeyInfosAsPemSpy.returnValues[0];
      const result = await pendingResult;

      return result as string[];
    }

    it("returns PEM files correctly if 'cert' is PEM formatted certificate", async () => {
      const certificate = fs.readFileSync("./test/static/acme_tools_com.cert").toString();
      const pemFiles = await testResolveAndParseKeyInfosPemAsync(certificate);

      expect(pemFiles.length).to.equal(1);
      expect(pemFiles[0]).to.equal(certificate);
    });

    it("returns PEM files correctly if 'cert' is Base64 formatted certificate", async () => {
      const pemFiles = await testResolveAndParseKeyInfosPemAsync(TEST_CERT_MULTILINE);

      expect(pemFiles.length).to.equal(1);
      expect(pemFiles[0]).to.equal(
        `-----BEGIN CERTIFICATE-----\n${TEST_CERT_MULTILINE}\n-----END CERTIFICATE-----\n`,
      );
    });

    it("returns PEM files correctly if 'cert' is Array of PEM formatted certificates", async () => {
      const certificate = fs.readFileSync("./test/static/acme_tools_com.cert").toString();
      const pemFiles = await testResolveAndParseKeyInfosPemAsync([certificate, certificate]);

      expect(pemFiles.length).to.equal(2);
      expect(pemFiles[0]).to.equal(certificate);
      expect(pemFiles[1]).to.equal(certificate);
    });

    it("returns PEM files correctly if 'cert' is Array of PEM formatted certificate and public key", async () => {
      const certificate = fs.readFileSync("./test/static/acme_tools_com.cert").toString();
      const publicKey = fs.readFileSync("./test/static/pub.pem").toString();
      const pemFiles = await testResolveAndParseKeyInfosPemAsync([publicKey, certificate]);

      expect(pemFiles.length).to.equal(2);
      expect(pemFiles[0]).to.equal(publicKey);
      expect(pemFiles[1]).to.equal(certificate);
    });

    it("returns PEM files correctly if 'cert' is a callback which returns a PEM formatted certificate", async () => {
      const certificate = fs.readFileSync("./test/static/acme_tools_com.cert").toString();

      const cert: IdpCertCallback = (cb) => {
        setTimeout(() => {
          cb(null, certificate);
        }, 0);
      };
      const pemFiles = await testResolveAndParseKeyInfosPemAsync(cert);

      expect(pemFiles.length).to.equal(1);
      expect(pemFiles[0]).to.equal(certificate);
    });

    it("returns PEM files correctly if 'cert' is a callback which returns Array of PEM formatted certificates", async () => {
      const certificate = fs.readFileSync("./test/static/acme_tools_com.cert").toString();

      const cert: IdpCertCallback = (cb) => {
        setTimeout(() => {
          cb(null, [certificate, certificate]);
        }, 0);
      };
      const pemFiles = await testResolveAndParseKeyInfosPemAsync(cert);

      expect(pemFiles.length).to.equal(2);
      expect(pemFiles[0]).to.equal(certificate);
      expect(pemFiles[1]).to.equal(certificate);
    });

    it("will fail if 'cert' is a callback which returns invalid value", async () => {
      const cert: IdpCertCallback = (cb) => {
        setTimeout(() => {
          cb(null, null as never);
        }, 0);
      };

      assert.rejects(testResolveAndParseKeyInfosPemAsync(cert), "callback didn't return cert");
    });
  });

  describe("SAML protected getKeyInfosAsPem", function () {
    const publicKey = fs.readFileSync(__dirname + "/static/pub.pem", "ascii");
    const samlResponseBody = {
      SAMLResponse: fs.readFileSync(
        __dirname + "/static/signatures/valid/response.root-signed.assertion-signed.xml",
        "base64",
      ),
    };
    let fakeClock: sinon.SinonFakeTimers;

    const triggerGetKeyInfosAsPemFunctionCall = async (samlObj: SAML): Promise<void> =>
      assert.doesNotReject(samlObj.validatePostResponseAsync(samlResponseBody));

    beforeEach(() => {
      fakeClock = sinon.useFakeTimers({
        now: Date.parse("2020-09-25T16:59:00Z"),
        toFake: ["Date"],
      });
    });

    afterEach(() => {
      fakeClock.restore();
    });

    it("calls 'resolveAndParseKeyInfosToPem()' to get key infos if 'cert' is not a function", async () => {
      const samlObj = new SAML({
        callbackUrl: "http://localhost/saml/consume",
        idpCert: publicKey,
        issuer: "onesaml_login",
        audience: false,
      });

      await triggerGetKeyInfosAsPemFunctionCall(samlObj);
      expect(samlObj.pemFiles.length).to.equal(1);
    });

    it("returns cached key infos", async () => {
      const samlObj = new SAML({
        callbackUrl: "http://localhost/saml/consume",
        idpCert: publicKey,
        issuer: "onesaml_login",
        audience: false,
      });

      await triggerGetKeyInfosAsPemFunctionCall(samlObj);
      const oldPems = samlObj.pemFiles;
      await triggerGetKeyInfosAsPemFunctionCall(samlObj);

      expect(samlObj.pemFiles.length).to.equal(1);
      expect(oldPems).to.equal(samlObj.pemFiles, "pemFiles Array has different reference");
    });

    it("does not cache key infos if 'cert' is a function", async () => {
      const idpCert: IdpCertCallback = (cb) => {
        cb(null, [publicKey]);
      };
      const samlObj = new SAML({
        callbackUrl: "http://localhost/saml/consume",
        idpCert,
        issuer: "onesaml_login",
        audience: false,
      });

      const oldPems = samlObj.pemFiles;
      await triggerGetKeyInfosAsPemFunctionCall(samlObj);
      await triggerGetKeyInfosAsPemFunctionCall(samlObj);

      expect(samlObj.pemFiles.length).to.equal(0);
      expect(oldPems).to.equal(samlObj.pemFiles, "pemFiles Array has different reference");
    });
  });

  describe("get Urls", function () {
    let saml: SAML;
    let req: RequestWithUser;
    let options: AuthOptions;

    beforeEach(function () {
      saml = new SAML({
        callbackUrl: "http://localhost/saml/consume",
        entryPoint: "https://exampleidp.com/path?key=value",
        logoutUrl: "https://exampleidp.com/path?key=value",
        idpCert: FAKE_CERT,
        issuer: "onesaml_login",
        generateUniqueId: () => "uniqueId",
      });
      req = {
        protocol: "https",
        headers: {
          host: "exampleSp.com",
        },
        user: {
          nameIDFormat: "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent",
          nameID: "nameID",
        },
        samlLogoutRequest: {
          ID: 123,
        },
      } as unknown as RequestWithUser;
      options = {
        additionalParams: {
          additionalKey: "additionalValue",
        },
      };
    });

    describe("getAuthorizeUrl", function () {
      it("calls callback with right host", async () => {
        const target = await saml.getAuthorizeUrlAsync("", req.headers.host, {});
        expect(new URL(target).host).to.equal("exampleidp.com");
      });

      it("calls callback with right protocol", async () => {
        const target = await saml.getAuthorizeUrlAsync("", req.headers.host, {});
        expect(new URL(target).protocol).to.equal("https:");
      });

      it("calls callback with right path", async () => {
        const target = await saml.getAuthorizeUrlAsync("", req.headers.host, {});
        expect(new URL(target).pathname).to.equal("/path");
      });

      it("calls callback with original query string", async () => {
        const target = await saml.getAuthorizeUrlAsync("", req.headers.host, {});
        expect(new URL(target).searchParams.get("key")).to.equal("value");
      });

      it("calls callback with additional run-time params in query string", async () => {
        const target = await saml.getAuthorizeUrlAsync("", req.headers.host, options);
        const urlSearchParams = new URL(target).searchParams;
        expect(Array.from(urlSearchParams)).to.have.lengthOf(3);
        expect(urlSearchParams.get("key")).to.equal("value");
        expect(urlSearchParams.get("SAMLRequest")).to.not.be.empty;
        expect(urlSearchParams.get("additionalKey")).to.equal("additionalValue");
      });

      // NOTE: This test only tests existence of the assertion, not the correctness
      it("calls callback with saml request object", async () => {
        const target = await saml.getAuthorizeUrlAsync("", req.headers.host, {});
        expect(new URL(target).searchParams.get("SAMLRequest")).to.not.be.empty;
      });
    });

    // Both shapes are accepted until `host` is removed, so both are exercised here.
    describe("deprecated `host` argument", function () {
      it("applies additionalParams whether or not `host` is passed", async () => {
        const withHost = await saml.getAuthorizeUrlAsync("", req.headers.host, options);
        const withoutHost = await saml.getAuthorizeUrlAsync("", options);

        for (const target of [withHost, withoutHost]) {
          expect(new URL(target).searchParams.get("additionalKey")).to.equal("additionalValue");
        }
      });

      it("applies additionalParams when `host` is passed as undefined", async () => {
        const target = await saml.getAuthorizeUrlAsync("", undefined, options);
        expect(new URL(target).searchParams.get("additionalKey")).to.equal("additionalValue");
      });

      it("treats a lone options argument as options on getAuthorizeMessageAsync", async () => {
        const message = await saml.getAuthorizeMessageAsync("", options);
        expect(message.additionalKey).to.equal("additionalValue");
      });

      it("treats a lone options argument as options on getAuthorizeFormAsync", async () => {
        const form = await saml.getAuthorizeFormAsync("", options);
        expect(form).to.contain('name="additionalKey"');
        expect(form).to.contain('value="additionalValue"');
      });

      // Dispatch is the half the emitted-type test cannot see.
      it("calls a subclass override with the arguments it received, not normalized ones", async () => {
        const received: Array<[string, string | undefined, AuthOptions | undefined]> = [];

        class RecordingSaml extends SAML {
          async getAuthorizeMessageAsync(
            RelayState: string,
            host?: string,
            options?: AuthOptions,
          ): Promise<querystring.ParsedUrlQueryInput> {
            received.push([RelayState, host, options]);
            return super.getAuthorizeMessageAsync(RelayState, host, options);
          }
        }

        const subclass = new RecordingSaml({
          callbackUrl: "http://localhost/saml/consume",
          entryPoint: "https://exampleidp.com/path?key=value",
          idpCert: FAKE_CERT,
          issuer: "onesaml_login",
        });

        const form = await subclass.getAuthorizeFormAsync("rs", "host.example", options);

        expect(received).to.have.lengthOf(1);
        expect(received[0][0]).to.equal("rs");
        expect(received[0][1]).to.equal("host.example");
        expect(received[0][2]).to.equal(options);
        expect(form).to.contain('name="additionalKey"');
      });

      // The other direction: a migrated caller against an override that has not migrated.
      it("hands a two-argument call straight to an unmigrated override", async () => {
        const received: Array<[string, unknown, unknown]> = [];

        class RecordingSaml extends SAML {
          async getAuthorizeMessageAsync(
            RelayState: string,
            host?: string,
            options?: AuthOptions,
          ): Promise<querystring.ParsedUrlQueryInput> {
            received.push([RelayState, host, options]);
            return super.getAuthorizeMessageAsync(RelayState, host, options);
          }
        }

        const subclass = new RecordingSaml({
          callbackUrl: "http://localhost/saml/consume",
          entryPoint: "https://exampleidp.com/path?key=value",
          idpCert: FAKE_CERT,
          issuer: "onesaml_login",
        });

        const form = await subclass.getAuthorizeFormAsync("rs", options);

        expect(received).to.have.lengthOf(1);
        // The base class resolves by shape afterwards, so the form is still correct.
        expect(received[0][1]).to.equal(options);
        expect(received[0][2]).to.be.undefined;
        expect(form).to.contain('name="additionalKey"');
      });
    });

    describe("additional parameters", function () {
      let signedSaml: SAML;

      beforeEach(function () {
        signedSaml = new SAML({
          callbackUrl: "http://localhost/saml/consume",
          entryPoint: "https://exampleidp.com/path?key=value",
          idpCert: FAKE_CERT,
          issuer: "onesaml_login",
          privateKey: fs.readFileSync(__dirname + "/static/acme_tools_com.key", "utf-8"),
          signatureAlgorithm: "sha256",
        });
      });

      it("escapes a parameter's name in the form", async () => {
        const form = await saml.getAuthorizeFormAsync("", {
          additionalParams: { 'x"><script>alert(1)</script><input name="y': "v" },
        });

        expect(form).to.contain(
          '<input type="hidden" name="x&quot;&gt;&lt;script&gt;alert(1)&lt;/script&gt;&lt;input name=&quot;y" value="v" />',
        );
        expect(form).to.not.contain("<script>alert");
      });

      const outgoing: Record<string, (options: AuthOptions) => Promise<unknown>> = {
        getAuthorizeUrlAsync: (options) => signedSaml.getAuthorizeUrlAsync("", options),
        getAuthorizeMessageAsync: (options) => signedSaml.getAuthorizeMessageAsync("", options),
        getAuthorizeFormAsync: (options) => signedSaml.getAuthorizeFormAsync("", options),
        getLogoutUrlAsync: (options) => {
          assertRequired(req.user);
          return signedSaml.getLogoutUrlAsync(req.user, "", options);
        },
        getLogoutResponseUrlAsync: (options) =>
          signedSaml.getLogoutResponseUrlAsync(req.samlLogoutRequest, "", options, true),
      };

      for (const [method, call] of Object.entries(outgoing)) {
        it(`${method} rejects the message and signature parameters in additionalParams`, async () => {
          for (const name of ["SAMLRequest", "SAMLResponse", "SigAlg", "Signature"]) {
            await assert.rejects(call({ additionalParams: { [name]: "forged" } }), {
              name: "TypeError",
              message: `additionalParams cannot set ${name}, which node-saml sets itself`,
            });
          }
        });
      }

      const configured = {
        additionalParams: outgoing.getAuthorizeUrlAsync,
        additionalAuthorizeParams: outgoing.getAuthorizeUrlAsync,
        additionalLogoutParams: outgoing.getLogoutUrlAsync,
      };

      for (const [option, call] of Object.entries(configured)) {
        it(`rejects SAMLRequest added to ${option} after construction`, async () => {
          const parameters: Record<string, string> = {};
          signedSaml = new SAML({ ...signedSaml.options, [option]: parameters });
          parameters.SAMLRequest = "forged";

          await assert.rejects(call({}), {
            name: "TypeError",
            message: `${option} cannot set SAMLRequest, which node-saml sets itself`,
          });
        });
      }

      for (const method of [
        "getAuthorizeUrlAsync",
        "getAuthorizeMessageAsync",
        "getAuthorizeFormAsync",
        "getLogoutUrlAsync",
      ]) {
        it(`${method} saves no request ID when it rejects a parameter`, async () => {
          const saved: string[] = [];
          signedSaml = new SAML({
            ...signedSaml.options,
            validateInResponseTo: ValidateInResponseTo.always,
            cacheProvider: {
              saveAsync: async (id) => {
                saved.push(id);
                return null;
              },
              getAsync: async () => null,
              removeAsync: async () => null,
            },
          });

          await assert.rejects(outgoing[method]({ additionalParams: { SAMLRequest: "forged" } }), {
            name: "TypeError",
            message: "additionalParams cannot set SAMLRequest, which node-saml sets itself",
          });
          expect(saved).to.be.empty;
        });
      }
    });

    describe("getLogoutUrl", function () {
      it("calls callback with right host", async () => {
        assertRequired(req.user);
        const target = await saml.getLogoutUrlAsync(req.user, "", {});
        expect(new URL(target).host).to.equal("exampleidp.com");
      });

      it("calls callback with right protocol", async () => {
        assertRequired(req.user);
        const target = await saml.getLogoutUrlAsync(req.user, "", {});
        expect(new URL(target).protocol).to.equal("https:");
        expect(new URL(target).protocol).to.equal("https:");
      });

      it("calls callback with right path", async () => {
        assertRequired(req.user);
        const target = await saml.getLogoutUrlAsync(req.user, "", {});
        expect(new URL(target).pathname).to.equal("/path");
      });

      it("calls callback with original query string", async () => {
        assertRequired(req.user);
        const target = await saml.getLogoutUrlAsync(req.user, "", {});
        expect(new URL(target).searchParams.get("key")).to.equal("value");
      });

      it("calls callback with additional run-time params in query string", async () => {
        assertRequired(req.user);
        const target = await saml.getLogoutUrlAsync(req.user, "", options);
        const urlSearchParams = new URL(target).searchParams;
        expect(Array.from(urlSearchParams)).to.have.lengthOf(3);
        expect(urlSearchParams.get("key")).to.equal("value");
        expect(urlSearchParams.get("SAMLRequest")).to.not.be.empty;
        expect(urlSearchParams.get("additionalKey")).to.equal("additionalValue");
      });
      // NOTE: This test only tests existence of the assertion, not the correctness
      it("calls callback with saml request object", async () => {
        assertRequired(req.user);
        const target = await saml.getLogoutUrlAsync(req.user, "", {});
        expect(new URL(target).searchParams.get("SAMLRequest")).to.not.be.empty;
      });
    });

    describe("getLogoutResponseUrl", function () {
      it("calls callback with right host", function (done) {
        saml.getLogoutResponseUrl(req.samlLogoutRequest, "", {}, true, function (err, target) {
          expect(err).to.not.exist;
          try {
            assertRequired(target);
            const parsed = new URL(target);
            expect(parsed.host).to.equal("exampleidp.com");
            done();
          } catch (err2) {
            done(err2);
          }
        });
      });

      it("calls callback with right protocol", function (done) {
        saml.getLogoutResponseUrl(req.samlLogoutRequest, "", {}, true, function (err, target) {
          expect(err).to.not.exist;
          try {
            assertRequired(target);
            const parsed = new URL(target);
            expect(parsed.protocol).to.equal("https:");
            done();
          } catch (err2) {
            done(err2);
          }
        });
      });

      it("calls callback with right path", function (done) {
        saml.getLogoutResponseUrl(req.samlLogoutRequest, "", {}, true, function (err, target) {
          expect(err).to.not.exist;
          try {
            assertRequired(target);
            const parsed = new URL(target);
            expect(parsed.pathname).to.equal("/path");
            done();
          } catch (err2) {
            done(err2);
          }
        });
      });

      it("calls callback with original query string", function (done) {
        saml.getLogoutResponseUrl(req.samlLogoutRequest, "", {}, true, function (err, target) {
          expect(err).to.not.exist;
          try {
            assertRequired(target);
            const parsed = new URL(target);
            expect(parsed.searchParams.get("key")).to.equal("value");
            done();
          } catch (err2) {
            done(err2);
          }
        });
      });

      it("calls callback with additional run-time params in query string", function (done) {
        saml.getLogoutResponseUrl(req.samlLogoutRequest, "", options, true, function (err, target) {
          expect(err).to.not.exist;
          try {
            assertRequired(target);
            const parsed = new URL(target);
            expect(parsed.searchParams.get("key")).to.equal("value");
            expect(parsed.searchParams.get("SAMLResponse")).to.exist;
            expect(parsed.searchParams.get("additionalKey")).to.equal("additionalValue");
            done();
          } catch (err2) {
            done(err2);
          }
        });
      });

      // NOTE: This test only tests existence of the assertion, not the correctness
      it("calls callback with saml response object", function (done) {
        saml.getLogoutResponseUrl(req.samlLogoutRequest, "", {}, true, function (err, target) {
          expect(err).to.not.exist;
          try {
            assertRequired(target);
            const parsed = new URL(target);
            expect(parsed.searchParams.get("SAMLResponse")).to.not.be.empty;
            done();
          } catch (err2) {
            done(err2);
          }
        });
      });
    });

    describe("getLogoutResponseUrlAsync", function () {
      let fakeClock: sinon.SinonFakeTimers;

      beforeEach(function () {
        fakeClock = sinon.useFakeTimers({
          now: Date.parse("2020-09-25T16:59:00Z"),
          toFake: ["Date"],
        });
      });

      afterEach(function () {
        fakeClock.restore();
      });

      it("resolves with the same target as getLogoutResponseUrl", function (done) {
        saml.getLogoutResponseUrl(
          req.samlLogoutRequest,
          "",
          {},
          true,
          async function (err, cbTarget) {
            try {
              const asyncTarget = await saml.getLogoutResponseUrlAsync(
                req.samlLogoutRequest,
                "",
                {},
                true,
              );
              assertRequired(cbTarget);
              assertRequired(asyncTarget);
              expect(asyncTarget).to.equal(cbTarget);
              done();
            } catch (err2) {
              done(err2);
            }
          },
        );
      });
    });
    describe("initialize", function () {
      it("should throw a error when SamlOptions is not set", function () {
        expect(() => {
          const samlObj = new SAML({
            callbackUrl: "http://localhost/saml/consume",
            idpCert: FAKE_CERT,
            issuer: "onesaml_login",
            audience: false,
          });
          // eslint-disable-next-line @typescript-eslint/no-explicit-any
          samlObj.initialize(undefined as any);
        }).to.throw("SamlOptions required on construction");
      });

      for (const option of [
        "additionalParams",
        "additionalAuthorizeParams",
        "additionalLogoutParams",
      ] as const) {
        it(`rejects SAMLRequest in ${option}`, function () {
          expect(
            () =>
              new SAML({
                callbackUrl: "http://localhost/saml/consume",
                idpCert: FAKE_CERT,
                issuer: "onesaml_login",
                [option]: { SAMLRequest: "forged" },
              }),
          ).to.throw(TypeError, `${option} cannot set SAMLRequest, which node-saml sets itself`);
        });
      }
    });
  });
});
