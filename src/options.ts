import { SamlConfig, SamlOptions } from "./types";

// A record and not an array, so that a new option does not compile until it is added here.
const optionNames: Record<keyof SamlOptions, true> = {
  callbackUrl: true,
  issuer: true,
  idpCert: true,
  entryPoint: true,
  decryptionPvk: true,
  additionalParams: true,
  additionalAuthorizeParams: true,
  identifierFormat: true,
  allowCreate: true,
  spNameQualifier: true,
  acceptedClockSkewMs: true,
  attributeConsumingServiceIndex: true,
  disableRequestedAuthnContext: true,
  authnContext: true,
  forceAuthn: true,
  skipRequestCompression: true,
  authnRequestBinding: true,
  racComparison: true,
  providerName: true,
  passive: true,
  idpIssuer: true,
  audience: true,
  scoping: true,
  wantAssertionsSigned: true,
  wantAuthnResponseSigned: true,
  maxAssertionAgeMs: true,
  rejectReplayedAssertions: true,
  generateUniqueId: true,
  signMetadata: true,
  validateInResponseTo: true,
  requestIdExpirationPeriodMs: true,
  cacheProvider: true,
  logoutUrl: true,
  additionalLogoutParams: true,
  logoutCallbackUrl: true,
  disableRequestAcsUrl: true,
  samlAuthnRequestExtensions: true,
  samlLogoutRequestExtensions: true,
  metadataAttributeConsumingServices: true,
  metadataContactPerson: true,
  metadataOrganization: true,
  privateKey: true,
  publicCert: true,
  signatureAlgorithm: true,
  digestAlgorithm: true,
  xmlSignatureTransforms: true,
};

/**
 * Copies a configuration, reading each option once, so that the value that is checked is the value
 * that is used. Object spread alone drops what the configuration inherits, such as a getter
 * defined by its class.
 */
export function readOptions(ctorOptions: SamlConfig): SamlConfig {
  const options = { ...ctorOptions };
  for (const name of Object.keys(optionNames) as (keyof SamlOptions)[]) {
    if (Object.prototype.hasOwnProperty.call(options, name)) continue;
    const value = ctorOptions[name];
    if (value !== undefined) Object.assign(options, { [name]: value });
  }
  return options;
}
