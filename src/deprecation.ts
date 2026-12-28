import { deprecate } from "util";

/**
 * Shows a `DeprecationWarning` the first time that this process reaches something the next major
 * version rejects or handles differently. Node shows each code once.
 */
export const warnDeprecated = (code: string, message: string, readmeSection: string): void => {
  deprecate(
    () => {},
    `${message} See https://github.com/node-saml/node-saml#${readmeSection}`,
    `NODE_SAML_${code}`,
  )();
};
