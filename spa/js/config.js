// Public configuration only (no secrets: the SPA is a public OIDC client and uses PKCE instead of a secret).
const origin = window.location.origin; // e.g. https://app.localhost
const authOrigin = origin.replace('://app.', '://auth.');

export const CONFIG = Object.freeze({
  issuer: `${authOrigin}/realms/unbreakable`,
  clientId: 'unbreakable-spa',
  redirectUri: `${origin}/`,
  apiBase: `${origin}/api`,
});
