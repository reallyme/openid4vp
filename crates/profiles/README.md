# reallyme-openid4vp-profiles

OpenID4VP presentation profile descriptors.

The crate exposes HAIP presentation capabilities for OpenID4VP while using the
cross-protocol profile identity owned by `reallyme-openid4vc-profiles`.

`validate_etsi_registration_request` checks the ETSI TS 119 472-2 request-body
profile, including the required registrar dataset and optional encoded
wallet-relying party registration certificate. Before presenting a credential,
the Wallet must separately verify the request-signing wallet-relying party
access certificate path and establish registrar or registration certificate
signer trust, current registration status, association with the wallet-relying
party, and permitted disclosure scope.
