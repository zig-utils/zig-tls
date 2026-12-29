# Test keys

`keys` holds certificates and private keys for the tests in `src/session`. They are public, so never trust or use them
for anything else.

They come from the `test/fixtures/keys` folder of [Node.js](https://github.com/nodejs/node) (MIT License, Copyright
Node.js contributors), except `ed25519-*.pem`, `p521-*.pem`
and `constrained-*.pem`, which were made with OpenSSL for these tests.
