// Independent JavaScript verifier for the Rust-produced commerce V2 fixture.
const fs = require('node:fs');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const path = require('node:path');
const v = JSON.parse(fs.readFileSync(path.join(__dirname, '../crates/ves-stark-commerce/tests/fixtures/commerce-v2.json'), 'utf8'));
function canonical(value) {
  if (Array.isArray(value)) return '[' + value.map(canonical).join(',') + ']';
  if (value !== null && typeof value === 'object') {
    return '{' + Object.keys(value).sort().map(k => JSON.stringify(k) + ':' + canonical(value[k])).join(',') + '}';
  }
  return JSON.stringify(value);
}
function digest(domain, value) {
  return crypto.createHash('sha256').update(domain).update(canonical(value)).digest();
}
assert.equal(v.wireVersion, 2);
assert.equal(v.request.sequenceNumber, '9007199254740993');
assert.equal(v.request.cap, '18446744073709551615');
assert.equal(v.transition.after.version, '18446744073709551615');
assert.equal(digest('STATESET_COMMERCE_CAP_V2', v.request).toString('hex'), v.contextHash);
assert.equal(digest('STATESET_REFUND_STATE_V2', v.state).toString('hex'), v.stateHash);
assert.equal(digest('STATESET_REFUND_TRANSITION_V2', v.transition).toString('hex'), v.transitionHash);
const publicKey = crypto.createPublicKey({
  key: Buffer.concat([Buffer.from('302a300506032b6570032100', 'hex'), Buffer.from(v.publicKeyHex, 'hex')]),
  format: 'der', type: 'spki'
});
assert(crypto.verify(null, digest('STATESET_COMMERCE_SIGNED_APPROVAL_V2', v.signedApproval.terms), publicKey,
  Buffer.from(v.signedApproval.signature, 'hex')));
// JavaScript arithmetic uses BigInt; serialization keeps the original decimal strings.
assert.equal(BigInt(v.transition.before.refunded) + BigInt(v.transition.amount), BigInt(v.transition.after.refunded));
console.log('Commerce V2: exact u64 values, all commitments, and Ed25519 signature verified in JavaScript.');

// Encoding-only vector: byte values 0..255, deliberately not a valid STARK.
const compact = JSON.parse(fs.readFileSync(path.join(__dirname,
  '../crates/ves-stark-commerce/tests/fixtures/compact-transport.json'), 'utf8'));
assert.equal(compact.format, 'stateset-commerce-proof');
assert.equal(compact.version, 1);
assert.equal(compact.proof.publicInputs.sequenceNumber, '9007199254740993');
assert.equal(compact.proof.publicInputs.policyParams.cap, '18446744073709551615');
const proofBytes = Buffer.from(compact.proof.proofBytesBase64, 'base64');
assert.equal(proofBytes.toString('base64'), compact.proof.proofBytesBase64);
assert.deepEqual(proofBytes, Buffer.from(Array.from({length: 256}, (_, i) => i)));
console.log('Compact transport: canonical base64 bytes and full-width integer context match Rust.');
