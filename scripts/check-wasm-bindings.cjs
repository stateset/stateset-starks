// Usage: node scripts/check-wasm-bindings.cjs /path/to/wasm-pack-nodejs-package
const assert = require('node:assert/strict');
const path = require('node:path');
const ves = require(path.resolve(process.argv[2]));
const policy = 'order_total.cap';
const limit = 10000n;
const params = ves.createOrderTotalCapParams(limit);
const inputs = {eventId:'11111111-2222-4333-8444-555555555551', tenantId:'11111111-2222-4333-8444-555555555552',
  storeId:'11111111-2222-4333-8444-555555555553', sequenceNumber:1n, payloadKind:1,
  payloadPlainHash:'11'.repeat(32),payloadCipherHash:'22'.repeat(32),eventSigningHash:'33'.repeat(32),
  policyId:policy,policyParams:params,policyHash:ves.computePolicyHash(policy,params)};
assert.throws(()=>ves.prove(100n,inputs,policy,limit),/confidential proofs are unavailable/);
assert.throws(()=>ves.verifyHex(new Uint8Array(),inputs,'00'.repeat(32)),/confidential proofs are unavailable/);
for (const prove of [ves.proveDisclosed,ves.proveSaltedDisclosed]) {
  const proof=prove(100n,inputs,policy,limit);
  assert.equal(ves.verifyHexDisclosed(proof.proofBytes,inputs,proof.witnessCommitmentHex).valid,true);
  const malformed=new Uint8Array(proof.proofBytes);malformed[3]=3;
  assert.throws(()=>ves.verifyHexDisclosed(malformed,inputs,proof.witnessCommitmentHex));
  const appended=new Uint8Array(proof.proofBytes.length+1);appended.set(proof.proofBytes);
  assert.throws(()=>ves.verifyHexDisclosed(appended,inputs,proof.witnessCommitmentHex));
}
console.log('WASM disclosure defaults, salted/unsalted verification, malformed headers and trailing bytes passed.');
