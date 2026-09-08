# ves-stark-wasm

> **Integrity only:** proof bytes can disclose witness amounts. This documentation describes the 0.9.0 checkout, not a guarantee of registry availability. See [the security advisory](../../docs/SECURITY_ADVISORY_AMOUNT_DISCLOSURE.md).

[![crates.io](https://img.shields.io/crates/v/ves-stark-wasm.svg)](https://crates.io/crates/ves-stark-wasm)
[![license](https://img.shields.io/crates/l/ves-stark-wasm.svg)](../LICENSE)

WebAssembly bindings for the VES STARK proof system. Generate and verify integrity-only compliance proofs directly in the browser.

## Build

```bash
wasm-pack build crates/ves-stark-wasm --target web
```

Or for bundler targets (webpack, etc.):

```bash
wasm-pack build crates/ves-stark-wasm --target bundler
```

## Usage

### Proof Generation

```javascript
import init, {
  proveDisclosed,
  createAmlThresholdParams,
  computePolicyHash,
} from 'ves-stark-wasm';

await init();

const policyParams = createAmlThresholdParams(10000n);
const policyHash = computePolicyHash('aml.threshold', policyParams);

const publicInputs = {
  eventId: '550e8400-e29b-41d4-a716-446655440000',
  tenantId: '550e8400-e29b-41d4-a716-446655440001',
  storeId: '550e8400-e29b-41d4-a716-446655440002',
  sequenceNumber: 12345,
  payloadKind: 1,
  payloadPlainHash: 'a'.repeat(64),
  payloadCipherHash: 'b'.repeat(64),
  eventSigningHash: 'c'.repeat(64),
  policyId: 'aml.threshold',
  policyParams: policyParams,
  policyHash: policyHash,
};

const proof = proveDisclosed(5000n, publicInputs, 'aml.threshold', 10000n);
```

### Proof Verification

```javascript
import { verifyHexDisclosed, verifyWithAmountBindingDisclosed, createPayloadAmountBinding } from 'ves-stark-wasm';

// Basic verification with witness commitment
const result = verifyHexDisclosed(proof.proofBytes, publicInputs, proof.witnessCommitmentHex);

// With payload-to-amount binding
const amountBinding = createPayloadAmountBinding(publicInputs, 5000n);
const boundResult = verifyWithAmountBindingDisclosed(proof.proofBytes, publicInputs, amountBinding);
```

### Agent Authorization

```javascript
import { createAgentAuthorizationParams, computePolicyHash, proveDisclosed } from 'ves-stark-wasm';

const intentHash = '11'.repeat(32);
const params = createAgentAuthorizationParams(20000n, intentHash);
const hash = computePolicyHash('agent.authorization.v1', params);

const proof = proveDisclosed(12500n, agentPublicInputs, 'agent.authorization.v1', 20000n);
```

## API Reference

| Function | Description |
|----------|-------------|
| `proveDisclosed(amount, publicInputs, policyType, policyLimit)` | Generate a STARK proof |
| `verifyHexDisclosed(proofBytes, publicInputs, witnessCommitmentHex)` | Verify proof with hex witness commitment |
| `verifyWithAmountBindingDisclosed(proofBytes, publicInputs, amountBinding)` | Verify with payload-to-amount binding |
| `computePolicyHash(policyId, policyParams)` | Compute canonical policy hash (64-char hex) |
| `createAmlThresholdParams(threshold)` | Create AML threshold policy params |
| `createOrderTotalCapParams(cap)` | Create order total cap policy params |
| `createAgentAuthorizationParams(maxTotal, intentHash)` | Create agent authorization policy params |
| `createPayloadAmountBinding(publicInputs, amount)` | Create canonical amount binding artifact |

## Policy Types

| Policy | ID | Constraint | Use Case |
|--------|-----|------------|----------|
| AML Threshold | `aml.threshold` | amount < threshold | Anti-money laundering compliance |
| Order Total Cap | `order_total.cap` | amount <= cap | Order value limits |
| Agent Authorization | `agent.authorization.v1` | amount <= maxTotal | Delegated commerce execution |

## When to Use

- **Use this** for browser applications or any WASM runtime
- **Use `ves-stark-nodejs`** for server-side Node.js where native performance is preferred

## License

MIT

Since v0.9.0: proof operations require the explicitly disclosed names shown above.
Legacy Node/Python/WASM/C names fail closed because this backend cannot provide
confidentiality. This is an API migration, not a zero-knowledge implementation.
