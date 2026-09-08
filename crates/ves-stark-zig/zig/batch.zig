//! Aggregate integrity proofs with explicit amount disclosure.
//! Use batchProveJsonDisclosed with the C API's event-array JSON format.
//! Aggregate verification does not certify payload-to-amount binding.
const std = @import("std");
const ves = @import("ves_stark");

const c = @cImport({
    @cInclude("ves_stark.h");
});

pub const BatchError = error{
    InvalidArg,
    ProofFailed,
    VerifyFailed,
    JsonError,
    NullPointer,
    Unknown,
};

fn mapResult(code: c.VesResult) BatchError!void {
    return switch (code) {
        c.VES_OK => {},
        c.VES_ERR_INVALID_ARG => BatchError.InvalidArg,
        c.VES_ERR_PROOF_FAILED => BatchError.ProofFailed,
        c.VES_ERR_VERIFY_FAILED => BatchError.VerifyFailed,
        c.VES_ERR_JSON => BatchError.JsonError,
        c.VES_ERR_NULL_PTR => BatchError.NullPointer,
        else => BatchError.Unknown,
    };
}

// ---------------------------------------------------------------------------
// BatchPolicyKind
// ---------------------------------------------------------------------------

pub const BatchPolicyKind = enum {
    aml_threshold,
    order_total_cap,

    pub fn toString(self: BatchPolicyKind) [*:0]const u8 {
        return switch (self) {
            .aml_threshold => "aml.threshold",
            .order_total_cap => "order_total.cap",
        };
    }
};

// ---------------------------------------------------------------------------
// BatchProof
// ---------------------------------------------------------------------------

pub const BatchProof = struct {
    handle: *c.VesBatchProof,

    /// Raw proof bytes.
    pub fn proofBytes(self: *const BatchProof) []const u8 {
        var len: usize = 0;
        const ptr = c.ves_batch_proof_bytes(self.handle, &len);
        if (ptr == null) return &[_]u8{};
        return ptr[0..len];
    }

    /// Domain-separated proof hash (hex).
    pub fn proofHash(self: *const BatchProof) ?[]const u8 {
        const ptr = c.ves_batch_proof_hash(self.handle);
        if (ptr == null) return null;
        return std.mem.span(ptr);
    }

    /// Full serialized proof as JSON (includes public inputs and metadata).
    pub fn json(self: *const BatchProof) ?[]const u8 {
        const ptr = c.ves_batch_proof_json(self.handle);
        if (ptr == null) return null;
        return std.mem.span(ptr);
    }

    /// Number of events in the batch.
    pub fn numEvents(self: *const BatchProof) usize {
        return c.ves_batch_proof_num_events(self.handle);
    }

    /// Whether all events passed compliance.
    pub fn allCompliant(self: *const BatchProof) bool {
        return c.ves_batch_proof_all_compliant(self.handle);
    }

    /// Proving time in milliseconds.
    pub fn provingTimeMs(self: *const BatchProof) u64 {
        return c.ves_batch_proof_proving_time_ms(self.handle);
    }

    /// State roots: (prev_state_root, new_state_root) as [4]u64.
    pub fn stateRoots(self: *const BatchProof) BatchError!struct { prev: [4]u64, new: [4]u64 } {
        var prev: [4]u64 = undefined;
        var new_root: [4]u64 = undefined;
        try mapResult(c.ves_batch_proof_prev_state_root(self.handle, &prev));
        try mapResult(c.ves_batch_proof_new_state_root(self.handle, &new_root));
        return .{ .prev = prev, .new = new_root };
    }

    pub fn deinit(self: *BatchProof) void {
        c.ves_batch_proof_free(self.handle);
        self.handle = undefined;
    }
};

// ---------------------------------------------------------------------------
// BatchVerificationResult
// ---------------------------------------------------------------------------

pub const BatchVerificationResult = struct {
    handle: *c.VesBatchVerificationResult,

    pub fn valid(self: *const BatchVerificationResult) bool {
        return c.ves_batch_verification_valid(self.handle);
    }

    pub fn verificationTimeMs(self: *const BatchVerificationResult) u64 {
        return c.ves_batch_verification_time_ms(self.handle);
    }

    pub fn numEvents(self: *const BatchVerificationResult) usize {
        return c.ves_batch_verification_num_events(self.handle);
    }

    pub fn allCompliant(self: *const BatchVerificationResult) bool {
        return c.ves_batch_verification_all_compliant(self.handle);
    }

    pub fn deinit(self: *BatchVerificationResult) void {
        c.ves_batch_verification_result_free(self.handle);
        self.handle = undefined;
    }
};

// ---------------------------------------------------------------------------
// Top-level API
// ---------------------------------------------------------------------------

/// Generate an integrity-only aggregate from [{"amount": ..., "publicInputs": ...}].
/// Events must use contiguous sequence numbers starting at zero.
pub fn batchProveJsonDisclosed(events_json: [*:0]const u8, policy: BatchPolicyKind, limit: u64) BatchError!BatchProof {
    var proof_ptr: ?*c.VesBatchProof = null;
    try mapResult(c.ves_batch_prove_json_disclosed(events_json, policy.toString(), limit, &proof_ptr));
    return BatchProof{ .handle = proof_ptr.? };
}

/// Verify a batch proof from its serialized JSON representation.
pub fn batchVerifyJsonDisclosed(proof_json: [*:0]const u8) BatchError!BatchVerificationResult {
    var result_ptr: ?*c.VesBatchVerificationResult = null;
    try mapResult(c.ves_batch_verify_json_disclosed(proof_json, &result_ptr));
    return BatchVerificationResult{ .handle = result_ptr.? };
}

test "empty batch input is rejected through the actual JSON ABI" {
    try std.testing.expectError(BatchError.InvalidArg, batchProveJsonDisclosed("[]", .order_total_cap, 100));
}
