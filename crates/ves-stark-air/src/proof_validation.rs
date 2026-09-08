//! Resource and layout checks before parsing an untrusted Winterfell 0.10 proof.

/// Validate the fixed trace header before upstream deserialization can evaluate
/// an unchecked exponent. Both AIRs use a single main trace segment. Bounds are
/// supplied by the caller so batch dimensions can match the authenticated count.
pub fn validate_trace_header(
    bytes: &[u8],
    expected_width: usize,
    min_length: usize,
    max_length: usize,
) -> Result<(), String> {
    let header = bytes.get(..4).ok_or("incomplete proof trace header")?;
    if usize::from(header[0]) != expected_width || header[1] != 0 || header[2] != 0 {
        return Err("unsupported proof trace width or auxiliary segment".into());
    }
    let length = 1usize
        .checked_shl(u32::from(header[3]))
        .ok_or("proof trace length overflow")?;
    if !(min_length..=max_length).contains(&length) {
        return Err(format!(
            "proof trace length must be in {min_length}..={max_length}, got {length}"
        ));
    }
    Ok(())
}
