//go:build darwin && arm64 && cgo && spruce_arm64_native

#include <arm_neon.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

extern void KeccakP1600times4_v84a_permute24(uint64_t state[100], const uint64_t rc[24]);

static const uint64_t spruce_keccak_rc[24] = {
    0x0000000000000001ULL, 0x0000000000008082ULL, 0x800000000000808aULL,
    0x8000000080008000ULL, 0x000000000000808bULL, 0x0000000080000001ULL,
    0x8000000080008081ULL, 0x8000000000008009ULL, 0x000000000000008aULL,
    0x0000000000000088ULL, 0x0000000080008009ULL, 0x000000008000000aULL,
    0x000000008000808bULL, 0x800000000000008bULL, 0x8000000000008089ULL,
    0x8000000000008003ULL, 0x8000000000008002ULL, 0x8000000000000080ULL,
    0x000000000000800aULL, 0x800000008000000aULL, 0x8000000080008081ULL,
    0x8000000000008080ULL, 0x0000000080000001ULL, 0x8000000080008008ULL
};

static uint8_t *align32(uint8_t *p) {
    return (uint8_t *)(((uintptr_t)p + 31U) & ~(uintptr_t)31U);
}

static void store_be32(uint8_t *out, uint32_t value) {
    out[0] = (uint8_t)(value >> 24);
    out[1] = (uint8_t)(value >> 16);
    out[2] = (uint8_t)(value >> 8);
    out[3] = (uint8_t)value;
}

static void store_be64(uint8_t *out, uint64_t value) {
    out[0] = (uint8_t)(value >> 56);
    out[1] = (uint8_t)(value >> 48);
    out[2] = (uint8_t)(value >> 40);
    out[3] = (uint8_t)(value >> 32);
    out[4] = (uint8_t)(value >> 24);
    out[5] = (uint8_t)(value >> 16);
    out[6] = (uint8_t)(value >> 8);
    out[7] = (uint8_t)value;
}

static uint32_t barrett_reduce_u64(uint64_t value, uint32_t modulus, uint64_t reciprocal) {
    uint64_t quotient = (uint64_t)(((__uint128_t)value * reciprocal) >> 64);
    uint64_t remainder = value - quotient * modulus;
    while (remainder >= modulus) {
        remainder -= modulus;
    }
    return (uint32_t)remainder;
}

static void shake256x4_equal(const uint8_t *inputs, size_t stride, size_t input_len, uint8_t *outputs, size_t output_len) {
    _Alignas(32) uint64_t states[100];
    memset(states, 0, sizeof(states));
    size_t offset = 0;
    while (input_len - offset >= 136) {
        for (size_t lane = 0; lane < 4; lane++) {
            uint8_t *state_bytes = (uint8_t *)&states[lane * 25];
            const uint8_t *input = inputs + lane * stride + offset;
            for (size_t i = 0; i < 136; i++) {
                state_bytes[i] ^= input[i];
            }
        }
        KeccakP1600times4_v84a_permute24(states, spruce_keccak_rc);
        offset += 136;
    }
    size_t remainder = input_len - offset;
    for (size_t lane = 0; lane < 4; lane++) {
        uint8_t *state_bytes = (uint8_t *)&states[lane * 25];
        const uint8_t *input = inputs + lane * stride + offset;
        for (size_t i = 0; i < remainder; i++) {
            state_bytes[i] ^= input[i];
        }
        state_bytes[remainder] ^= 0x1f;
        state_bytes[135] ^= 0x80;
    }
    KeccakP1600times4_v84a_permute24(states, spruce_keccak_rc);
    size_t produced = 0;
    while (produced < output_len) {
        size_t take = output_len - produced;
        if (take > 136) {
            take = 136;
        }
        for (size_t lane = 0; lane < 4; lane++) {
            memcpy(outputs + lane * output_len + produced, (uint8_t *)&states[lane * 25], take);
        }
        produced += take;
        if (produced < output_len) {
            KeccakP1600times4_v84a_permute24(states, spruce_keccak_rc);
        }
    }
}

void spruce_shake256x4_equal(const uint8_t *inputs, size_t stride, size_t input_len, uint8_t *outputs, size_t output_len) {
    shake256x4_equal(inputs, stride, input_len, outputs, output_len);
}

static int formal_eval4_core(
    const uint64_t points[4],
    uint32_t modulus,
    const uint32_t *coefficients,
    uint32_t row_count,
    uint32_t degree_count,
    uint32_t *powers,
    uint32_t *values) {
    if (!points || !coefficients || !powers || !values || modulus < 2 || row_count == 0 || degree_count == 0 || degree_count > 128) {
        return 1;
    }
    const uint64_t reciprocal = (uint64_t)(((__uint128_t)1 << 64) / modulus);
    for (size_t lane = 0; lane < 4; lane++) {
        uint32_t x = (uint32_t)(points[lane] % modulus);
        powers[lane] = 1U % modulus;
        for (uint32_t degree = 1; degree < degree_count; degree++) {
            powers[degree * 4U + lane] = barrett_reduce_u64((uint64_t)powers[(degree - 1U) * 4U + lane] * x, modulus, reciprocal);
        }
    }
    for (uint32_t row = 0; row < row_count; row++) {
        uint64x2_t acc_lo = vdupq_n_u64(0);
        uint64x2_t acc_hi = vdupq_n_u64(0);
        for (uint32_t degree = 0; degree < degree_count; degree++) {
            uint32x4_t vp = vld1q_u32(powers + degree * 4U);
            uint32x4_t vc = vdupq_n_u32(coefficients[degree * row_count + row]);
            acc_lo = vmlal_u32(acc_lo, vget_low_u32(vp), vget_low_u32(vc));
            acc_hi = vmlal_u32(acc_hi, vget_high_u32(vp), vget_high_u32(vc));
        }
        uint64_t accumulated[4];
        vst1q_u64(accumulated, acc_lo);
        vst1q_u64(accumulated + 2, acc_hi);
        for (size_t lane = 0; lane < 4; lane++) {
            values[lane * row_count + row] = barrett_reduce_u64(accumulated[lane], modulus, reciprocal);
        }
    }
    return 0;
}

int spruce_formal_eval4(const uint64_t points[4], uint32_t modulus, const uint32_t *coefficients, uint32_t row_count, uint32_t degree_count, uint32_t *outputs) {
    if (degree_count > 128) {
        return 1;
    }
    _Alignas(32) uint32_t powers[4 * 128];
    return formal_eval4_core(points, modulus, coefficients, row_count, degree_count, powers, outputs);
}

int spruce_decs_leaf_chunk(
    const uint64_t *points,
    const uint8_t *tapes,
    size_t start,
    size_t end,
    uint32_t modulus,
    uint32_t tape_bytes,
    const uint32_t *coefficients,
    uint32_t row_count,
    uint32_t degree_count,
    uint32_t p_rows,
    const uint8_t *leaf_prefix,
    uint32_t leaf_prefix_len,
    const uint8_t *merkle_leaf_prefix,
    uint32_t merkle_leaf_prefix_len,
    size_t n_leaves,
    uint32_t hash_bytes,
    uint8_t *hash_storage,
    const uint32_t *leaf_nodes,
    uint8_t *scratch,
    size_t scratch_len) {
    if (!points || !tapes || !coefficients || !leaf_prefix || !merkle_leaf_prefix ||
        !hash_storage || !leaf_nodes || !scratch || modulus < 2 || tape_bytes == 0 ||
        row_count == 0 || degree_count == 0 || p_rows > row_count ||
        hash_bytes < 16 || hash_bytes > 64 ||
        end < start || ((end - start) & 3U) != 0) {
        return 1;
    }
    const size_t frame_len = (size_t)leaf_prefix_len + 24 + 4 + 8 * p_rows + 4 + 8 * (row_count - p_rows) + 4 + tape_bytes;
    const size_t wrapper_len = (size_t)merkle_leaf_prefix_len + 32 + hash_bytes;
    uint8_t *cursor = align32(scratch);
    uint8_t *limit = scratch + scratch_len;
    uint32_t *powers = (uint32_t *)cursor;
    cursor += 4U * degree_count * sizeof(uint32_t);
    cursor = align32(cursor);
    uint32_t *values = (uint32_t *)cursor;
    cursor += 4U * row_count * sizeof(uint32_t);
    cursor = align32(cursor);
    uint8_t *frames = cursor;
    cursor += 4U * frame_len;
    cursor = align32(cursor);
    uint8_t *hashes = cursor;
    cursor += 4U * hash_bytes;
    cursor = align32(cursor);
    uint8_t *wrappers = cursor;
    cursor += 4U * wrapper_len;
    if (cursor > limit) {
        return 2;
    }
    for (size_t base = start; base < end; base += 4) {
        if (formal_eval4_core(points + base, modulus, coefficients, row_count, degree_count, powers, values) != 0) {
            return 3;
        }
        for (size_t lane = 0; lane < 4; lane++) {
            size_t index = base + lane;
            uint8_t *out = frames + lane * frame_len;
            memcpy(out, leaf_prefix, leaf_prefix_len);
            out += leaf_prefix_len;
            store_be64(out, index); out += 8;
            store_be64(out, points[index]); out += 8;
            store_be64(out, modulus); out += 8;
            store_be32(out, p_rows); out += 4;
            for (uint32_t row = 0; row < p_rows; row++) {
                store_be64(out, values[lane * row_count + row]); out += 8;
            }
            store_be32(out, row_count - p_rows); out += 4;
            for (uint32_t row = p_rows; row < row_count; row++) {
                store_be64(out, values[lane * row_count + row]); out += 8;
            }
            store_be32(out, tape_bytes); out += 4;
            memcpy(out, tapes + index * tape_bytes, tape_bytes);
        }
        shake256x4_equal(frames, frame_len, frame_len, hashes, hash_bytes);
        for (size_t lane = 0; lane < 4; lane++) {
            size_t index = base + lane;
            uint8_t *out = wrappers + lane * wrapper_len;
            memcpy(out, merkle_leaf_prefix, merkle_leaf_prefix_len);
            out += merkle_leaf_prefix_len;
            store_be64(out, n_leaves); out += 8;
            store_be64(out, index); out += 8;
            store_be64(out, index + 1); out += 8;
            store_be32(out, hash_bytes); out += 4;
            store_be32(out, hash_bytes); out += 4;
            memcpy(out, hashes + lane * hash_bytes, hash_bytes);
        }
        shake256x4_equal(wrappers, wrapper_len, wrapper_len, hashes, hash_bytes);
        for (size_t lane = 0; lane < 4; lane++) {
            size_t index = base + lane;
            memcpy(hash_storage + (size_t)leaf_nodes[index] * hash_bytes, hashes + lane * hash_bytes, hash_bytes);
        }
    }
    return 0;
}
