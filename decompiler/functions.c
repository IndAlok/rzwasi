// integers in, integer out. F(returns, name, arguments)
typedef __INT8_TYPE__ i8;
typedef __UINT8_TYPE__ u8;
typedef __INT16_TYPE__ i16;
typedef __UINT16_TYPE__ u16;
typedef __INT32_TYPE__ i32;
typedef __UINT32_TYPE__ u32;
typedef __INT64_TYPE__ i64;
typedef __UINT64_TYPE__ u64;
#define F(returns, name, ...) __attribute__((noinline, used)) returns name(__VA_ARGS__)

F(i32, lt_s, i32 a, i32 b) { return a < b; }
F(i32, lt_u, u32 a, u32 b) { return a < b; }
F(i32, le_s, i32 a, i32 b) { return a <= b; }
F(i32, le_u, u32 a, u32 b) { return a <= b; }
F(i32, eq, i32 a, i32 b) { return a == b; }
F(i32, ne_zero, i32 a) { return a != 0; }
F(i32, neg_test, i32 a) { return a < 0 ? -1 : 1; }
F(i32, sign, i32 a) { return a > 0 ? 1 : a < 0 ? -1 : 0; }
F(i32, compare, i32 a, i32 b) { return (a > b) - (a < b); }
F(i32, compare_u, u32 a, u32 b) { return (a > b) - (a < b); }
F(i32, pick_lt, i32 a, i32 b) { return a < b ? 7 : 9; }
F(i32, pick_lt_u, u32 a, u32 b) { return a < b ? 7 : 9; }
F(i32, pick_eq, i32 a) { return a == 50 ? 'c' : 'm'; }
F(i32, branch_pick, i32 a) { if (a > 89) return 'a'; return a == 50 ? 'c' : 'm'; }
F(i32, branch_pick_u, u32 a, u32 b) { if (a > 89) return b; return a > b ? a - b : b - a; }
F(i32, grade, i32 a) { if (a > 89) return 'a'; if (a > 79) return 'b'; if (a > 69) return 'c'; return a == 50 ? 'd' : 'f'; }
F(i32, min_s, i32 a, i32 b) { return a < b ? a : b; }
F(i32, max_s, i32 a, i32 b) { return a > b ? a : b; }
F(u32, min_u, u32 a, u32 b) { return a < b ? a : b; }
F(u32, max_u, u32 a, u32 b) { return a > b ? a : b; }
F(i32, max_three, i32 a, i32 b, i32 c) { i32 m = a > b ? a : b; return m > c ? m : c; }
F(i32, clamp, i32 a, i32 low, i32 high) { return a < low ? low : a > high ? high : a; }
F(i32, clamp_byte, i32 a) { return a < 0 ? 0 : a > 255 ? 255 : a; }
F(i32, absolute, i32 a) { return a < 0 ? (i32)-(u32)a : a; }
F(i32, distance, i32 a, i32 b) { return a > b ? (i32)((u32)a - (u32)b) : (i32)((u32)b - (u32)a); }
F(i32, swapped, i32 a, i32 b) { i32 t = a; if (a != b) { a = b; b = t; } return (i32)((u32)a - 3u * (u32)b); }
F(i32, choose_neg, i32 a, i32 b, i32 c) { return c == 0 ? a : (i32)-(u32)b; }
F(i32, choose_not, i32 a, i32 b, i32 c) { return c < 5 ? a : ~b; }
F(i32, choose_inc, i32 a, i32 b, i32 c) { return c > 5 ? a : (i32)((u32)b + 1); }
F(i32, both, i32 a, i32 b) { return a > 3 && b < 10; }
F(i32, either, i32 a, i32 b) { return a > 3 || b < 10; }
F(i32, both_u, u32 a, u32 b) { if (a < 10 && b >= 20) return 1; return 2; }
F(i32, nested, i32 a, i32 b) { if (a > 10) { if (b > 10) return 1; else return 2; } else { if (b < -10) return 3; } return 4; }
F(i32, nested_deep, i32 a, i32 b, i32 c) { i32 r = 0; if (a > 0) { r = 1; if (b > 0) { r = 2; if (c > 0) r = 3; else r += 10; } else if (c == 7) r = 20; } else if (a == -1) r = 30; return r + (c & 1); }
F(i32, in_range, i32 a) { return a >= 100 && a <= 200; }
F(i32, is_letter, i32 c) { return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z'); }
F(i32, leap, i32 y) { y &= 0xfff; return (y % 4 == 0 && y % 100 != 0) || y % 400 == 0; }
F(i32, bit_set, u32 a, u32 b) { return (a >> (b & 31)) & 1 ? 11 : 22; }
F(i32, mask_test, i32 a) { return a & 0x10 ? a & 3 : a | 3; }
F(i32, sum_do, i32 n) { i32 s = 0; n &= 31; do { s += n; n--; } while (n > 0); return s; }
F(i32, sum_while, i32 n) { i32 s = 0; n &= 31; while (n > 0) { s += n * n; n--; } return s; }
F(i32, sum_for, i32 n, i32 k) { u32 s = 0; for (i32 i = 0; i < (n & 15); i++) s = s * 3 + (u32)(k ^ i); return (i32)s; }
F(i32, steps, i32 n) { i32 c = 0; n &= 63; while (n > 1) { if (n & 1) n = 3 * n + 1; else n /= 2; if (++c > 200) return -1; } return c; }
F(u32, gcd, u32 a, u32 b) { a &= 1023; b &= 1023; while (b) { u32 t = a % b; a = b; b = t; } return a; }
F(i32, gcd_sub, i32 a, i32 b) { a = (a & 63) + 1; b = (b & 63) + 1; while (a != b) { if (a > b) a -= b; else b -= a; } return a; }
F(i32, count_bits, u32 a) { i32 n = 0; while (a) { n += a & 1; a >>= 1; } return n; }
F(i32, first_bit, u32 a) { for (i32 i = 0; i < 32; i++) if (a & ((u32)1 << i)) return i; return -1; }
F(u32, power, u32 a, u32 n) { u32 r = 1; n &= 15; while (n) { if (n & 1) r *= a; a *= a; n >>= 1; } return r; }
F(i32, loop_break, i32 a, i32 b) { i32 i, s = 0; a &= 31; for (i = 0; i < 20; i++) { if (i == a) break; if ((i ^ b) & 1) continue; s += i; } return s * 100 + i; }
F(i32, loops_nested, i32 a, i32 b) { i32 s = 0; a &= 7; b &= 7; for (i32 i = 0; i < a; i++) for (i32 j = i; j < b; j++) s += i * j + 1; return s; }
F(i32, reverse, u32 a) { u32 r = 0; for (i32 i = 0; i < 32; i++) { r = (r << 1) | (a & 1); a >>= 1; } return (i32)r; }
F(i32, cases_dense, i32 a) { switch (a & 7) { case 0: return 13; case 1: return 5; case 2: return 77; case 3: return -4; case 4: return 1000; case 5: return 6; default: return 0; } }
F(i32, cases_wide, i32 a, i32 b) { switch (a) { case 1: return b; case 50: return b + 1; case 100: return b * 2; case -7: return b ^ 5; } return -1; }
F(i32, cases_fall, i32 a, i32 b) { u32 r = (u32)b; switch (a & 7) { case 1: r += 3; case 2: r *= 5; break; case 3: r -= 9; case 6: r ^= 0x55; case 7: r >>= 1; } return (i32)r; }
F(i32, carry_out, u32 a, u32 b) { return a + b < a; }
F(u32, add_saturated, u32 a, u32 b) { u32 s = a + b; return s < a ? 0xffffffffu : s; }
F(u32, sub_saturated, u32 a, u32 b) { return a > b ? a - b : 0; }
F(i32, shift_s, i32 a, i32 b) { return a >> (b & 31); }
F(u32, shift_u, u32 a, u32 b) { return a >> (b & 31); }
F(u32, rotate, u32 a, u32 b) { return (a << (b & 31)) | (a >> (-b & 31)); }
F(i32, half_s, i32 a) { return a / 2; }
F(i32, divide_s, i32 a, i32 b) { b |= 1; if (b == -1) b = 3; return a / b; }
F(u32, divide_u, u32 a, u32 b) { return a / (b | 1); }
F(i32, rest_s, i32 a, i32 b) { b |= 1; if (b == -1) b = 3; return a % b; }
F(i32, tenth_s, i32 a) { return a / 10; }
F(u32, tenth_u, u32 a) { return a / 10; }
F(i32, narrow_s8, i32 a) { return (i8)a < 5 ? (i8)a : 100; }
F(i32, narrow_u8, i32 a) { return (u8)a < 5 ? (u8)a : 100; }
F(i32, narrow_s16, i32 a, i32 b) { return (i16)a > (i16)b ? (i16)a : (i16)b; }
F(i32, narrow_u16, i32 a, i32 b) { return (u16)a > (u16)b ? (u16)a : (u16)b; }
F(i32, multiply_add, i32 a, i32 b, i32 c) { return (i32)((u32)a * (u32)b + (u32)c * 5u - 7u); }
F(i32, average, i32 a, i32 b) { return (a & b) + ((a ^ b) >> 1); }
F(i64, wide_add, i64 a, i64 b) { return (i64)((u64)a + (u64)b); }
F(i64, wide_sub, i64 a, i64 b) { return (i64)((u64)a - (u64)b); }
F(i32, wide_lt_s, i64 a, i64 b) { return a < b; }
F(i32, wide_lt_u, u64 a, u64 b) { return a < b; }
F(i64, wide_min, i64 a, i64 b) { return a < b ? a : b; }
F(u64, wide_max_u, u64 a, u64 b) { return a > b ? a : b; }
F(i32, wide_eq, i64 a, i64 b) { return a == b ? 3 : 4; }
F(i64, wide_shift, i64 a, i32 b) { return a >> (b & 63); }
F(u64, wide_shift_u, u64 a, i32 b) { return a >> (b & 63); }
F(i64, wide_product, i32 a, i32 b) { return (i64)a * b; }
F(u64, wide_product_u, u32 a, u32 b) { return (u64)a * b; }
F(i32, high_product, i32 a, i32 b) { return (i32)(((i64)a * b) >> 32); }
F(i64, wide_loop, i64 a, i32 n) { u64 r = (u64)a; for (n &= 15; n > 0; n--) r = r * 3 + 1; return (i64)r; }
F(i64, widen_s, i32 a) { return a; }
F(u64, widen_u, u32 a) { return a; }
F(i64, wide_abs, i64 a) { return a < 0 ? (i64)-(u64)a : a; }
F(i32, grade_126, i32 s) { if (s >= 90) return 'a'; if (s > 79) return 'b'; if (s < 20) return 'z'; if (s != 50) return 'm'; return 'c'; }
F(i32, steps_127, i32 n) { i32 k = 0; n &= 0xfff; while (n != 1) { if (n & 1) n = 3 * n + 1; else n /= 2; if (++k > 1000) return -1; } return k; }
F(u32, ucmp_127, u32 a, u32 b) { if (a > b) return a - b; if (a == b) return 7; return b * 2; }
F(i32, a3_126, i32 s, i32 t) { return s > t ? 7 : t; }
F(i32, a4_126, i32 s, i32 t) { if (t < 3) return 1; return s > t ? 7 : 9; }
F(i32, a5_126, u32 s, u32 t) { if (t < 3) return 1; if (t > 100) return 2; return s < t ? 7 : 9; }
F(i32, a6_126, i32 s) { if (s < 0) return -1; i32 r = s != 9 ? 20 : 30; return r + s; }

// a function gets the address of 32 words that follow from the number in functions.json.
typedef u32 *words;

F(i32, sum_words, words p, i32 n) { i32 s = 0; for (n &= 15; n > 0; n--, p++) s += *p > 100 ? -3 : (i32)*p; return s; }
F(i32, walk_words, words p, i32 v) { i32 n = 0; while ((*p & 7) != (v & 7)) { if (n > 20) return n; p += 1 + (p[1] & 1); n += 2; } return p[1] + n; }
F(i32, last_of_two, words p, words q, i32 n) { words r = n & 1 ? p : q; p = q; return *r + *p * 2; }
F(i32, step_first, words p, i32 n) { p += n & 7; n = *p; p++; return n - *p; }
F(i32, reuse, i32 a, words p) { a = *p; p = p + (a & 7); return a + *p; }
F(i32, write_words, words p, i32 n) { words q = p; for (n &= 7; n > 0; n--) *p++ = n * 7; return q[0] + q[1] * 2 + q[6]; }
