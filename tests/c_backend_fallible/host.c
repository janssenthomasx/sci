/* Host side of tests/c_backend_fallible_err_path.sh: the fallible externs
 * under llvmc's wire ABI ({i32 status, payload}; a <=32-bit payload is
 * packed into one u64, status in the low half). HARK_FAIL=1 makes them
 * fail with status 7 (64-bit) / 9 (32-bit). */
#include <stdint.h>
#include <stdlib.h>
typedef struct { int32_t status; uint64_t value; } sa_hark_r64;
static int failing(void) { const char *m = getenv("HARK_FAIL"); return m && m[0] == '1'; }
sa_hark_r64 sa_hark_maybe(uint64_t x) { sa_hark_r64 r; if (failing()) { r.status = 7; r.value = 0; } else { r.status = 0; r.value = x + 1; } return r; }
uint64_t sa_hark_maybe32(int32_t x) { if (failing()) return 9u; return ((uint64_t)(uint32_t)(x + 1)) << 32; }
