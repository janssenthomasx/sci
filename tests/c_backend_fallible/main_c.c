/* Includes the build-c output (its own main renamed) and reads each
 * fallible result's status from the C route's status cell. */
#include <stdio.h>
#define main sa_generated_main
#include "gen.c"
#undef main
#ifdef HARK_NO_STATUS_CELL
/* A C route without any fallible status channel: every result reads ok. */
static int32_t sa_fstatus_cell = 0;
#endif
int main(void) {
  sa_u64 v = sa_fn_price(41); int32_t s = sa_fstatus_cell; sa_fstatus_cell = 0;
  if (s) printf("price err status=%d\n", s); else printf("price ok value=%lu\n", (unsigned long)v);
  printf("price32 value=%d\n", (int32_t)sa_fn_price32(5));
  printf("plain value=%lu\n", (unsigned long)sa_fn_plain(41));
  return 0;
}
