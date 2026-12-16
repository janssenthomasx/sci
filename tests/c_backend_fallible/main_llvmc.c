#include <stdio.h>
#include <stdint.h>
typedef struct { int32_t status; uint64_t value; } R64;
R64 price(uint64_t);
int32_t price32(int32_t); /* not fallible: `?` returns 0 on failure */
uint64_t plain(uint64_t);
int main(void) {
  R64 a = price(41);
  if (a.status) printf("price err status=%d\n", a.status); else printf("price ok value=%lu\n", (unsigned long)a.value);
  printf("price32 value=%d\n", price32(5));
  printf("plain value=%lu\n", (unsigned long)plain(41));
  return 0;
}
