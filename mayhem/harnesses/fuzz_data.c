// dispatch_data object API (src/data.c): create, concat, subrange, copy_region, apply and
// create_map, driven as an op stream over a pool of four data objects. Every object has a shadow
// byte buffer; any mismatch between what libdispatch returns and the shadow aborts (a logic bug).
#include <dispatch/dispatch.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#define SLOTS 4
#define MAX_SIZE (1u << 20)

typedef struct { dispatch_data_t d; uint8_t *s; size_t n; } slot_t;

static const uint8_t *in;
static size_t in_len, pos;
static int next(uint8_t *b) {
  if (pos >= in_len) return 0;
  *b = in[pos++];
  return 1;
}
static size_t next16(void) {
  uint8_t a = 0, b = 0;
  next(&a); next(&b);
  return (size_t)a | ((size_t)b << 8);
}
static void check(int ok) { if (!ok) abort(); }

static void set(slot_t *t, dispatch_data_t d, uint8_t *s, size_t n) {
  dispatch_release(t->d);
  free(t->s);
  t->d = d; t->s = s; t->n = n;
  check(dispatch_data_get_size(d) == n);
}

static uint8_t *copy_bytes(const uint8_t *p, size_t n) {
  uint8_t *s = malloc(n ? n : 1);
  if (n) memcpy(s, p, n);
  return s;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  slot_t pool[SLOTS];
  for (int i = 0; i < SLOTS; i++) { pool[i].d = dispatch_data_empty; pool[i].s = malloc(1); pool[i].n = 0; }
  in = data; in_len = size; pos = 0;

  uint8_t op;
  while (next(&op)) {
    slot_t *dst = &pool[(op >> 3) & 3], *a = &pool[(op >> 5) & 3];
    switch (op & 7) {
    case 0: case 7: { // create from the next len bytes of input
      uint8_t l = 0; next(&l);
      size_t len = l;
      if (len > in_len - pos) len = in_len - pos;
      dispatch_data_t d = dispatch_data_create(in + pos, len, NULL, DISPATCH_DATA_DESTRUCTOR_DEFAULT);
      set(dst, d, copy_bytes(in + pos, len), len);
      pos += len;
      break;
    }
    case 1: { // concat a + b
      uint8_t c = 0; next(&c);
      slot_t *b = &pool[c & 3];
      size_t n = a->n + b->n;
      if (n > MAX_SIZE) break;
      uint8_t *s = malloc(n ? n : 1);
      memcpy(s, a->s, a->n); memcpy(s + a->n, b->s, b->n);
      set(dst, dispatch_data_create_concat(a->d, b->d), s, n);
      break;
    }
    case 2: { // subrange(a, off, len): libdispatch clamps len to the end, empty if off >= size
      size_t off = next16(), len = next16();
      size_t n = (off >= a->n || !len) ? 0 : (len > a->n - off ? a->n - off : len);
      uint8_t *s = copy_bytes(n ? a->s + off : a->s, n);
      set(dst, dispatch_data_create_subrange(a->d, off, len), s, n);
      break;
    }
    case 3: { // copy_region(a, loc): the region holding loc, and its offset
      size_t loc = next16(), off = 0;
      dispatch_data_t r = dispatch_data_copy_region(a->d, loc, &off);
      size_t n = dispatch_data_get_size(r);
      if (loc >= a->n) { check(n == 0 && off == a->n); set(dst, r, malloc(1), 0); break; }
      check(off <= loc && loc < off + n && off + n <= a->n);
      set(dst, r, copy_bytes(a->s + off, n), n);
      break;
    }
    case 4: { // apply: regions must tile the object and match the shadow
      __block size_t expect = 0;
      __block int ok = 1;
      slot_t *t = a;
      dispatch_data_apply(t->d, ^bool(dispatch_data_t region, size_t offset, const void *buf, size_t n) {
        (void)region;
        if (offset != expect || offset + n > t->n || memcmp(buf, t->s + offset, n)) { ok = 0; return false; }
        expect += n;
        return true;
      });
      check(ok && expect == t->n);
      break;
    }
    case 5: { // create_map: one contiguous copy equal to the shadow
      const void *buf = NULL; size_t n = 0;
      dispatch_data_t m = dispatch_data_create_map(a->d, &buf, &n);
      check(n == a->n && (n == 0 || memcmp(buf, a->s, n) == 0));
      set(dst, m, copy_bytes(buf, n), n);
      break;
    }
    case 6: { // share a reference: retain a, store it in dst
      dispatch_retain(a->d);
      set(dst, a->d, copy_bytes(a->s, a->n), a->n);
      break;
    }
    }
  }
  for (int i = 0; i < SLOTS; i++) { dispatch_release(pool[i].d); free(pool[i].s); }
  return 0;
}
