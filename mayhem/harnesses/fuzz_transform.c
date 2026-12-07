// dispatch_data_create_with_transform: the base32 / base32hex / base64 codecs and the
// UTF-8 / UTF-16LE / UTF-16BE / BOM-sniffing converters in src/transform.c, over dispatch_data
// objects built from the input (src/data.c).
//
// Input: byte0 & 7 = input format, byte1 & 7 = output format, byte2 = where to split the payload
// into two regions (0 = one region; otherwise the payload is a two-region composite object, which
// takes the multi-region paths of the codecs), then the payload.
#include <dispatch/dispatch.h>
#include <dispatch/private.h>
#include <stddef.h>
#include <stdint.h>

static dispatch_data_format_type_t format(uint8_t b) {
  switch (b & 7) {
  case 0: return DISPATCH_DATA_FORMAT_TYPE_NONE;
  case 1: return DISPATCH_DATA_FORMAT_TYPE_BASE32;
  case 2: return DISPATCH_DATA_FORMAT_TYPE_BASE32HEX;
  case 3: return DISPATCH_DATA_FORMAT_TYPE_BASE64;
  case 4: return DISPATCH_DATA_FORMAT_TYPE_UTF8;
  case 5: return DISPATCH_DATA_FORMAT_TYPE_UTF16LE;
  case 6: return DISPATCH_DATA_FORMAT_TYPE_UTF16BE;
  default: return DISPATCH_DATA_FORMAT_TYPE_UTF_ANY;
  }
}

int LLVMFuzzerTestOneInput(const uint8_t *d, size_t n) {
  if (n < 3) return -1;
  dispatch_data_format_type_t in_fmt = format(d[0]), out_fmt = format(d[1]);
  const uint8_t *p = d + 3;
  size_t len = n - 3;
  size_t split = len ? d[2] % (len + 1) : 0;

  dispatch_data_t in;
  if (split == 0 || split == len) {
    in = dispatch_data_create(p, len, NULL, DISPATCH_DATA_DESTRUCTOR_DEFAULT);
  } else {
    dispatch_data_t a = dispatch_data_create(p, split, NULL, DISPATCH_DATA_DESTRUCTOR_DEFAULT);
    dispatch_data_t b = dispatch_data_create(p + split, len - split, NULL, DISPATCH_DATA_DESTRUCTOR_DEFAULT);
    in = dispatch_data_create_concat(a, b);
    dispatch_release(a);
    dispatch_release(b);
  }

  dispatch_data_t out = dispatch_data_create_with_transform(in, in_fmt, out_fmt);
  if (out) {
    const void *buf;
    size_t sz;
    dispatch_data_t m = dispatch_data_create_map(out, &buf, &sz);
    volatile uint8_t sink = 0;
    for (size_t i = 0; i < sz; i++) sink ^= ((const uint8_t *)buf)[i];
    (void)sink;
    dispatch_release(m);
    // An empty input is returned as-is without a new reference (transform.c).
    if (out != in) dispatch_release(out);
  }
  dispatch_release(in);
  return 0;
}
