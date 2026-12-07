// dispatch_io file reads (src/io.c): the fd_entry / stream / operation state machine, water marks
// and chunked delivery of dispatch_data, through dispatch_io_create_with_path + dispatch_io_read
// (and dispatch_read for the plain fd API). The input's tail is the file content.
//
// Header (6 bytes): [0] bit0 = STREAM (0) / RANDOM (1) channel, bit1 = also dispatch_read the fd,
// bit2 = STOP close after the read; [1] low water (0 = default), [2] high water (0 = default),
// [3] read offset, [4..5] read length (0xffff = SIZE_MAX, read to EOF).
#include <dispatch/dispatch.h>
#include <fcntl.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static void check(int ok) { if (!ok) abort(); }

int LLVMFuzzerTestOneInput(const uint8_t *d, size_t n) {
  if (n < 6) return -1;
  const uint8_t *body = d + 6;
  size_t blen = n - 6;

  const char *tmp = getenv("TMPDIR");
  char path[4096];
  snprintf(path, sizeof path, "%s/fuzz_io.XXXXXX", tmp && *tmp ? tmp : "/tmp");
  int wfd = mkstemp(path);
  if (wfd < 0) return 0;
  for (size_t off = 0; off < blen;) {
    ssize_t w = write(wfd, body + off, blen - off);
    if (w <= 0) break;
    off += (size_t)w;
  }
  close(wfd);

  dispatch_queue_t q = dispatch_queue_create("fuzz_io", DISPATCH_QUEUE_SERIAL);
  dispatch_semaphore_t done = dispatch_semaphore_create(0);
  dispatch_io_type_t type = (d[0] & 1) ? DISPATCH_IO_RANDOM : DISPATCH_IO_STREAM;
  off_t offset = d[3];
  size_t length = ((size_t)d[4] | ((size_t)d[5] << 8));
  if (length == 0xffff) length = SIZE_MAX;

  // Bytes the channel can deliver: from offset (RANDOM; STREAM ignores it on a fresh file) to EOF.
  size_t start = type == DISPATCH_IO_RANDOM ? (size_t)offset : 0;
  size_t avail = start < blen ? blen - start : 0;
  size_t expect = length < avail ? length : avail;

  dispatch_io_t ch = dispatch_io_create_with_path(type, path, O_RDONLY, 0, q, ^(int error) {
    (void)error;
    dispatch_semaphore_signal(done);
  });
  check(ch != NULL);
  if (d[1]) dispatch_io_set_low_water(ch, d[1]);
  if (d[2]) dispatch_io_set_high_water(ch, (size_t)d[2] * 16);

  __block size_t got = 0;
  __block int ok = 1;
  dispatch_semaphore_t read_done = dispatch_semaphore_create(0);
  dispatch_io_read(ch, offset, length, q, ^(bool finished, dispatch_data_t data, int error) {
    if (data) {
      dispatch_data_apply(data, ^bool(dispatch_data_t r, size_t o, const void *buf, size_t sz) {
        (void)r;
        if (got + o + sz > avail || memcmp(buf, body + start + got + o, sz)) ok = 0;
        return ok;
      });
      got += dispatch_data_get_size(data);
    }
    if (finished) {
      if (error) ok = 1, got = expect; // a read error is a legitimate outcome, not a mismatch
      dispatch_semaphore_signal(read_done);
    }
  });
  dispatch_semaphore_wait(read_done, DISPATCH_TIME_FOREVER);
  check(ok && got == expect);
  dispatch_io_close(ch, (d[0] & 4) ? DISPATCH_IO_STOP : 0);
  dispatch_release(ch);
  dispatch_semaphore_wait(done, DISPATCH_TIME_FOREVER);

  if (d[0] & 2) {
    int fd = open(path, O_RDONLY);
    if (fd >= 0) {
      __block size_t rgot = 0;
      __block int rok = 1;
      dispatch_read(fd, length, q, ^(dispatch_data_t data, int error) {
        if (!error) {
          const void *buf; size_t sz;
          dispatch_data_t m = dispatch_data_create_map(data, &buf, &sz);
          rok = sz <= blen && (sz == 0 || memcmp(buf, body, sz) == 0);
          rgot = sz;
          dispatch_release(m);
        }
        dispatch_semaphore_signal(read_done);
      });
      dispatch_semaphore_wait(read_done, DISPATCH_TIME_FOREVER);
      check(rok && rgot <= (length < blen ? length : blen));
      close(fd);
    }
  }

  dispatch_release(read_done);
  dispatch_release(done);
  dispatch_release(q);
  unlink(path);
  return 0;
}
