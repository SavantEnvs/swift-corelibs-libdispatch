// Queue API (src/queue.c, src/apply.c, src/semaphore.c, src/object.c, the internal workqueue):
// queues created with a fuzzed label and attributes, target-queue hierarchies, async / sync /
// barrier / group / apply work on custom and global queues. Work on global queues runs on worker
// threads (_dispatch_worker_thread, which names the thread after the queue it serves).
//
// Input: [0] label length L, then L label bytes, then a hierarchy byte (2 bits per queue: target
// a global root, or one of our higher-numbered queues), then an op stream. Every block increments a
// counter; at the end the harness joins all work and checks each enqueued block ran exactly once.
#include <dispatch/dispatch.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#define NQ 4

static void check(int ok) { if (!ok) abort(); }

int LLVMFuzzerTestOneInput(const uint8_t *d, size_t n) {
  if (n < 1) return -1;
  size_t L = d[0];
  if (L > n - 1) L = n - 1;
  char label[257];
  memcpy(label, d + 1, L);
  label[L] = 0;
  const uint8_t *ops = d + 1 + L;
  size_t nops = n - 1 - L;
  uint8_t hier = 0;
  if (nops) { hier = *ops++; nops--; }
  if (nops > 256) nops = 256;

  __block long ran = 0;
  long queued = 0;
  dispatch_group_t g = dispatch_group_create();
  static const long prios[] = {DISPATCH_QUEUE_PRIORITY_HIGH, DISPATCH_QUEUE_PRIORITY_DEFAULT,
                               DISPATCH_QUEUE_PRIORITY_LOW, DISPATCH_QUEUE_PRIORITY_BACKGROUND};
  // Targets are fixed at creation: a queue may not be retargeted once something targets it, and
  // only pointing at higher-numbered queues keeps the hierarchy acyclic.
  dispatch_queue_t q[NQ];
  for (int i = NQ - 1; i >= 0; i--) {
    dispatch_queue_attr_t attr = (i & 1) ? DISPATCH_QUEUE_CONCURRENT : DISPATCH_QUEUE_SERIAL;
    int b = (hier >> (2 * i)) & 3;
    dispatch_queue_t tq = (b > i) ? q[b] : dispatch_get_global_queue(prios[b], 0);
    q[i] = dispatch_queue_create_with_target(L ? label + (i * L / NQ) : NULL, attr, tq);
  }

  for (size_t i = 0; i < nops; i++) {
    uint8_t op = ops[i];
    dispatch_queue_t t = q[(op >> 3) & 3];
    switch (op & 7) {
    case 0:
      queued++;
      dispatch_group_async(g, t, ^{ __atomic_fetch_add(&ran, 1, __ATOMIC_RELAXED); });
      break;
    case 1:
      queued++;
      dispatch_sync(t, ^{ __atomic_fetch_add(&ran, 1, __ATOMIC_RELAXED); });
      break;
    case 2:
      queued++;
      dispatch_group_enter(g);
      dispatch_barrier_async(t, ^{ __atomic_fetch_add(&ran, 1, __ATOMIC_RELAXED); dispatch_group_leave(g); });
      break;
    case 3: {
      size_t iters = (op >> 5) + 1;
      queued += (long)iters;
      dispatch_apply(iters, (op & 0x80) ? t : dispatch_get_global_queue(0, 0), ^(size_t k) {
        (void)k;
        __atomic_fetch_add(&ran, 1, __ATOMIC_RELAXED);
      });
      break;
    }
    case 4:
      queued++;
      dispatch_group_async(g, dispatch_get_global_queue(prios[(op >> 5) & 3], 0),
                           ^{ __atomic_fetch_add(&ran, 1, __ATOMIC_RELAXED); });
      break;
    case 5: // dispatch_after with an already-passed deadline
      queued++;
      dispatch_group_enter(g);
      dispatch_after(DISPATCH_TIME_NOW, t, ^{ __atomic_fetch_add(&ran, 1, __ATOMIC_RELAXED); dispatch_group_leave(g); });
      break;
    case 6:
      queued++;
      dispatch_barrier_sync(t, ^{ __atomic_fetch_add(&ran, 1, __ATOMIC_RELAXED); });
      break;
    case 7: { // a fresh queue with the label suffix, used once and released
      dispatch_queue_t fresh = dispatch_queue_create(label + ((op >> 3) % (L + 1)),
                                                     (op & 0x80) ? DISPATCH_QUEUE_CONCURRENT : DISPATCH_QUEUE_SERIAL);
      check(strcmp(dispatch_queue_get_label(fresh), label + ((op >> 3) % (L + 1))) == 0);
      queued++;
      dispatch_group_async(g, fresh, ^{ __atomic_fetch_add(&ran, 1, __ATOMIC_RELAXED); });
      dispatch_release(fresh);
      break;
    }
    }
  }
  dispatch_group_wait(g, DISPATCH_TIME_FOREVER);
  check(__atomic_load_n(&ran, __ATOMIC_RELAXED) == queued);
  for (int i = 0; i < NQ; i++) dispatch_release(q[i]);
  dispatch_release(g);
  return 0;
}
