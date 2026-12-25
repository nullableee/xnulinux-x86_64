/* SPDX-License-Identifier: APSL-2.0 */
/* Synthetic host callbacks for the actual XNU read-only strategy functions.
 * This is a source-level synchronous I/O contract test, not a native boot. */
#include <assert.h>
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define DEV_BSIZE 512
#define LINUX64_RAMDISK_MAX_READ 512u
#define B_READ 1u
#define MIN(a, b) ((a) < (b) ? (a) : (b))
enum { MEDIUM = 8192, CHUNK = 512, MAX_CALLS = MEDIUM / CHUNK };

typedef int64_t daddr64_t;
typedef char *caddr_t;

static struct {
    uint32_t mdSize;
    int mdSecsize;
} mdev[1];

static uint8_t backing[MEDIUM];
static uint8_t guarded[MEDIUM + 2];
static unsigned int calls, fail_call;
static uint32_t transferred;
static uint64_t first_offset;
static uint64_t read_offsets[MAX_CALLS];
static unsigned int read_lengths[MAX_CALLS];
static unsigned int checks;

struct buf {
    uint32_t count, resid;
    unsigned int flags;
    daddr64_t block;
    int error, map_error, unmap_error;
    unsigned int maps, unmaps, completions, error_sets;
};

static uint32_t buf_count(struct buf *bp) { return bp->count; }
static unsigned int buf_flags(struct buf *bp) { return bp->flags; }
static daddr64_t buf_blkno(struct buf *bp) { return bp->block; }
static void buf_setresid(struct buf *bp, uint32_t n) {
    assert(!bp->completions && n <= bp->count);
    bp->resid = n;
}
static void buf_seterror(struct buf *bp, int error) {
    assert(!bp->completions && !bp->error_sets && error);
    bp->error = error;
    ++bp->error_sets;
}
static int buf_map(struct buf *bp, caddr_t *out) {
    assert(!bp->maps && !bp->unmaps && !bp->completions && bp->resid == bp->count);
    ++bp->maps;
    if (bp->map_error) return bp->map_error;
    *out = (caddr_t)(guarded + 1);
    return 0;
}
static int buf_unmap(struct buf *bp) {
    assert(bp->maps == 1 && !bp->map_error && !bp->unmaps && !bp->completions);
    ++bp->unmaps;
    return bp->unmap_error;
}
static void buf_biodone(struct buf *bp) {
    assert(!bp->completions);
    assert(bp->unmaps == (bp->maps && !bp->map_error ? 1u : 0u));
    ++bp->completions;
}

static uint8_t expected_byte(uint64_t n) {
    return (uint8_t)(n * 53u + (n >> 9) * 17u + 0x6bu);
}

static int linux64_ramdisk_read(uint64_t offset, void *out, unsigned int len) {
    /* The synthetic transport accepts only bounded reads, and returns
     * an error without altering the destination when a chunk fails. */
    assert(calls < MAX_CALLS);
    assert(offset == first_offset + transferred);
    assert(offset <= MEDIUM && len && len <= CHUNK && len <= MEDIUM - offset);
    assert(out == guarded + 1 + transferred && len <= MEDIUM - transferred);
    read_offsets[calls] = offset;
    read_lengths[calls] = len;
    if (++calls == fail_call) return EIO;
    memcpy(out, backing + offset, len);
    transferred += len;
    return 0;
}

#include "memdev-read-strategy.inc"

struct scenario {
    int sector;
    daddr64_t block;
    uint32_t count;
    unsigned int read;
    int map_error, unmap_error;
    unsigned int fail_at;
    uint32_t amount, done;
    int expected_error;
    unsigned int maps, unmaps;
};

static void reset_io(void) {
    calls = fail_call = transferred = 0;
    first_offset = 0;
    memset(read_offsets, 0, sizeof(read_offsets));
    memset(read_lengths, 0, sizeof(read_lengths));
    memset(guarded, 0xa5, sizeof(guarded));
}

static void test(struct scenario c) {
    struct buf bp = {
        .count = c.count, .flags = c.read ? B_READ : 0, .block = c.block,
        .map_error = c.map_error, .unmap_error = c.unmap_error
    };
    reset_io();
    mdev[0].mdSize = MEDIUM / 4096;
    mdev[0].mdSecsize = c.sector;
    fail_call = c.fail_at;
    if (c.amount) {
        assert(c.block >= 0 && c.sector > 0);
        first_offset = (uint64_t)c.block * (uint64_t)c.sector;
        assert(first_offset < MEDIUM && c.amount <= MEDIUM - first_offset);
    }

    mdev_host_strategy(&bp, 0);

    const unsigned int expected_calls = c.fail_at ? c.fail_at :
        (c.amount + CHUNK - 1) / CHUNK;
    assert(bp.count == c.count && bp.resid == c.count - c.done);
    assert(bp.error == c.expected_error && bp.error_sets == !!c.expected_error);
    assert(bp.maps == c.maps && bp.unmaps == c.unmaps && bp.completions == 1);
    assert(calls == expected_calls && transferred == c.done);
    for (unsigned int i = 0; i < calls; ++i) {
        const uint32_t consumed = i * CHUNK;
        assert(consumed < c.amount);
        assert(read_offsets[i] == first_offset + consumed);
        assert(read_lengths[i] == MIN(c.amount - consumed, CHUNK));
    }
    assert(guarded[0] == 0xa5 && guarded[MEDIUM + 1] == 0xa5);
    for (uint32_t i = 0; i < c.done; ++i) {
        assert(guarded[i + 1] == expected_byte(first_offset + i));
    }
    for (uint32_t i = c.done; i < MEDIUM; ++i) assert(guarded[i + 1] == 0xa5);
    for (uint32_t i = 0; i < MEDIUM; ++i) assert(backing[i] == expected_byte(i));
    ++checks;
}

int main(void) {
    for (uint32_t i = 0; i < MEDIUM; ++i) backing[i] = expected_byte(i);

    /* Each requested length crosses at most the ordinary transport size
     * and fits the synthetic buffer. All byte counts must be exact. */
    const uint32_t sizes[] = {1, 511, 512, 513, 1023, 1024, 1025, 1535, 1536,
                             1537, 4095, 4096, 4097, MEDIUM};
    for (size_t i = 0; i < sizeof(sizes) / sizeof(sizes[0]); ++i) {
        test((struct scenario){.sector=512, .count=sizes[i], .read=1,
             .amount=sizes[i], .done=sizes[i], .maps=1, .unmaps=1});
    }
    for (int sector = 512; sector <= 4096; sector *= 2) {
        test((struct scenario){.sector=sector, .block=1, .count=1025, .read=1,
             .amount=1025, .done=1025, .maps=1, .unmaps=1});
        test((struct scenario){.sector=sector, .block=MEDIUM/sector-1,
             .count=(uint32_t)sector+1, .read=1, .amount=(uint32_t)sector,
             .done=(uint32_t)sector, .maps=1, .unmaps=1});
        test((struct scenario){.sector=sector, .block=MEDIUM/sector, .count=513, .read=1});
    }
    test((struct scenario){.sector=512, .count=0, .read=1});
    test((struct scenario){.sector=512, .block=17, .count=1, .read=1,
         .expected_error=EINVAL});
    test((struct scenario){.sector=512, .block=-1, .count=1, .read=1,
         .expected_error=EINVAL});
    test((struct scenario){.sector=512, .block=INT64_MAX, .count=1, .read=1,
         .expected_error=EINVAL});
    const int bad_sectors[] = {0, 511, 513, 8192};
    for (size_t i = 0; i < sizeof(bad_sectors) / sizeof(bad_sectors[0]); ++i) {
        test((struct scenario){.sector=bad_sectors[i], .count=1, .read=1,
             .expected_error=EINVAL});
    }
    test((struct scenario){.sector=512, .count=512, .expected_error=EROFS});

    /* Inject a normal transport I/O failure at each chunk. Already read
     * bytes remain intact; all unread bytes and guards remain untouched. */
    for (unsigned int fail = 1; fail <= 4; ++fail) {
        test((struct scenario){.sector=512, .block=1, .count=1537, .read=1,
             .fail_at=fail, .amount=1537, .done=(fail-1)*CHUNK,
             .expected_error=EIO, .maps=1, .unmaps=1});
    }
    test((struct scenario){.sector=512, .block=15, .count=1024, .read=1,
         .fail_at=1, .amount=512, .expected_error=EIO, .maps=1, .unmaps=1});
    test((struct scenario){.sector=512, .count=1025, .read=1,
         .map_error=ENOMEM, .expected_error=ENOMEM, .maps=1});
    test((struct scenario){.sector=512, .count=1025, .read=1,
         .unmap_error=EFAULT, .amount=1025, .done=1025, .expected_error=EFAULT,
         .maps=1, .unmaps=1});
    test((struct scenario){.sector=512, .count=1025, .read=1,
         .unmap_error=EFAULT, .fail_at=2, .amount=1025, .done=CHUNK,
         .expected_error=EIO, .maps=1, .unmaps=1});

    /* The helper's zero-length and invalid offset requests do not start
     * a transport read. Keep these checks separate from the strategy. */
    reset_io();
    uint32_t done = UINT32_MAX;
    assert(!mdev_host_read(0, guarded + 1, 0, &done) && !done && !calls);
    done = UINT32_MAX;
    assert(mdev_host_read(0, NULL, 1, &done) == EINVAL && !done && !calls);
    done = UINT32_MAX;
    assert(mdev_host_read(UINT64_MAX, guarded + 1, 1, &done) == EINVAL &&
           !done && !calls);
    printf("PASS: %u exact synthetic buffer strategy cases; chunk lengths, EOF residuals, "
           "error ordering, immutable data and single completion\n", checks);
    puts("PASS: three direct read-helper boundary cases");
    return 0;
}
