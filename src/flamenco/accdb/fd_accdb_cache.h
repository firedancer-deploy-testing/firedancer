#ifndef HEADER_fd_src_flamenco_accdb_fd_accdb_cache_h
#define HEADER_fd_src_flamenco_accdb_fd_accdb_cache_h

#include "../../util/fd_util_base.h"
#include "../../ballet/txn/fd_txn.h"
#include "../../util/bits/fd_bits.h"

/* fd_accdb_cache.h provides a static algorithm for determining, given a
   fixed size cache_footprint specified by an operator, how to allocate
   that footprint into various account size classes to maximize expected
   cache hit while executing.

   The cache has 8 size classes (to fit in a single cache line) with a
   x4 geometric progression:

     Class 0: 0-128 B      (slot: 192 B)
     Class 1: 129-512 B    (slot: 576 B)
     Class 2: 513-2 KiB    (slot: 2,112 B)
     Class 3: 2K-8 KiB     (slot: 8,256 B)
     Class 4: 8K-32 KiB    (slot: 32,832 B)
     Class 5: 32K-128 KiB  (slot: 131,136 B)
     Class 6: 128K-1 MiB   (slot: 1,048,640 B)
     Class 7: 1M-10 MiB    (slot: 10,485,824 B)

   Each slot has 64 bytes of fixed metadata overhead
   (sizeof(fd_accdb_cache_line_t)) on top of the max data capacity
   for its class.  Slot sizes are 8-byte aligned.

   The allocation algorithm maximizes expected cache hit rate by
   distributing budget proportional to access density (observed accesses
   per byte of cache consumed), derived from empirical mainnet replay.
   Classes are capped at estimated population maximums to avoid
   over-provisioning. */

#define FD_ACCDB_CACHE_CLASS_CNT    (8UL)
#define FD_ACCDB_CACHE_META_SZ     (64UL)

/* Per-class line count ceiling.  The acc cache index packs (class, line)
   into 32 bits as 3 bits of class and FD_ACCDB_CACHE_LINE_BITS bits of
   line index (see FD_ACCDB_ACC_CIDX_* in fd_accdb_private.h).  A class
   may not be sized larger than FD_ACCDB_CACHE_LINE_MAX slots, or two
   distinct lines would pack to the same cidx and reads would alias. */

#define FD_ACCDB_CACHE_LINE_BITS    (29)
#define FD_ACCDB_CACHE_LINE_MAX     (1UL<<FD_ACCDB_CACHE_LINE_BITS)

/* Maximum accounts a single acquire may request.
   FD_ACCDB_MAX_TX_ACCOUNT_LOCKS mirrors the mainnet per-transaction
   account-lock limit.  FD_ACCDB_MAX_TXN_PER_ACQUIRE mirrors
   FD_PACK_MAX_TXN_PER_BUNDLE, a bundle coalesces up to that many
   transactions into one acquire. */
#define FD_ACCDB_MAX_TX_ACCOUNT_LOCKS (MAX_TX_ACCOUNT_LOCKS)
#define FD_ACCDB_MAX_TXN_PER_ACQUIRE  (5UL)
#define FD_ACCDB_MAX_ACQUIRE_CNT      (FD_ACCDB_MAX_TXN_PER_ACQUIRE*FD_ACCDB_MAX_TX_ACCOUNT_LOCKS)

/* min_reserved is the minimum number of slots reserved per class so a
   worst-case acquire always fits (otherwise the acquiring tile would
   spin in res_take forever).  Per pubkey, fd_accdb_acquire_a may
   reserve in any one class a read line (the account's own class) and
   a programdata placeholder (every class, refunded by acquire_b), and
   in the staging class only a staging line for each writable account.
   So a class needs 2 lines per acquirable account: that is
   min_reserved, for a transaction or for a bundle of
   FD_ACCDB_MAX_TXN_PER_ACQUIRE transactions acquired at once.  See
   fd_accdb_cache_min_reserved_tbl for how the loaded accounts data
   size limit lowers that for the largest class. */

#define FD_ACCDB_CACHE_MIN_RESERVED_TXN    (2UL*FD_ACCDB_MAX_TX_ACCOUNT_LOCKS)
#define FD_ACCDB_CACHE_MIN_RESERVED_BUNDLE (2UL*FD_ACCDB_MAX_ACQUIRE_CNT)

/* Every writable account's working copy is a line of the largest
   class, since a write may grow it to FD_RUNTIME_ACC_SZ_MAX. */
#define FD_ACCDB_CACHE_STAGING_CLASS   (FD_ACCDB_CACHE_CLASS_CNT-1UL)

#define FD_ACCDB_CACHE_LOADED_DATA_MAX (64UL<<20) /* mirrors FD_VM_LOADED_ACCOUNTS_DATA_SIZE_LIMIT */

FD_FN_CONST static inline ulong
fd_accdb_cache_default_min_reserved( int bundle_enabled ) {
  return bundle_enabled ? FD_ACCDB_CACHE_MIN_RESERVED_BUNDLE : FD_ACCDB_CACHE_MIN_RESERVED_TXN;
}

static const ulong fd_accdb_cache_slot_sz[ FD_ACCDB_CACHE_CLASS_CNT ] = {
  128UL+FD_ACCDB_CACHE_META_SZ,      /* class 0: 0-128 B     */
  512UL+FD_ACCDB_CACHE_META_SZ,      /* class 1: 129-512 B   */
  2048UL+FD_ACCDB_CACHE_META_SZ,     /* class 2: 513-2 KiB   */
  8192UL+FD_ACCDB_CACHE_META_SZ,     /* class 3: 2K-8 KiB    */
  32768UL+FD_ACCDB_CACHE_META_SZ,    /* class 4: 8K-32 KiB   */
  131072UL+FD_ACCDB_CACHE_META_SZ,   /* class 5: 32K-128 KiB */
  1048576UL+FD_ACCDB_CACHE_META_SZ,  /* class 6: 128K-1 MiB  */
  10485760UL+FD_ACCDB_CACHE_META_SZ, /* class 7: 1M-10 MiB   */
};

/* fd_accdb_cache_min_reserved_tbl fills tbl[c] with the fewest lines
   class c needs so one worst-case acquire of min_reserved/2 accounts
   always fits.  A transaction loads at most FD_ACCDB_CACHE_LOADED_DATA_MAX
   bytes, programdata included, so an acquire of txn_cnt transactions
   loads at most txn_cnt*(limit/smallest account of the class) accounts
   of class c; the read lines and placeholders of class c are bounded
   by that as well as by min_reserved.  Only the largest class is
   affected: 64 MiB holds 63 accounts of over 1 MiB, so a transaction
   needs 63 and a bundle 315 there, plus one staging line per account.
   Bundles disabled: 192 for classes 0..6 and 96+63 = 159 for class 7
   (~1.77 GiB); enabled: 960 and 480+315 = 795 (~8.86 GiB). */

static inline void
fd_accdb_cache_min_reserved_tbl( ulong min_reserved,
                                 ulong tbl[ FD_ACCDB_CACHE_CLASS_CNT ] ) {
  ulong acct_max = (min_reserved+1UL)/2UL;
  ulong txn_cnt  = (acct_max+FD_ACCDB_MAX_TX_ACCOUNT_LOCKS-1UL)/FD_ACCDB_MAX_TX_ACCOUNT_LOCKS;
  for( ulong c=0UL; c<FD_ACCDB_CACHE_CLASS_CNT; c++ ) {
    ulong min_data_sz = c ? fd_accdb_cache_slot_sz[ c-1UL ]-FD_ACCDB_CACHE_META_SZ+1UL : 1UL;
    ulong loadable    = txn_cnt*(FD_ACCDB_CACHE_LOADED_DATA_MAX/min_data_sz);
    tbl[ c ] = fd_ulong_min( min_reserved, loadable ) + fd_ulong_if( c==FD_ACCDB_CACHE_STAGING_CLASS, acct_max, 0UL );
  }
}

/* fd_accdb_cache_class_cnt computes the number of slots to allocate for
   each of the 8 size classes, given a total cache memory budget.

   The cache and staging pools are unified: class 7 slots serve double
   duty as both cache entries for large accounts and as 10 MiB staging
   buffers for writable accounts.  On commit, data is copied into a
   smaller cache slot when it fits, releasing the staging slot; large
   accounts retain the class 7 staging slot as their cache entry.

   cache_footprint is the total memory budget in bytes.

   class_cnt is populated with the slot count for each class on return.
   The sum of class_cnt[c]*slot_sz[c] will not exceed cache_footprint.

   Every class gets at least min_reserved entries, guaranteeing a
   worst-case batch can execute fully in memory regardless of account
   size mix.  See the min_reserved comment block above for the
   derivation (currently 288 per concurrently-live transaction).
   Returns 0 if the budget is too small for these minimums, or 1 on
   success.

   The algorithm:
   1) Reserves min_reserved of each class off the top.
   2) Tops up classes toward working-set targets, subject to the
      remaining budget and estimated population maximums.
   3) Iteratively allocates remaining budget proportional to access
      density weights derived from mainnet replay data, redistributing
      surplus when a class reaches its population maximum.
   4) Distributes excess beyond the population maximums by density,
      capped at FD_ACCDB_CACHE_LINE_MAX slots per class.
   5) Spends integer-division slack on additional slots that fit. */

int
fd_accdb_cache_class_cnt( ulong   cache_footprint,
                          ulong   min_reserved,
                          ulong * class_cnt );

ulong
fd_accdb_cache_class( ulong data_sz );

#endif /* HEADER_fd_src_flamenco_accdb_fd_accdb_cache_h */
