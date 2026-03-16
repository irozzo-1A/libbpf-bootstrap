// Description: eBPF program to monitor user-space mutex lock/unlock events
// using uprobes on pthread_mutex_lock, pthread_mutex_unlock, and
// pthread_mutex_init.
//
// This is heavily based on:
// https://github.com/goldshtn/linux-tracing-workshop/blob/master/lockstat.py
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>

char LICENSE[] SEC("license") = "Dual BSD/GPL";

inline unsigned int bpf_log2(unsigned int v)
{
  unsigned int r;
  unsigned int shift;

  r = (v > 0xFFFF) << 4; v >>= r;
  shift = (v > 0xFF) << 3; v >>= shift; r |= shift;
  shift = (v > 0xF) << 2; v >>= shift; r |= shift;
  shift = (v > 0x3) << 1; v >>= shift; r |= shift;
  r |= (v >> 1);
  return r;
}

inline unsigned int bpf_log2l(unsigned long v)
{
  unsigned int hi = v >> 32;
  if (hi)
    return bpf_log2(hi) + 32 + 1;
  else
    return bpf_log2(v) + 1;
}

struct thread_mutex_key_t {
    u32 tid;
    u64 mtx;
    int lock_stack_id;
};

struct thread_mutex_val_t {
    u64 wait_time_ns;
    u64 lock_time_ns;
    u64 enter_count;
};

struct mutex_timestamp_t {
    u64 mtx;
    u64 timestamp;
};

struct mutex_lock_time_key_t {
    u32 tid;
    u64 mtx;
};

struct mutex_lock_time_val_t {
    u64 timestamp;
    int stack_id;
};

// Mutex to the stack id which initialized that mutex
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __type(key, u64);
    __type(value, int);
    __uint(max_entries, 10000);
} init_stacks SEC(".maps");

// Main info database about mutex and thread pairs
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __type(key, struct thread_mutex_key_t);
    __type(value, struct thread_mutex_val_t);
    __uint(max_entries, 10000);
} locks SEC(".maps");

// Pid to the mutex address and timestamp of when the wait started
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __type(key, u32);
    __type(value, struct mutex_timestamp_t);
    __uint(max_entries, 10000);
} lock_start SEC(".maps");

// Pid and mutex address to the timestamp of when the wait ended (mutex acquired) and the stack id
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __type(key, struct mutex_lock_time_key_t);
    __type(value, struct mutex_lock_time_val_t);
    __uint(max_entries, 10000);
} lock_end SEC(".maps");

// Histogram of wait times
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __type(key, u32);
    __type(value, u64);
    __uint(max_entries, 64);
} mutex_wait_hist SEC(".maps");

// Histogram of hold times
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __type(key, u32);
    __type(value, u64);
    __uint(max_entries, 64);
} mutex_lock_hist SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_STACK_TRACE);
    __uint(key_size, sizeof(u32));
    __uint(value_size, sizeof(u64));
    __uint(max_entries, 4096);
} stacks SEC(".maps");

SEC("uprobe")
int probe_mutex_lock(struct pt_regs *ctx)
{
    u64 now = bpf_ktime_get_ns();
    u32 pid = bpf_get_current_pid_tgid();
    struct mutex_timestamp_t val = {};
    val.mtx = PT_REGS_PARM1(ctx);
    val.timestamp = now;
    bpf_map_update_elem(&lock_start, &pid, &val, BPF_ANY);
    return 0;
}

SEC("uretprobe")
int probe_mutex_lock_return(struct pt_regs *ctx)
{
    u64 now = bpf_ktime_get_ns();

    u32 pid = bpf_get_current_pid_tgid();
    bpf_printk("probe_mutex_lock_return: pid=%d\n", pid);
    struct mutex_timestamp_t *entry = bpf_map_lookup_elem(&lock_start, &pid);
    if (entry == 0)
        return 0;   // Missed the entry

    u64 wait_time = now - entry->timestamp;
    int stack_id = bpf_get_stackid(ctx, &stacks, BPF_F_REUSE_STACKID | BPF_F_USER_STACK);

    // If pthread_mutex_lock() returned 0, we have the lock
    if (PT_REGS_RC(ctx) == 0) {
        // Record the lock acquisition timestamp so that we can read it when unlocking
        struct mutex_lock_time_key_t key = {};
        key.mtx = entry->mtx;
        key.tid = pid;
        struct mutex_lock_time_val_t val = {};
        val.timestamp = now;
        val.stack_id = stack_id;
        bpf_map_update_elem(&lock_end, &key, &val, BPF_ANY);
    }

    // Record the wait time for this mutex-tid-stack combination even if locking failed
    struct thread_mutex_key_t tm_key = {};
    tm_key.mtx = entry->mtx;
    tm_key.tid = pid;
    tm_key.lock_stack_id = stack_id;
    struct thread_mutex_val_t *existing_tm_val, new_tm_val = {};
    
    existing_tm_val = bpf_map_lookup_elem(&locks, &tm_key);
    if (existing_tm_val) {
        // Entry exists, update it
        existing_tm_val->wait_time_ns += wait_time;
        if (PT_REGS_RC(ctx) == 0) {
            existing_tm_val->enter_count += 1;
        }
    } else {
        // Entry doesn't exist, create new one
        new_tm_val.wait_time_ns = wait_time;
        new_tm_val.lock_time_ns = 0;
        new_tm_val.enter_count = (PT_REGS_RC(ctx) == 0) ? 1 : 0;
        bpf_map_update_elem(&locks, &tm_key, &new_tm_val, BPF_NOEXIST);
    }

    u32 mtx_slot = bpf_log2(wait_time / 1000);
    if (mtx_slot < 64) {
        u64 *count = bpf_map_lookup_elem(&mutex_wait_hist, &mtx_slot);
        if (count) {
            (*count)++;
        }
    }

    bpf_map_delete_elem(&lock_start, &pid);

    return 0;
}

SEC("uprobe")
int probe_mutex_unlock(struct pt_regs *ctx)
{
    u64 now = bpf_ktime_get_ns();
    u64 mtx = PT_REGS_PARM1(ctx);
    u32 pid = bpf_get_current_pid_tgid();
    bpf_printk("probe_mutex_unlock: pid=%d\n", pid);
    struct mutex_lock_time_key_t lock_key = {};
    lock_key.mtx = mtx;
    lock_key.tid = pid;
    struct mutex_lock_time_val_t *lock_val = bpf_map_lookup_elem(&lock_end, &lock_key);
    if (lock_val == 0)
        return 0;   // Missed the lock of this mutex

    u64 hold_time = now - lock_val->timestamp;

    struct thread_mutex_key_t tm_key = {};
    tm_key.mtx = mtx;
    tm_key.tid = pid;
    tm_key.lock_stack_id = lock_val->stack_id;
    struct thread_mutex_val_t *existing_tm_val = bpf_map_lookup_elem(&locks, &tm_key);
    if (existing_tm_val == 0)
        return 0;   // Couldn't find this record
    existing_tm_val->lock_time_ns += hold_time;

    u32 slot = bpf_log2(hold_time / 1000);
    if (slot < 64) {
        u64 *count = bpf_map_lookup_elem(&mutex_lock_hist, &slot);
        if (count) {
            (*count)++;
        }
    }

    bpf_map_delete_elem(&lock_end, &lock_key);

    return 0;
}

SEC("uprobe")
int probe_mutex_init(struct pt_regs *ctx)
{
    int stack_id = bpf_get_stackid(ctx, &stacks, BPF_F_REUSE_STACKID | BPF_F_USER_STACK);
    bpf_printk("probe_mutex_init: stack_id=%d\n", stack_id);
    u64 mutex_addr = PT_REGS_PARM1(ctx);
    bpf_map_update_elem(&init_stacks, &mutex_addr, &stack_id, BPF_ANY);
    return 0;
}

// --- pthread_rwlock_* probes (std::shared_mutex on Linux) ---

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __type(key, u32);
    __type(value, u64);
    __uint(max_entries, 64);
} rwlock_read_wait_hist SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __type(key, u32);
    __type(value, u64);
    __uint(max_entries, 64);
} rwlock_write_wait_hist SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __type(key, u32);
    __type(value, u64);
    __uint(max_entries, 64);
} rwlock_hold_hist SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __type(key, struct thread_mutex_key_t);
    __type(value, struct thread_mutex_val_t);
    __uint(max_entries, 10000);
} rwlocks SEC(".maps");

SEC("uprobe")
int probe_rwlock_rdlock(struct pt_regs *ctx)
{
    u64 now = bpf_ktime_get_ns();
    u32 pid = bpf_get_current_pid_tgid();
    struct mutex_timestamp_t val = {};
    val.mtx = PT_REGS_PARM1(ctx);
    val.timestamp = now;
    bpf_map_update_elem(&lock_start, &pid, &val, BPF_ANY);
    return 0;
}

SEC("uretprobe")
int probe_rwlock_rdlock_return(struct pt_regs *ctx)
{
    u64 now = bpf_ktime_get_ns();
    u32 pid = bpf_get_current_pid_tgid();
    struct mutex_timestamp_t *entry = bpf_map_lookup_elem(&lock_start, &pid);
    if (entry == 0)
        return 0;

    u64 wait_time = now - entry->timestamp;
    int stack_id = bpf_get_stackid(ctx, &stacks, BPF_F_REUSE_STACKID | BPF_F_USER_STACK);

    if (PT_REGS_RC(ctx) == 0) {
        struct mutex_lock_time_key_t key = {};
        key.mtx = entry->mtx;
        key.tid = pid;
        struct mutex_lock_time_val_t val = {};
        val.timestamp = now;
        val.stack_id = stack_id;
        bpf_map_update_elem(&lock_end, &key, &val, BPF_ANY);
    }

    struct thread_mutex_key_t tm_key = {};
    tm_key.mtx = entry->mtx;
    tm_key.tid = pid;
    tm_key.lock_stack_id = stack_id;
    struct thread_mutex_val_t *existing_tm_val, new_tm_val = {};

    existing_tm_val = bpf_map_lookup_elem(&rwlocks, &tm_key);
    if (existing_tm_val) {
        existing_tm_val->wait_time_ns += wait_time;
        if (PT_REGS_RC(ctx) == 0)
            existing_tm_val->enter_count += 1;
    } else {
        new_tm_val.wait_time_ns = wait_time;
        new_tm_val.lock_time_ns = 0;
        new_tm_val.enter_count = (PT_REGS_RC(ctx) == 0) ? 1 : 0;
        bpf_map_update_elem(&rwlocks, &tm_key, &new_tm_val, BPF_NOEXIST);
    }

    u32 slot = bpf_log2(wait_time / 1000);
    if (slot < 64) {
        u64 *count = bpf_map_lookup_elem(&rwlock_read_wait_hist, &slot);
        if (count)
            (*count)++;
    }

    bpf_map_delete_elem(&lock_start, &pid);
    return 0;
}

SEC("uprobe")
int probe_rwlock_wrlock(struct pt_regs *ctx)
{
    u64 now = bpf_ktime_get_ns();
    u32 pid = bpf_get_current_pid_tgid();
    struct mutex_timestamp_t val = {};
    val.mtx = PT_REGS_PARM1(ctx);
    val.timestamp = now;
    bpf_map_update_elem(&lock_start, &pid, &val, BPF_ANY);
    return 0;
}

SEC("uretprobe")
int probe_rwlock_wrlock_return(struct pt_regs *ctx)
{
    u64 now = bpf_ktime_get_ns();
    u32 pid = bpf_get_current_pid_tgid();
    struct mutex_timestamp_t *entry = bpf_map_lookup_elem(&lock_start, &pid);
    if (entry == 0)
        return 0;

    u64 wait_time = now - entry->timestamp;
    int stack_id = bpf_get_stackid(ctx, &stacks, BPF_F_REUSE_STACKID | BPF_F_USER_STACK);

    if (PT_REGS_RC(ctx) == 0) {
        struct mutex_lock_time_key_t key = {};
        key.mtx = entry->mtx;
        key.tid = pid;
        struct mutex_lock_time_val_t val = {};
        val.timestamp = now;
        val.stack_id = stack_id;
        bpf_map_update_elem(&lock_end, &key, &val, BPF_ANY);
    }

    struct thread_mutex_key_t tm_key = {};
    tm_key.mtx = entry->mtx;
    tm_key.tid = pid;
    tm_key.lock_stack_id = stack_id;
    struct thread_mutex_val_t *existing_tm_val, new_tm_val = {};

    existing_tm_val = bpf_map_lookup_elem(&rwlocks, &tm_key);
    if (existing_tm_val) {
        existing_tm_val->wait_time_ns += wait_time;
        if (PT_REGS_RC(ctx) == 0)
            existing_tm_val->enter_count += 1;
    } else {
        new_tm_val.wait_time_ns = wait_time;
        new_tm_val.lock_time_ns = 0;
        new_tm_val.enter_count = (PT_REGS_RC(ctx) == 0) ? 1 : 0;
        bpf_map_update_elem(&rwlocks, &tm_key, &new_tm_val, BPF_NOEXIST);
    }

    u32 slot = bpf_log2(wait_time / 1000);
    if (slot < 64) {
        u64 *count = bpf_map_lookup_elem(&rwlock_write_wait_hist, &slot);
        if (count)
            (*count)++;
    }

    bpf_map_delete_elem(&lock_start, &pid);
    return 0;
}

SEC("uprobe")
int probe_rwlock_unlock(struct pt_regs *ctx)
{
    u64 now = bpf_ktime_get_ns();
    u64 mtx = PT_REGS_PARM1(ctx);
    u32 pid = bpf_get_current_pid_tgid();

    struct mutex_lock_time_key_t lock_key = {};
    lock_key.mtx = mtx;
    lock_key.tid = pid;
    struct mutex_lock_time_val_t *lock_val = bpf_map_lookup_elem(&lock_end, &lock_key);
    if (lock_val == 0)
        return 0;

    u64 hold_time = now - lock_val->timestamp;

    struct thread_mutex_key_t tm_key = {};
    tm_key.mtx = mtx;
    tm_key.tid = pid;
    tm_key.lock_stack_id = lock_val->stack_id;
    struct thread_mutex_val_t *existing_tm_val = bpf_map_lookup_elem(&rwlocks, &tm_key);
    if (existing_tm_val == 0)
        return 0;
    existing_tm_val->lock_time_ns += hold_time;

    u32 slot = bpf_log2(hold_time / 1000);
    if (slot < 64) {
        u64 *count = bpf_map_lookup_elem(&rwlock_hold_hist, &slot);
        if (count)
            (*count)++;
    }

    bpf_map_delete_elem(&lock_end, &lock_key);
    return 0;
}
