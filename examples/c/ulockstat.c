// SPDX-License-Identifier: (LGPL-2.1 OR BSD-2-Clause)
/* Copyright (c) 2024 Facebook */
//
// This is heavily based on:
// https://github.com/goldshtn/linux-tracing-workshop/blob/master/lockstat.py
#include <assert.h>
#include <argp.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <sys/resource.h>
#include <bpf/libbpf.h>
#include <bpf/bpf.h>
#include "blazesym.h"
#include "ulockstat.skel.h"

static struct env {
	bool verbose;
	pid_t target_pid;
	int interval;
} env;

const char *argp_program_version = "ulockstat 0.1";
const char *argp_program_bug_address = "<bpf@vger.kernel.org>";
const char argp_program_doc[] = "User-space mutex lock statistics tool.\n"
				"\n"
				"It traces pthread mutex operations and shows lock contention\n"
				"statistics including wait times, hold times, and stack traces.\n"
				"\n"
				"USAGE: ./ulockstat -p <pid> [-i <interval>] [-v]\n";

static const struct argp_option opts[] = {
	{ "verbose", 'v', NULL, 0, "Verbose debug output" },
	{ "pid", 'p', "PID", 0, "Target process ID to trace" },
	{ "interval", 'i', "SECONDS", 0, "Reporting interval in seconds (default: 5)" },
	{},
};

static error_t parse_arg(int key, char *arg, struct argp_state* state)
{
	switch (key) {
	case 'v':
		env.verbose = true;
		break;
	case 'p':
		errno = 0;
		env.target_pid = strtol(arg, NULL, 10);
		if (errno || env.target_pid <= 0) {
			fprintf(stderr, "Invalid PID: %s\n", arg);
			argp_usage(state);
		}
		break;
	case 'i':
		errno = 0;
		env.interval = strtol(arg, NULL, 10);
		if (errno || env.interval <= 0) {
			fprintf(stderr, "Invalid interval: %s\n", arg);
			argp_usage(state);
		}
		break;
	case ARGP_KEY_ARG:
		argp_usage(state);
		break;
	default:
		return ARGP_ERR_UNKNOWN;
	}
	return 0;
}

static const struct argp argp = {
	.options = opts,
	.parser = parse_arg,
	.doc = argp_program_doc,
};

static int libbpf_print_fn(enum libbpf_print_level level, const char *format, va_list args)
{
	if (level == LIBBPF_DEBUG && !env.verbose)
		return 0;
	return vfprintf(stderr, format, args);
}

static volatile bool exiting = false;

static void sig_handler(int sig)
{
	exiting = true;
}

/* Data structures matching the BPF program */
struct thread_mutex_key_t {
	__u32 tid;
	__u64 mtx;
	int lock_stack_id;
};

struct thread_mutex_val_t {
	__u64 wait_time_ns;
	__u64 lock_time_ns;
	__u64 enter_count;
};

struct mutex_timestamp_t {
	__u64 mtx;
	__u64 timestamp;
};

struct mutex_lock_time_key_t {
	__u32 tid;
	__u64 mtx;
};

struct mutex_lock_time_val_t {
	__u64 timestamp;
	int stack_id;
};

/* Helper function to print histogram */
static void print_histogram(const char *name, int map_fd, int max_entries)
{
	__u64 values[64] = {};
	__u32 key;
	__u64 total = 0;
	int i;

	printf("\n%s:\n", name);
	printf("     value (us) ------------- Distribution ------------- count\n");

	/* Read all histogram values */
	for (i = 0; i < max_entries; i++) {
		key = i;
		if (bpf_map_lookup_elem(map_fd, &key, &values[i]) == 0) {
			total += values[i];
		}
	}

	if (total == 0) {
		printf("     <no data>\n");
		return;
	}

	/* Print histogram */
	for (i = 0; i < max_entries; i++) {
		if (values[i] == 0)
			continue;

		__u64 start = (1ULL << i); /* Convert to microseconds */
		__u64 end = (1ULL << (i + 1));
		int stars = (values[i] * 40) / total;

		printf("%8llu -> %-8llu : %-8llu |", start, end, values[i]);
		for (int j = 0; j < stars; j++)
			printf("*");
		printf("\n");
	}
}

static struct blaze_symbolizer *symbolizer = NULL;

static void print_frame(const char *name, uintptr_t input_addr, uintptr_t addr, uint64_t offset, const blaze_symbolize_code_info* code_info)
{
	/* If we have an input address  we have a new symbol. */
	if (input_addr != 0) {
		printf("%016lx: %s @ 0x%lx+0x%lx", input_addr, name, addr, offset);
		if (code_info != NULL && code_info->dir != NULL && code_info->file != NULL) {
			printf(" %s/%s:%u\n", code_info->dir, code_info->file, code_info->line);
		} else if (code_info != NULL && code_info->file != NULL) {
			printf(" %s:%u\n", code_info->file, code_info->line);
		} else {
			printf("\n");
		}
	} else {
		printf("%16s  %s", "", name);
		if (code_info != NULL && code_info->dir != NULL && code_info->file != NULL) {
			printf("@ %s/%s:%u [inlined]\n", code_info->dir, code_info->file, code_info->line);
		} else if (code_info != NULL && code_info->file != NULL) {
			printf("@ %s:%u [inlined]\n", code_info->file, code_info->line);
		} else {
			printf("[inlined]\n");
		}
	}
}

static void show_stack_trace(__u64 *stack, int stack_sz, pid_t pid)
{
	const struct blaze_symbolize_inlined_fn* inlined;
	const struct blaze_syms *syms;
	const struct blaze_sym *sym;
	int i, j;

	assert(sizeof(uintptr_t) == sizeof(uint64_t));

	if (pid) {
		struct blaze_symbolize_src_process src = {
			.type_size = sizeof(src),
			.pid = pid,
		};

		syms = blaze_symbolize_process_abs_addrs(symbolizer, &src, (const uintptr_t *)stack, stack_sz);
		printf("symboolize src process syms: %p\n", syms);
	} else {
		struct blaze_symbolize_src_kernel src = {
			.type_size = sizeof(src),
		};

		syms = blaze_symbolize_kernel_abs_addrs(symbolizer, &src, (const uintptr_t *)stack, stack_sz);
	}

	if (!syms) {
		printf("  failed to symbolize addresses: %s\n", blaze_err_str(blaze_err_last()));
		return;
	}

	for (i = 0; i < stack_sz; i++) {
		if (!syms || syms->cnt <= i || syms->syms[i].name == NULL) {
			printf("%016llx: <no-symbol>\n", stack[i]);
			continue;
		}

		sym = &syms->syms[i];
		print_frame(sym->name, stack[i], sym->addr, sym->offset, &sym->code_info);

		for (j = 0; j < sym->inlined_cnt; j++) {
			inlined = &sym->inlined[j];
			print_frame(inlined->name, 0, 0, 0, &inlined->code_info);
		}
	}

	blaze_syms_free(syms);
}

/* Simple symbol resolution - in a real implementation you'd want to use
 * a proper symbolizer like blazesym or addr2line
 */
static void print_stack_trace(int stack_fd, int stack_id, pid_t pid)
{
	__u64 stack[127]; /* Max stack depth */
	__u32 key = stack_id;

	if (bpf_map_lookup_elem(stack_fd, &key, stack) != 0) {
		printf("\t\t<no stack trace>\n");
		return;
	}
	// Count actual stack trace length (non-zero addresses)
	int i;
	for (i = 0; i < 127 && stack[i] != 0; i++) {
	}

	show_stack_trace(stack, i, pid);
}

/* Print mutex statistics */
static void print_stats(struct ulockstat_bpf *skel, pid_t target_pid)
{
	struct thread_mutex_key_t *keys = NULL;
	struct thread_mutex_val_t *values = NULL;
	__u64 *init_mutexes = NULL;
	int *init_stacks = NULL;
	__u64 init_stack_key, init_stack_next_key;
	struct thread_mutex_key_t lock_key, lock_key_next;
	int err;

	printf("\n=== Mutex Lock Statistics (PID: %d) ===\n", target_pid);

	/* Print initialization stacks */
	printf("\nMutex Initialization Stacks:\n");
	init_stack_key = 0;
	while (bpf_map_get_next_key(bpf_map__fd(skel->maps.init_stacks), &init_stack_key, &init_stack_next_key) == 0 && !exiting) {
		__u64 mutex_addr = init_stack_next_key;
		int stack_id;
		
		if (bpf_map_lookup_elem(bpf_map__fd(skel->maps.init_stacks), &mutex_addr, &stack_id) == 0) {
			printf("init stack for mutex %llx (stack_id: %d)\n", mutex_addr, stack_id);
			print_stack_trace(bpf_map__fd(skel->maps.stacks), stack_id, target_pid);
			printf("\n");
		}
		init_stack_key = init_stack_next_key;
	}

	/* Print lock statistics grouped by thread */
	printf("\nThread Lock Statistics:\n");
	while (bpf_map_get_next_key(bpf_map__fd(skel->maps.locks), &lock_key, &lock_key_next) == 0 && !exiting) {
		struct thread_mutex_val_t lock_val;
		
		if (bpf_map_lookup_elem(bpf_map__fd(skel->maps.locks), &lock_key_next, &lock_val) == 0) {
			printf("thread %u\n", lock_key.tid);
			
			/* Find mutex description */
			char mutex_desc[64];
			printf("lock_key.mtx: %llx\n", lock_key.mtx);
			snprintf(mutex_desc, sizeof(mutex_desc), "#%d", lock_key.lock_stack_id);
			
			printf("\tmutex %s ::: wait time %.2fus ::: hold time %.2fus ::: enter count %llu\n",
			       mutex_desc,
			       lock_val.wait_time_ns / 1000.0,
			       lock_val.lock_time_ns / 1000.0,
			       lock_val.enter_count);
			
			print_stack_trace(bpf_map__fd(skel->maps.stacks), lock_key.lock_stack_id, target_pid);
			printf("\n");
		}
		memcpy(&lock_key, &lock_key_next, sizeof(lock_key));
	}

	/* Print histograms */
	print_histogram("Mutex Wait Time Histogram", bpf_map__fd(skel->maps.mutex_wait_hist), 64);
	print_histogram("Mutex Hold Time Histogram", bpf_map__fd(skel->maps.mutex_lock_hist), 64);

	/* Print rwlock statistics */
	printf("\n=== RWLock Statistics (PID: %d) ===\n", target_pid);
	printf("\nThread RWLock Statistics:\n");
	memset(&lock_key, 0, sizeof(lock_key));
	while (bpf_map_get_next_key(bpf_map__fd(skel->maps.rwlocks), &lock_key, &lock_key_next) == 0 && !exiting) {
		struct thread_mutex_val_t lock_val;

		if (bpf_map_lookup_elem(bpf_map__fd(skel->maps.rwlocks), &lock_key_next, &lock_val) == 0) {
			printf("thread %u\n", lock_key_next.tid);

			char mutex_desc[64];
			snprintf(mutex_desc, sizeof(mutex_desc), "#%d", lock_key_next.lock_stack_id);

			printf("\trwlock %s (addr %llx) ::: wait time %.2fus ::: hold time %.2fus ::: enter count %llu\n",
			       mutex_desc,
			       lock_key_next.mtx,
			       lock_val.wait_time_ns / 1000.0,
			       lock_val.lock_time_ns / 1000.0,
			       lock_val.enter_count);

			print_stack_trace(bpf_map__fd(skel->maps.stacks), lock_key_next.lock_stack_id, target_pid);
			printf("\n");
		}
		memcpy(&lock_key, &lock_key_next, sizeof(lock_key));
	}

	print_histogram("RWLock Read Wait Time Histogram", bpf_map__fd(skel->maps.rwlock_read_wait_hist), 64);
	print_histogram("RWLock Write Wait Time Histogram", bpf_map__fd(skel->maps.rwlock_write_wait_hist), 64);
	print_histogram("RWLock Hold Time Histogram", bpf_map__fd(skel->maps.rwlock_hold_hist), 64);
}

/* Attach uprobes to pthread functions */
static int attach_uprobes(struct ulockstat_bpf *skel, pid_t target_pid)
{
	LIBBPF_OPTS(bpf_uprobe_opts, uprobe_opts);
	int err = 0;

	/* Try to attach to libpthread first, then libc */
	uprobe_opts.func_name = "pthread_mutex_init";
	uprobe_opts.retprobe = false;
	
	skel->links.probe_mutex_init = bpf_program__attach_uprobe_opts(
		skel->progs.probe_mutex_init, target_pid, "libpthread.so.0",
		0, &uprobe_opts);
	if (!skel->links.probe_mutex_init) {
		/* Try libc as fallback */
		skel->links.probe_mutex_init = bpf_program__attach_uprobe_opts(
			skel->progs.probe_mutex_init, target_pid, "libc.so.6",
			0, &uprobe_opts);
		if (!skel->links.probe_mutex_init) {
			fprintf(stderr, "Failed to attach uprobe for pthread_mutex_init\n");
			err = -1;
		}
	}

	uprobe_opts.func_name = "pthread_mutex_lock";
	uprobe_opts.retprobe = false;
	
	skel->links.probe_mutex_lock = bpf_program__attach_uprobe_opts(
		skel->progs.probe_mutex_lock, target_pid, "libpthread.so.0",
		0, &uprobe_opts);
	if (!skel->links.probe_mutex_lock) {
		skel->links.probe_mutex_lock = bpf_program__attach_uprobe_opts(
			skel->progs.probe_mutex_lock, target_pid, "libc.so.6",
			0, &uprobe_opts);
		if (!skel->links.probe_mutex_lock) {
			fprintf(stderr, "Failed to attach uprobe for pthread_mutex_lock\n");
			err = -1;
		}
	}

	uprobe_opts.func_name = "pthread_mutex_lock";
	uprobe_opts.retprobe = true;
	
	skel->links.probe_mutex_lock_return = bpf_program__attach_uprobe_opts(
		skel->progs.probe_mutex_lock_return, target_pid, "libpthread.so.0",
		0, &uprobe_opts);
	if (!skel->links.probe_mutex_lock_return) {
		skel->links.probe_mutex_lock_return = bpf_program__attach_uprobe_opts(
			skel->progs.probe_mutex_lock_return, target_pid, "libc.so.6",
			0, &uprobe_opts);
		if (!skel->links.probe_mutex_lock_return) {
			fprintf(stderr, "Failed to attach uretprobe for pthread_mutex_lock\n");
			err = -1;
		}
	}

	uprobe_opts.func_name = "pthread_mutex_unlock";
	uprobe_opts.retprobe = false;
	
	skel->links.probe_mutex_unlock = bpf_program__attach_uprobe_opts(
		skel->progs.probe_mutex_unlock, target_pid, "libpthread.so.0",
		0, &uprobe_opts);
	if (!skel->links.probe_mutex_unlock) {
		skel->links.probe_mutex_unlock = bpf_program__attach_uprobe_opts(
			skel->progs.probe_mutex_unlock, target_pid, "libc.so.6",
			0, &uprobe_opts);
		if (!skel->links.probe_mutex_unlock) {
			fprintf(stderr, "Failed to attach uprobe for pthread_mutex_unlock\n");
			err = -1;
		}
	}

	/* --- pthread_rwlock_* probes --- */

	uprobe_opts.func_name = "pthread_rwlock_rdlock";
	uprobe_opts.retprobe = false;
	skel->links.probe_rwlock_rdlock = bpf_program__attach_uprobe_opts(
		skel->progs.probe_rwlock_rdlock, target_pid, "libpthread.so.0",
		0, &uprobe_opts);
	if (!skel->links.probe_rwlock_rdlock) {
		skel->links.probe_rwlock_rdlock = bpf_program__attach_uprobe_opts(
			skel->progs.probe_rwlock_rdlock, target_pid, "libc.so.6",
			0, &uprobe_opts);
		if (!skel->links.probe_rwlock_rdlock) {
			fprintf(stderr, "Failed to attach uprobe for pthread_rwlock_rdlock\n");
			err = -1;
		}
	}

	uprobe_opts.func_name = "pthread_rwlock_rdlock";
	uprobe_opts.retprobe = true;
	skel->links.probe_rwlock_rdlock_return = bpf_program__attach_uprobe_opts(
		skel->progs.probe_rwlock_rdlock_return, target_pid, "libpthread.so.0",
		0, &uprobe_opts);
	if (!skel->links.probe_rwlock_rdlock_return) {
		skel->links.probe_rwlock_rdlock_return = bpf_program__attach_uprobe_opts(
			skel->progs.probe_rwlock_rdlock_return, target_pid, "libc.so.6",
			0, &uprobe_opts);
		if (!skel->links.probe_rwlock_rdlock_return) {
			fprintf(stderr, "Failed to attach uretprobe for pthread_rwlock_rdlock\n");
			err = -1;
		}
	}

	uprobe_opts.func_name = "pthread_rwlock_wrlock";
	uprobe_opts.retprobe = false;
	skel->links.probe_rwlock_wrlock = bpf_program__attach_uprobe_opts(
		skel->progs.probe_rwlock_wrlock, target_pid, "libpthread.so.0",
		0, &uprobe_opts);
	if (!skel->links.probe_rwlock_wrlock) {
		skel->links.probe_rwlock_wrlock = bpf_program__attach_uprobe_opts(
			skel->progs.probe_rwlock_wrlock, target_pid, "libc.so.6",
			0, &uprobe_opts);
		if (!skel->links.probe_rwlock_wrlock) {
			fprintf(stderr, "Failed to attach uprobe for pthread_rwlock_wrlock\n");
			err = -1;
		}
	}

	uprobe_opts.func_name = "pthread_rwlock_wrlock";
	uprobe_opts.retprobe = true;
	skel->links.probe_rwlock_wrlock_return = bpf_program__attach_uprobe_opts(
		skel->progs.probe_rwlock_wrlock_return, target_pid, "libpthread.so.0",
		0, &uprobe_opts);
	if (!skel->links.probe_rwlock_wrlock_return) {
		skel->links.probe_rwlock_wrlock_return = bpf_program__attach_uprobe_opts(
			skel->progs.probe_rwlock_wrlock_return, target_pid, "libc.so.6",
			0, &uprobe_opts);
		if (!skel->links.probe_rwlock_wrlock_return) {
			fprintf(stderr, "Failed to attach uretprobe for pthread_rwlock_wrlock\n");
			err = -1;
		}
	}

	uprobe_opts.func_name = "pthread_rwlock_unlock";
	uprobe_opts.retprobe = false;
	skel->links.probe_rwlock_unlock = bpf_program__attach_uprobe_opts(
		skel->progs.probe_rwlock_unlock, target_pid, "libpthread.so.0",
		0, &uprobe_opts);
	if (!skel->links.probe_rwlock_unlock) {
		skel->links.probe_rwlock_unlock = bpf_program__attach_uprobe_opts(
			skel->progs.probe_rwlock_unlock, target_pid, "libc.so.6",
			0, &uprobe_opts);
		if (!skel->links.probe_rwlock_unlock) {
			fprintf(stderr, "Failed to attach uprobe for pthread_rwlock_unlock\n");
			err = -1;
		}
	}

	return err;
}

int main(int argc, char **argv)
{
	struct ulockstat_bpf *skel;
	int err;

	/* Set defaults */
	env.interval = 5;
	env.target_pid = 0;

	/* Parse command line arguments */
	err = argp_parse(&argp, argc, argv, 0, NULL, NULL);
	if (err)
		return err;

	if (env.target_pid == 0) {
		fprintf(stderr, "Error: Target PID is required. Use -p <pid>\n");
		argp_usage(&argp);
		return 1;
	}

	/* Set up libbpf errors and debug info callback */
	libbpf_set_print(libbpf_print_fn);

	/* Initialize blazesym symbolizer */
	symbolizer = blaze_symbolizer_new();
	if (!symbolizer) {
		fprintf(stderr, "Failed to create blazesym symbolizer\n");
		return 1;
	}

	/* Cleaner handling of Ctrl-C */
	signal(SIGINT, sig_handler);
	signal(SIGTERM, sig_handler);

	/* Load and verify BPF application */
	skel = ulockstat_bpf__open();
	if (!skel) {
		fprintf(stderr, "Failed to open and load BPF skeleton\n");
		return 1;
	}

	/* Load & verify BPF programs */
	err = ulockstat_bpf__load(skel);
	if (err) {
		fprintf(stderr, "Failed to load and verify BPF skeleton\n");
		goto cleanup;
	}

	/* Attach uprobes */
	err = attach_uprobes(skel, env.target_pid);
	if (err) {
		fprintf(stderr, "Failed to attach uprobes\n");
		goto cleanup;
	}

	printf("Successfully attached to PID %d. Collecting mutex + rwlock statistics...\n", env.target_pid);
	printf("Press Ctrl-C to stop.\n\n");

	/* Main loop - print statistics periodically */
	while (!exiting) {
		sleep(env.interval);
		if (!exiting) {
			print_stats(skel, env.target_pid);
		}
	}

cleanup:
	/* Clean up */
	if (symbolizer) {
		blaze_symbolizer_free(symbolizer);
		symbolizer = NULL;
	}
	ulockstat_bpf__destroy(skel);

	return err < 0 ? -err : 0;
}
